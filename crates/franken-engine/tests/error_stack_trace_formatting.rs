//! Comprehensive tests for error stack trace formatting (bd-2fx18).
//!
//! Verifies proper V8-style stack trace formatting with:
//! - Simple call chain formatting
//! - Nested function calls with proper frame order
//! - Async/await frame chain preservation
//! - As many frames as `Error.stackTraceLimit` says, 10 by default as in V8
//! - Missing information fallback handling
//! - Source-authored names, exact module identities, V8-style `:line:column`
//!   source positions, and cross-module caller frame stitching (bd-9vouw.502)
//!
//! Handcrafted IR3 modules that do not carry `instruction_locations` omit
//! `:line:column` positions instead of presenting instruction indices as lines.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    ExecutionResult, InterpreterConfig, InterpreterCore, InterpreterError, LaneChoice, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ir_contract::{
    CapabilityTag, Ir0Module, Ir3FunctionDesc, Ir3Instruction, Ir3Module, RegRange,
};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

#[path = "support/as_node.rs"]
mod as_node;
use as_node::Different;

fn config_with_caps(caps: &[RuntimeCapability]) -> InterpreterConfig {
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = BTreeSet::from([RuntimeCapability::VmDispatch]);
    config.granted_capabilities.extend(caps.iter().copied());
    config
}

fn execute(
    module: &Ir3Module,
    caps: &[RuntimeCapability],
) -> Result<ExecutionResult, InterpreterError> {
    InterpreterCore::new(config_with_caps(caps), "error-stack-trace-public-api").execute(module)
}

fn error_property_module(source_label: &str, message: &str, property: &str) -> Ir3Module {
    let error_tag = CapabilityTag("builtin:Error".to_string());
    let mut module = Ir3Module::new(ContentHash::compute(source_label.as_bytes()), source_label);
    module.constant_pool = vec![message.into(), property.into()];
    module.instructions = vec![
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::HostCall {
            capability: error_tag.clone(),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::LoadStr {
            dst: 2,
            pool_index: 1,
        },
        Ir3Instruction::GetProperty {
            obj: 1,
            key: 2,
            dst: 3,
        },
        Ir3Instruction::Return { value: 3 },
    ];
    module.required_capabilities = vec![error_tag];
    module
}

fn integer_error_message_module(source_label: &str) -> Ir3Module {
    let error_tag = CapabilityTag("builtin:Error".to_string());
    let mut module = Ir3Module::new(ContentHash::compute(source_label.as_bytes()), source_label);
    module.constant_pool = vec!["message".into()];
    module.instructions = vec![
        Ir3Instruction::LoadInt { dst: 0, value: 42 },
        Ir3Instruction::HostCall {
            capability: error_tag.clone(),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::LoadStr {
            dst: 2,
            pool_index: 0,
        },
        Ir3Instruction::GetProperty {
            obj: 1,
            key: 2,
            dst: 3,
        },
        Ir3Instruction::Return { value: 3 },
    ];
    module.required_capabilities = vec![error_tag];
    module
}

fn nested_error_stack_module(source_label: &str) -> Ir3Module {
    let error_tag = CapabilityTag("builtin:Error".to_string());
    let mut module = Ir3Module::new(ContentHash::compute(source_label.as_bytes()), source_label);
    module.constant_pool = vec!["nested failure".into(), "stack".into()];
    module.instructions = vec![
        Ir3Instruction::CreateClosure {
            dst: 0,
            function_index: 0,
            capture_count: 0,
        },
        Ir3Instruction::Call {
            callee: 0,
            args: RegRange { start: 1, count: 0 },
            dst: 1,
        },
        Ir3Instruction::Return { value: 1 },
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::HostCall {
            capability: error_tag.clone(),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::LoadStr {
            dst: 2,
            pool_index: 1,
        },
        Ir3Instruction::GetProperty {
            obj: 1,
            key: 2,
            dst: 3,
        },
        Ir3Instruction::Return { value: 3 },
    ];
    module.function_table.push(Ir3FunctionDesc {
        entry: 3,
        arity: 0,
        frame_size: 8,
        name: Some("nestedErrorFactory".to_string()),
        is_generator: false,
        rest_param_index: None,
    });
    module.required_capabilities = vec![error_tag];
    module
}

fn expect_string(result: ExecutionResult, context: &str) -> String {
    match result.value {
        Value::Str(value) => value.to_string(),
        other => panic!("{context}: expected string result, got {other:?}"),
    }
}

fn source_stack(source: &str, label: &str) -> String {
    let syntax = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: label.to_string(),
                text: source.to_string(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("stack regression source parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(syntax, label),
        &LoweringContext::new("stack-trace", "stack-trace", "stack-trace"),
    )
    .expect("stack regression source lowers")
    .ir3;
    expect_string(
        execute(
            &module,
            &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
        )
        .expect("stack regression source executes"),
        "source-authored stack",
    )
}

#[test]
fn error_constructor_sets_message_property_via_public_ir() {
    let module = error_property_module("error-message-public", "Test error message", "message");
    let value = expect_string(
        execute(
            &module,
            &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
        )
        .expect("Error hostcall should execute"),
        "message property",
    );

    assert_eq!(value, "Test error message");
}

#[test]
fn error_constructor_sets_name_property_via_public_ir() {
    let module = error_property_module("error-name-public", "ignored", "name");
    let value = expect_string(
        execute(
            &module,
            &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
        )
        .expect("Error hostcall should execute"),
        "name property",
    );

    assert_eq!(value, "Error");
}

#[test]
fn error_constructor_stack_contains_v8_style_frame_and_source() {
    let module = error_property_module("stack-source-public.js", "boom", "stack");
    let stack = expect_string(
        execute(
            &module,
            &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
        )
        .expect("Error hostcall should execute"),
        "stack property",
    );

    assert!(
        stack.contains("    at "),
        "stack should use V8-style frame prefix, got:\n{stack}"
    );
    assert!(
        stack.contains("stack-source-public.js"),
        "stack should include the current module source label, got:\n{stack}"
    );
    assert_eq!(
        stack,
        "Error: boom\n    at <anonymous> (stack-source-public.js)"
    );
}

#[test]
fn error_constructor_stack_is_deterministic_for_same_module() {
    let module = error_property_module("stack-determinism-public", "boom", "stack");
    let caps = [RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate];
    let first = expect_string(
        execute(&module, &caps).expect("first Error hostcall should execute"),
        "first stack",
    );
    let second = expect_string(
        execute(&module, &caps).expect("second Error hostcall should execute"),
        "second stack",
    );

    assert_eq!(
        first, second,
        "same module should produce identical stack text"
    );
}

#[test]
fn error_constructor_stringifies_non_string_messages() {
    let module = integer_error_message_module("error-message-stringify-public");
    let message = expect_string(
        execute(
            &module,
            &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
        )
        .expect("Error hostcall should execute"),
        "integer message",
    );

    assert_eq!(message, "42");
}

#[test]
fn error_stack_from_nested_call_preserves_public_frame_chain() {
    let module = nested_error_stack_module("nested-stack-public.cjs");
    let stack = expect_string(
        execute(
            &module,
            &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
        )
        .expect("nested Error hostcall should execute"),
        "nested stack",
    );

    assert_eq!(
        stack,
        "Error: nested failure\n    at nestedErrorFactory (nested-stack-public.cjs)\n    at <anonymous> (nested-stack-public.cjs)",
        "the callee and its top-level caller must be distinct frames"
    );
}

#[test]
fn real_source_names_and_callers_are_in_execution_order_bd_9vouw_502() {
    let stack = source_stack(
        "function outer() { return middle(); } \
         const middle = () => box.explode(); \
         const box = { explode() { return new Error('boom').stack; } }; outer();",
        "app.mjs",
    );
    assert_eq!(
        stack,
        "Error: boom\n    at explode (app.mjs:1:108)\n    at middle (app.mjs:1:64)\n    at outer (app.mjs:1:27)\n    at <anonymous> (app.mjs:1:138)"
    );
}

#[test]
fn recursive_frames_are_preserved_up_to_the_stack_trace_limit_bd_9vouw_502() {
    let source = |depth| {
        format!(
            "function recur(n) {{ if (n === 0) return new Error('end').stack; \
             return recur(n - 1); }} recur({depth});"
        )
    };
    let short = source_stack(&source(3), "recursive.js");
    assert_eq!(
        short.matches("    at recur (recursive.js:1:41)").count(),
        1,
        "{short}"
    );
    assert_eq!(
        short.matches("    at recur (recursive.js:1:72)").count(),
        3,
        "{short}"
    );
    assert!(
        short.ends_with("    at <anonymous> (recursive.js:1:88)"),
        "{short}"
    );
    assert_eq!(
        short.lines().count(),
        6,
        "header, four calls, and top level"
    );

    let long = source_stack(&source(55), "recursive.js");
    assert_eq!(
        long.matches("    at recur (recursive.js:1:41)").count(),
        1,
        "{long}"
    );
    assert_eq!(
        long.matches("    at recur (recursive.js:1:72)").count(),
        9,
        "{long}"
    );
    assert_eq!(long.lines().count(), 11, "header and ten frames");

    let whole = source_stack(
        &format!("Error.stackTraceLimit = 100;\n{}", source(55)),
        "recursive.js",
    );
    assert_eq!(
        whole.matches("    at recur (recursive.js:2:72)").count(),
        55,
        "{whole}"
    );
    assert!(
        whole.ends_with("    at <anonymous> (recursive.js:2:88)"),
        "{whole}"
    );
    assert_eq!(whole.lines().count(), 58, "header, 56 calls, and top level");
}

#[test]
fn opaque_source_labels_carry_parsed_positions_and_handcrafted_ir3_omits_them_bd_9vouw_502() {
    for label in [
        "example.js",
        "example.cjs",
        "example.tsx",
        "memory:entry",
        "entry",
    ] {
        let parsed_stack = source_stack("new Error('boom').stack;", label);
        assert_eq!(
            parsed_stack,
            format!("Error: boom\n    at <anonymous> ({label}:1:1)")
        );

        let handcrafted_module = error_property_module(label, "boom", "stack");
        let handcrafted_stack = expect_string(
            execute(
                &handcrafted_module,
                &[RuntimeCapability::Builtin, RuntimeCapability::HeapAllocate],
            )
            .expect("handcrafted IR3 module without instruction_locations executes"),
            "handcrafted IR3 stack",
        );
        assert_eq!(
            handcrafted_stack,
            format!("Error: boom\n    at <anonymous> ({label})")
        );
    }
}

#[test]
fn capture_stack_trace_uses_source_names_and_keeps_non_enumerable_stack_bd_9vouw_502() {
    let stack = source_stack(
        "function capture() { const target = {name: 'Custom', message: 'boom'}; \
         Error.captureStackTrace(target); \
         if (Object.getOwnPropertyDescriptor(target, 'stack').enumerable) throw 'enumerable'; \
         return target.stack; } capture();",
        "capture.js",
    );
    assert_eq!(
        stack,
        "Custom: boom\n    at capture (capture.js:1:78)\n    at <anonymous> (capture.js:1:213)"
    );
}

#[test]
fn imported_function_stack_uses_its_own_program_and_path_bd_9vouw_502() {
    let root = tempfile::tempdir().expect("module fixture");
    let entry = root.path().join("entry.cjs");
    let worker = root.path().join("worker.cjs");
    let source = "const worker = require('./worker.cjs'); console.log(worker.make());\n\
                  try { require('./missing.cjs'); } catch (e) { console.log(e.stack); }";
    std::fs::write(&entry, source).expect("write entry");
    std::fs::write(
        &worker,
        "function nested() { return new Error('foreign').stack; } \
         module.exports.make = function importedFactory() { return nested(); };",
    )
    .expect("write worker");
    let package = ExtensionPackage {
        extension_id: "stack-module-regression".to_string(),
        source: source.to_string(),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.path().display().to_string()),
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        })
        .execute(&package)
        .expect("execute imported stack producer");
        let stack = &result.console_output[0].message;
        assert_eq!(
            stack,
            &format!(
                "Error: foreign\n    at nested ({}:1:28)\n    at importedFactory ({}:1:116)\n    at <anonymous> ({}:1:60)",
                worker.display(),
                worker.display(),
                entry.display(),
            ),
            "{lane:?}: imported frames must resolve against their own module and preserve suspended entry callers"
        );
        let missing = &result.console_output[1].message;
        assert!(
            missing.starts_with(&format!(
                "Error: Cannot find module './missing.cjs'\nRequire stack:\n- {}\n    at ",
                entry.display()
            )),
            "{lane:?}: expected the require stack before JavaScript frames, got {missing}"
        );
    }
}

#[test]
fn long_line_stack_locations_use_utf16_columns_even_inside_masked_comments() {
    // Node v26.15.0 reports the throw, the inner call and the outer
    // call at 1:1759, 2:1756 and 3:1731 for each line separator.
    let padding = format!("/*{}*/  ", "😃é界".repeat(431));
    for sep in ["\r", "\n", "\r\n", "\u{2028}", "\u{2029}"] {
        let source = format!(
            "function explode() {{ {padding}return new Error('boom').stack; }}{sep}\
             function wrap() {{ {padding}return explode(); }}{sep}\
             {padding}wrap();"
        );
        assert_eq!(
            source_stack(&source, "long.js"),
            "Error: boom\n    at explode (long.js:1:1759)\n    at wrap (long.js:2:1756)\n    at <anonymous> (long.js:3:1731)",
            "separator {sep:?}"
        );
    }
}

#[test]
fn multiline_class_method_arrow_optional_and_computed_call_positions_match_node_bd_9vouw_502() {
    // Pinned against Node v26.3.0:
    //   at Box.explode (multiline.mjs:3:12)
    //   at arrow (multiline.mjs:7:26)
    //   at Object.run (multiline.mjs:9:28)
    //   at outer (multiline.mjs:9:48)
    //   at multiline.mjs:11:1
    let source = "\
class Box {
  explode() {
    return new Error(\"boom\").stack;
  }
}
const box = new Box();
const arrow = () => box?.explode();
function outer() {
  return ({ run() { return arrow(); } })[\"run\"]();
}
outer();";
    let stack = source_stack(source, "multiline.mjs");
    assert_eq!(
        stack,
        "Error: boom\n    at explode (multiline.mjs:3:12)\n    at arrow (multiline.mjs:7:26)\n    at run (multiline.mjs:9:28)\n    at outer (multiline.mjs:9:48)\n    at <anonymous> (multiline.mjs:11:1)"
    );
}

#[test]
fn cross_module_multiline_cjs_caller_frames_match_node_bd_9vouw_502() {
    // Pinned against Node v26.3.0:
    //   at boom (helper.cjs:2:9)
    //   at Object.helperRun [as run] (helper.cjs:5:10)
    //   at Runner.exec (main.cjs:4:19)
    //   at invoke (main.cjs:7:35)
    //   at outer (main.cjs:9:10)
    //   at Object.<anonymous> (main.cjs:12:3)
    let root = tempfile::tempdir().expect("multiline module fixture");
    let entry = root.path().join("main.cjs");
    let helper = root.path().join("helper.cjs");
    let helper_source = "\
function boom() {
  throw new Error(\"cross\");
}
module.exports.run = function helperRun() {
  return boom();
};
";
    let entry_source = "\
const helper = require(\"./helper.cjs\");
class Runner {
  exec() {
    return helper.run();
  }
}
const invoke = () => new Runner().exec();
function outer() {
  return invoke();
}
try {
  outer();
} catch (e) {
  console.log(e.stack);
}
";
    std::fs::write(&helper, helper_source).expect("write helper");
    std::fs::write(&entry, entry_source).expect("write main");
    let package = ExtensionPackage {
        extension_id: "stack-multiline-cjs-regression".to_string(),
        source: entry_source.to_string(),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.path().display().to_string()),
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        })
        .execute(&package)
        .expect("execute multiline cross-module stack producer");
        let stack = &result.console_output[0].message;
        assert_eq!(
            stack,
            &format!(
                "Error: cross\n    at boom ({}:2:9)\n    at helperRun ({}:5:10)\n    at exec ({}:4:19)\n    at invoke ({}:7:35)\n    at outer ({}:9:10)\n    at <anonymous> ({}:12:3)",
                helper.display(),
                helper.display(),
                entry.display(),
                entry.display(),
                entry.display(),
                entry.display(),
            ),
            "{lane:?}: thrown multiline cross-module CommonJS stack must match Node v26.3.0 positions"
        );
    }
}

/// The messages are those of Node v26.15.0 for the same source (bd-avsie).
#[test]
fn a_failed_call_names_its_callee_as_node_does() {
    let calls = [
        ("o.f()", "o.f is not a function"),
        ("o.a.b(1)", "o.a.b is not a function"),
        ("missing()", "missing is not a function"),
        ("o[k]()", "o[k] is not a function"),
        ("o['two words']()", "o.two words is not a function"),
        ("o.list[0]()", "o.list[0] is not a function"),
        ("o[-1]()", "o[-1] is not a function"),
        ("o[o.n + 1]()", "o[(o.n + 1)] is not a function"),
        ("o[typeof k]()", "o[(typeof k)] is not a function"),
        ("one()()", "one(...) is not a function"),
        ("one(o.n)[k](2)", "one(...)[k] is not a function"),
        (
            "o.list.slice(0).nope()",
            "o.list.slice(...).nope is not a function",
        ),
        (
            "o.list.slice(0).map(one).slice(1).nope()",
            "o.list.slice(...).map(...).slice(...).nope is not a function",
        ),
        (
            "(() => 1)()()",
            "(intermediate value)(...) is not a function",
        ),
        ("(0, missing)()", "(0 , missing) is not a function"),
        ("(missing || o)()", "(missing || o) is not a function"),
        ("'abc'.nope()", "\"abc\".nope is not a function"),
        ("this.nope()", "this.nope is not a function"),
        ("o.n?.()", "o.n is not a function"),
        ("o?.n()", "o?.n is not a function"),
        ("o?.a?.b(1)", "o?.a?.b is not a function"),
        ("o.n(...[1, 2])", "o.n is not a function"),
        ("o?.n(...[1, 2])", "o?.n is not a function"),
        ("missing(...[1])", "missing is not a function"),
        ("JSON.nope()", "JSON.nope is not a function"),
        ("new missing()", "missing is not a constructor"),
        ("new o.a()", "o.a is not a constructor"),
        (
            "new (() => {})()",
            "(intermediate value) is not a constructor",
        ),
        ("new missing(...[1])", "missing is not a constructor"),
        ("new Symbol()", "Symbol is not a constructor"),
        ("new Math.max()", "Math.max is not a constructor"),
        // The callee is a function here; something it calls is not.
        ("inner(5)", "f is not a function"),
        ("[1].map(undefined)", "undefined is not a function"),
        ("[1].forEach(null)", "object null is not a function"),
        ("k = 1", "Assignment to constant variable."),
        ("(() => { k = 1; })()", "Assignment to constant variable."),
        ("late", "Cannot access 'late' before initialization"),
        ("Symbol() + ''", "Cannot convert a Symbol value to a string"),
        (
            "1n + 1",
            "Cannot mix BigInt and other types, use explicit conversions",
        ),
    ];
    let mut source = String::from(
        "const o = { a: {}, n: 5, list: [1] }; const k = 'key'; let missing;\n\
         function one() { return 7; } function inner(f) { return f(); }\n\
         const said = [];\n",
    );
    for (call, _) in calls {
        source.push_str(&format!(
            "try {{ {call}; said.push('no error'); }} catch (e) {{ said.push(e.message); }}\n"
        ));
    }
    source.push_str("let late = 1;\nsaid.join('\\n');");
    let said = source_stack(&source, "callees.js");
    let said: Vec<&str> = said.lines().collect();
    assert_eq!(said.len(), calls.len());
    for ((call, expected), message) in calls.iter().zip(said) {
        assert_eq!(message, *expected, "{call}");
    }

    // A callee of any length costs a bounded text.
    let chain = format!(
        "let e; try {{ one(){}.nope(); }} catch (error) {{ e = error; }} function one() {{ return {{ me() {{ return this; }} }}; }} e.message;",
        ".me()".repeat(400)
    );
    let message = source_stack(&chain, "chain.js");
    assert!(
        message.starts_with("(intermediate value)")
            && message.ends_with(".me(...).nope is not a function"),
        "{message}"
    );
    assert!(message.len() < 200, "{message}");
}

#[test]
fn error_constructor_requires_builtin_capability_fail_closed() {
    let module = error_property_module("error-capability-public", "boom", "stack");
    let err = execute(&module, &[RuntimeCapability::HeapAllocate])
        .expect_err("missing Builtin capability must fail closed");

    assert!(
        matches!(err, InterpreterError::CapabilityDenied { ref capability } if capability == "builtin:Error"),
        "expected builtin capability denial, got {err:?}"
    );
}

#[test]
fn error_constructor_requires_heap_allocation_capability() {
    let module = error_property_module("error-heap-capability-public", "boom", "stack");
    let err = execute(&module, &[RuntimeCapability::Builtin])
        .expect_err("missing HeapAllocate capability must fail closed");

    assert!(
        matches!(err, InterpreterError::CapabilityDenied { ref capability } if capability == "HeapAllocate"),
        "expected heap allocation capability denial, got {err:?}"
    );
}

/// V8 takes the frames when an error is made and writes the text when `stack`
/// is first read, so `this.name = 'ValidationError'` in a constructor shows.
/// The answers are those of live Node 22.24, 24.24 and 26.15 (bd-s71sk).
#[test]
fn the_first_line_is_written_at_the_first_read_as_in_node() {
    as_node::matches_node("error_stacks", "first_line", DIFFERENT);
    as_node::matches_node("error_stacks", "printed", DIFFERENT);
}

/// The frames start where the program made the error: `new.target` and what it
/// called are left out.
#[test]
fn a_stack_starts_where_the_error_was_made_as_in_node() {
    as_node::matches_node("error_stacks", "frames", DIFFERENT);
}

/// A fault of the engine inside a promise reaction used to arrive in `catch`
/// as a string, and one inside a callback without the callback's frame.
#[test]
fn an_engine_fault_in_a_job_or_callback_is_an_error_with_its_place_as_in_node() {
    as_node::matches_node("error_stacks", "rejections", DIFFERENT);
}

/// The errors of Node's own functions: their class, `code` and text, and that
/// `String(error)` and `stack` name the code where Node's JavaScript made the
/// error, but not where C++, OpenSSL or the system did (bd-s71sk).
#[test]
fn errors_of_the_api_name_their_code_as_in_node() {
    as_node::matches_node("error_stacks", "codes", DIFFERENT);
    as_node::matches_node("error_stacks", "tags", DIFFERENT);
    as_node::matches_node("error_stacks", "url_errors", DIFFERENT);
}

#[test]
fn misuse_of_web_classes_and_crypto_is_refused_as_in_node() {
    as_node::matches_node("error_stacks", "web_codes", DIFFERENT);
    as_node::matches_node("error_stacks", "crypto_codes", DIFFERENT);
    as_node::matches_node("error_stacks", "more_codes", DIFFERENT);
}

const DIFFERENT: &[Different] = &[
    Different {
        program: "first_line",
        releases: &[],
        rows: &[
            "accessors shared |",
            "getter on another error |",
            "getter on a plain object |",
            "getter on a number |",
            "Reflect.get receiver |",
            "proxy |",
        ],
        why: "V8 has one pair of accessors for all errors, and they look at the \
              receiver. Here every error has a pair of its own that keeps to it.",
    },
    Different {
        program: "first_line",
        releases: &[],
        rows: &["capture, function |"],
        why: "`Error.captureStackTrace` takes an object, not a function.",
    },
    Different {
        program: "frames",
        releases: &[],
        rows: &["made by a static method:", "in a getter:"],
        why: "V8 writes `at Factory.make` and `at get e`. The engine names the \
              function alone: finding the class costs time for every error.",
    },
    Different {
        program: "frames",
        releases: &[],
        rows: &["Reflect.construct, renamed:"],
        why: "`new.target` never ran, so V8 leaves out every frame. The class \
              has no constructor of its own, and the engine leaves out none.",
    },
    Different {
        program: "rejections",
        releases: &[],
        rows: &[
            "null ; ",
            "const ; ",
            "bigint ; ",
            "symbol ; ",
            "in ; ",
            "iterate ; ",
            "dead zone ; ",
            "unknown name ; ",
            "sort ",
            "toString ",
        ],
        why: "The engine keeps the place of calls and `throw` only. A fault of \
              another operation names the file without a line, or the start of \
              the line for `for`-`of` and for a conversion in a template.",
    },
    Different {
        program: "codes",
        releases: &[],
        rows: &["AbortSignal.any object =>", "AbortSignal.any function =>"],
        why: "The engine's own TypeError says that the value is not iterable, and \
              has no code.",
    },
    Different {
        program: "tags",
        releases: &[],
        rows: &["createPublicKey =>"],
        why: "The error has no `opensslErrorStack`, `library` and `reason`.",
    },
    Different {
        program: "tags",
        releases: &[],
        rows: &[
            "pipeline aborted =>",
            "events.once aborted =>",
            "timers aborted =>",
        ],
        why: "The same properties, but `name` before `code` or inherited.",
    },
    Different {
        program: "web_codes",
        releases: &["node22"],
        rows: &[
            "decode wide options null =>",
            "decode options number =>",
            "decode options string =>",
            "decode options boolean =>",
            "decode options symbol =>",
            "decode wrong input and options =>",
        ],
        why: "Node 22 takes any value for the options of `decode`. The engine \
              refuses what Node 24 and 26 refuse.",
    },
    Different {
        program: "web_codes",
        releases: &["node26"],
        rows: &["encode on undefined =>"],
        why: "Node 26's text quotes a line of its own source.",
    },
    Different {
        program: "web_codes",
        releases: &[],
        rows: &[
            "any, iterator number =>",
            "any, iterator gives number =>",
            "any, next missing =>",
        ],
        why: "The engine's own TypeError says what is wrong with the iterator, \
              and has no code.",
    },
];

// The former `#[cfg(any())] mod legacy_private_api_tests` block was removed here
// (bd-bg9l1.24). It never compiled — it referenced the removed `InterpreterCore` /
// hand-built `Ir3Module` IR private APIs. V8-style frame formatting, deterministic
// stack output, nested-call frame-chain preservation, non-string message
// stringification and capability-gated construction are covered by the active
// current-API tests above in this file.
