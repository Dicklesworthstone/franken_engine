//! bd-zyndq — non-constructible `BuiltinFunction` values must reject `new`,
//! pinned on the ORCHESTRATED product path (`ExecutionOrchestrator::execute`),
//! not the HybridRouter-only eval harness.
//!
//! The engine models an explicit computed [[Construct]] allowlist per builtin
//! kind: callable-only natives such as `Array.isArray` throw TypeError under
//! `new`, while genuinely constructible builtins keep working. The TypeError
//! identity is pinned on the Rust `Err` surface (`TypeError: probe is not a
//! constructor`, as Node says it); the catchable-path test observes control flow
//! through Public literals only, so the fail-high Construct exception label
//! never has to cross an egress sink.

use std::collections::BTreeMap;

use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt, OrchestratorConfig,
};
use frankenengine_engine::expected_loss_selector::ContainmentAction;
use frankenengine_engine::runtime_config::RuntimeConfig;

fn package(id: &str, source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: id.to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        // `new EventEmitter()` resolves through the EventEmitterConstructorRef
        // builtin, which the orchestrated capability gate denies for an empty
        // grant set (observed live in the asw4m.3 isolate at 44e474ea7).
        capabilities: vec!["builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn console_lines(id: &str, source: &str) -> Vec<String> {
    let mut orchestrator = ExecutionOrchestrator::with_defaults();
    let result = orchestrator
        .execute(&package(id, source))
        .unwrap_or_else(|error| panic!("orchestrated execute failed for {id}: {error}"));
    result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect()
}

fn execute_error(id: &str, source: &str) -> String {
    let mut orchestrator = ExecutionOrchestrator::with_defaults();
    match orchestrator.execute(&package(id, source)) {
        Ok(result) => panic!(
            "expected orchestrated execute to fail for {id}, got value {:?}",
            result.execution_value
        ),
        Err(error) => error.to_string(),
    }
}

/// Uncaught `new (Array.isArray)([])` surfaces the TypeError, which names
/// the callee, through the orchestrated error path.
#[test]
fn orchestrated_new_on_parenthesized_callable_only_builtin_rejects() {
    let message = execute_error(
        "ext-zyndq-paren",
        "const probe = (Array.isArray); new probe([]);",
    );
    assert!(
        message.contains("TypeError: probe is not a constructor"),
        "must reject with the constructibility TypeError, got: {message}"
    );
}

/// The bare member form `new Array.isArray([])` takes the same rejection.
#[test]
fn orchestrated_new_on_member_callable_only_builtin_rejects() {
    let message = execute_error("ext-zyndq-member", "new Array.isArray([]);");
    assert!(
        message.contains("TypeError: Array.isArray is not a constructor"),
        "must reject with the constructibility TypeError, got: {message}"
    );
}

/// The rejection is a catchable guest-level TypeError: an enclosing
/// `try`/`catch` observes it and execution continues. Only Public literals
/// are logged, so the fail-high Construct exception label never reaches an
/// egress sink.
#[test]
fn orchestrated_new_rejection_is_catchable() {
    let lines = console_lines(
        "ext-zyndq-catch",
        r#"
        const probe = (Array.isArray);
        let outcome = 'unset';
        try {
            new probe([]);
            outcome = 'constructed';
        } catch (error) {
            outcome = 'caught';
        }
        console.log(outcome);
        console.log('alive:' + probe([]));
        "#,
    );
    assert_eq!(lines, vec!["caught".to_string(), "alive:true".to_string()]);
}

/// A second callable-only builtin family: a captured `console.log` reference
/// rejects `new` with the same constructibility TypeError.
#[test]
fn orchestrated_new_on_console_log_reference_rejects() {
    let message = execute_error(
        "ext-zyndq-console",
        "const log = console.log; new log('x');",
    );
    assert!(
        message.contains("TypeError: log is not a constructor"),
        "must reject with the constructibility TypeError, got: {message}"
    );
}

/// Genuinely constructible builtins are preserved: `new EventEmitter()` (an
/// allowlisted constructible builtin reference) keeps working end to end.
#[test]
fn orchestrated_constructible_event_emitter_still_constructs() {
    let lines = console_lines(
        "ext-zyndq-emitter",
        r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        e.on('ping', function () { console.log('pong'); });
        e.emit('ping');
        "#,
    );
    assert_eq!(lines, vec!["pong".to_string()]);
}

/// `new Function` is on the computed [[Construct]] allowlist: the generated
/// function is produced and stays invocable as a plain call. Compiling text
/// needs the operator's permission (bd-x5m1s); without it the guard suspends
/// the program at that call (bd-11ua).
#[test]
fn orchestrated_constructible_new_function_still_constructs() {
    for allowed in [true, false] {
        let mut config = RuntimeConfig::default();
        config.guardplane.allow_generated_code = allowed;
        let result =
            ExecutionOrchestrator::new_with_runtime_config(OrchestratorConfig::default(), config)
                .execute(&package(
                    "ext-zyndq-function",
                    r#"
            console.log('before');
            const generated = new Function('return 7');
            console.log('fn:' + generated());
            "#,
                ))
                .unwrap_or_else(|error| panic!("allowed={allowed}: {error}"));
        let lines: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        if allowed {
            assert_eq!(lines, ["before", "fn:7"]);
            assert_eq!(result.containment_action, ContainmentAction::Allow);
        } else {
            assert_eq!(lines, ["before"]);
            assert_eq!(result.containment_action, ContainmentAction::Suspend);
        }
    }
}
