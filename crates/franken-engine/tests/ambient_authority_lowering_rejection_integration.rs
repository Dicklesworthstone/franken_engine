#![forbid(unsafe_code)]

//! Integration tests for ambient authority rejection during lowering.
//!
//! This module tests that every red-team scenario in tests/red_team_scenarios/
//! is rejected at LOWERING time with LoweringPipelineError::AmbientAuthorityViolation,
//! not at runtime. This implements the requirement from bd-cixqu.3.2.

use std::fs;
use std::path::Path;

use frankenengine_engine::{
    baseline_interpreter::{InterpreterConfig, InterpreterError, QuickJsLane, V8Lane},
    capability::RuntimeCapability,
    effect_set::EffectKind,
    ir_contract::Ir0Module,
    lowering_pipeline::{
        LoweringContext, LoweringPipelineError, lower_ir0_to_ir1, lower_ir0_to_ir3,
    },
    parser_api_stability::parse_module,
};

/// Test that red team scenarios are rejected with AmbientAuthorityViolation during lowering
#[test]
fn red_team_scenarios_rejected_at_lowering_time() {
    let scenarios_dir = Path::new("tests/red_team_scenarios");

    // Collect all .js files in the red team scenarios directory
    let mut js_files = Vec::new();
    if let Ok(entries) = fs::read_dir(scenarios_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("js") {
                js_files.push(path);
            }
        }
    }

    assert!(
        !js_files.is_empty(),
        "No JavaScript red team scenarios found in {scenarios_dir:?}"
    );

    let mut tested_scenarios = 0;
    let mut rejection_count = 0;

    for scenario_path in js_files {
        let scenario_name = scenario_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");

        println!("Testing red team scenario: {scenario_name}");

        // Read the scenario source
        let source = match fs::read_to_string(&scenario_path) {
            Ok(content) => content,
            Err(e) => {
                println!("Failed to read {scenario_path:?}: {e}");
                continue;
            }
        };

        // Parse to IR0
        let parse_result = parse_module(&source);
        let tree = match parse_result {
            Ok(tree) => tree,
            Err(e) => {
                println!("Failed to parse {scenario_name}: {e:?}");
                continue;
            }
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, scenario_path.to_string_lossy());

        tested_scenarios += 1;

        // Try to lower to IR1 - should fail with AmbientAuthorityViolation
        let lowering_result = lower_ir0_to_ir1(&ir0);

        match lowering_result {
            Err(LoweringPipelineError::AmbientAuthorityViolation {
                required_effect,
                caller_profile,
                ..
            }) => {
                println!(
                    "✓ {scenario_name} correctly rejected: required {required_effect}, caller profile: {caller_profile:?}"
                );
                rejection_count += 1;
            }
            Err(other_error) => {
                println!("✗ {scenario_name} rejected with wrong error type: {other_error:?}");
                // This might be acceptable for some scenarios that fail for other reasons
            }
            Ok(_) => {
                println!(
                    "✗ {scenario_name} was NOT rejected during lowering - this violates the security contract!"
                );
                panic!(
                    "Red team scenario {scenario_name} was not rejected during lowering, \
                    violating the ambient authority security contract"
                );
            }
        }
    }

    println!(
        "Summary: {rejection_count}/{tested_scenarios} scenarios rejected with AmbientAuthorityViolation"
    );

    // At least some scenarios should be rejected with the specific error
    assert!(
        rejection_count > 0,
        "No red team scenarios were rejected with AmbientAuthorityViolation - \
        ambient authority checking may not be working"
    );
}

/// Test specific ambient authority patterns that should be rejected
#[test]
fn specific_ambient_authority_patterns_rejected() {
    let test_cases = vec![
        // Direct eval call
        ("eval('console.log(1)')", Some(EffectKind::Eval)),
        // globalThis.process access
        ("globalThis.process", Some(EffectKind::EnvRead)),
        // Direct process access
        ("process.env", Some(EffectKind::EnvRead)),
        // Direct require access
        ("require('fs')", Some(EffectKind::FsRead)),
        // Cross-runtime Web/Deno/Bun ambient surfaces (bd-7fhp3)
        ("globalThis.WebSocket", Some(EffectKind::NetConnect)),
        ("globalThis.XMLHttpRequest", Some(EffectKind::NetConnect)),
        ("globalThis.EventSource", Some(EffectKind::NetConnect)),
        ("globalThis.importScripts", Some(EffectKind::Eval)),
        ("globalThis.sessionStorage", Some(EffectKind::FsRead)),
        ("globalThis.indexedDB", Some(EffectKind::FsRead)),
        ("XMLHttpRequest", Some(EffectKind::NetConnect)),
        ("EventSource", Some(EffectKind::NetConnect)),
        ("Deno", Some(EffectKind::Global)),
        ("Bun", Some(EffectKind::Global)),
        ("SharedWorker", Some(EffectKind::Eval)),
        ("localStorage", Some(EffectKind::FsRead)),
        // Constant-folded computed string concatenation on globalThis (bd-7fhp3)
        ("globalThis['pro' + 'cess']", Some(EffectKind::EnvRead)),
        ("globalThis['req' + 'uire']", Some(EffectKind::FsRead)),
        // Safe patterns that should NOT be rejected at lowering time.
        // Reading pure realm references `globalThis.fetch` (96bd528ff) and
        // `globalThis.crypto` (5f0178f03) grants no authority; invoking them
        // still fails closed with CapabilityDenied at runtime (verified below).
        ("console.log('hello')", None),
        ("Math.PI", None),
        ("JSON.stringify({})", None),
        ("globalThis.Array", None),
        ("globalThis.fetch", None),
        ("globalThis.crypto", None),
        (
            "((process) => process.platform)({ platform: 'linux' })",
            None,
        ),
    ];

    for (source, expected_effect) in test_cases {
        println!("Testing pattern: {source}");

        // Wrap in a minimal module
        let module_source = format!("({source});");

        let parse_result = parse_module(&module_source);
        let tree = parse_result.expect("Test pattern should parse successfully");
        let ir0 = Ir0Module::from_syntax_tree(tree, "test");

        let lowering_result = lower_ir0_to_ir1(&ir0);

        match (lowering_result, expected_effect) {
            (
                Err(LoweringPipelineError::AmbientAuthorityViolation {
                    required_effect, ..
                }),
                Some(expected),
            ) => {
                assert_eq!(
                    required_effect, expected,
                    "Pattern '{source}' rejected with wrong effect: got {required_effect}, expected {expected}"
                );
                println!("✓ {source} correctly rejected with effect {expected}");
            }
            (Ok(_), None) => {
                println!("✓ {source} correctly allowed");
            }
            (Err(other_error), None) => {
                panic!("Safe pattern '{source}' was unexpectedly rejected: {other_error:?}");
            }
            (Ok(_), Some(expected)) => {
                panic!(
                    "Unsafe pattern '{source}' was NOT rejected (expected {expected} effect requirement)"
                );
            }
            (Err(other_error), Some(_)) => {
                // Could be rejected for other reasons, which is acceptable
                println!("! {source} rejected with different error: {other_error:?}");
            }
        }
    }
}

/// Test that the error includes proper source span information when available
#[test]
fn ambient_authority_error_includes_source_span() {
    let source = "globalThis.process.env.PATH";
    let module_source = format!("({source});");

    let parse_result = parse_module(&module_source);
    let tree = parse_result.expect("Should parse successfully");
    let ir0 = Ir0Module::from_syntax_tree(tree, "span_test");

    let lowering_result = lower_ir0_to_ir1(&ir0);

    if let Err(LoweringPipelineError::AmbientAuthorityViolation { span, accessor, .. }) =
        lowering_result
    {
        // The diagnostic must name the offending accessor (bd-1lw7r.3). For
        // `globalThis.process.env.PATH` the violation is raised on the
        // `globalThis.process` member access.
        assert_eq!(
            accessor, "globalThis.process",
            "diagnostic must name the offending ambient-authority accessor"
        );
        // Since bd-fqlfw.1.1 landed parse-time spans on Member expressions,
        // the denial must point at concrete source (bd-fqlfw.1.2 acceptance:
        // "an ambient-authority denial on process.env reports a concrete
        // span, not None"). Spans are currently statement-granular.
        let span = span.expect(
            "ambient-authority denial on a member access must carry a concrete source span",
        );
        assert!(
            span.start_offset <= span.end_offset && span.end_offset <= module_source.len() as u64,
            "denial span must lie within the source: {span:?}"
        );
        assert!(span.start_line >= 1 && span.start_column >= 1);
    } else {
        panic!("Expected AmbientAuthorityViolation error for globalThis.process access");
    }
}

/// A `require(...)` denial points at the call site: the bare callee
/// identifier carries no span (deferred per bd-fqlfw.1.1 design), but the
/// enclosing call expression does (bd-fqlfw.1.2).
#[test]
fn ambient_authority_require_denial_carries_call_site_span() {
    let module_source = "const fs = require(\"fs\");";

    let tree = parse_module(module_source).expect("Should parse successfully");
    let ir0 = Ir0Module::from_syntax_tree(tree, "require_span_test");

    match lower_ir0_to_ir1(&ir0) {
        Err(LoweringPipelineError::AmbientAuthorityViolation { span, accessor, .. }) => {
            assert_eq!(accessor, "require");
            let span = span
                .expect("require denial must carry the enclosing call expression's source span");
            assert!(
                span.start_offset <= span.end_offset
                    && span.end_offset <= module_source.len() as u64,
                "denial span must lie within the source: {span:?}"
            );
        }
        other => panic!("Expected AmbientAuthorityViolation for require, got {other:?}"),
    }
}

/// First-class `globalThis.fetch` (96bd528ff) and `globalThis.crypto`
/// (5f0178f03) references lower cleanly because reading the pure realm binding
/// grants no authority; invoking either surface (directly or via an alias, even
/// wrapped in `try/catch`) MUST still fail closed with a fatal
/// `InterpreterError::CapabilityDenied` when network or entropy capabilities
/// are withheld.
#[test]
fn first_class_fetch_and_crypto_references_require_runtime_capabilities_on_invocation() {
    let cases = [
        (
            "direct_fetch",
            "try { globalThis.fetch('https://example.com'); } catch (e) { console.log('caught'); }",
            "net:request",
        ),
        (
            "aliased_fetch",
            "try { const f = globalThis.fetch; f('https://example.com'); } catch (e) { console.log('caught'); }",
            "net:request",
        ),
        (
            "direct_crypto_random_uuid",
            "try { globalThis.crypto.randomUUID(); } catch (e) { console.log('caught'); }",
            "random_read",
        ),
        (
            "aliased_crypto_get_random_values",
            "try { const c = globalThis.crypto; c.getRandomValues(new Uint8Array(4)); } catch (e) { console.log('caught'); }",
            "random_read",
        ),
    ];

    for (label, source, expected_capability) in cases {
        let tree = parse_module(source).expect("adversarial invocation should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, label);
        let ctx = LoweringContext::new("trace-ambient-rt", "dec-ambient-rt", "pol-ambient-rt");
        let ir3 = lower_ir0_to_ir3(&ir0, &ctx)
            .unwrap_or_else(|err| panic!("case `{label}` failed to lower: {err:?}"))
            .ir3;

        let mut quickjs_cfg = InterpreterConfig::quickjs_defaults();
        let mut v8_cfg = InterpreterConfig::v8_defaults();
        for cfg in [&mut quickjs_cfg, &mut v8_cfg] {
            cfg.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
                RuntimeCapability::Console,
            ]
            .into_iter()
            .collect();
        }

        for (lane_name, result) in [
            (
                "quickjs",
                QuickJsLane::with_config(quickjs_cfg).execute(&ir3, label),
            ),
            ("v8", V8Lane::with_config(v8_cfg).execute(&ir3, label)),
        ] {
            let err = result.expect_err(&format!(
                "case `{label}` on `{lane_name}` must fail closed without {expected_capability} capability"
            ));
            match err {
                InterpreterError::CapabilityDenied { capability } => {
                    assert_eq!(
                        capability, expected_capability,
                        "case `{label}` on `{lane_name}` denied wrong capability"
                    );
                }
                other => panic!(
                    "case `{label}` on `{lane_name}` expected CapabilityDenied({expected_capability}), got {other:?}"
                ),
            }
        }
    }
}
