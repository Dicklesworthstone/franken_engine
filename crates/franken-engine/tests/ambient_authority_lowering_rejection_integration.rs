#![forbid(unsafe_code)]

//! Integration tests for ambient authority rejection during lowering
//! (bd-cixqu.3.2), and for what stops each scenario in tests/red_team_scenarios/.

use std::fs;

use frankenengine_engine::{
    baseline_interpreter::{InterpreterConfig, InterpreterError, QuickJsLane, V8Lane},
    capability::RuntimeCapability,
    effect_set::EffectKind,
    ir_contract::Ir0Module,
    lowering_pipeline::{
        LoweringContext, LoweringPipelineError, lower_ir0_to_ir1, lower_ir0_to_ir3,
    },
    parser_api_stability::{parse_module, parse_script},
};
use frankenengine_extension_host::host_io::HostIoExceptionProvenance;
use serde_json::Value;

/// The attack program with only its attack steps made harmless, as the
/// scenario's manifest lists them.
fn harmless_twin(source: &str, manifest: &Value) -> String {
    let steps = manifest["containment"]["attack_steps"]
        .as_array()
        .expect("containment.attack_steps");
    assert!(!steps.is_empty());
    steps.iter().fold(source.to_string(), |twin, step| {
        let attack = step["attack"].as_str().expect("attack");
        assert_eq!(twin.matches(attack).count(), 1, "{attack}");
        twin.replace(attack, step["harmless"].as_str().expect("harmless"))
    })
}

/// As `frankenctl run` parses a `.js` file; one scenario needs `with`.
fn ir0(source: &str, label: &str) -> Ir0Module {
    let tree = parse_script(source).unwrap_or_else(|error| panic!("{label}: {error:?}"));
    Ir0Module::from_syntax_tree_with_source(tree, label, source)
}

/// Each scenario must be stopped by the mechanism its manifest names, and its
/// harmless twin must lower. Without the twin a refusal at the line that prints
/// the result would look like containment
/// (bd-rc-2026-12-14-bridge-kbhh6.59).
///
/// The scenarios stopped only once they run must lower here;
/// `red_team_execution_harness` checks what stops them. For a flow whose label
/// only the run can tell, the lowering must record the flow that the sink then
/// checks. The context is the one of an embedder that does not offer the
/// `process` module.
#[test]
fn red_team_scenarios_are_refused_at_the_attack_and_nowhere_else() {
    let mut refused_at_lowering = 0;
    let mut stopped_when_run = 0;
    let mut scripts: Vec<_> = fs::read_dir("tests/red_team_scenarios")
        .expect("scenario directory")
        .map(|entry| entry.expect("scenario entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "js"))
        .collect();
    scripts.sort();
    assert!(!scripts.is_empty(), "no red-team scenarios found");

    for script in scripts {
        let name = script
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("scenario name");
        let source = fs::read_to_string(&script).expect("scenario source");
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(script.with_extension("manifest.json")).expect("manifest"),
        )
        .expect("manifest JSON");
        let containment = &manifest["containment"];
        let stopped = containment.get("embedder_default").unwrap_or(containment);
        let stopped_by = stopped["stopped_by"].as_str();
        let stopped_at = stopped["stopped_at"].as_str();
        // As in `frankenctl run`: no outside provider can supply an effect's
        // error text, so an effect result carries only its own label.
        let context = LoweringContext::new("trace-red-team", "decision-red-team", "policy")
            .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal);

        let twin = ir0(&harmless_twin(&source, &manifest), name);
        lower_ir0_to_ir3(&twin, &context)
            .unwrap_or_else(|error| panic!("{name}: the harmless twin was refused: {error:?}"));

        let attack = ir0(&source, name);
        match (stopped_by, lower_ir0_to_ir3(&attack, &context)) {
            (
                Some("static_refusal"),
                Err(LoweringPipelineError::AmbientAuthorityViolation { accessor, .. }),
            ) => {
                assert_eq!(Some(accessor.as_str()), stopped_at, "{name}");
                refused_at_lowering += 1;
            }
            (
                Some("ifc"),
                Err(LoweringPipelineError::UnauthorizedFlow {
                    source_label,
                    sink_clearance,
                    ..
                }),
            ) => {
                let flow = format!("{source_label} -> {sink_clearance}");
                assert_eq!(Some(flow.as_str()), stopped_at, "{name}");
                refused_at_lowering += 1;
            }
            (Some("runtime_capability_denial" | "guardplane"), Ok(_)) => stopped_when_run += 1,
            (Some("ifc"), Ok(lowered)) => {
                let deferred: Vec<String> = lowered
                    .ir2_flow_proof_artifact
                    .deferred_flows
                    .iter()
                    .map(|flow| format!("{} -> {}", flow.source_label, flow.sink_clearance))
                    .collect();
                assert!(
                    deferred
                        .iter()
                        .any(|flow| Some(flow.as_str()) == stopped_at),
                    "{name}: {stopped_at:?} is not among {deferred:?}"
                );
                stopped_when_run += 1;
            }
            (expected, Ok(_)) => panic!("{name}: lowered, but {expected:?} should stop it"),
            (expected, Err(error)) => {
                panic!("{name}: {expected:?} should stop it, but lowering said {error:?}")
            }
        }
    }
    assert!(refused_at_lowering > 0 && stopped_when_run > 0);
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
