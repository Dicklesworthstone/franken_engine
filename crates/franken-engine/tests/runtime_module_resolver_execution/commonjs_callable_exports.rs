//! Callable CommonJS-to-ESM interop through the canonical delivered-source
//! runtime. Public fixtures are shared verbatim with the Node reference runner.

use super::*;

#[derive(serde::Deserialize)]
struct Fixture {
    name: String,
    files: BTreeMap<String, String>,
    expected: Vec<String>,
}

#[test]
fn shared_node_callable_export_fixtures_execute_in_both_profiles() {
    let fixtures: Vec<Fixture> =
        serde_json::from_str(include_str!("../fixtures/commonjs_callable_exports.json"))
            .expect("shared CommonJS callable fixture schema");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for fixture in &fixtures {
            let modules = fixture
                .files
                .iter()
                .map(|(name, source)| {
                    (
                        name.as_str(),
                        definition(
                            if name.ends_with(".cjs") {
                                ModuleSyntax::CommonJs
                            } else {
                                ModuleSyntax::EsModule
                            },
                            source,
                        ),
                    )
                })
                .collect();
            let resolver = Arc::new(OpaqueResolver::new(modules).with_native_builtins());
            let source = entry(&resolver, "entry.mjs", ModuleSyntax::EsModule);
            let locations: BTreeMap<_, _> = fixture
                .files
                .keys()
                .map(|name| {
                    (
                        format!("{ID_PREFIX}{ROOT}/{name}"),
                        ModuleSourceLocation {
                            filename: PathBuf::from(format!("{ROOT}/{name}")),
                            url: format!("file://{ROOT}/{name}"),
                        },
                    )
                })
                .collect();
            let installed = ExecutionModuleResolver::new(
                &source.module.record.id,
                resolver,
                Arc::new(AllowAllPolicy),
            )
            .with_source_locations(locations);
            let result = orchestrator(lane, ModuleSyntax::EsModule)
                .execute_resolved_entry_with_resolver(&package(), &source, installed)
                .unwrap_or_else(|error| panic!("{lane:?} {}: {error}", fixture.name));
            assert_eq!(
                lines(&result),
                fixture
                    .expected
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                "{lane:?}: {}",
                fixture.name
            );
        }
    }
}

#[test]
fn callable_snapshot_getter_budget_refusal_is_fatal_with_same_budget_control() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for spin in [false, true] {
            let program = format!(
                r#"
const fn = require('./dep.cjs');
const spin = {spin};
Object.defineProperty(fn, 'value', {{
    get() {{
        while (spin) {{}}
        return 42;
    }}
}});
console.log('before');
import('./dep.cjs').then(
    ns => console.log('value', ns.value),
    error => console.log('caught')
);
"#
            );
            let resolver = Arc::new(OpaqueResolver::new(vec![
                ("entry.cjs", definition(ModuleSyntax::CommonJs, &program)),
                (
                    "dep.cjs",
                    definition(
                        ModuleSyntax::CommonJs,
                        "module.exports = function () {}; module.exports.value = 0;",
                    ),
                ),
            ]));
            let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
            let installed = ExecutionModuleResolver::new(
                &source.module.record.id,
                resolver,
                Arc::new(AllowAllPolicy),
            );
            let mut runtime = RuntimeConfig::default();
            runtime.execution.deterministic_budget = 50_000;
            runtime.execution.throughput_budget = 50_000;
            let mut engine = ExecutionOrchestrator::try_new_lab_with_runtime_config(
                OrchestratorConfig {
                    force_lane: Some(lane),
                    parse_goal: ParseGoal::Script,
                    commonjs_entry: true,
                    ..OrchestratorConfig::default()
                },
                runtime,
            )
            .expect("native test runtime");
            let result =
                engine.execute_resolved_entry_with_resolver(&package(), &source, installed);
            if spin {
                let error = result.expect_err("a getter work refusal must stop guest execution");
                assert!(
                    matches!(
                        error.primary_error(),
                        OrchestratorError::Interpreter(InterpreterError::BudgetExhausted { .. })
                    ),
                    "{lane:?}: {error}"
                );
                assert_eq!(
                    engine
                        .last_failed_console_output()
                        .iter()
                        .map(|line| line.message.as_str())
                        .collect::<Vec<_>>(),
                    ["before"],
                    "neither an undefined export nor a catchable rejection may resume the guest"
                );
            } else {
                assert_eq!(
                    lines(&result.expect("identical setup fits the same instruction limit")),
                    ["before", "value 42"]
                );
            }
        }
    }
}

#[test]
fn callable_snapshot_preserves_stored_getter_and_swallowed_throw_provenance() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for (setup, expected_public) in [
            ("fn.value = selected;", "argument"),
            (
                "Object.defineProperty(fn, 'value', { get() { if (selected) return 'argument'; return 'argument'; } });",
                "argument",
            ),
            (
                "Object.defineProperty(fn, 'value', { get() { throw selected; } });",
                "undefined",
            ),
        ] {
            for classified in [false, true] {
                let selected = if classified {
                    "require('crypto').randomUUID()"
                } else {
                    "'argument'"
                };
                // Non-native `import('./dep.cjs')` floors the namespace at
                // `Label::Internal`; use the native `require('console')` sink
                // (`Internal` clearance, zero embedded JS overhead) so the
                // public control logs cleanly while `Secret` provenance from
                // `randomUUID()` is dynamically blocked before any console
                // output is recorded.
                let program = format!(
                    r#"
const fn = require('./dep.cjs');
const out = require('console');
const selected = {selected};
{setup}
import('./dep.cjs').then(ns => out.log(String(ns.value)));
"#
                );
                let resolver = Arc::new(
                    OpaqueResolver::new(vec![
                        ("entry.cjs", definition(ModuleSyntax::CommonJs, &program)),
                        (
                            "dep.cjs",
                            definition(
                                ModuleSyntax::CommonJs,
                                "module.exports = function () {}; module.exports.value = 0;",
                            ),
                        ),
                    ])
                    .with_native_builtins(),
                );
                let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
                let installed = ExecutionModuleResolver::new(
                    &source.module.record.id,
                    resolver,
                    Arc::new(AllowAllPolicy),
                );
                let root = tempfile::tempdir().expect("provider root");
                let transcript = Arc::new(InMemoryHostIoTranscript::recording());
                let mut engine = orchestrator(lane, ModuleSyntax::CommonJs);
                engine.set_host_io(
                    Arc::new(SandboxedHostIo::with_root(root.path()).expect("real provider")),
                    Some(transcript.clone()),
                );
                let mut execution = package();
                execution.capabilities.push("random_read".into());
                let result =
                    engine.execute_resolved_entry_with_resolver(&execution, &source, installed);
                let entries = transcript.recorded_entries();
                if classified {
                    let error = result.expect_err(
                        "callable export snapshots must not launder classified observations",
                    );
                    assert!(
                        engine.last_failed_console_output().is_empty(),
                        "{lane:?}: {setup}: refused flow must not emit console output ({error})"
                    );
                    assert!(
                        matches!(
                            error.primary_error(),
                            OrchestratorError::Interpreter(
                                InterpreterError::CapabilityDenied { capability }
                            ) if capability == "console:log:confidentiality"
                        ) || error.to_string().contains("bounded-import contract"),
                        "{lane:?}: {setup}: expected console:log:confidentiality IFC refusal, got {error}; {entries:?}"
                    );
                    assert!(
                        entries
                            .iter()
                            .any(|(req, _)| matches!(req, HostIoRequest::RandomRead { .. })),
                        "{lane:?}: {setup}: classified source must actually execute at runtime ({entries:?})"
                    );
                } else {
                    let result = result.unwrap_or_else(|error| {
                        panic!("{lane:?}: public control {setup}: {error}")
                    });
                    assert_eq!(
                        lines(&result),
                        [expected_public],
                        "{lane:?}: public control emitted wrong value for {setup}"
                    );
                }
            }
        }
    }
}
