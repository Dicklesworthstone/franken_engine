//! Captured resolver replay stays on the native execution path and never
//! consults the original resolver or live host provider.

use super::*;
use frankenengine_engine::execution_orchestrator::FailedExecutionReplayContext;
use frankenengine_engine::module_resolver::{
    DeliveredModuleReplayInputs, ModuleReplayEvent, ModuleReplayLimits,
};

fn frozen_policy() -> CapabilityPolicyHook {
    CapabilityPolicyHook::new(BTreeSet::from([
        RuntimeCapability::ModuleLoad,
        RuntimeCapability::Builtin,
        RuntimeCapability::Timer,
    ]))
}

fn record_failure(
    engine: &mut ExecutionOrchestrator,
    execution: &ExtensionPackage,
    source: &ResolutionOutcome,
    installed: ExecutionModuleResolver,
) -> FailedExecutionReplayContext {
    let error = engine
        .execute_resolved_entry_with_resolver(execution, source, installed)
        .expect_err("the fixture reaches a real terminal interpreter failure");
    let context = engine
        .last_failed_execution_replay_context()
        .unwrap_or_else(|| panic!("captured module failure must retain replay inputs: {error}"))
        .clone();
    let failure = error
        .post_cell_failure()
        .expect("execution reached its cell");
    assert!(failure.cleanup.close_succeeded());
    assert!(failure.additional_errors.is_empty(), "{error}");
    let committed = failure
        .committed_evidence_chain
        .as_ref()
        .expect("the failure context is committed by terminal evidence");
    committed
        .verify_genesis(
            &engine.evidence_verification_identity(),
            engine.evidence_ledger_id(),
            &failure.cleanup.trace_id,
        )
        .expect("the recorded failure has a verifiable signed evidence chain");
    let digest = context.content_hash().unwrap().to_hex();
    assert!(
        committed
            .entries
            .iter()
            .any(|entry| { entry.metadata.get("failed_execution_context_hash") == Some(&digest) })
    );
    assert!(context.imported_module_hashes.is_empty());
    assert!(context.delivered_modules.is_some());
    context
}

#[derive(Debug, Default)]
struct UnexpectedLiveIo {
    calls: AtomicUsize,
}

impl HostIoProvider for UnexpectedLiveIo {
    fn name(&self) -> &str {
        "replay-must-not-perform-live-io"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        // This provider can only return the fixed engine-owned denial below.
        // Preserve the captured lowering provenance while detecting dispatch.
        HostIoExceptionProvenance::ProviderInternal
    }

    fn perform(&self, _request: &HostIoRequest, _granted: &[HostIoCapability]) -> HostIoOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(HostIoError::Denied {
            reason: "unexpected live provider dispatch during captured replay".to_string(),
        })
    }
}

fn run_replay(
    lane: LaneChoice,
    syntax: ModuleSyntax,
    execution: &ExtensionPackage,
    inputs: &DeliveredModuleReplayInputs,
    host_effects: &[(HostIoRequest, HostIoOutcome)],
) -> (ExecutionOrchestrator, OrchestratorError) {
    let mut engine = orchestrator(lane, syntax);
    let (source, resolver) = inputs
        .replay(engine.module_replay_limits())
        .expect("admitted replay inputs construct a closed resolver");
    let resolver = resolver.expect("delivered replay never selects the filesystem loader");
    let provider = Arc::new(UnexpectedLiveIo::default());
    engine.set_host_io(
        provider.clone(),
        Some(Arc::new(InMemoryHostIoTranscript::replaying(
            host_effects.to_vec(),
        ))),
    );
    let error = engine
        .execute_resolved_entry_with_resolver(execution, &source, resolver)
        .expect_err("replay reaches the recorded failure or refuses changed inputs");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    (engine, error)
}

fn context_lines(context: &FailedExecutionReplayContext) -> Vec<&str> {
    context
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect()
}

fn typed_graph_failure(lane: LaneChoice) -> (FailedExecutionReplayContext, Arc<OpaqueResolver>) {
    let resolver = Arc::new(OpaqueResolver::new(vec![
        (
            "entry.cjs",
            typed_definition(
                ModuleSyntax::CommonJs,
                r#"
const first = require('./child.cjs');
const again = require('./child.cjs');
const leaf = require('./leaf.cjs');
hostcall<"console:log">('entry', first.answer, first === again, leaf.answer);
throw 'captured graph failure';
"#,
            )
            .with_dependency(ModuleDependency::new("./child.cjs", ImportStyle::Require))
            .with_dependency(ModuleDependency::new("./leaf.cjs", ImportStyle::Require)),
        ),
        (
            "child.cjs",
            typed_definition(
                ModuleSyntax::CommonJs,
                "const leaf = require('./leaf.cjs'); hostcall<\"console:log\">('child'); \
                 exports.answer = leaf.answer + hostcall<\"builtin:JsonParse\">('2');",
            )
            .with_dependency(ModuleDependency::new("./leaf.cjs", ImportStyle::Require)),
        ),
        (
            "leaf.cjs",
            typed_definition(
                ModuleSyntax::CommonJs,
                "hostcall<\"console:log\">('leaf'); \
                 exports.answer = hostcall<\"builtin:JsonParse\">('40');",
            ),
        ),
    ]));
    let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
    let installed = ExecutionModuleResolver::new_replayable(
        &source.module.record.id,
        resolver.clone(),
        frozen_policy(),
    );
    let context = record_failure(
        &mut orchestrator(lane, ModuleSyntax::CommonJs),
        &package(),
        &source,
        installed,
    );
    assert_eq!(
        context_lines(&context),
        ["leaf", "child", "entry 42 true 40"]
    );
    assert!(context.error.to_string().contains("captured graph failure"));
    (context, resolver)
}

#[test]
fn exact_typed_records_and_cached_transitive_edges_replay_with_signed_identity() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (context, original_resolver) = typed_graph_failure(lane);
        let inputs = context.delivered_modules.as_ref().unwrap();
        assert_eq!(inputs.policy.as_ref(), Some(&frozen_policy()));
        assert_eq!(inputs.records.len(), 2);
        assert_eq!(inputs.events.len(), 4);
        for record in inputs.records.values() {
            let annotations = record.typed_hostcall_annotations.as_ref().unwrap();
            assert!(annotations.iter().any(|annotation| {
                annotation.capability == "builtin:JsonParse"
                    && record.source
                        [annotation.start_offset as usize..annotation.end_offset as usize]
                        .starts_with("hostcall(")
            }));
            assert!(
                inputs
                    .records
                    .contains_key(&record.canonical_hash().to_hex())
            );
        }
        let encoded = serde_json::to_vec(&context).unwrap();
        let restored: FailedExecutionReplayContext = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(restored, context);
        let calls_before = original_resolver.requests.lock().unwrap().len();
        let (replayed, error) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &package(),
            restored.delivered_modules.as_ref().unwrap(),
            &restored.host_effect_transcript,
        );
        assert!(
            error.to_string().contains("captured graph failure"),
            "{error}"
        );
        assert_eq!(
            replayed.last_failed_execution_replay_context(),
            Some(&context)
        );
        assert_eq!(
            original_resolver.requests.lock().unwrap().len(),
            calls_before
        );
    }
}

#[test]
fn dynamic_import_metadata_and_captured_absence_replay_without_live_resolution() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let resolver = Arc::new(
            OpaqueResolver::new(vec![
                (
                    "entry.mjs",
                    typed_definition(
                        ModuleSyntax::EsModule,
                        r#"
console.log('origin', import.meta.url.endsWith('/entry.mjs'));
console.log('metadata', import.meta.resolve('./lazy.mjs').endsWith('/lazy.mjs'));
try { await import('./absent.mjs'); }
catch (error) { console.log('missing', error.code); }
const lazy = await import('./lazy.mjs');
hostcall<"console:log">('lazy', lazy.answer);
throw 'captured dynamic failure';
"#,
                    ),
                ),
                (
                    "lazy.mjs",
                    typed_definition(
                        ModuleSyntax::EsModule,
                        "export const answer = hostcall<\"builtin:JsonParse\">('7');",
                    ),
                ),
            ])
            .with_missing_route("./absent.mjs"),
        );
        let source = entry(&resolver, "entry.mjs", ModuleSyntax::EsModule);
        let locations = ["entry.mjs", "lazy.mjs"]
            .into_iter()
            .map(|name| {
                (
                    format!("{ID_PREFIX}{ROOT}/{name}"),
                    ModuleSourceLocation {
                        filename: PathBuf::from(format!("{ROOT}/{name}")),
                        url: format!("file://{ROOT}/{name}"),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let installed = ExecutionModuleResolver::new_replayable(
            &source.module.record.id,
            resolver.clone(),
            frozen_policy(),
        )
        .with_source_locations(locations.clone());
        let context = record_failure(
            &mut orchestrator(lane, ModuleSyntax::EsModule),
            &package(),
            &source,
            installed,
        );
        assert_eq!(
            context_lines(&context),
            [
                "origin true",
                "metadata true",
                "missing ERR_MODULE_NOT_FOUND",
                "lazy 7"
            ]
        );
        let inputs = context.delivered_modules.as_ref().unwrap();
        assert_eq!(inputs.source_locations, locations);
        assert!(inputs.events.iter().any(|event| matches!(event,
            ModuleReplayEvent::Metadata { request, result: Ok(_), .. }
                if request.specifier == "./lazy.mjs")));
        assert!(inputs.events.iter().any(|event| matches!(event,
            ModuleReplayEvent::Load { request, result: Err(error), .. }
                if request.specifier == "./absent.mjs"
                    && error.code == ResolutionErrorCode::ModuleNotFound)));
        let calls_before = resolver.requests.lock().unwrap().len();
        let (replayed, error) = run_replay(
            lane,
            ModuleSyntax::EsModule,
            &package(),
            inputs,
            &context.host_effect_transcript,
        );
        assert!(
            error.to_string().contains("captured dynamic failure"),
            "{error}"
        );
        assert_eq!(
            replayed.last_failed_execution_replay_context(),
            Some(&context)
        );
        assert_eq!(resolver.requests.lock().unwrap().len(), calls_before);
    }
}

#[test]
fn search_directory_metadata_is_captured_without_loading_the_target() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let resolver = Arc::new(require_search_registry(&format!(
            r#"
const loader = require('./nested/loader.cjs');
console.log(loader.resolve('pick', {{ paths: ['{ROOT}/alternate'] }}).endsWith('/pick/index.js'));
console.log(loader.resolve('./hit', {{ paths: ['{ROOT}/alternate'] }}).endsWith('/alternate/hit.js'));
console.log(loader.paths('./hit').join('|') === '{ROOT}/nested');
try {{ loader.resolve('./absent', {{ paths: ['{ROOT}/alternate'] }}); }}
catch (error) {{ console.log(error.code); }}
throw 'captured metadata failure';
"#,
        )));
        let source = require_search_entry(resolver.as_ref());
        let installed = ExecutionModuleResolver::new_replayable(
            &source.module.record.id,
            resolver,
            frozen_policy(),
        );
        let context = record_failure(
            &mut orchestrator(lane, ModuleSyntax::CommonJs),
            &package(),
            &source,
            installed,
        );
        assert_eq!(
            context_lines(&context),
            ["true", "true", "true", "MODULE_NOT_FOUND"]
        );
        let inputs = context.delivered_modules.as_ref().unwrap();
        assert!(inputs.events.iter().any(|event| matches!(event,
            ModuleReplayEvent::Metadata { paths: Some(paths), result: Ok(_), .. }
                if paths == &vec![format!("{ROOT}/alternate")])));
        assert!(inputs.events.iter().any(|event| matches!(
            event,
            ModuleReplayEvent::LookupPaths {
                result: Ok(Some(_)),
                ..
            }
        )));
        assert!(inputs.records.values().all(|record| {
            !record.id.ends_with("/hit.js") && !record.id.ends_with("/pick/index.js")
        }));
        let (replayed, error) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &package(),
            inputs,
            &context.host_effect_transcript,
        );
        assert!(
            error.to_string().contains("captured metadata failure"),
            "{error}"
        );
        assert_eq!(
            replayed.last_failed_execution_replay_context(),
            Some(&context)
        );

        let mut changed = inputs.clone();
        let paths = changed
            .events
            .iter_mut()
            .find_map(|event| match event {
                ModuleReplayEvent::Metadata {
                    paths: Some(paths), ..
                } => Some(paths),
                _ => None,
            })
            .unwrap();
        paths[0] = format!("{ROOT}/different");
        let (refused, error) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &package(),
            &changed,
            &context.host_effect_transcript,
        );
        assert!(error.to_string().contains("replay"), "{error}");
        assert!(refused.last_failed_execution_replay_context().is_none());
    }
}

#[test]
fn missing_extra_and_reordered_resolution_events_never_publish_a_matching_failure() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (context, _) = typed_graph_failure(lane);
        let inputs = context.delivered_modules.as_ref().unwrap();
        for mutation in ["missing", "extra", "reordered"] {
            let mut changed = inputs.clone();
            match mutation {
                "missing" => {
                    changed.events.pop().unwrap();
                }
                "extra" => changed.events.push(changed.events.last().unwrap().clone()),
                "reordered" => {
                    let last = changed.events.len() - 1;
                    changed.events.swap(0, last);
                }
                _ => unreachable!(),
            }
            changed
                .validate(orchestrator(lane, ModuleSyntax::CommonJs).module_replay_limits())
                .expect(
                    "each mutation retains well-formed records and changes execution order only",
                );
            let (replayed, error) = run_replay(
                lane,
                ModuleSyntax::CommonJs,
                &package(),
                &changed,
                &context.host_effect_transcript,
            );
            assert!(error.to_string().contains("replay"), "{mutation}: {error}");
            assert!(
                replayed.last_failed_execution_replay_context().is_none(),
                "{mutation}"
            );
            if mutation == "extra" {
                assert!(
                    error
                        .primary_error()
                        .to_string()
                        .contains("captured graph failure")
                );
                let failure = error.post_cell_failure().unwrap();
                assert!(!failure.additional_errors.is_empty());
                assert!(failure.committed_evidence_chain.is_none());
            }
        }
    }
}

#[test]
fn unused_resolution_tail_also_refuses_an_otherwise_successful_execution() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (context, _) = typed_graph_failure(lane);
        let mut inputs = context.delivered_modules.as_ref().unwrap().clone();
        let terminal = "throw 'captured graph failure';";
        assert!(inputs.entry.module.record.source.contains(terminal));
        inputs.entry.module.record.source = inputs
            .entry
            .module
            .record
            .source
            .replace(terminal, "void 0;");
        inputs.entry.module.content_hash = inputs.entry.module.record.canonical_hash();
        inputs.events.push(inputs.events.last().unwrap().clone());
        let (replayed, error) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &package(),
            &inputs,
            &context.host_effect_transcript,
        );
        assert!(
            matches!(error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::ModuleReadFailed { error, .. })
                    if error.contains("module replay")),
            "{error}"
        );
        assert!(replayed.last_failed_execution_replay_context().is_none());
        // Like every failed run, this one has a signed record. It says that the
        // run failed and commits to no execution.
        let failure = error.post_cell_failure().unwrap();
        let record = failure
            .committed_evidence_chain
            .as_ref()
            .expect("a failed run keeps its record");
        for entry in &record.entries {
            assert!(
                !entry.metadata.contains_key("failed_execution_context_hash"),
                "{entry:?}"
            );
            assert_eq!(entry.metadata["outcome"], "execution_failed", "{entry:?}");
        }
        assert_eq!(record.entries.len(), 1);
    }
}

#[test]
fn record_annotations_policy_origins_and_input_bounds_are_authenticated() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (context, _) = typed_graph_failure(lane);
        let inputs = context.delivered_modules.as_ref().unwrap();
        let limits = orchestrator(lane, ModuleSyntax::CommonJs).module_replay_limits();
        for mutation in [
            "entry annotation",
            "record source",
            "record annotation",
            "missing record",
            "policy",
        ] {
            let mut changed = inputs.clone();
            match mutation {
                "entry annotation" => {
                    changed
                        .entry
                        .module
                        .record
                        .typed_hostcall_annotations
                        .as_mut()
                        .unwrap()[0]
                        .capability = "console:error".to_string();
                }
                "record source" => changed
                    .records
                    .values_mut()
                    .next()
                    .unwrap()
                    .source
                    .push(' '),
                "record annotation" => {
                    changed
                        .records
                        .values_mut()
                        .next()
                        .unwrap()
                        .typed_hostcall_annotations
                        .as_mut()
                        .unwrap()[0]
                        .end_offset += 1;
                }
                "missing record" => {
                    let key = changed.records.keys().next().unwrap().clone();
                    changed.records.remove(&key);
                }
                "policy" => {
                    changed
                        .policy
                        .as_mut()
                        .unwrap()
                        .denied_specifiers
                        .insert("./child.cjs".into());
                }
                _ => unreachable!(),
            }
            assert!(changed.validate(limits).is_err(), "{mutation}");
            let mut changed_context = context.clone();
            changed_context.delivered_modules = Some(changed);
            assert_ne!(
                changed_context.content_hash().unwrap(),
                context.content_hash().unwrap()
            );
        }
        let mut no_policy = inputs.clone();
        no_policy.policy = None;
        assert!(no_policy.replay(limits).is_err());

        let mut changed_origin = context.clone();
        changed_origin
            .delivered_modules
            .as_mut()
            .unwrap()
            .source_locations
            .insert(
                inputs.entry.module.record.id.clone(),
                ModuleSourceLocation {
                    filename: PathBuf::from("/another-authority/entry.cjs"),
                    url: "file:///another-authority/entry.cjs".into(),
                },
            );
        assert_ne!(
            changed_origin.content_hash().unwrap(),
            context.content_hash().unwrap()
        );
        for restricted in [
            ModuleReplayLimits {
                max_events: inputs.events.len() - 1,
                ..limits
            },
            ModuleReplayLimits {
                max_source_bytes: 1,
                ..limits
            },
            ModuleReplayLimits {
                max_graph_bytes: 1,
                ..limits
            },
        ] {
            let error = inputs
                .validate(restricted)
                .expect_err("replay input budgets are enforced");
            assert!(error.to_string().contains("exceeds"), "{error}");
        }
    }
}

#[test]
fn frozen_replay_authority_cannot_restore_capabilities_removed_from_the_package() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (context, _) = typed_graph_failure(lane);
        let inputs = context.delivered_modules.as_ref().unwrap();
        for removed in ["builtin", "timer"] {
            let mut execution = package();
            execution
                .capabilities
                .retain(|capability| capability != removed);
            let (replayed, error) = run_replay(
                lane,
                ModuleSyntax::CommonJs,
                &execution,
                inputs,
                &context.host_effect_transcript,
            );
            assert!(
                matches!(error.primary_error(), OrchestratorError::ResolvedEntryRejected { detail }
                    if detail.contains("current execution authority")),
                "{removed}: {error}"
            );
            assert!(replayed.last_failed_console_output().is_empty());
            assert!(replayed.last_failed_host_effect_journal().is_empty());
            assert!(replayed.last_failed_execution_replay_context().is_none());
            assert!(replayed.ledger().entries().is_empty());
        }
    }
}

#[test]
fn standalone_capture_preserves_native_imports_and_refuses_filesystem_routes() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().display().to_string();
        let mut registry = DeterministicModuleResolver::new(&root);
        registry.register_workspace_module(
            "entry.cjs",
            definition(ModuleSyntax::CommonJs,
                "const path = require('node:path'); console.log(path.basename('/a/native.txt')); \
                 require('./unrecorded.cjs'); console.log('must not continue');"),
        ).unwrap();
        let source = registry
            .resolve(
                &ModuleRequest::new(format!("{root}/entry.cjs"), ImportStyle::Require)
                    .with_compatibility_mode(CompatibilityMode::NodeCompat),
                &ResolutionContext::new(
                    "standalone-admission",
                    "standalone-decision",
                    "standalone-policy",
                ),
                &AllowAllPolicy,
            )
            .unwrap();
        // This is an actual file beside the admitted identity, but source
        // delivery grants no path lookup or executable route to that file.
        std::fs::write(
            directory.path().join("unrecorded.cjs"),
            "console.log('live file executed'); throw 'live filesystem source';",
        )
        .unwrap();
        let mut original = orchestrator(lane, ModuleSyntax::CommonJs);
        let error = original
            .execute_resolved_entry(&package(), &source)
            .expect_err("standalone delivery has no filesystem fallback");
        assert!(
            !error.to_string().contains("live filesystem source"),
            "{error}"
        );
        let context = original
            .last_failed_execution_replay_context()
            .expect("standalone native-only refusal is captured")
            .clone();
        assert_eq!(context_lines(&context), ["native.txt"]);
        let inputs = context.delivered_modules.as_ref().unwrap();
        assert!(inputs.policy.is_some());
        assert!(inputs.events.iter().any(|event| matches!(event,
            ModuleReplayEvent::Load { request, result: Err(_), .. }
                if request.specifier == "./unrecorded.cjs")));
        std::fs::write(
            directory.path().join("unrecorded.cjs"),
            "console.log('changed live file executed');",
        )
        .unwrap();
        let (replayed, _) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &package(),
            inputs,
            &context.host_effect_transcript,
        );
        assert_eq!(
            replayed.last_failed_execution_replay_context(),
            Some(&context)
        );
    }
}

#[test]
fn frozen_policy_denial_replays_and_opaque_policy_cannot_claim_a_frozen_capture() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let resolver = Arc::new(OpaqueResolver::new(vec![
            (
                "entry.cjs",
                definition(
                    ModuleSyntax::CommonJs,
                    "console.log('before'); try { require('./blocked.cjs'); } \
                 catch (_) { console.log('must not catch authority'); } \
                 throw 'generic policy failure';",
                ),
            ),
            (
                "blocked.cjs",
                definition(
                    ModuleSyntax::CommonJs,
                    "console.log('must not initialize'); module.exports = 7;",
                ),
            ),
        ]));
        let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
        let policy = frozen_policy().deny_specifier("./blocked.cjs");
        let installed = ExecutionModuleResolver::new_replayable(
            &source.module.record.id,
            resolver.clone(),
            policy.clone(),
        );
        let context = record_failure(
            &mut orchestrator(lane, ModuleSyntax::CommonJs),
            &package(),
            &source,
            installed,
        );
        assert_eq!(context_lines(&context), ["before"]);
        let inputs = context.delivered_modules.as_ref().unwrap();
        assert_eq!(inputs.policy.as_ref(), Some(&policy));
        assert!(inputs.events.iter().any(|event| matches!(event,
            ModuleReplayEvent::Load { result: Err(error), .. }
                if error.code == ResolutionErrorCode::PolicyDenied)));
        let (replayed, _) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &package(),
            inputs,
            &context.host_effect_transcript,
        );
        assert_eq!(
            replayed.last_failed_execution_replay_context(),
            Some(&context)
        );

        for generic_policy in [
            Arc::new(policy) as Arc<dyn ModulePolicyHook + Send + Sync>,
            Arc::new(AllowAllPolicy),
            Arc::new(RecordingPolicy::default()),
        ] {
            let generic = ExecutionModuleResolver::new(
                &source.module.record.id,
                resolver.clone(),
                generic_policy,
            );
            let mut opaque = orchestrator(lane, ModuleSyntax::CommonJs);
            opaque
                .execute_resolved_entry_with_resolver(&package(), &source, generic)
                .expect_err("generic policies retain their ordinary terminal outcome");
            assert!(opaque.last_failed_execution_replay_context().is_none());
        }
    }
}

#[test]
fn recorded_delivered_host_effect_replay_never_repeats_the_live_write() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let directory = tempfile::tempdir().unwrap();
        let resolver = Arc::new(OpaqueResolver::new(vec![
            (
                "entry.cjs",
                definition(
                    ModuleSyntax::CommonJs,
                    "require('./effect.cjs'); console.log('after effect'); throw 'captured effect failure';",
                ),
            ),
            (
                "effect.cjs",
                typed_definition(
                    ModuleSyntax::CommonJs,
                    "hostcall<\"fs:write\">('output.txt', 'recorded bytes');",
                ),
            ),
        ]));
        let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
        let installed = ExecutionModuleResolver::new_replayable(
            &source.module.record.id,
            resolver,
            frozen_policy(),
        );
        let mut execution = package();
        execution.capabilities.push("fs_write".into());
        let mut original = orchestrator(lane, ModuleSyntax::CommonJs);
        original.set_host_io(
            Arc::new(SandboxedHostIo::with_root(directory.path()).unwrap()),
            Some(Arc::new(InMemoryHostIoTranscript::recording())),
        );
        let context = record_failure(&mut original, &execution, &source, installed);
        assert_eq!(context_lines(&context), ["after effect"]);
        assert_eq!(context.host_effect_transcript.len(), 1);
        assert!(context.host_effect_transcript[0].1.is_ok());
        assert_eq!(
            std::fs::read(directory.path().join("output.txt")).unwrap(),
            b"recorded bytes"
        );
        std::fs::write(
            directory.path().join("output.txt"),
            b"changed after recording",
        )
        .unwrap();
        let (replayed, error) = run_replay(
            lane,
            ModuleSyntax::CommonJs,
            &execution,
            context.delivered_modules.as_ref().unwrap(),
            &context.host_effect_transcript,
        );
        assert!(
            error.to_string().contains("captured effect failure"),
            "{error}"
        );
        assert_eq!(
            replayed.last_failed_execution_replay_context(),
            Some(&context)
        );
        assert_eq!(
            std::fs::read(directory.path().join("output.txt")).unwrap(),
            b"changed after recording"
        );
    }
}
