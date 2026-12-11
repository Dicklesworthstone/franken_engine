//! Cross-realm behavior through the real resolver and native factory loader.
//!
//! A prior successful load makes immutable compiled code eligible for reuse.
//! These checks cover realm state and admission independently of cache eviction;
//! they do not assume that an unrelated parallel test cannot evict an entry.

use super::*;

fn events_resolver(source: &str) -> Arc<OpaqueResolver> {
    Arc::new(
        OpaqueResolver::new(vec![(
            "entry.cjs",
            definition(ModuleSyntax::CommonJs, source),
        )])
        .with_native_builtins(),
    )
}

fn execute_events(lane: LaneChoice, program: &str) -> OrchestratorResult {
    let resolver = events_resolver(program);
    let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
    let installed = ExecutionModuleResolver::new(
        &source.module.record.id,
        resolver,
        Arc::new(RecordingPolicy {
            allow_native_builtins: true,
            ..RecordingPolicy::default()
        }),
    );
    orchestrator(lane, ModuleSyntax::CommonJs)
        .execute_resolved_entry_with_resolver(&package(), &source, installed)
        .expect("a fresh realm loads and executes the real Events factory")
}

fn warm_events_factory(lane: LaneChoice) {
    let result = execute_events(lane, "console.log(typeof require('events').once);");
    assert_eq!(lines(&result), ["function"]);
}

#[test]
fn compiled_events_code_keeps_exports_prototypes_and_closures_in_each_realm() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let first = execute_events(
            lane,
            r#"
const events = require('events');
events.defaultMaxListeners = 73;
events.cacheRealm = 'first';
events.EventEmitter.prototype.cacheRealm = 'first';
events.once.cacheRealm = 'first';
console.log(events.defaultMaxListeners, events.cacheRealm,
    new events.EventEmitter().cacheRealm, events.once.cacheRealm,
    events === require('node:events'));
"#,
        );
        assert_eq!(lines(&first), ["73 first first first true"], "{lane:?}");

        let second = execute_events(
            lane,
            r#"
const events = require('events');
console.log(events.defaultMaxListeners, typeof events.cacheRealm,
    typeof events.EventEmitter.prototype.cacheRealm, typeof events.once.cacheRealm);
const emitter = new events.EventEmitter();
let observed = 0;
emitter.on('ready', function(value) { observed += value; });
console.log(emitter.emit('ready', 7), observed, emitter.listenerCount('ready'));
"#,
        );
        assert_eq!(
            lines(&second),
            ["10 undefined undefined undefined", "true 7 1"],
            "compiled code must not retain another realm's mutable objects: {lane:?}"
        );
    }
}

#[test]
fn compiled_events_code_preserves_function_source_text_across_realms() {
    const PROGRAM: &str = r#"
const events = require('events');
console.log(Function.prototype.toString.call(events.once));
console.log(events.once.name, events.once.length);
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let first = execute_events(lane, PROGRAM);
        let second = execute_events(lane, PROGRAM);
        let first_lines = lines(&first);
        let second_lines = lines(&second);
        assert_eq!(first_lines.len(), 2, "{lane:?}");
        // Authenticated runtime factories (`\0franken-engine/native-*`) retain
        // internal function sources for accessor auditing while intentionally
        // presenting standard native-function `toString` output to guest code
        // (`inspect.rs::function_source_text`). Cached reuse must preserve that
        // boundary alongside exact name and arity across realms.
        assert_eq!(
            first_lines[0], "function once() { [native code] }",
            "cached native factory must keep standard guest-visible native toString: {lane:?}"
        );
        assert_eq!(first_lines[1], "once 2", "{lane:?}");
        assert_eq!(
            first_lines, second_lines,
            "code reuse must preserve observable source, name and arity: {lane:?}"
        );
    }
}

#[test]
fn previously_compiled_events_still_authorizes_a_new_realms_first_request() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        warm_events_factory(lane);
        let resolver = events_resolver("require('events'); console.log('must not run');");
        let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
        let policy = Arc::new(RecordingPolicy {
            denied: Some(("events".to_string(), 1)),
            allow_native_builtins: true,
            ..RecordingPolicy::default()
        });
        let installed =
            ExecutionModuleResolver::new(&source.module.record.id, resolver, policy.clone());
        let mut engine = orchestrator(lane, ModuleSyntax::CommonJs);
        let error = engine
            .execute_resolved_entry_with_resolver(&package(), &source, installed)
            .expect_err("previous compilation cannot grant a new realm module authority");
        assert!(
            error
                .to_string()
                .contains("closed-world module resolution refused"),
            "{lane:?}: {error}"
        );
        assert!(engine.last_failed_console_output().is_empty(), "{lane:?}");
        assert_eq!(
            policy
                .requests
                .lock()
                .expect("policy log")
                .iter()
                .filter(|(request, _)| request.specifier == "events")
                .count(),
            1,
            "the first request in this realm must reach its own policy: {lane:?}"
        );
    }
}

#[test]
fn previously_compiled_events_cannot_supply_a_missing_builtin_grant() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        warm_events_factory(lane);
        let resolver = events_resolver("require('events'); console.log('must not run');");
        let source = entry(&resolver, "entry.cjs", ModuleSyntax::CommonJs);
        let installed = ExecutionModuleResolver::new(
            &source.module.record.id,
            resolver,
            Arc::new(RecordingPolicy {
                allow_native_builtins: true,
                ..RecordingPolicy::default()
            }),
        );
        let mut package = package();
        package.capabilities.retain(|grant| grant != "builtin");
        let mut engine = orchestrator(lane, ModuleSyntax::CommonJs);
        let error = engine
            .execute_resolved_entry_with_resolver(&package, &source, installed)
            .expect_err("compiled code cannot confer the Builtin capability");
        assert!(error.to_string().contains("builtin"), "{lane:?}: {error}");
        assert!(engine.last_failed_console_output().is_empty(), "{lane:?}");
    }
}
