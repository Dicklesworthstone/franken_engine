//! Native console and timer values retain the live host-effect boundary through
//! aliases, call/apply, binding and callback dispatch in both execution lanes.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    FailedConsoleSink, HookAction, InterpreterConfig, InterpreterError, LaneChoice, LaneRouter,
    RoutedResult,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::expected_loss_selector::LossMatrix;
use frankenengine_engine::guardplane_adapter::{
    GuardplaneAdapter, GuardplaneDecisionRecord, GuardplaneExtensionContext, GuardplaneOperation,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ir_contract::{
    CapabilityTag, Ir0Module, Ir3Instruction, Ir3Module, RegRange,
};
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;

struct Run {
    result: Result<RoutedResult, InterpreterError>,
    adapter: Arc<GuardplaneAdapter>,
    failed_console: FailedConsoleSink,
}

fn lower(source: &str) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "native-value-host-effects.js".to_string(),
                text: source.to_string(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("source parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "native-value-host-effects.js"),
        &LoweringContext::new(
            "native-value-trace",
            "native-value-decision",
            "native-value-policy",
        )
        .with_ambient_authority_grant(AmbientAuthorityGrant::DenyAll),
    )
    .expect("source lowers")
    .ir3
}

fn execute(
    module: &Ir3Module,
    lane: LaneChoice,
    missing_authority: Option<RuntimeCapability>,
    witness_denied: Option<&str>,
) -> Run {
    let mut grants = BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
        RuntimeCapability::Timer,
    ]);
    if let Some(missing) = missing_authority {
        grants.remove(&missing);
    }
    let mut context = GuardplaneExtensionContext::new(
        "native-value-host-effects",
        grants.iter().map(ToString::to_string).collect(),
        BTreeMap::new(),
    );
    if let Some(capability) = witness_denied {
        context.denied_capabilities.insert(capability.to_string());
    }
    let adapter = Arc::new(GuardplaneAdapter::host_effects_from_runtime_config(
        context,
        LossMatrix::balanced(),
        &RuntimeConfig::default(),
        SecurityEpoch::from_raw(1),
    ));
    let mut quickjs = InterpreterConfig::quickjs_defaults();
    quickjs.granted_capabilities = grants.clone();
    let mut v8 = InterpreterConfig::v8_defaults();
    v8.granted_capabilities = grants;
    let mut router = LaneRouter::with_configs(quickjs, v8);
    let failed_console = Arc::new(Mutex::new(Vec::new()));
    router.set_failed_console_output_sink(failed_console.clone());
    let result = router.execute_with_hook(
        module,
        "native-value-host-effects",
        Some(lane),
        Some(adapter.clone()),
    );
    Run {
        result,
        adapter,
        failed_console,
    }
}

fn only_decision(adapter: &GuardplaneAdapter, tag: &str) -> GuardplaneDecisionRecord {
    let mut decisions: Vec<_> = adapter
        .decision_records()
        .into_iter()
        .filter(|record| {
            matches!(
                &record.operation,
                GuardplaneOperation::Hostcall { capability, .. } if capability == tag
            )
        })
        .collect();
    assert_eq!(decisions.len(), 1, "one live decision for {tag}");
    decisions.pop().expect("one decision")
}

fn assert_value_path(module: &Ir3Module, tag: &str) {
    assert!(
        !module.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                Ir3Instruction::HostCall { capability, .. } if capability.0 == tag
            )
        }),
        "the regression must invoke a function value, not a direct {tag} HostCall"
    );
}

const CONSOLE_CALLS: &[&str] = &[
    "const write = console.log; write('value');",
    "const key = 'lo' + 'g'; console[key]('value');",
    "console.log.call(null, 'value');",
    "console.log.apply(null, ['value']);",
    "const write = console.log.bind(null, 'value'); write();",
    "['value'].forEach(console.log);",
    "Promise.resolve('value').then(console.log);",
    "queueMicrotask(console.log.bind(null, 'value'));",
];

#[test]
fn console_value_calls_reach_live_guard_once_in_both_lanes_bd_9vouw_7() {
    for source in CONSOLE_CALLS {
        let module = lower(source);
        assert_value_path(&module, "console:log");
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let run = execute(&module, lane, None, None);
            let result = run.result.expect("authorized native console invocation");
            assert_eq!(result.result.console_output.len(), 1, "{lane:?}: {source}");
            assert_eq!(result.result.requested_hook_action, None);
            let decision = only_decision(&run.adapter, "console:log");
            assert_eq!(decision.action, HookAction::Allow);
            assert!(matches!(
                decision.operation,
                GuardplaneOperation::Hostcall { allowed: true, .. }
            ));
            assert_eq!(
                result
                    .result
                    .hostcall_decisions
                    .iter()
                    .filter(|decision| decision.capability.0 == "console:log")
                    .count(),
                1,
                "native dispatch records the actual authority decision once"
            );
        }
    }
}

#[test]
fn console_value_calls_cannot_bypass_witness_containment_in_both_lanes_bd_9vouw_7() {
    for source in CONSOLE_CALLS {
        let module = lower(source);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let run = execute(&module, lane, None, Some("console:log"));
            let result = run.result.expect("containment is a structured outcome");
            let decision = only_decision(&run.adapter, "console:log");
            assert!(matches!(
                decision.operation,
                GuardplaneOperation::Hostcall { allowed: true, .. }
            ));
            assert_ne!(decision.action, HookAction::Allow);
            assert_eq!(result.result.requested_hook_action, Some(decision.action));
            assert!(
                result.result.console_output.is_empty(),
                "{lane:?}: {source}"
            );
        }
    }
}

#[test]
fn console_value_calls_require_live_console_authority_in_both_lanes_bd_9vouw_7() {
    for source in CONSOLE_CALLS {
        let module = lower(source);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let run = execute(
                &module,
                lane,
                Some(RuntimeCapability::Console),
                Some("console:log"),
            );
            assert!(
                matches!(
                    run.result,
                    Err(InterpreterError::CapabilityDenied { ref capability })
                        if capability == "console:log"
                ),
                "live denial remains primary: {lane:?}: {source}"
            );
            let decision = only_decision(&run.adapter, "console:log");
            assert!(matches!(
                decision.operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));
            assert!(
                run.failed_console.lock().expect("console sink").is_empty(),
                "no output may precede denial"
            );
        }
    }
}

#[test]
fn console_value_methods_keep_exact_operation_names_in_both_lanes_bd_9vouw_7() {
    for method in ["log", "error", "warn", "info", "debug", "count"] {
        let tag = format!("console:{method}");
        let module = lower(&format!(
            "const output = console.{method}; output('value');"
        ));
        assert_value_path(&module, &tag);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let allowed = execute(&module, lane, None, None);
            let result = allowed.result.expect("authorized native console method");
            assert_eq!(result.result.console_output.len(), 1);
            assert_eq!(
                only_decision(&allowed.adapter, &tag).action,
                HookAction::Allow
            );
            let stopped = execute(&module, lane, None, Some(&tag));
            let result = stopped.result.expect("exact witness operation contains");
            let decision = only_decision(&stopped.adapter, &tag);
            assert_ne!(decision.action, HookAction::Allow);
            assert_eq!(result.result.requested_hook_action, Some(decision.action));
            assert!(result.result.console_output.is_empty());
        }
    }
}

#[test]
fn literal_methods_resolve_once_before_arguments_and_preserve_the_receiver() {
    let string = "builtin:StringPrototypeCharAt";
    let array = "builtin:ArrayPrototypeSome";
    for (tag, source, expected, calls) in [
        (
            string,
            r#"String.prototype.charAt=function(v){'use strict';return typeof this+this+v};
            console.log('ab'.charAt(2));"#,
            "stringab2",
            0,
        ),
        (
            array,
            "Array.prototype.some=function(x){return this[0]+x}; console.log([5].some(3));",
            "8",
            0,
        ),
        (
            string,
            r#"let r=''; Object.defineProperty(String.prototype,'charAt',{
            get(){r+='G';return function(x){r+='C';return this[1]+x}}});
            let x='ab'.charAt((r+='A',9));console.log(r,x);"#,
            "GAC b9",
            0,
        ),
        (
            array,
            r#"let r=''; Object.defineProperty(Array.prototype,'some',{
            get(){r+='G';return function(a,b){r+='C';return this[0]+a+b}}});
            let x=[(r+='B',7)].some((r+='A',2),3); console.log(r,x);"#,
            "BGAC 12",
            0,
        ),
        (
            string,
            r#"let r='';String.prototype.charAt=function(x,y){'use strict';return this+x+y+arguments.length};
            function* a(){r+='G';yield 1;r+='A';yield 7;}console.log('ab'.charAt(...a()),r);"#,
            "ab172 GA",
            0,
        ),
        (
            array,
            r#"let n=0;Array.prototype.some=function(a,b){return this[1]+a+b+arguments.length};
            function* a(){n++;yield 2;yield 3;}console.log([1,4].some(...a()),n);"#,
            "11 1",
            0,
        ),
        (
            string,
            r#"delete String.prototype.charAt;let s=0;try{'a'.charAt(++s)}
            catch(e){if(e instanceof TypeError)s+=10}console.log(s);"#,
            "11",
            0,
        ),
        (
            array,
            r#"delete Array.prototype.some;let s=0;try{[2].some((s++,x=>x))}
            catch(e){if(e instanceof TypeError)s+=10}console.log(s);"#,
            "11",
            0,
        ),
        (
            string,
            "console.log(''.charAt(0)==='', 'ab'.charAt(...[1]));",
            "true b",
            2,
        ),
        (
            array,
            "console.log([5,6].some(...[(x)=>x===6]));",
            "true",
            1,
        ),
        (
            string,
            r#"function* f(){String.prototype.charAt=()=>7;yield 1}
            console.log('ab'.charAt(...f()),'ab'.charAt(0));"#,
            "b 7",
            1,
        ),
        (
            array,
            r#"let n=0;function* f(){Array.prototype.some=()=>7;yield x=>{n++;return x===2}}
            console.log([1,2].some(...f()),[1].some(x=>true),n);"#,
            "true 7 2",
            1,
        ),
        (
            string,
            r#"let x=0;Object.defineProperty(String.prototype,'charAt',{get(){throw 3}});
            try{'ab'.charAt(++x)}catch(e){x+=e}console.log(x);"#,
            "3",
            0,
        ),
        (
            array,
            r#"let x=0;Object.defineProperty(Array.prototype,'some',{get(){throw 3}});
            try{[0].some(++x)}catch(e){x+=e}console.log(x);"#,
            "3",
            0,
        ),
    ] {
        let module = lower(source);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let result = execute(&module, lane, None, None).result.unwrap().result;
            assert_eq!(result.console_output.len(), 1, "{lane:?}: {source}");
            assert_eq!(
                result.console_output[0].message, expected,
                "{lane:?}: {source}"
            );
            // A call with a spread argument has an entry of its own beside
            // the method's, at the same instruction. A grant that repeats the
            // last one of its tag is counted and not recorded, so the
            // method's may be missing there.
            let granted_at = |capability: &str| {
                let entries = result.hostcall_decisions.iter();
                let mut at = entries
                    .filter(|d| d.allowed && d.capability.0 == capability)
                    .map(|d| d.instruction_index)
                    .collect::<Vec<_>>();
                let all = at.len();
                at.dedup();
                assert_eq!(at.len(), all, "{lane:?}: {source}: twice for one call");
                at
            };
            let method = granted_at(tag);
            let counted = granted_at(&format!("builtin:ApplyHostCall:{tag}"))
                .iter()
                .filter(|at| !method.contains(at))
                .count();
            assert_eq!(method.len() + counted, calls, "{lane:?}: {source}");
            assert!(
                result.folded_hostcall_decisions >= counted as u64,
                "{lane:?}: {source}"
            );
            assert!(
                result
                    .hostcall_decisions
                    .iter()
                    .all(|d| d.capability.0 != "builtin:LiteralMethodReceiver")
            );
        }
    }
}

#[test]
fn literal_methods_keep_exact_native_authority_and_guardplane_denials() {
    for (tag, source) in [
        ("builtin:StringPrototypeCharAt", "'ab'.charAt(1);"),
        ("builtin:ArrayPrototypeSome", "[1].some(x=>x);"),
    ] {
        let module = lower(source);
        assert!(module.required_capabilities.iter().any(|cap| cap.0 == tag));
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let denied = execute(&module, lane, Some(RuntimeCapability::Builtin), None);
            assert!(
                matches!(denied.result,
                    Err(InterpreterError::CapabilityDenied { ref capability }) if capability == tag
                ),
                "{lane:?}: {source}"
            );
            assert!(matches!(
                only_decision(&denied.adapter, tag).operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));
            let stopped = execute(&module, lane, None, Some(tag));
            let decision = only_decision(&stopped.adapter, tag);
            assert_ne!(decision.action, HookAction::Allow);
            assert_eq!(
                stopped.result.unwrap().result.requested_hook_action,
                Some(decision.action)
            );
        }
    }
}

#[test]
fn bare_timer_calls_observe_getters_deletion_and_argument_side_effects() {
    let cases = [
        (
            r#"let n = 0;
            const f = setTimeout;
            globalThis.setTimeout = function(v){ return 9 + v; };
            function arg(){ n++; globalThis.setTimeout = f; return 7; }
            console.log(setTimeout(arg()), n, setTimeout === f);"#,
            "16 1 true",
        ),
        (
            r#"let trace = "";
            Object.defineProperty(globalThis, "queueMicrotask", {
                configurable: true,
                get(){
                    trace += "get ";
                    return function(fn){ trace += "call "; fn(); return 5; };
                }
            });
            function arg(){ trace += "arg "; return function(){ trace += "ran"; }; }
            console.log(queueMicrotask(arg()), trace);"#,
            "5 get arg call ran",
        ),
        (
            r#"delete globalThis.setImmediate;
            let n = 0;
            try { setImmediate(n++); } catch (e) { console.log(e.name, n); }"#,
            "ReferenceError 0",
        ),
        (
            r#"function arg(){
                globalThis.setImmediate = function(){ return 10; };
                return function(x){ console.log(x, setImmediate()); };
            }
            setImmediate(arg(), 123);"#,
            "123 10",
        ),
        (
            r#"for (const key of ["setTimeout", "clearTimeout", "setInterval",
                "clearInterval", "setImmediate", "clearImmediate", "queueMicrotask"]) {
                globalThis[key] = function(v){ return v + 10; };
            }
            console.log(setTimeout(1), clearTimeout(2), setInterval(3),
                clearInterval(4), setImmediate(5), clearImmediate(6), queueMicrotask(7));"#,
            "11 12 13 14 15 16 17",
        ),
    ];
    for (source, expected) in cases {
        let module = lower(source);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let result = execute(&module, lane, None, None).result.unwrap().result;
            assert_eq!(result.console_output.len(), 1, "{lane:?}: {source}");
            assert_eq!(
                result.console_output[0].message, expected,
                "{lane:?}: {source}"
            );
        }
    }
}

#[test]
fn bare_timer_calls_keep_static_authority_and_exact_runtime_denials() {
    for (name, tag) in [
        ("setTimeout", "builtin:SetTimeout"),
        ("clearTimeout", "builtin:ClearTimeout"),
        ("setInterval", "builtin:SetInterval"),
        ("clearInterval", "builtin:ClearInterval"),
        ("setImmediate", "builtin:SetImmediate"),
        ("clearImmediate", "builtin:ClearImmediate"),
        ("queueMicrotask", "builtin:QueueMicrotask"),
    ] {
        let module = lower(&format!("{name}(null);"));
        assert_value_path(&module, tag);
        assert!(
            module
                .required_capabilities
                .iter()
                .any(|cap| cap.0 == "timer")
        );
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let run = execute(&module, lane, Some(RuntimeCapability::Timer), Some(tag));
            assert!(matches!(
                run.result,
                Err(InterpreterError::CapabilityDenied { ref capability }) if capability == tag
            ));
            assert!(matches!(
                only_decision(&run.adapter, tag).operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));
        }
    }
}

#[test]
fn timer_values_require_authority_before_callback_validation_or_effects_bd_9vouw_7() {
    for (name, argument) in [
        ("setTimeout", "null"),
        ("clearTimeout", "undefined"),
        ("setInterval", "null"),
        ("clearInterval", "undefined"),
        ("setImmediate", "null"),
        ("clearImmediate", "undefined"),
        ("queueMicrotask", "null"),
    ] {
        let mut chars = name.chars();
        let tag = format!(
            "builtin:{}{}",
            chars.next().expect("timer name").to_ascii_uppercase(),
            chars.as_str()
        );
        let module = lower(&format!("const timer = {name}; timer({argument});"));
        assert_value_path(&module, &tag);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let run = execute(&module, lane, Some(RuntimeCapability::Timer), Some(&tag));
            assert!(
                matches!(
                    run.result,
                    Err(InterpreterError::CapabilityDenied { ref capability })
                        if capability == &tag
                ),
                "authority denial precedes callback validation: {lane:?}: {name}"
            );
            assert!(matches!(
                only_decision(&run.adapter, &tag).operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));
        }
    }
}

#[test]
fn timer_value_effects_are_guarded_through_forwarding_in_both_lanes_bd_9vouw_7() {
    let cases = [
        (
            "builtin:SetTimeout",
            "const f = setTimeout; f(() => console.log('fired'), 0);",
            1,
        ),
        (
            "builtin:SetInterval",
            "let h; const f = setInterval; h = f(() => { clearInterval(h); console.log('fired'); }, 1);",
            1,
        ),
        (
            "builtin:SetImmediate",
            "const f = setImmediate.bind(null, () => console.log('fired')); f();",
            1,
        ),
        (
            "builtin:QueueMicrotask",
            "queueMicrotask.call(null, () => console.log('fired'));",
            1,
        ),
        (
            "builtin:ClearTimeout",
            "const h = setTimeout(() => console.log('fired'), 0); clearTimeout.apply(null, [h]);",
            0,
        ),
        (
            "builtin:ClearInterval",
            "const h = setInterval(() => console.log('fired'), 1); const f = clearInterval; f(h);",
            0,
        ),
        (
            "builtin:ClearImmediate",
            "const h = setImmediate(() => console.log('fired')); const f = clearImmediate.bind(null, h); f();",
            0,
        ),
    ];
    for (tag, source, output_count) in cases {
        let module = lower(source);
        assert_value_path(&module, tag);
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let allowed = execute(&module, lane, None, None);
            let result = allowed.result.expect("authorized timer effect completes");
            assert_eq!(result.result.requested_hook_action, None);
            assert_eq!(result.result.console_output.len(), output_count);
            if tag == "builtin:QueueMicrotask" {
                // Allowed QueueMicrotask intentionally skips the guardplane
                // risk transcript unless denied (guardplane_adapter.rs), while
                // still passing the live interpreter capability gate.
                assert!(
                    allowed.adapter.decision_records().iter().all(|record| {
                        !matches!(
                            &record.operation,
                            GuardplaneOperation::Hostcall { capability, .. } if capability == tag
                        )
                    }),
                    "allowed {tag} skips guardplane transcript expansion on {lane:?}"
                );
                assert!(
                    result
                        .result
                        .hostcall_decisions
                        .iter()
                        .any(|decision| decision.capability.0 == tag && decision.allowed),
                    "allowed {tag} still crosses the live capability gate on {lane:?}"
                );
            } else {
                assert_eq!(
                    only_decision(&allowed.adapter, tag).action,
                    HookAction::Allow
                );
            }
            let stopped = execute(&module, lane, None, Some(tag));
            let result = stopped.result.expect("timer containment is structured");
            let decision = only_decision(&stopped.adapter, tag);
            assert_ne!(decision.action, HookAction::Allow);
            assert_eq!(result.result.requested_hook_action, Some(decision.action));
            assert!(
                result.result.console_output.is_empty(),
                "{lane:?}: {source}"
            );
        }
    }
}

#[test]
fn direct_console_hostcall_still_has_one_live_decision_bd_9vouw_7() {
    let mut module = Ir3Module::new(ContentHash::compute(b"direct-console"), "direct-console");
    module.constant_pool = vec!["direct".into()];
    module.instructions = vec![
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("console:log".into()),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::Halt,
    ];
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let run = execute(&module, lane, None, None);
        let result = run.result.expect("direct hostcall completes");
        assert_eq!(result.result.console_output.len(), 1);
        assert_eq!(result.result.hostcall_decisions.len(), 1);
        assert_eq!(
            only_decision(&run.adapter, "console:log").action,
            HookAction::Allow
        );
    }
}

#[test]
fn live_constructor_aliases_cross_the_exact_native_gate_once() {
    for (tag, source) in [
        ("builtin:Map", "const C = Map; new C();"),
        ("builtin:Set", "const C = Set; new C();"),
        ("builtin:Proxy", "const C = Proxy; new C({}, {});"),
        ("builtin:RegExp", "const C = RegExp; new C('x');"),
        ("builtin:Error", "const C = Error; new C('x');"),
        ("builtin:ArrayBuffer", "const C = ArrayBuffer; new C(4);"),
        ("builtin:Uint8Array", "const C = Uint8Array; new C(2);"),
        ("builtin:String", "const convert = String; convert(9);"),
        ("builtin:Boolean", "const convert = Boolean; convert(0);"),
        ("builtin:Symbol", "const convert = Symbol; convert('x');"),
    ] {
        let module = lower(source);
        assert_value_path(&module, tag);
        assert!(
            module
                .required_capabilities
                .iter()
                .any(|cap| cap.0 == "builtin")
        );
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let allowed = execute(&module, lane, None, None).result.unwrap().result;
            assert_eq!(
                allowed
                    .hostcall_decisions
                    .iter()
                    .filter(|d| d.capability.0 == tag && d.allowed)
                    .count(),
                1,
                "{lane:?}: {source}"
            );
            let denied = execute(&module, lane, Some(RuntimeCapability::Builtin), None);
            assert!(
                matches!(denied.result,
                    Err(InterpreterError::CapabilityDenied { ref capability }) if capability == tag
                ),
                "{lane:?}: {source}"
            );
            assert!(matches!(
                only_decision(&denied.adapter, tag).operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));
            let contained = execute(&module, lane, None, Some(tag));
            let decision = only_decision(&contained.adapter, tag);
            assert_ne!(decision.action, HookAction::Allow);
            assert_eq!(
                contained.result.unwrap().result.requested_hook_action,
                Some(decision.action)
            );
        }
    }
}

#[test]
fn clock_and_random_value_calls_require_builtin_authority_in_both_lanes() {
    let cases = [
        ("builtin:Date", "Date();"),
        ("builtin:Date", "const D = Date; D();"),
        ("builtin:Date", "Date.call(null);"),
        ("builtin:Date", "new Date();"),
        ("builtin:Date", "new Date(0);"),
        ("builtin:Date", "class MyDate extends Date {} new MyDate();"),
        ("builtin:DateNow", "Date.now();"),
        ("builtin:DateNow", "const now = Date.now; now();"),
        ("builtin:DateNow", "Date.now.call(null);"),
        ("builtin:DateNow", "Date.now.apply(null, []);"),
        (
            "builtin:DateNow",
            "const bound = Date.now.bind(null); bound();",
        ),
        ("builtin:PerformanceNow", "performance.now();"),
        ("builtin:PerformanceNow", "const p = performance.now; p();"),
        ("builtin:MathRandom", "Math.random();"),
        ("builtin:MathRandom", "const rnd = Math.random; rnd();"),
        ("builtin:MathRandom", "Math.random.call(null);"),
    ];
    for (tag, source) in cases {
        let module = lower(source);
        assert_value_path(&module, tag);
        assert!(
            module
                .required_capabilities
                .iter()
                .any(|cap| cap.0 == "builtin"),
            "writable global load must declare builtin authority in IR3: {source}"
        );
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let allowed = execute(&module, lane, None, None);
            let result = allowed
                .result
                .expect("authorized clock/PRNG call completes");
            assert_eq!(result.result.requested_hook_action, None);
            assert_eq!(
                result
                    .result
                    .hostcall_decisions
                    .iter()
                    .filter(|decision| decision.capability.0 == tag && decision.allowed)
                    .count(),
                1,
                "allowed {tag} must cross the live capability gate exactly once on {lane:?}: {source}"
            );
            assert!(
                allowed.adapter.decision_records().iter().all(|record| {
                    !matches!(
                        &record.operation,
                        GuardplaneOperation::Hostcall { capability, .. } if capability == tag
                    )
                }),
                "allowed Builtin-class {tag} must not expand the guardplane risk transcript on {lane:?}"
            );

            let denied = execute(&module, lane, Some(RuntimeCapability::Builtin), None);
            assert!(
                matches!(
                    denied.result,
                    Err(InterpreterError::CapabilityDenied { ref capability })
                        if capability == tag
                ),
                "missing Builtin grant must deny {tag} on {lane:?}: {:?}",
                denied.result
            );
            assert!(matches!(
                only_decision(&denied.adapter, tag).operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));

            let contained = execute(&module, lane, None, Some(tag));
            let result = contained
                .result
                .expect("witness-denied clock/PRNG call produces structured containment");
            let decision = only_decision(&contained.adapter, tag);
            assert_ne!(decision.action, HookAction::Allow);
            assert_eq!(result.result.requested_hook_action, Some(decision.action));
        }
    }

    let reflect_date = lower("Reflect.construct(Date, []);");
    assert_value_path(&reflect_date, "builtin:Date");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let allowed = execute(&reflect_date, lane, None, None);
        let result = allowed
            .result
            .expect("authorized Reflect.construct(Date, []) completes");
        assert_eq!(
            result
                .result
                .hostcall_decisions
                .iter()
                .filter(|decision| decision.capability.0 == "builtin:Date" && decision.allowed)
                .count(),
            1,
            "Reflect.construct(Date, []) must cross builtin:Date gate once on {lane:?}"
        );

        let contained = execute(&reflect_date, lane, None, Some("builtin:Date"));
        let result = contained
            .result
            .expect("witness-denied Reflect.construct(Date, []) produces structured containment");
        let decision = only_decision(&contained.adapter, "builtin:Date");
        assert_ne!(decision.action, HookAction::Allow);
        assert_eq!(result.result.requested_hook_action, Some(decision.action));
    }
}
