//! bd-n5lhl — standard global functions callable from the eval lane.
//!
//! Native global functions are first-class values in the realm's mutable global
//! object. Bare reads and calls resolve that live value before evaluating the
//! arguments, preserving replacements, accessors, deletion, and lexical
//! shadowing. Saved native values retain their hostcall authority checks.

use frankenengine_engine::HybridRouter;

fn eval(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERR:{err}"),
    }
}

// ---- bead pins -----------------------------------------------------------

#[test]
fn parse_int_basic() {
    assert_eq!(eval(r#"parseInt("42");"#), "42");
}

#[test]
fn parse_float_basic() {
    assert_eq!(eval(r#"parseFloat("3.5");"#), "3.5");
}

#[test]
fn is_nan_of_nan_is_true() {
    assert_eq!(eval("isNaN(NaN);"), "true");
}

// ---- parseInt radix + leading/trailing handling --------------------------

#[test]
fn parse_int_hex_radix() {
    assert_eq!(eval(r#"parseInt("ff", 16);"#), "255");
}

#[test]
fn parse_int_trailing_garbage_is_truncated() {
    assert_eq!(eval(r#"parseInt("42px");"#), "42");
}

#[test]
fn parse_int_non_numeric_is_nan() {
    assert_eq!(eval(r#"parseInt("nope");"#), "NaN");
}

// ---- isNaN / isFinite coercion -------------------------------------------

#[test]
fn is_nan_of_number_is_false() {
    assert_eq!(eval("isNaN(5);"), "false");
}

#[test]
fn is_nan_of_unparseable_string_is_true() {
    assert_eq!(eval(r#"isNaN("frank");"#), "true");
}

#[test]
fn is_finite_of_number_is_true() {
    assert_eq!(eval("isFinite(42);"), "true");
}

// ---- user bindings still shadow the global -------------------------------

#[test]
fn user_binding_shadows_global() {
    // The lexical binding takes precedence over the global object.
    assert_eq!(eval("let parseInt = 7; parseInt;"), "7");
}

#[test]
fn shadowed_global_is_called_as_user_value() {
    // A shadowing binding that is not callable must NOT be silently replaced by
    // the host builtin — calling it should fault, proving we didn't reinterpret.
    assert!(eval("let parseInt = 7; parseInt('42');").starts_with("ERR:"));
}

#[cfg(test)]
mod mutable_globals {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterCore, InterpreterError, LaneChoice, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::execution_orchestrator::{
        ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
    };
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
    use frankenengine_engine::lowering_pipeline::{
        LoweringContext, LoweringPipelineError, lower_ir0_to_ir3,
    };
    use frankenengine_engine::parser_api_stability::parse_script;

    fn lower(source: &str) -> Ir3Module {
        let tree = parse_script(source).expect("mutable global source parses");
        lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "mutable_global_functions.js"),
            &LoweringContext::new("global-functions", "global-call", "builtin-policy"),
        )
        .unwrap_or_else(|error| panic!("source must lower: {source}\n{error:?}"))
        .ir3
    }

    fn configs() -> impl Iterator<Item = InterpreterConfig> {
        [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ]
        .into_iter()
        .map(|mut config| {
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
                RuntimeCapability::Console,
            ]
            .into_iter()
            .collect();
            config
        })
    }

    fn check_console(source: &str, expected: &[&str]) {
        let module = lower(source);
        for config in configs() {
            let mut core = InterpreterCore::new(config, "mutable-global-functions");
            let result = core
                .execute(&module)
                .unwrap_or_else(|error| panic!("source must execute: {source}\n{error:?}"));
            let actual: Vec<_> = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(actual, expected, "{source}");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "{source}"
            );
        }
    }

    #[test]
    fn global_function_replacements_are_visible_to_calls_and_reads() {
        for name in [
            "parseInt",
            "parseFloat",
            "isNaN",
            "isFinite",
            "btoa",
            "atob",
            "escape",
            "unescape",
            "encodeURIComponent",
            "decodeURIComponent",
            "encodeURI",
            "decodeURI",
            "structuredClone",
            "fetch",
        ] {
            check_console(
                &format!(
                    "const replacement = function(value) {{ 'use strict'; \
                     return (this === undefined) + ':' + value; }}; \
                     globalThis.{name} = replacement; \
                     console.log({name} === replacement, {name}('direct')); \
                     const saved = {name}; \
                     {name} = function(value) {{ return 'second:' + value; }}; \
                     console.log(saved('saved'), {name}('rebound')); \
                     function nested() {{ return {name}('nested'); }} \
                     console.log(nested());"
                ),
                &[
                    "true true:direct",
                    "true:saved second:rebound",
                    "second:nested",
                ],
            );
        }
    }

    #[test]
    fn saved_global_intrinsics_survive_replacement_and_deletion() {
        check_console(
            r#"
const integer = parseInt;
const floating = parseFloat;
const encode = encodeURIComponent;
globalThis.parseInt = function () { return 7; };
delete globalThis.parseFloat;
globalThis.encodeURIComponent = function () { return 'patched'; };
console.log(integer('ff', 16), floating('3.5x'), encode('a b'));
console.log(parseInt('42'), typeof parseFloat, encodeURIComponent('a b'));
"#,
            &["255 3.5 a%20b", "7 undefined patched"],
        );
    }

    #[test]
    fn global_getter_and_arguments_run_once_in_reference_order() {
        let source = r#"
const events = [];
Object.defineProperty(globalThis, 'parseInt', {
    configurable: true,
    get() {
        events.push('get:' + (this === globalThis));
        return function (left, right) {
            'use strict';
            events.push('call:' + (this === undefined));
            return left + right;
        };
    }
});
function argument(value) { events.push('arg:' + value); return value; }
console.log(parseInt(argument(2), argument(3)), events.join(','));
events.length = 0;
console.log(parseInt(...[argument(4), argument(5)]), events.join(','));
"#;
        for name in ["parseInt", "fetch"] {
            check_console(
                &source.replace("parseInt", name),
                &[
                    "5 get:true,arg:2,arg:3,call:true",
                    "9 get:true,arg:4,arg:5,call:true",
                ],
            );
        }
    }

    #[test]
    fn global_callee_is_saved_before_argument_rebinding() {
        check_console(
            r#"
function rebind() {
    globalThis.parseInt = function () { return 99; };
    return '42';
}
console.log(parseInt(rebind()), parseInt('0'));
globalThis.parseFloat = function (value) { return 'first:' + value; };
function spread() {
    globalThis.parseFloat = function (value) { return 'second:' + value; };
    return ['spread'];
}
console.log(parseFloat(...spread()), parseFloat('later'));
"#,
            &["42 99", "first:spread second:later"],
        );
    }

    #[test]
    fn deleted_or_noncallable_globals_preserve_abrupt_completion_order() {
        check_console(
            r#"
delete globalThis.parseInt;
let argumentRan = false;
try { parseInt((argumentRan = true)); }
catch (error) { console.log(error instanceof ReferenceError, argumentRan); }
console.log(typeof parseInt);
globalThis.parseInt = 3;
try { parseInt((argumentRan = true)); }
catch (error) { console.log(error instanceof TypeError, argumentRan); }
const token = {};
Object.defineProperty(globalThis, 'parseInt', {
    configurable: true,
    get() { throw token; }
});
argumentRan = false;
try { parseInt((argumentRan = true)); }
catch (error) { console.log(error === token, argumentRan); }
"#,
            &["true false", "undefined", "true true", "true false"],
        );
    }

    #[test]
    fn global_function_lexical_shadow_and_tdz_keep_priority() {
        check_console(
            r#"
globalThis.parseInt = function () { return 'global'; };
function run(parseInt) { return parseInt('argument'); }
console.log(run(value => 'local:' + value));
{
    try { parseInt('early'); }
    catch (error) { console.log(error instanceof ReferenceError); }
    const parseInt = value => 'block:' + value;
    console.log(parseInt('late'));
}
console.log(parseInt('after'));
"#,
            &["local:argument", "true", "block:late", "global"],
        );
    }

    #[test]
    fn global_native_values_keep_their_declared_and_enforced_authority() {
        for source in [
            "parseInt('42');",
            "function nested() { return parseInt('42'); } nested();",
            "const saved = parseInt; saved('42');",
        ] {
            let module = lower(source);
            assert!(
                module
                    .required_capabilities
                    .iter()
                    .any(|tag| { tag.0 == "builtin" || tag.0 == "builtin:parseInt" })
            );
            for mut config in configs() {
                let mut allowed = InterpreterCore::new(config.clone(), "global-allowed");
                assert_eq!(allowed.execute(&module).unwrap().value, Value::Int(42));
                config
                    .granted_capabilities
                    .remove(&RuntimeCapability::Builtin);
                let mut denied = InterpreterCore::new(config, "global-denied");
                assert!(matches!(
                    denied.execute(&module),
                    Err(InterpreterError::CapabilityDenied { capability })
                        if capability == "builtin:parseInt"
                ));
            }
        }
        check_console(
            "const saved = fetch; console.log(typeof saved, saved === globalThis.fetch);",
            &["function true"],
        );
        for source in ["fetch;", "typeof fetch;", "const saved = fetch; saved;"] {
            let module = lower(source);
            assert!(module.required_capabilities.iter().all(|tag| {
                RuntimeCapability::from_tag_str(&tag.0) != Some(RuntimeCapability::NetworkEgress)
            }));
        }
        for source in [
            "fetch('https://example.invalid');",
            "const saved = fetch; saved('https://example.invalid');",
        ] {
            let module = lower(source);
            for config in configs() {
                let mut denied = InterpreterCore::new(config, "global-network-denied");
                assert!(matches!(
                    denied.execute(&module),
                    Err(InterpreterError::CapabilityDenied { capability })
                        if capability == "net:request"
                ));
            }
        }
    }

    #[test]
    fn global_replacements_persist_between_modules_without_leaking_local_vars() {
        let root = tempfile::tempdir().expect("module fixture directory");
        for (name, source) in [
            (
                "seed.mjs",
                "export const original = parseInt; \
                 globalThis.parseInt = value => 'shared:' + value; \
                 delete globalThis.parseFloat;",
            ),
            (
                "local.mjs",
                "import './seed.mjs'; \
                 var parseInt = value => 'module:' + value; \
                 console.log(parseInt('local'), globalThis.parseInt('property')); \
                 export function readLocal() { return parseInt('closure'); }",
            ),
            (
                "observer.mjs",
                "import './seed.mjs'; import './local.mjs'; \
                 console.log(parseInt('observer'), typeof parseFloat, \
                     parseInt === globalThis.parseInt);",
            ),
            (
                "main.mjs",
                "import { original } from './seed.mjs'; \
                 import { readLocal } from './local.mjs'; import './observer.mjs'; \
                 console.log(parseInt('entry'), readLocal(), original('ff', 16), \
                     typeof parseFloat);",
            ),
        ] {
            std::fs::write(root.path().join(name), source).expect("write module fixture");
        }
        let entry = root.path().join("main.mjs");
        let package = ExtensionPackage {
            extension_id: "mutable-global-modules".to_string(),
            source: std::fs::read_to_string(&entry).expect("read entry module"),
            source_file: Some(entry.display().to_string()),
            module_root: Some(root.path().display().to_string()),
            capabilities: vec!["module_load".to_string(), "builtin".to_string()],
            version: "1.0.0".to_string(),
            metadata: Default::default(),
        };
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut runtime = ExecutionOrchestrator::try_new_lab(OrchestratorConfig {
                parse_goal: ParseGoal::Module,
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            })
            .expect("native module runtime");
            let result = runtime
                .execute(&package)
                .unwrap_or_else(|error| panic!("{lane}: {error}"));
            let actual: Vec<_> = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(
                actual,
                [
                    "module:local shared:property",
                    "shared:observer undefined true",
                    "shared:entry module:closure 255 undefined",
                ],
                "{lane}"
            );
        }
    }

    #[test]
    fn generated_function_globals_keep_their_contained_registry_and_authority() {
        // Generated Function bodies deliberately use a separate safe realm;
        // the main realm's mutable properties must not replace its intrinsics.
        check_console(
            r#"
globalThis.parseInt = function () { return 99; };
delete globalThis.parseFloat;
const generated = Function("const saved = parseInt; return [parseInt('ff', 16), saved('42'), parseFloat('3.5x'), parseInt === globalThis.parseInt].join(' ');");
console.log(generated(), parseInt('0'), typeof parseFloat);
"#,
            &["255 42 3.5 true 99 undefined"],
        );
        // A passed-in native value still needs authority in the generated
        // body itself; a name read in its caller grants it no new capability.
        let module = lower("Function('fn', \"return fn('a b');\")(encodeURIComponent);");
        for config in configs() {
            let mut core = InterpreterCore::new(config, "contained-global-native");
            assert!(matches!(
                core.execute(&module),
                Err(InterpreterError::CapabilityDenied { capability })
                    if capability == "builtin:EncodeURIComponent"
            ));
        }
    }

    #[test]
    fn global_function_lookup_does_not_enable_direct_or_saved_eval() {
        let tree = parse_script("eval(\"parseInt('42')\");").unwrap();
        let error = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "direct_eval_denied.js"),
            &LoweringContext::new("direct-eval", "denied", "deny-all"),
        )
        .expect_err("direct eval remains denied");
        assert!(matches!(
            error,
            LoweringPipelineError::AmbientAuthorityViolation { accessor, .. }
                if accessor == "eval"
        ));
        check_console(
            "const saved = eval; \
             try { saved(\"parseInt('42')\"); } \
             catch (error) { console.log(error instanceof EvalError); }",
            &["true"],
        );
    }

    #[test]
    fn replaced_global_calls_and_getters_preserve_sensitive_labels() {
        for source in [
            "const value = 'global-label-marker'; \
             globalThis.parseInt = function () { return value; }; console.log(parseInt('public'));",
            "const value = 'global-label-marker'; \
             Object.defineProperty(globalThis, 'parseInt', { get() { return value; } }); \
             console.log(parseInt);",
        ] {
            for config in configs() {
                let input = config.max_registers - 1;
                let mut module = lower(source);
                let pool_index = module
                    .constant_pool
                    .iter()
                    .position(|value| value == "global-label-marker")
                    .unwrap() as u32;
                let mut replaced = 0;
                for instruction in &mut module.instructions {
                    if let Ir3Instruction::LoadStr {
                        dst,
                        pool_index: index,
                    } = instruction
                        && *index == pool_index
                    {
                        *instruction = Ir3Instruction::Move {
                            dst: *dst,
                            src: input,
                        };
                        replaced += 1;
                    }
                }
                assert_eq!(replaced, 1, "only substitute the labelled input");
                let mut core = InterpreterCore::new(config, "global-sensitive");
                core.seed_register(input, Value::str("secret")).unwrap();
                core.set_register_label(input, Label::Secret).unwrap();
                assert!(matches!(
                    core.execute(&module),
                    Err(InterpreterError::CapabilityDenied { capability })
                        if capability == "console:log:confidentiality"
                ));
                assert!(core.console_output().is_empty());
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }
}
