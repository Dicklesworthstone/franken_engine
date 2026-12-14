//! `Symbol` is a first-class value.
//!
//! `Symbol('x')`, `Symbol.for` and `Symbol.iterator` worked (intercepted at
//! lowering), but a bare `Symbol` had no binding, so `const S = Symbol`
//! failed with "Symbol is not defined", `sym.constructor` was missing, and
//! the `root.Symbol` aliases libraries take at load (lodash) could not be
//! built. `new Symbol()` and `new BigInt(1)` are TypeErrors, as in Node.
//! Expected lines are Node v22.2.0's for the same programs (`node -e`).

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

/// (name, program, Node v22.2.0 output)
const CASES: &[(&str, &str, &str)] = &[
    (
        "symbol_as_value",
        r#"const S = Symbol; const a = S('x'); console.log(typeof S, typeof a, a.toString(), S === Symbol, S.iterator === Symbol.iterator, typeof S.for);"#,
        "function symbol Symbol(x) true true function",
    ),
    (
        "symbol_constructor_and_statics",
        r#"console.log(Symbol('q').constructor === Symbol, Symbol.name, Symbol.length, typeof Symbol.asyncIterator, Symbol.keyFor(Symbol.for('r')));"#,
        "true Symbol 0 symbol r",
    ),
    (
        "not_constructible",
        r#"const r = []; for (const f of [() => new Symbol(), () => new BigInt(1)]) { try { f(); r.push('no throw'); } catch (e) { r.push(e instanceof TypeError); } } console.log(r.join());"#,
        "true,true",
    ),
    (
        "root_symbol_alias",
        r#"var root = { Symbol: Symbol }; var Sym = root.Symbol; var symToStringTag = Sym ? Sym.toStringTag : undefined; console.log(typeof symToStringTag, Object.prototype.toString.call({ [symToStringTag]: 'Tagged' }));"#,
        "symbol [object Tagged]",
    ),
    // These Node 22.14.0 extensions use the global registry. Later Node
    // versions use different well-known disposal identities.
    (
        "node22_disposal_symbol_descriptors",
        r#"for (const key of ['dispose', 'asyncDispose']) { const value = Symbol[key]; const descriptor = Object.getOwnPropertyDescriptor(Symbol, key); console.log(key, typeof value, value.description, Symbol.keyFor(value), value === Symbol.for('nodejs.' + key), descriptor.value === value, descriptor.writable, descriptor.enumerable, descriptor.configurable, Object.getOwnPropertyNames(Symbol).includes(key)); }"#,
        "dispose symbol nodejs.dispose nodejs.dispose true true false false false true\nasyncDispose symbol nodejs.asyncDispose nodejs.asyncDispose true true false false false true",
    ),
    (
        "node22_disposal_symbol_identity_survives_materialization",
        r#"const S = Symbol; const dispose = Symbol.for('nodejs.dispose'), asyncDispose = Symbol.for('nodejs.asyncDispose'); Object.freeze(S); console.log(S.dispose === dispose, S.asyncDispose === asyncDispose, dispose !== asyncDispose, Reflect.get(S, 'dispose') === dispose, Reflect.set(S, 'dispose', Symbol('replacement')), Reflect.deleteProperty(S, 'asyncDispose'), S.dispose === dispose, S.asyncDispose === asyncDispose);"#,
        "true true true true false false true true",
    ),
];
fn console_output(source: &str) -> Result<String, String> {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "symbol.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .map_err(|error| format!("parse: {error:?}"))?;
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "symbol.js"),
        &LoweringContext::new("symbol-trace", "symbol-decision", "symbol-policy"),
    )
    .map_err(|error| format!("lower: {error:?}"))?
    .ir3;
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    let mut core = InterpreterCore::new(config, "symbol");
    let result = core.execute(&module);
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "memory accounting drift: {source}"
    );
    let result = result.map_err(|error| format!("{error:?}"))?;
    Ok(result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n"))
}

#[test]
fn disposal_symbols_follow_the_selected_target_across_prepared_runs() {
    use frankenengine_engine::HybridRouter;
    use frankenengine_engine::runtime_config::NodeBuiltinTarget::{Node22, Node24, Node26};
    let prepared = HybridRouter::prepare_eval(r#"
const S=Symbol;const d=S.dispose, ad=S.asyncDispose;
for(const k of ["dispose","asyncDispose"]){const v=S[k], p=Object.getOwnPropertyDescriptor(S,k);console.log(k,typeof v,v.description,S.keyFor(v),v===S.for("nodejs."+k),v===S(v.description),p.value===v,p.enumerable,p.writable,p.configurable);}
Object.freeze(S);
console.log(Reflect.set(S,"dispose",S()),Reflect.deleteProperty(S,"asyncDispose"),S.dispose===d,ad===S.asyncDispose,ad!==d);
console.log(Object.getOwnPropertySymbols({[d]:1,[ad]:2}).map(s=>s.description).join());
for(const v of [ad,d]){try{const m=new WeakMap([[v,1]]);console.log(m.get(v))}catch(e){console.log(e.name)}}
console.log((function(){const s=Symbol;return s.dispose===d && s.asyncDispose===ad;})());
"#).unwrap();
    for target in [Node22, Node24, Node26, Node22] {
        let output = HybridRouter::with_node_builtins(target)
            .eval_prepared(&prepared)
            .unwrap();
        let lines: Vec<_> = output
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        let expected = if target == Node22 {
            [
                "dispose symbol nodejs.dispose nodejs.dispose true false true false false false",
                "asyncDispose symbol nodejs.asyncDispose nodejs.asyncDispose true false true false false false",
                "false false true true true",
                "nodejs.dispose,nodejs.asyncDispose",
                "TypeError",
                "TypeError",
                "true",
            ]
        } else {
            [
                "dispose symbol Symbol.dispose undefined false false true false false false",
                "asyncDispose symbol Symbol.asyncDispose undefined false false true false false false",
                "false false true true true",
                "Symbol.dispose,Symbol.asyncDispose",
                "1",
                "1",
                "true",
            ]
        };
        assert_eq!(lines, expected, "{target:?}");
    }
}

#[test]
fn symbol_constructor_value_matches_node() {
    let mut mismatches = Vec::new();
    for (name, source, node) in CASES {
        match console_output(source) {
            Ok(output) if output == *node => {}
            other => mismatches.push(format!("{name}: node {node:?}, got {other:?}")),
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} programs differ from Node:\n{}",
        mismatches.len(),
        CASES.len(),
        mismatches.join("\n")
    );
}
