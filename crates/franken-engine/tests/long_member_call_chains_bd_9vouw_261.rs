//! Long flat postfix member, computed-index, call, and optional chains
//! (bd-9vouw.261).
//!
//! Flat postfix chains (`o.add(0,0).add(1,1)...`, `node.next.next...`,
//! `f()()()...`, `o?.step(i)["self"]?.inc(j)...`) must charge the parser
//! recursion budget once per nesting level rather than twice per link, traverse
//! left spines iteratively across AST/canonical/static/lowering passes without
//! native stack overflow, and reuse receiver bindings in O(1) frame width on
//! the fixed 256-register lane. Expected outputs are pinned to live Node v26.3.0
//! (`vm.runInNewContext`).

#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, QuickJsLane};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{
    CanonicalEs2020Parser, ParseErrorCode, ParserBudget, ParserOptions, ParserSource,
};
use frankenengine_engine::parser_api_stability::parse_script;

fn eval_with_budget(source: &str, budget: u64) -> String {
    match HybridRouter::default().eval_with_instruction_budget(source, budget) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERROR: {err:?}"),
    }
}

fn fixed_lane_eval_and_frame(source: &str, instruction_budget: u64) -> (String, u32) {
    let tree = parse_script(source).expect("source should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "long_member_call_chains_bd_9vouw_261.js");
    let context = LoweringContext::new("postfix-trace", "postfix-decision", "postfix-policy");
    let module = lower_ir0_to_ir3(&ir0, &context)
        .expect("source should lower")
        .ir3;
    let frame_size = module.function_table[0].frame_size;
    let mut config = InterpreterConfig::quickjs_defaults();
    config.instruction_budget = instruction_budget;
    config.granted_capabilities.extend([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
    ]);
    let value = match QuickJsLane::with_config(config).execute(&module, "postfix-trace") {
        Ok(result) => result.value.to_string(),
        Err(err) => format!("ERROR: {err}"),
    };
    (value, frame_size)
}

#[test]
fn three_thousand_link_fluent_builder_chain_matches_node_and_fits_fixed_frame() {
    let links: String = (0..3_000).map(|i| format!(".add({i},{})", i + 1)).collect();
    let source = format!(
        "const o = {{ sum: 0, n: 0, add(a, b) {{ this.sum += a + b; this.n++; return this; }} }};\n\
         const r = o{links};\n\
         [r === o, r.n, r.sum].join(',');"
    );
    assert_eq!(
        eval_with_budget(&source, 2_000_000),
        "true,3000,9000000",
        "3,000-link builder chain must match live Node"
    );
    let (fixed_val, fixed_frame) = fixed_lane_eval_and_frame(&source, 2_000_000);
    assert_eq!(fixed_val, "true,3000,9000000");
    assert!(
        fixed_frame <= 256,
        "3,000-link builder chain must fit 256-register fixed frame (got {fixed_frame})"
    );

    // Same chain inside a function body and under a tight recursion budget of 32.
    let in_fn = format!(
        "function build() {{ const o = {{ sum: 0, n: 0, add(a, b) {{ this.sum += a + b; this.n++; return this; }} }}; const r = o{links}; return [r === o, r.n, r.sum].join(','); }} build();"
    );
    let options = ParserOptions {
        budget: ParserBudget {
            max_recursion_depth: 32,
            ..ParserBudget::default()
        },
        ..ParserOptions::default()
    };
    let parsed = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "builder_3000.js".to_string(),
                text: in_fn.clone(),
            },
            ParseGoal::Script,
            &options,
        )
        .expect("3,000-link flat chain must parse even at max_recursion_depth=32");
    assert!(!parsed.canonical_hash().is_empty());
    assert_eq!(eval_with_budget(&in_fn, 2_000_000), "true,3000,9000000");
}

#[test]
fn long_mixed_dot_computed_call_and_optional_chains_match_node_with_o1_registers() {
    let small_links: String = (0..10)
        .map(|i| format!(".step({i})[\"self\"]?.inc({})", i % 5))
        .collect();
    let large_links: String = (0..200)
        .map(|i| format!(".step({i})[\"self\"]?.inc({})", i % 5))
        .collect();
    let wrap = |links: &str| {
        format!(
            "const o = {{ v: 0, step(x) {{ this.v += x; return this; }}, inc(y) {{ this.v += y; return this; }} }};\n\
             o.self = o;\n\
             const r = o{links};\n\
             [r === o, r.v].join(',');"
        )
    };
    let (_, small_frame) = fixed_lane_eval_and_frame(&wrap(&small_links), 200_000);
    let (large_val, large_frame) = fixed_lane_eval_and_frame(&wrap(&large_links), 500_000);
    assert_eq!(large_val, "true,20300");
    assert_eq!(
        small_frame, large_frame,
        "mixed optional/member/call chain must keep O(1) register width ({small_frame} vs {large_frame})"
    );

    // Mid-chain optional short-circuit across 500 links.
    let short_links: String = (0..500)
        .map(|i| {
            if i == 250 {
                ".stop()".to_string()
            } else if i == 251 {
                format!("?.go({i})")
            } else {
                format!(".go({i})")
            }
        })
        .collect();
    let short_src = format!(
        "let hits = 0;\n\
         const o = {{ go() {{ hits++; return this; }}, stop() {{ hits++; return null; }} }};\n\
         const r = o?.go(0){short_links};\n\
         [hits, String(r)].join(',');"
    );
    assert_eq!(eval_with_budget(&short_src, 500_000), "252,undefined");

    // Parenthesized optional chain boundary at the base of a 300-link chain.
    let paren_src = format!(
        "let caught = '';\n\
         try {{ const a = null; const x = (a?.b){}; caught = 'NO:' + x; }} catch (e) {{ caught = e.name; }}\n\
         caught;",
        ".self".repeat(300)
    );
    assert_eq!(eval_with_budget(&paren_src, 200_000), "TypeError");

    // 500-link pure dot member chain and 500-link pure call chain.
    let dot_src = format!(
        "const node = {{ v: 42 }}; node.next = node; String(node{}.v);",
        ".next".repeat(500)
    );
    assert_eq!(eval_with_budget(&dot_src, 200_000), "42");

    let call_src = format!(
        "let c = 0; function f() {{ c++; return f; }} f{}; String(c);",
        "()".repeat(500)
    );
    assert_eq!(eval_with_budget(&call_src, 300_000), "500");
}

#[test]
fn special_postfix_bases_and_genuine_nesting_budget_are_preserved() {
    // 1..toString(), super.getV() chain, tagged template chain.
    let edges = r#"
class Base {
  getV() {
    return { x: 7, inc(d) { this.x += d; return this; } };
  }
}
class Sub extends Base {
  run() {
    return super.getV().inc(1).inc(2).inc(3).x;
  }
}
const tag = (s, ...v) => ({ text: s[0] + v.join(""), upper() { return this.text.toUpperCase(); } });
[1..toString(), new Sub().run(), tag`hi${9}`.upper()].join("|");
"#;
    assert_eq!(eval_with_budget(edges, 200_000), "1|13|HI9");

    // Genuine nesting inside call arguments or computed keys must still fail closed.
    let nested_calls = format!("{}0{}", "f(".repeat(300), ")".repeat(300));
    let nested_call_err =
        parse_script(&nested_calls).expect_err("300 nested calls must exceed budget");
    assert_eq!(nested_call_err.code, ParseErrorCode::BudgetExceeded);

    let nested_brackets = format!("a{}0{}", "[".repeat(300), "]".repeat(300));
    let nested_bracket_err =
        parse_script(&nested_brackets).expect_err("300 nested brackets must exceed budget");
    assert_eq!(nested_bracket_err.code, ParseErrorCode::BudgetExceeded);
}
