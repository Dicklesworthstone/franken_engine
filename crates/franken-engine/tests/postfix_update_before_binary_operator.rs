//! A postfix `++`/`--` followed by a binary sign or division.
//!
//! The parser's operator scan took the first `+` of `a++` as the split point
//! and skipped the next `+` as a sign, so `a++ + 2` parsed as `a + (+(+2))`:
//! the sum was right but `a` was never incremented. `a+++2` and `a---1`
//! failed with "invalid update target". Expected lines are Node v22.2.0's
//! (`node -e`). Division and regexp cases also exercise delimiters,
//! line merging, comments and precedence (bd-sl7ja).

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

/// (name, program, Node output)
const CASES: &[(&str, &str, &str)] = &[
    (
        "update_then_binary",
        r#"let a = 1; let b = a+++2; let c = a++ + 3; let d = a---1; let e = a - --a; let f = (a++) - 1; let o = { v: 1 }; let g = o.v++ + 10; console.log(a, b, c, d, e, f, g, o.v);"#,
        "2 3 5 2 1 0 11 2",
    ),
    (
        "loop_with_update_in_sum",
        r#"const xs = [1, 2, 3, 4]; let i = 0; let total = 0; while (i < xs.length) { total = total + xs[i++] * 10 + i-- - i++; } console.log(total, i);"#,
        "104 4",
    ),
    (
        "division_chain_updates_exactly_once",
        r#"let a = 12, b = 2, c = 3;
const x = a++ / b / c;
const y = a--/b/c;
console.log(x, y * 6, a);"#,
        "2 13 12",
    ),
    (
        "division_crosses_comment_and_line_boundaries",
        r#"let a = 12, o = { return: 24 }, xs = [36];
const x = a/* keep */++/* divide */ / 2 / 3;
const y = o.return-- / 2 /* keep */ / 3;
const z = xs[0]++
  / 2 / 3;
console.log(x, y, z, a, o.return, xs[0]);"#,
        "2 4 6 13 23 37",
    ),
    (
        "division_does_not_consume_the_next_argument",
        r#"let a = 12;
function pair(x, y) { return x + ':' + y; }
console.log(pair(a++ / 2, a-- / 1), a, [a++ / 3, 5, /[,?=]/.test('=')].join(','), a);"#,
        "6:13 12 4,5,true 13",
    ),
    (
        "postfix_division_followed_by_regexp_and_prefix_update",
        r#"let a = 12;
function next() { return ++ /x/.lastIndex; }
const r = a++ / /2/.test('2') / 2;
const k = a+++ /[?=]/.test('?');
console.log(r, k, a, next(), ++ /x/.lastIndex);"#,
        "6 14 14 1 1",
    ),
    (
        "update_division_inside_a_conditional_and_a_template",
        r#"let a = 12;
const status = /ok/.test('ok') ? a++ / 2 / 3 : 0;
const summary = `result:${a-- / 1 / 1}`;
console.log(status, summary, a);"#,
        "2 result:13 12",
    ),
    (
        "nested_template_division_and_prefix_regexp",
        r#"let x = 12;
console.log(`result:${x++ / 2}`, x, `nested:${`n${x-- / 1}`}`, x, `prefix:${++ /[}]/.lastIndex}`);"#,
        "result:6 13 nested:n13 12 prefix:1",
    ),
];
fn console_output(source: &str) -> Result<String, String> {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "update.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .map_err(|error| format!("parse: {error:?}"))?;
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "update.js"),
        &LoweringContext::new("update-trace", "update-decision", "update-policy"),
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
    let mut core = InterpreterCore::new(config, "update");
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
fn postfix_update_before_binary_operator_matches_node() {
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
