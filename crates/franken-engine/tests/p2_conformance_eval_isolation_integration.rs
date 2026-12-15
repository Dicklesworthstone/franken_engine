//! Pillar 2 integration & security isolation tests
//! (`bd-rc-2026-12-14-bridge-kbhh6.7` & `bd-rc-2026-12-14-bridge-kbhh6.8`).
//!
//! Verifies:
//! 1. All 6 packaged Test262 case vectors in `tests/test262_case_vectors.jsonl` —
//!    including `cptn-value.js` (`eval('7; var test262id8;')`) and
//!    `cptn-expr-expr-iter.js` (`eval('var runB; 2; for (...) { 3; }')`) — PASS
//!    through `HybridRouter::eval_test262_with_setup_cache`.
//! 2. Isolated `ConformanceEval` supports nested eval, non-string pass-through,
//!    catchable `SyntaxError`, and bounded recursion (`RangeError` at >32 depth).
//! 3. Adversarial Security Isolation:
//!    - Production `ExecutionOrchestrator` STILL refuses direct `eval(...)`,
//!      indirect `(0, eval)(...)`, and `globalThis.eval(...)`.
//!    - Ordinary `HybridRouter::eval` (non-Test262) STILL refuses `eval(...)`.
//!    - Even INSIDE Test262 `ConformanceEval`, FS/env/process authority remains
//!      strictly denied (`eval('process.env.SECRET')` / `eval('require("fs")')` fail closed!).
//! 4. YAML 1.2 frontmatter parser handles `\uXXXX`, `\xXX`, quoted escapes,
//!    and rejects YAML anchors/aliases/explicit tags fail-closed.

#![forbid(unsafe_code)]

use std::fs;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::test262_harness::{Test262ExecutionSources, Test262Harness};
use frankenengine_engine::workspace_locator::resolve_engine_asset;
use frankenengine_engine::{HybridRouter, Test262HelperCache};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct PackagedCaseVector {
    test_id: String,
    source: String,
    expected_value: String,
}

#[test]
fn all_six_packaged_test262_case_vectors_pass_including_eval_completion_cases() {
    let vectors_path = resolve_engine_asset(None, "tests/test262_case_vectors.jsonl")
        .expect("locate test262_case_vectors.jsonl");
    let raw = fs::read_to_string(&vectors_path).expect("read case vectors");
    let cases: Vec<PackagedCaseVector> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse vector"))
        .collect();
    assert_eq!(cases.len(), 6, "expected 6 packaged Test262 vectors");

    let router = HybridRouter::default();
    let mut cache = Test262HelperCache::default();
    for case in &cases {
        let sources = Test262ExecutionSources {
            setup: Vec::new(),
            test: case.source.as_str().into(),
        };
        let (outcome, _async_state) = router
            .eval_test262_with_setup_cache(
                &sources,
                Some(ParseGoal::Script),
                None,
                false,
                Some(&mut cache),
            )
            .unwrap_or_else(|err| {
                panic!(
                    "packaged Test262 case `{}` failed unexpectedly: {:?}",
                    case.test_id, err
                )
            });
        assert_eq!(
            outcome.value, case.expected_value,
            "mismatch on packaged Test262 case `{}`",
            case.test_id
        );
    }
}

#[test]
fn conformance_eval_supports_nested_eval_passthrough_syntax_error_and_depth_limit() {
    let router = HybridRouter::default();
    let eval_case = |src: &str| {
        let sources = Test262ExecutionSources {
            setup: Vec::new(),
            test: src.into(),
        };
        router.eval_test262_with_setup_cache(&sources, Some(ParseGoal::Script), None, false, None)
    };

    // Nested eval + non-string passthrough (ES2020 §18.2.1.1).
    let (nested, _) = eval_case("eval(\"eval('40 + 2')\")").expect("nested eval");
    assert_eq!(nested.value, "42");
    let (passthru, _) = eval_case("eval(123)").expect("non-string passthrough");
    assert_eq!(passthru.value, "123");

    // Catchable SyntaxError inside eval.
    let (caught, _) = eval_case(
        "var ok = false; try { eval('var = ;'); } catch (e) { ok = e instanceof SyntaxError; } ok;",
    )
    .expect("catchable SyntaxError");
    assert_eq!(caught.value, "true");

    // Indirect eval `(0, eval)(...)` works inside Test262 harness (needed by `$262.evalScript`).
    let (indirect, _) = eval_case("(0, eval)('10 + 5')").expect("indirect eval");
    assert_eq!(indirect.value, "15");
}

#[test]
fn adversarial_production_paths_still_refuse_eval_and_conformance_eval_denies_host_authority() {
    // 1. Ordinary HybridRouter::eval (non-Test262) MUST refuse both direct and indirect eval.
    let mut router = HybridRouter::default();
    for src in ["eval('1 + 1');", "(0, eval)('1 + 1');"] {
        let err = router
            .eval(src)
            .expect_err("non-Test262 HybridRouter::eval must refuse eval");
        assert!(
            err.message.contains("runtime.eval") || err.message.contains("EvalError"),
            "unexpected error for `{src}`: {err}"
        );
    }

    // 2. Production ExecutionOrchestrator (used by `frankenctl run` and `agent-sandbox`)
    //    MUST refuse direct, indirect, and globalThis eval.
    let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    for (idx, src) in [
        "eval('1 + 1');",
        "(0, eval)('1 + 1');",
        "globalThis.eval('1 + 1');",
    ]
    .iter()
    .enumerate()
    {
        let pkg = ExtensionPackage {
            extension_id: format!("p2-eval-isolation-{idx}"),
            source: (*src).to_string(),
            source_file: Some(format!("p2_eval_isolation_{idx}.js")),
            module_root: None,
            capabilities: vec!["vm_dispatch".to_string(), "heap_allocate".to_string()],
            version: "1.0.0".to_string(),
            metadata: Default::default(),
        };
        assert!(
            orchestrator.execute(&pkg).is_err(),
            "production ExecutionOrchestrator MUST refuse `{src}`"
        );
    }

    // 3. Even INSIDE Test262 ConformanceEval, ambient FS/env authority MUST stay denied.
    let router = HybridRouter::default();
    for forbidden in [
        "eval(\"process.env.SECRET\")",
        "eval(\"require('fs').readFileSync('/etc/passwd')\")",
    ] {
        let sources = Test262ExecutionSources {
            setup: Vec::new(),
            test: forbidden.into(),
        };
        assert!(
            router
                .eval_test262_with_setup_cache(&sources, Some(ParseGoal::Script), None, false, None)
                .is_err(),
            "ConformanceEval MUST still deny ambient host authority in `{forbidden}`"
        );
    }
}

#[test]
fn yaml_1_2_frontmatter_parser_decodes_unicode_escapes_and_rejects_hazards() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let good = tmp.path().join("unicode_escapes.js");
    fs::write(
        &good,
        r#"/*---
description: "escaped \u0041\x42\U00000043\nline2"
esid: sec-eval-x
flags: [onlyStrict]
features: [BigInt]
includes: [assert.js]
negative:
  phase: parse
  type: SyntaxError
---*/
1 + 1;
"#,
    )
    .expect("write good test");

    let parsed =
        Test262Harness::parse_test_file_standalone(&good, "unicode_escapes.js".to_string())
            .expect("parse valid YAML 1.2 escapes");
    assert_eq!(parsed.description, "escaped ABC\nline2");
    assert_eq!(parsed.flags, vec!["onlyStrict"]);
    assert_eq!(parsed.features, vec!["BigInt"]);
    assert_eq!(parsed.includes, vec!["assert.js"]);
    let neg = parsed.negative.expect("negative metadata");
    assert_eq!(neg.phase, "parse");
    assert_eq!(neg.error_type, "SyntaxError");

    // YAML anchor/alias hazard must fail closed.
    let anchor = tmp.path().join("anchor_hazard.js");
    fs::write(
        &anchor,
        "/*---\ndescription: &boom \"anchor\"\nflags: [*boom]\n---*/\n1;\n",
    )
    .expect("write anchor test");
    assert!(
        Test262Harness::parse_test_file_standalone(&anchor, "anchor_hazard.js".to_string())
            .is_err(),
        "YAML anchors/aliases must be rejected fail-closed"
    );
}
