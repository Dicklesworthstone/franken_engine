#![forbid(unsafe_code)]
//! Typed authority must stay attached to its original call through source
//! normalization, lexical lowering, AST cloning and serialization.

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::capability::APPLY_HOSTCALL_TARGET_PREFIX;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir1Literal, Ir1Op, Ir3Instruction};
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, LoweringPipelineError, LoweringPipelineOutput, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
use frankenengine_engine::ts_normalization::{
    TsIngestionErrorCode, TsIngestionProvenance, TsNormalizationConfig, TsNormalizationOutput,
    ingest_typescript_to_pipeline_artifacts, normalize_typescript_to_es2020,
};

fn normalize(source: &str) -> TsNormalizationOutput {
    normalize_typescript_to_es2020(
        source,
        &TsNormalizationConfig::default(),
        "typed-site-trace",
        "typed-site-decision",
        "typed-site-policy",
    )
    .expect("source normalizes")
}

fn parsed(output: &TsNormalizationOutput) -> Ir0Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            output.normalized_source.as_str(),
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap_or_else(|error| panic!("parse failed: {error:?}\n{}", output.normalized_source));
    Ir0Module::from_syntax_tree_with_source(tree, "typed-sites.ts", &output.normalized_source)
}

fn lower(source: &str) -> LoweringPipelineOutput {
    let output = normalize(source);
    let ir0 = parsed(&output);
    lower_ir0_to_ir3(
        &ir0,
        &LoweringContext::new("t", "d", "p")
            .with_typed_hostcall_annotations(output.typed_hostcall_annotations),
    )
    .unwrap_or_else(|error| panic!("lowering failed: {error}\n{source}"))
}

/// Keep the operand immediately before each call as well as its capability.
/// Checking only the set of capabilities would miss swapped authority.
fn calls(ops: &[Ir1Op]) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    for (index, op) in ops.iter().enumerate() {
        match op {
            Ir1Op::HostCall { capability, .. } => {
                let literal = index
                    .checked_sub(1)
                    .and_then(|previous| match &ops[previous] {
                        Ir1Op::LoadLiteral {
                            value: Ir1Literal::String(value),
                        } => value.as_str().map(str::to_string),
                        _ => None,
                    });
                found.push((capability.clone(), literal));
            }
            Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
                found.extend(calls(body_ops));
            }
            _ => {}
        }
    }
    found
}

fn assert_call(source: &str, capability: &str, argument: &str) {
    let output = lower(source);
    let calls = calls(&output.ir1.ops);
    assert!(
        calls.contains(&(capability.to_string(), Some(argument.to_string()))),
        "missing {capability}({argument:?}): {calls:?}"
    );
    assert!(!calls.iter().any(|(cap, _)| cap == "hostcall.invoke"));
}

#[test]
fn normalized_ranges_include_nested_erasure_and_multibyte_prefixes() {
    let output = normalize(
        "const label: string = '雪'; hostcall<\"console:log\">(hostcall<\"builtin:JsonParse\">('7'));",
    );
    let sites: Vec<_> = output
        .typed_hostcall_annotations
        .iter()
        .map(|site| {
            (
                site.capability.as_str(),
                &output.normalized_source[site.start_offset as usize..site.end_offset as usize],
            )
        })
        .collect();
    assert_eq!(
        sites,
        [
            ("console:log", "hostcall(hostcall('7'))"),
            ("builtin:JsonParse", "hostcall('7')"),
        ]
    );
}

#[test]
fn sibling_calls_in_one_statement_keep_distinct_capabilities_and_arguments() {
    let source = r#"const first = hostcall<"builtin:JsonParse">("7"), second = hostcall<"console:log">("second");"#;
    assert_call(source, "builtin:JsonParse", "7");
    assert_call(source, "console:log", "second");
}

#[test]
fn nested_calls_resolve_before_arguments_without_consuming_an_annotation_queue() {
    let output = lower(r#"hostcall<"console:log">(hostcall<"builtin:JsonParse">("7"));"#);
    let filtered: Vec<_> = calls(&output.ir1.ops)
        .into_iter()
        .filter(|(cap, _)| matches!(cap.as_str(), "builtin:JsonParse" | "console:log"))
        .collect();
    assert_eq!(
        filtered,
        [
            ("builtin:JsonParse".to_string(), Some("7".to_string())),
            ("console:log".to_string(), None),
        ]
    );
}

#[test]
fn spread_and_long_argument_lists_keep_the_intrinsic_target() {
    let long_arguments = vec!["\"long\""; 65].join(", ");
    for source in [
        r#"hostcall<"console:log">(...["spread"]);"#.to_string(),
        format!("hostcall<\"console:log\">({long_arguments});"),
    ] {
        let output = lower(&source);
        let target = format!("{APPLY_HOSTCALL_TARGET_PREFIX}console:log");
        assert!(
            output.ir1.ops.iter().any(|op| matches!(
                op,
                Ir1Op::HostCall { capability, arg_count: 2 } if capability == &target
            )),
            "the staged call must keep its authenticated target: {source}"
        );
        assert!(!calls(&output.ir1.ops).iter().any(|(cap, _)| {
            matches!(cap.as_str(), "hostcall.invoke" | "builtin:ReflectApply")
        }));
    }
}

#[test]
fn a_declassification_substring_cannot_authenticate_a_release_route() {
    for call in [
        r#"hostcall<"builtin:SomethingDeclassify">(secret);"#,
        r#"hostcall<"builtin:SomethingDeclassify">(...[secret]);"#,
    ] {
        let source = format!(r#"const secret = hostcall<"env:read">("TOKEN"); {call}"#);
        let normalized = normalize(&source);
        // The engine's own operations are no way out of the program, so the
        // run decides. The name alone opens no release route.
        let flows = lower_ir0_to_ir3(
            &parsed(&normalized),
            &LoweringContext::new("t", "d", "p")
                .with_typed_hostcall_annotations(normalized.typed_hostcall_annotations),
        )
        .unwrap_or_else(|error| panic!("{call}: {error}"))
        .ir2_flow_proof_artifact;
        assert!(
            flows.required_declassifications.is_empty(),
            "{call}: {flows:?}"
        );
        assert!(
            flows.deferred_flows.iter().any(|flow| {
                flow.capability
                    .as_deref()
                    .is_some_and(|name| name.ends_with("builtin:SomethingDeclassify"))
                    && flow.source_label >= Label::Secret
                    && flow.sink_clearance == Label::Public
            }),
            "{call}: {flows:?}"
        );
    }
}

#[test]
fn staged_entropy_mutation_keeps_the_buffer_secret_after_discarding_the_result() {
    // Positive control 1: an untouched `Buffer.alloc(8)` stays Internal across
    // the whole-program heap-mutation fixpoint (not spuriously fail-high).
    let public_control = normalize(
        r#"
const bytes = Buffer.alloc(8);
const leak = () => { hostcall<"console:log">(bytes); };
leak();
"#,
    );
    lower_ir0_to_ir3(
        &parsed(&public_control),
        &LoweringContext::new("t", "d", "p")
            .with_typed_hostcall_annotations(public_control.typed_hostcall_annotations),
    )
    .expect("untouched Buffer.alloc(8) remains Internal");

    for call in [
        r#"hostcall<"builtin:CryptoRandomFillSync">(bytes);"#,
        r#"hostcall<"builtin:CryptoRandomFillSync">(...[bytes]);"#,
    ] {
        // Positive control 2: mutating the buffer with CSPRNG entropy without
        // sending it to a lower sink lowers cleanly (CryptoRandomFillSync does
        // not falsely self-deny).
        let no_sink = normalize(&format!(
            r#"
const bytes = Buffer.alloc(8);
{call}
const observe = () => bytes.length;
observe();
"#
        ));
        lower_ir0_to_ir3(
            &parsed(&no_sink),
            &LoweringContext::new("t", "d", "p")
                .with_typed_hostcall_annotations(no_sink.typed_hostcall_annotations),
        )
        .expect("in-place entropy fill without a lower sink must lower cleanly");

        // Whole-program heap-mutation fixpoint (bd-cx8gb / bd-3900aa874):
        // discarding CryptoRandomFillSync's return value (direct or staged)
        // must still taint `bytes` to Secret before the closure's console sink.
        let source = format!(
            r#"
const bytes = Buffer.alloc(8);
{call}
const leak = () => {{ hostcall<"console:log">(bytes); }};
leak();
"#
        );
        let normalized = normalize(&source);
        // How the buffer got its label is a guess, so the run checks it.
        let flows = lower_ir0_to_ir3(
            &parsed(&normalized),
            &LoweringContext::new("t", "d", "p")
                .with_typed_hostcall_annotations(normalized.typed_hostcall_annotations),
        )
        .unwrap_or_else(|error| panic!("{call}: {error}"))
        .ir2_flow_proof_artifact;
        assert!(
            flows.deferred_flows.iter().any(|flow| {
                flow.capability.as_deref() == Some("console:log")
                    && flow.source_label >= Label::Secret
                    && flow.sink_clearance == Label::Internal
            }),
            "{call}: discarding the result must not unlabel the mutated buffer: {flows:?}"
        );
    }
}

#[test]
fn spread_cannot_relax_a_network_sink_for_filesystem_data() {
    for request in [
        r#"hostcall<"net:request">("https://example.test/ingest", data);"#,
        r#"hostcall<"net:request">(...["https://example.test/ingest", data]);"#,
    ] {
        let source = format!(r#"const data = hostcall<"fs:read">("input.txt"); {request}"#);
        let normalized = normalize(&source);
        let error = lower_ir0_to_ir3(
            &parsed(&normalized),
            &LoweringContext::new("t", "d", "p")
                .with_typed_hostcall_annotations(normalized.typed_hostcall_annotations),
        )
        .expect_err("filesystem data cannot reach a public network sink");
        assert!(
            matches!(
                error,
                LoweringPipelineError::UnauthorizedFlow {
                    source_label: Label::Internal,
                    sink_clearance: Label::Public,
                    ..
                }
            ),
            "direct and spread calls must refuse the same flow: {error}"
        );
    }
}

#[test]
fn nested_annotations_survive_spread_argument_staging() {
    let output = lower(r#"hostcall<"console:log">(...[hostcall<"builtin:JsonParse">("7")]);"#);
    let calls = calls(&output.ir1.ops);
    assert!(calls.contains(&("builtin:JsonParse".to_string(), Some("7".to_string()))));
    assert!(
        calls
            .iter()
            .any(|(cap, _)| { cap == &format!("{APPLY_HOSTCALL_TARGET_PREFIX}console:log") })
    );
    assert!(
        !calls
            .iter()
            .any(|(cap, _)| { matches!(cap.as_str(), "hostcall.invoke" | "builtin:ReflectApply") })
    );
}

#[test]
fn unannotated_staged_intrinsics_cannot_bypass_the_capability_contract() {
    let long_arguments = vec!["\"plain\""; 65].join(", ");
    for source in [
        r#"hostcall(...["plain"]); hostcall<"console:log">("typed");"#.to_string(),
        r#"hostcall<"console:log">(...["typed"]); hostcall(...["plain"]);"#.to_string(),
        format!("hostcall({long_arguments}); hostcall<\"console:log\">(\"typed\");"),
    ] {
        let output = normalize(&source);
        let error = lower_ir0_to_ir3(
            &parsed(&output),
            &LoweringContext::new("t", "d", "p")
                .with_typed_hostcall_annotations(output.typed_hostcall_annotations.clone()),
        )
        .expect_err("argument staging must enforce the same typed authority contract");
        let LoweringPipelineError::TypedHostcallContract {
            detail,
            span: Some(span),
        } = error
        else {
            panic!("wrong refusal for {source}: {error:?}");
        };
        assert!(detail.contains("hostcall invocation missing capability annotation"));
        let refused =
            &output.normalized_source[span.start_offset as usize..span.end_offset as usize];
        assert!(
            refused.contains("plain") && !refused.contains("typed"),
            "{refused}"
        );
    }
}

#[test]
fn lexically_shadowed_staged_calls_remain_guest_calls() {
    let source = r#"function local(hostcall) { return hostcall<"domain/type">(...["local"]); } hostcall<"console:log">("real");"#;
    let output = lower(source);
    let calls = calls(&output.ir1.ops);
    assert!(calls.iter().any(|(cap, _)| cap == "builtin:ReflectApply"));
    assert!(!calls.iter().any(|(cap, _)| cap.contains("domain/type")));
    assert!(calls.contains(&("console:log".to_string(), Some("real".to_string()))));
}

#[test]
fn function_hoisting_does_not_reassign_source_capabilities() {
    let source = r#"
hostcall<"console:log">("outer-before");
function later() { hostcall<"builtin:JsonParse">("7"); }
hostcall<"console:log">("outer-after");
"#;
    assert_call(source, "console:log", "outer-before");
    assert_call(source, "builtin:JsonParse", "7");
    assert_call(source, "console:log", "outer-after");
}

#[test]
fn loop_update_and_body_preserve_their_own_annotations() {
    let source =
        r#"for (; false; hostcall<"builtin:JsonParse">("2")) { hostcall<"console:log">("body"); }"#;
    assert_call(source, "builtin:JsonParse", "2");
    assert_call(source, "console:log", "body");
}

#[test]
fn shadowed_annotated_hostcalls_remain_ordinary_guest_calls() {
    let shadows = [
        r#"function local(hostcall) { return hostcall<"fs.read">("local"); }"#,
        r#"function local({ hostcall }) { return hostcall<"fs.read">("local"); }"#,
        r#"{ const hostcall = (x) => x; hostcall<"fs.read">("local"); }"#,
        r#"function local() { if (false) { var hostcall = (x) => x; } hostcall<"fs.read">("local"); }"#,
        r#"const local = function hostcall() { return hostcall<"fs.read">("local"); };"#,
        r#"try { throw (x) => x; } catch (hostcall) { hostcall<"fs.read">("local"); }"#,
    ];
    for shadow in shadows {
        let source = format!("{shadow}\nhostcall<\"console:log\">(\"real\");");
        let output = lower(&source);
        let calls = calls(&output.ir1.ops);
        assert!(
            !calls.iter().any(|(cap, _)| cap == "fs.read"),
            "{source}\n{calls:?}"
        );
        assert!(calls.contains(&("console:log".to_string(), Some("real".to_string()))));
    }
}

#[test]
fn local_type_arguments_do_not_need_the_capability_name_grammar() {
    let source = r#"function local(hostcall) { return hostcall<"domain/type">("local"); } hostcall<"console:log">("real");"#;
    let artifacts = ingest_typescript_to_pipeline_artifacts(
        source,
        &TsNormalizationConfig::default(),
        "local.ts",
        ParseGoal::Script,
        &ParserOptions::default(),
        TsIngestionProvenance::new("t", "d", "p"),
    )
    .expect("a lexical guest function's string type argument grants no authority");
    assert!(
        !calls(&artifacts.lowering_output.ir1.ops)
            .iter()
            .any(|(cap, _)| cap == "domain/type")
    );
}

#[test]
fn unannotated_local_hostcall_is_valid_typescript() {
    let output = lower("const hostcall = (x: number) => x; hostcall(1);");
    assert!(
        !calls(&output.ir1.ops)
            .iter()
            .any(|(cap, _)| cap == "hostcall.invoke")
    );
}

#[test]
fn member_generics_never_donate_authority_to_direct_calls() {
    let source = r#"const service = { hostcall(value) { return value; } }; service.hostcall<"fs.read">("local"); hostcall<"console:log">("real");"#;
    let normalized = normalize(source);
    assert_eq!(normalized.ordered_hostcall_capabilities, ["console:log"]);
    // Ordinary member generic arguments are erased in place (replaced with
    // spaces by core type erasure to preserve source-map byte offsets), never
    // captured as hostcall authority.
    assert!(!normalized.normalized_source.contains("fs.read"));
    assert!(!normalized.normalized_source.contains("service.hostcall<"));
    assert!(
        normalized
            .normalized_source
            .contains("service.hostcall           (\"local\")")
    );
    let output = lower(source);
    let calls = calls(&output.ir1.ops);
    assert!(!calls.iter().any(|(cap, _)| cap == "fs.read"));
    assert!(calls.contains(&("console:log".to_string(), Some("real".to_string()))));
}

#[test]
fn orphan_type_arguments_cannot_supply_a_later_calls_authority() {
    let normalized = normalize(r#"const orphan = hostcall<"fs.read">; hostcall("plain");"#);
    assert!(normalized.typed_hostcall_annotations.is_empty());
    assert!(normalized.capability_intents.is_empty());
}

#[test]
fn mixed_annotated_and_unannotated_intrinsic_calls_fail_at_the_plain_call() {
    for source in [
        r#"hostcall("plain"); hostcall<"console:log">("typed");"#,
        r#"hostcall<"console:log">("typed"); hostcall("plain");"#,
        r#"hostcall<"console:log">("first"); hostcall /* split */ ("plain"); hostcall<"console:log">("last");"#,
    ] {
        let output = normalize(source);
        let error = lower_ir0_to_ir3(
            &parsed(&output),
            &LoweringContext::new("t", "d", "p")
                .with_typed_hostcall_annotations(output.typed_hostcall_annotations.clone()),
        )
        .expect_err("a typed call cannot annotate another call");
        let LoweringPipelineError::TypedHostcallContract {
            detail,
            span: Some(span),
        } = error
        else {
            panic!("wrong refusal for {source}: {error:?}");
        };
        assert!(detail.contains("hostcall invocation missing capability annotation"));
        let refused =
            &output.normalized_source[span.start_offset as usize..span.end_offset as usize];
        assert!(refused.contains("plain"));
        assert!(
            !refused.contains("typed") && !refused.contains("first") && !refused.contains("last")
        );
    }
}

#[test]
fn ingestion_preserves_the_capability_error_stage_for_mixed_calls() {
    let error = ingest_typescript_to_pipeline_artifacts(
        r#"hostcall("plain"); hostcall<"console:log">("typed");"#,
        &TsNormalizationConfig::default(),
        "mixed.ts",
        ParseGoal::Script,
        &ParserOptions::default(),
        TsIngestionProvenance::new("t", "d", "p"),
    )
    .expect_err("mixed authority must fail before any execution");
    assert_eq!(error.code, TsIngestionErrorCode::CapabilityContractFailed);
    assert!(
        error
            .message
            .contains("hostcall invocation missing capability annotation")
    );
}

#[test]
fn missing_stale_and_duplicate_metadata_fail_closed() {
    let output = normalize(r#"hostcall<"console:log">("bound");"#);
    let ir0 = parsed(&output);
    let mut stale = output.typed_hostcall_annotations.clone();
    stale[0].end_offset -= 1;
    let mut duplicate = output.typed_hostcall_annotations.clone();
    duplicate.push(duplicate[0].clone());
    for annotations in [Vec::new(), stale, duplicate] {
        let error = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("t", "d", "p").with_typed_hostcall_annotations(annotations),
        )
        .expect_err("incomplete or mismatched source provenance cannot fall back");
        assert!(
            matches!(error, LoweringPipelineError::TypedHostcallContract { .. }),
            "{error:?}"
        );
    }
}

#[test]
fn source_and_annotation_serialization_preserve_exact_authority() {
    let output = normalize(r#"hostcall<"console:log">(hostcall<"builtin:JsonParse">("7"));"#);
    let ir0: Ir0Module =
        serde_json::from_str(&serde_json::to_string(&parsed(&output)).unwrap()).unwrap();
    let output: TsNormalizationOutput =
        serde_json::from_str(&serde_json::to_string(&output).unwrap()).unwrap();
    let lowered = lower_ir0_to_ir3(
        &ir0,
        &LoweringContext::new("t", "d", "p")
            .with_typed_hostcall_annotations(output.typed_hostcall_annotations),
    )
    .expect("serialized source spans retain typed authority");
    let calls = calls(&lowered.ir1.ops);
    assert!(calls.contains(&("builtin:JsonParse".to_string(), Some("7".to_string()))));
    assert!(calls.iter().any(|(cap, _)| cap == "console:log"));
    assert!(!calls.iter().any(|(cap, _)| cap == "hostcall.invoke"));
}

#[test]
fn import_elision_precedes_call_identity_capture() {
    let source = r#"import { Shape } from "./types"; const value: Shape = {}; hostcall<"console:log">("after-import");"#;
    let output = normalize(source);
    assert!(!output.normalized_source.contains("import { Shape }"));
    assert!(!output.normalized_source.contains("./types"));
    assert!(!output.normalized_source.contains("Shape"));
    let site = &output.typed_hostcall_annotations[0];
    assert_eq!(
        &output.normalized_source[site.start_offset as usize..site.end_offset as usize],
        "hostcall(\"after-import\")"
    );
    assert_call(source, "console:log", "after-import");
}

#[test]
fn dynamic_with_resolution_cannot_silently_discard_an_annotation() {
    let output = normalize(
        r#"with ({}) { hostcall<"console:log">("dynamic"); } hostcall<"console:log">("later");"#,
    );
    let error = lower_ir0_to_ir3(
        &parsed(&output),
        &LoweringContext::new("t", "d", "p")
            .with_typed_hostcall_annotations(output.typed_hostcall_annotations),
    )
    .expect_err("dynamic name resolution has no statically bound hostcall authority");
    assert!(
        matches!(error, LoweringPipelineError::TypedHostcallContract { .. }),
        "{error:?}"
    );
}

#[test]
fn literal_hostcall_marker_text_stays_pure_data_when_typed_annotations_are_active() {
    let source = r#"
const quoted = 'hostcall<"fs:write">("secret", "altered")';
const template = `hostcall<"fs:write">("template-secret")`;
const pattern = /hostcall<"fs:write">/;
function nested() {
    return 'hostcall<"net:request">("nested-secret")';
}
hostcall<"console:log">(quoted, template, pattern.source, nested());
"#;
    let output = lower(source);
    assert!(
        !output
            .ir2
            .required_capabilities
            .iter()
            .any(|cap| matches!(cap.0.as_str(), "fs:write" | "net:request")),
        "literal text must not add hostcall authority: {:?}",
        output.ir2.required_capabilities
    );
    assert!(
        !output
            .ir3
            .required_capabilities
            .iter()
            .any(|cap| matches!(cap.0.as_str(), "fs:write" | "net:request")),
        "literal text must not add IR3 hostcall authority: {:?}",
        output.ir3.required_capabilities
    );
    assert!(
        !output.ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::HostCall { capability, .. }
                if matches!(capability.0.as_str(), "fs:write" | "net:request")
        )),
        "literal text must not emit HostCall instructions"
    );
    assert!(
        output
            .ir3
            .required_capabilities
            .iter()
            .any(|cap| cap.0 == "console:log")
    );
}
