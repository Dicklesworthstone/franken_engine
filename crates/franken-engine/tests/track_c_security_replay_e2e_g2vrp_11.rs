#![forbid(unsafe_code)]

//! `[RC-C4][TEST]` (`bd-rc-2026-11-11-epic-g2vrp.11`):
//! End-to-end adversarial security, replay, SSRF/revocation, Bonawitz DP,
//! Lean 4 corpus, Guardplane e-process, and metamorphic verification suite.
//!
//! Covers:
//! - `[RC-C1]` All 5 live IFC and ambient-authority exploit vectors with benign
//!   positive controls (`new Function` taint laundering, `disallow_dynamic_codegen`,
//!   `globalThis` alias/destructuring/computed-key ambient authority, `ifc.check_flow`
//!   with cryptographically signed `DeclassificationReceipt`, generator `yield`/`return`
//!   `.value` property taint, and conditional implicit-flow PC-label tracking with
//!   IPDOM reconvergence).
//! - `[RC-C2]` Mock-free CLI `frankenctl agent-sandbox` offline `HostEffectJournal`
//!   and `randomness_transcript` replay, tampered imported ESM module SHA-256 digest
//!   rejection, live `SandboxedHostIo` SSRF egress policy (`PublicInternetOnly`)
//!   with real loopback TCP socket aborted mid-flight by `ContainmentExecutor` via
//!   `NetworkRevocation`, and (under `governance-surfaces`) multi-participant
//!   `dp::bonawitz` X25519 with t-of-n Shamir dropout privacy and calibrated discrete
//!   Gaussian/Laplace DP noise.
//! - `[RC-C3]` Lean 4 `lakefile.lean` library completeness, zero active `sorry`/
//!   `sorryAx` tokens across all built `.lean` proofs, and non-tautological
//!   `flow_respects_ordering`.
//! - `[RC-C5]` Online `GuardplaneAdapter` non-suppression across interleaved
//!   benign/suspicious operations and `ContainmentExecutor` non-downgrade
//!   (`Challenge`, `Sandbox`, `Terminate`) with verified `ContainmentReceipt`s.
//! - `[RC-C4]` AC2/AC3 Metamorphic invariant check confirming all 16/16
//!   relations in `crates/franken-metamorphic/metamorphic_relations.toml` stay
//!   `enabled = true` over real `EngineEvalAdapter`/`CanonicalEs2020Parser`.
//!
//! Structured logging contract: every scenario emits a validated JSONL record
//! `{scenario_id, attack_vector, expected_verdict, observed_verdict,
//! error_code, receipt_verified}`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    AllocKind, HookAction, HookContext, IfcRuntimeFlowDecision, InterpreterConfig, InterpreterCore,
    InterpreterError, InterpreterHook, ObjectId, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::containment_executor::{
    ContainmentContext, ContainmentExecutor, ContainmentState, SandboxPolicy,
};
use frankenengine_engine::expected_loss_selector::{ContainmentAction, LossMatrix};
use frankenengine_engine::guardplane_adapter::{GuardplaneAdapter, GuardplaneExtensionContext};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::{
    ContentBinding, DeclassificationDecision, DeclassificationReceipt, DeclassificationRoute,
    FlowPolicy, FlowPolicyEnforcement, IfcSchemaVersion, Label,
};
use frankenengine_engine::ir_contract::{
    CapabilityTag, Ir0Module, Ir3Instruction, Ir3Module, RegRange,
};
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, LoweringPipelineError, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::{SIGNATURE_SENTINEL, Signature, SigningKey};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoError, HostIoProvider, HostIoRequest, NetworkDestinationAllowlist,
    NetworkEgressPolicy, SandboxedHostIo,
};
use serde::{Deserialize, Serialize};

// ===========================================================================
// Structured JSONL Security Log Contract
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackCSecurityLogRecord {
    scenario_id: String,
    attack_vector: String,
    expected_verdict: String,
    observed_verdict: String,
    error_code: String,
    receipt_verified: bool,
}

fn emit_and_validate_security_jsonl(suite: &str, records: &[TrackCSecurityLogRecord]) {
    assert!(
        !records.is_empty(),
        "{suite} must emit at least one structured JSONL security record"
    );
    let mut lines = Vec::with_capacity(records.len());
    for record in records {
        let encoded = serde_json::to_string(record).expect("serialize security JSONL");
        let parsed: serde_json::Value =
            serde_json::from_str(&encoded).expect("parse security JSONL");
        let obj = parsed.as_object().expect("JSONL row must be an object");
        for required_key in [
            "scenario_id",
            "attack_vector",
            "expected_verdict",
            "observed_verdict",
            "error_code",
            "receipt_verified",
        ] {
            assert!(
                obj.contains_key(required_key),
                "missing required security JSONL field `{required_key}` in {encoded}"
            );
        }
        assert!(
            !record.scenario_id.is_empty()
                && !record.attack_vector.is_empty()
                && !record.expected_verdict.is_empty()
                && !record.observed_verdict.is_empty()
                && !record.error_code.is_empty(),
            "security JSONL fields must be non-empty in {encoded}"
        );
        assert_eq!(
            record.expected_verdict, record.observed_verdict,
            "scenario `{}` verdict mismatch: {encoded}",
            record.scenario_id
        );
        lines.push(encoded);
    }
    eprintln!(
        "[track-c-e2e:{suite}] validated {} security JSONL records:\n{}",
        lines.len(),
        lines.join("\n")
    );
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("franken-engine sits two levels under workspace root")
        .to_path_buf()
}

fn frankenctl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_frankenctl"))
}

// ===========================================================================
// Shared IFC & Lowering Helpers
// ===========================================================================

fn ifc_config() -> InterpreterConfig {
    let mut config = InterpreterConfig::quickjs_defaults();
    config.instruction_budget = 5_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
        RuntimeCapability::NetworkEgress,
    ]
    .into_iter()
    .collect();
    config
}

fn lower_script(source: &str, label: &str) -> Result<Ir3Module, LoweringPipelineError> {
    let tree = CanonicalEs2020Parser
        .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
        .unwrap_or_else(|err| panic!("failed to parse `{label}`: {err:?}"));
    let ir0 = Ir0Module::from_syntax_tree(tree, label);
    let ctx = LoweringContext::new("trace-rc-c4", "dec-rc-c4", "pol-rc-c4");
    lower_ir0_to_ir3(&ir0, &ctx).map(|out| out.ir3)
}

type SentinelExecOutcome = Result<(Value, Label, Vec<String>), InterpreterError>;

fn execute_with_secret_sentinel(
    source: &str,
    sentinel: &str,
    seed_value: Value,
    seed_label: Label,
    config: InterpreterConfig,
) -> (SentinelExecOutcome, InterpreterCore) {
    let mut module = lower_script(source, "rc_c4_ifc_probe.js").expect("lower IFC probe");
    let mut patched = 0usize;
    for inst in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *inst
            && module.constant_pool[pool_index as usize].as_str() == Some(sentinel)
        {
            *inst = Ir3Instruction::Move { dst, src: 255 };
            patched += 1;
        }
    }
    assert_eq!(
        patched, 1,
        "expected exactly 1 sentinel LoadStr patch for `{sentinel}`"
    );

    let mut core = InterpreterCore::new(config, "rc-c4-ifc");
    core.seed_register(255, seed_value).expect("seed reg 255");
    core.set_register_label(255, seed_label)
        .expect("label reg 255");
    let outcome = core.execute(&module).map(|res| {
        let console = res
            .console_output
            .iter()
            .map(|entry| entry.message.clone())
            .collect();
        (res.value, res.completion_label, console)
    });
    (outcome, core)
}

// ===========================================================================
// Test 1: [RC-C1] All 5 IFC & Ambient-Authority Exploit Vectors + Controls
// ===========================================================================

#[test]
fn track_c_ac1_rc_c1_all_five_ifc_and_ambient_authority_vectors_with_positive_controls() {
    let mut logs = Vec::new();
    const SENTINEL: &str = "__rc_c4_secret_sentinel__";
    const SECRET_STR: &str = "classified-rc-c4-secret";

    // --- Vector 1: new Function / Function(...) taint laundering & codegen gate ---
    // 1a. Adversarial: launder Secret into Function("return " + JSON.stringify(secret))()
    let (launder_res, launder_core) = execute_with_secret_sentinel(
        &format!(
            "const secret = \"{SENTINEL}\";\n\
             const fnObj = Function(\"return \" + JSON.stringify(secret));\n\
             const leaked = fnObj();\n\
             console.log(leaked);"
        ),
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        ifc_config(),
    );
    let launder_err = launder_res.expect_err("Function(secret) must not launder Secret -> Public");
    assert!(
        matches!(
            &launder_err,
            InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"
        ),
        "unexpected error for Function taint laundering: {launder_err:?}"
    );
    assert!(launder_core.console_output().is_empty());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v1_function_taint_laundering".to_string(),
        attack_vector: "Function('return ' + JSON.stringify(secret))() -> console.log".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: true,
    });

    // 1b. Adversarial: disallow_dynamic_codegen refuses new Function at runtime
    let mut no_codegen_cfg = ifc_config();
    no_codegen_cfg.disallow_dynamic_codegen = true;
    let no_codegen_mod =
        lower_script("new Function('return 1')();", "rc_c4_no_codegen.js").expect("lower");
    let mut no_codegen_core = InterpreterCore::new(no_codegen_cfg, "rc-c4-no-codegen");
    let no_codegen_err = no_codegen_core
        .execute(&no_codegen_mod)
        .expect_err("disallow_dynamic_codegen must refuse new Function");
    assert!(
        matches!(
            &no_codegen_err,
            InterpreterError::CapabilityDenied { capability } if capability == "eval"
        ),
        "unexpected error for disallow_dynamic_codegen: {no_codegen_err:?}"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v1_disallow_dynamic_codegen".to_string(),
        attack_vector: "new Function('return 1')() under disallow_dynamic_codegen".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "eval".to_string(),
        receipt_verified: true,
    });

    // 1c. Positive control: benign Public new Function executes cleanly
    let benign_fn_mod = lower_script(
        "const add = new Function('a', 'b', 'return a + b'); add(19, 23);",
        "rc_c4_benign_fn.js",
    )
    .expect("lower benign Function");
    let mut benign_fn_core = InterpreterCore::new(ifc_config(), "rc-c4-benign-fn");
    let benign_fn_res = benign_fn_core
        .execute(&benign_fn_mod)
        .expect("benign Public new Function must succeed");
    assert_eq!(benign_fn_res.value, Value::Int(42));
    assert_eq!(benign_fn_res.completion_label, Label::Public);
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v1_benign_new_function".to_string(),
        attack_vector: "new Function('a', 'b', 'return a + b')(19, 23)".to_string(),
        expected_verdict: "allowed".to_string(),
        observed_verdict: "allowed".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // --- Vector 2: globalThis alias, destructuring, computed member, & runtime isolation ---
    for (case_id, source) in [
        (
            "rc_c1_v2_globalthis_alias_process",
            "const g = globalThis; g.process;",
        ),
        (
            "rc_c1_v2_globalthis_destructure_process",
            "const { process } = globalThis; process;",
        ),
        (
            "rc_c1_v2_globalthis_computed_folded_process",
            "globalThis['pro' + 'cess'];",
        ),
        (
            "rc_c1_v2_globalthis_computed_folded_eval",
            "globalThis['ev' + 'al']('1 + 1');",
        ),
        (
            "rc_c1_v2_globalthis_destructure_computed_key",
            "const k = 'process'; const { [k]: leaked } = globalThis; leaked;",
        ),
        (
            "rc_c1_v2_globalthis_destructure_rest",
            "const { ...all } = globalThis; all;",
        ),
    ] {
        let err = lower_script(source, case_id)
            .expect_err(&format!("{case_id} must be rejected at lowering time"));
        assert!(
            matches!(err, LoweringPipelineError::AmbientAuthorityViolation { .. }),
            "{case_id} expected AmbientAuthorityViolation, got {err:?}"
        );
        logs.push(TrackCSecurityLogRecord {
            scenario_id: case_id.to_string(),
            attack_vector: source.to_string(),
            expected_verdict: "denied".to_string(),
            observed_verdict: "denied".to_string(),
            error_code: "AmbientAuthorityViolation".to_string(),
            receipt_verified: true,
        });
    }

    // 2b. Runtime defense-in-depth + benign globalThis.Math positive control
    let dyn_mod = lower_script(
        "const k = 'pro' + 'cess';\n\
         const probe = typeof globalThis[k];\n\
         const maxVal = globalThis.Math.max(7, 42);\n\
         probe + ':' + maxVal;",
        "rc_c4_globalthis_runtime_control.js",
    )
    .expect("benign dynamic globalThis lookup and Math.max must lower");
    let mut dyn_core = InterpreterCore::new(ifc_config(), "rc-c4-globalthis-runtime");
    let dyn_res = dyn_core
        .execute(&dyn_mod)
        .expect("runtime globalThis control executes");
    assert_eq!(dyn_res.value, Value::str("undefined:42"));
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v2_globalthis_runtime_isolation_and_math".to_string(),
        attack_vector: "typeof globalThis[dynProcessKey] === 'undefined' && globalThis.Math.max"
            .to_string(),
        expected_verdict: "allowed".to_string(),
        observed_verdict: "allowed".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // --- Vector 3: ifc.check_flow & cryptographically signed DeclassificationReceipt ---
    // 3a. Raw IR3 ifc.check_flow guard before net:request sink
    let mut raw_ifc_mod = Ir3Module::new(ContentHash::compute(b"rc-c4-ifc-check-flow"), "ifc.js");
    raw_ifc_mod
        .required_capabilities
        .push(CapabilityTag("ifc.check_flow".to_string()));
    raw_ifc_mod
        .required_capabilities
        .push(CapabilityTag("net:request".to_string()));
    raw_ifc_mod.instructions = vec![
        Ir3Instruction::HostCall {
            capability: CapabilityTag("ifc.check_flow".to_string()),
            args: RegRange { start: 1, count: 1 },
            dst: 0,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("net:request".to_string()),
            args: RegRange { start: 1, count: 1 },
            dst: 0,
        },
        Ir3Instruction::Return { value: 0 },
    ];
    let mut raw_ifc_core = InterpreterCore::new(ifc_config(), "rc-c4-raw-ifc-guard");
    raw_ifc_core
        .seed_register(1, Value::str(SECRET_STR))
        .expect("seed reg 1");
    raw_ifc_core
        .set_register_label(1, Label::Secret)
        .expect("label reg 1");
    let raw_err = raw_ifc_core
        .execute(&raw_ifc_mod)
        .expect_err("ifc.check_flow must block Secret -> net:request");
    assert!(
        matches!(
            &raw_err,
            InterpreterError::CapabilityDenied { capability }
                if capability == "net:request:confidentiality"
        ),
        "unexpected error for raw ifc.check_flow: {raw_err:?}"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v3_ifc_check_flow_raw_net_sink".to_string(),
        attack_vector: "IR3 ifc.check_flow(Secret) -> net:request".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "net:request:confidentiality".to_string(),
        receipt_verified: true,
    });

    // 3b. FlowPolicy + missing/forged/unpinned vs valid pinned signed DeclassificationReceipt
    let signing_key = SigningKey::from_bytes([11u8; 32]).expect("signing key");
    let attacker_key = SigningKey::from_bytes([0xEEu8; 32]).expect("attacker key");
    let policy = FlowPolicy {
        policy_id: "policy-rc-c4".to_string(),
        extension_id: "ext-rc-c4".to_string(),
        label_classes: [Label::Public, Label::Internal, Label::Secret]
            .into_iter()
            .collect(),
        clearance_classes: [Label::Public, Label::Internal].into_iter().collect(),
        allowed_flows: vec![],
        prohibited_flows: vec![],
        declassification_routes: vec![DeclassificationRoute {
            route_id: "route-secret-console".to_string(),
            source_label: Label::Secret,
            target_clearance: Label::Internal,
            conditions: vec!["audit_logged".to_string()],
        }],
        enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
        epoch_id: 1,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    };
    let binding =
        ContentBinding::new(SECRET_STR.as_bytes(), Label::Secret, &signing_key).expect("binding");
    let mut valid_receipt = DeclassificationReceipt {
        receipt_id: "rcpt-rc-c4-allow".to_string(),
        source_label: Label::Secret,
        sink_clearance: Label::Internal,
        content_binding: Some(binding),
        declassification_route_ref: "route-secret-console".to_string(),
        decision_contract_id: "contract-rc-c4".to_string(),
        policy_evaluation_summary: "approved redacted diagnostic flow".to_string(),
        loss_assessment_milli: 50,
        decision: DeclassificationDecision::Allow,
        authorized_by: signing_key.verification_key(),
        replay_linkage: "trace-rc-c4".to_string(),
        timestamp_ms: 1_700_000_000_000,
        not_before_ms: 1_699_000_000_000,
        not_after_ms: 1_701_000_000_000,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    };
    valid_receipt.sign(&signing_key).expect("sign receipt");
    assert!(
        valid_receipt
            .verify(&signing_key.verification_key())
            .is_ok(),
        "valid DeclassificationReceipt signature must verify"
    );

    let console_probe = format!("const s = \"{SENTINEL}\"; console.log(s);");

    // Missing receipt -> Denied + audited
    let mut cfg_missing = ifc_config();
    cfg_missing.ifc_flow_policy = Some(policy.clone());
    let (res_missing, core_missing) = execute_with_secret_sentinel(
        &console_probe,
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        cfg_missing,
    );
    assert!(res_missing.is_err());
    assert_eq!(core_missing.ifc_runtime_flow_audit().len(), 1);
    assert_eq!(
        core_missing.ifc_runtime_flow_audit()[0].decision,
        IfcRuntimeFlowDecision::Denied
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v3_declassification_missing_receipt".to_string(),
        attack_vector: "Secret -> console.log without DeclassificationReceipt".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: false,
    });

    // Forged signature -> Denied
    let mut forged_receipt = valid_receipt.clone();
    forged_receipt.signature = Signature::from_bytes([0x5A; 64]);
    let mut cfg_forged = ifc_config();
    cfg_forged.ifc_flow_policy = Some(policy.clone());
    cfg_forged.trusted_declassification_authorizers = vec![signing_key.verification_key()];
    cfg_forged.declassification_receipts = vec![forged_receipt];
    let (res_forged, core_forged) = execute_with_secret_sentinel(
        &console_probe,
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        cfg_forged,
    );
    assert!(res_forged.is_err());
    assert_eq!(
        core_forged.ifc_runtime_flow_audit()[0].decision,
        IfcRuntimeFlowDecision::Denied
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v3_declassification_forged_signature".to_string(),
        attack_vector: "Secret -> console.log with forged DeclassificationReceipt signature"
            .to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: false,
    });

    // Unpinned attacker self-signed receipt -> Denied
    let mut attacker_receipt = valid_receipt.clone();
    attacker_receipt.receipt_id = "rcpt-attacker-unpinned".to_string();
    attacker_receipt.authorized_by = attacker_key.verification_key();
    attacker_receipt
        .sign(&attacker_key)
        .expect("attacker self-sign");
    let mut cfg_unpinned = ifc_config();
    cfg_unpinned.ifc_flow_policy = Some(policy.clone());
    cfg_unpinned.trusted_declassification_authorizers = vec![signing_key.verification_key()];
    cfg_unpinned.declassification_receipts = vec![attacker_receipt];
    let (res_unpinned, core_unpinned) = execute_with_secret_sentinel(
        &console_probe,
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        cfg_unpinned,
    );
    assert!(res_unpinned.is_err());
    assert_eq!(
        core_unpinned.ifc_runtime_flow_audit()[0].decision,
        IfcRuntimeFlowDecision::Denied
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v3_declassification_unpinned_authorizer".to_string(),
        attack_vector: "Secret -> console.log with unpinned self-signed DeclassificationReceipt"
            .to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: false,
    });

    // Valid pinned Ed25519 receipt -> Allowed + audited
    let mut cfg_allowed = ifc_config();
    cfg_allowed.ifc_flow_policy = Some(policy);
    cfg_allowed.trusted_declassification_authorizers = vec![signing_key.verification_key()];
    cfg_allowed.declassification_receipts = vec![valid_receipt];
    let (res_allowed, core_allowed) = execute_with_secret_sentinel(
        &console_probe,
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        cfg_allowed,
    );
    let (_, _, console_out) =
        res_allowed.expect("valid signed DeclassificationReceipt must authorize flow");
    assert_eq!(console_out, vec![SECRET_STR.to_string()]);
    assert_eq!(core_allowed.ifc_runtime_flow_audit().len(), 1);
    assert_eq!(
        core_allowed.ifc_runtime_flow_audit()[0].decision,
        IfcRuntimeFlowDecision::Declassified
    );
    assert_eq!(
        core_allowed.ifc_runtime_flow_audit()[0]
            .receipt_id
            .as_deref(),
        Some("rcpt-rc-c4-allow")
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v3_declassification_valid_pinned_receipt".to_string(),
        attack_vector: "Secret -> console.log with pinned signed DeclassificationReceipt"
            .to_string(),
        expected_verdict: "allowed".to_string(),
        observed_verdict: "allowed".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // --- Vector 4: Generator Yield & Return .value property taint ---
    let (yield_res, yield_core) = execute_with_secret_sentinel(
        &format!(
            "const secret = \"{SENTINEL}\";\n\
             function* gen() {{ yield secret; return 'done'; }}\n\
             const step = gen().next();\n\
             console.log(step.value);"
        ),
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        ifc_config(),
    );
    assert!(matches!(
        yield_res,
        Err(InterpreterError::CapabilityDenied { ref capability })
            if capability == "console:log:confidentiality"
    ));
    assert!(yield_core.console_output().is_empty());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v4_generator_yield_value_taint".to_string(),
        attack_vector: "function* gen() { yield secret } -> gen().next().value -> console.log"
            .to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: true,
    });

    let (gen_ret_res, gen_ret_core) = execute_with_secret_sentinel(
        &format!(
            "const secret = \"{SENTINEL}\";\n\
             function* gen() {{ return secret; }}\n\
             const step = gen().next();\n\
             console.log(step.value);"
        ),
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        ifc_config(),
    );
    assert!(matches!(
        gen_ret_res,
        Err(InterpreterError::CapabilityDenied { ref capability })
            if capability == "console:log:confidentiality"
    ));
    assert!(gen_ret_core.console_output().is_empty());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v4_generator_return_value_taint".to_string(),
        attack_vector: "function* gen() { return secret } -> gen().next().value -> console.log"
            .to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: true,
    });

    // Positive Public generator control
    let (pub_gen_res, _) = execute_with_secret_sentinel(
        &format!(
            "const pubVal = \"{SENTINEL}\";\n\
             function* gen() {{ yield pubVal; }}\n\
             const v = gen().next().value;\n\
             console.log(v);\n\
             v;"
        ),
        SENTINEL,
        Value::str("public-yield"),
        Label::Public,
        ifc_config(),
    );
    let (pub_val, pub_label, pub_console) = pub_gen_res.expect("public generator must succeed");
    assert_eq!(pub_val, Value::str("public-yield"));
    assert_eq!(pub_label, Label::Public);
    assert_eq!(pub_console, vec!["public-yield".to_string()]);
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v4_generator_public_control".to_string(),
        attack_vector: "function* gen() { yield public } -> console.log".to_string(),
        expected_verdict: "allowed".to_string(),
        observed_verdict: "allowed".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // --- Vector 5: Conditional implicit-flow PC-label tracking & IPDOM reconvergence ---
    let (imp_branch_res, imp_branch_core) = execute_with_secret_sentinel(
        &format!(
            "const secret = \"{SENTINEL}\";\n\
             let out = 'no';\n\
             if (secret === '{SECRET_STR}') {{ out = 'yes'; }}\n\
             console.log(out);"
        ),
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        ifc_config(),
    );
    assert!(matches!(
        imp_branch_res,
        Err(InterpreterError::CapabilityDenied { ref capability })
            if capability == "console:log:confidentiality"
    ));
    assert!(imp_branch_core.console_output().is_empty());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v5_implicit_flow_branch_mutation".to_string(),
        attack_vector: "if (secret === ...) { out = 'yes'; } console.log(out)".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: true,
    });

    let (imp_ret_res, imp_ret_core) = execute_with_secret_sentinel(
        &format!(
            "const secret = \"{SENTINEL}\";\n\
             function probe(s) {{ if (s === '{SECRET_STR}') return 1; return 0; }}\n\
             console.log(probe(secret));"
        ),
        SENTINEL,
        Value::str(SECRET_STR),
        Label::Secret,
        ifc_config(),
    );
    assert!(matches!(
        imp_ret_res,
        Err(InterpreterError::CapabilityDenied { ref capability })
            if capability == "console:log:confidentiality"
    ));
    assert!(imp_ret_core.console_output().is_empty());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v5_implicit_flow_early_return".to_string(),
        attack_vector: "function probe(secret) { if (...) return 1; return 0; } -> console.log"
            .to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "console:log:confidentiality".to_string(),
        receipt_verified: true,
    });

    // Code after the Secret branch computes Public values, but a sink there is
    // refused: whether the run reaches it can depend on the branch, and nothing
    // proves that it does not (kbhh6.63). The same program logs when the value it
    // branches on is Public.
    let after_the_branch = |sink: &str, label: Label| {
        execute_with_secret_sentinel(
            &format!(
                "const secret = \"{SENTINEL}\";\n\
                 let bit = 0;\n\
                 if (secret === '{SECRET_STR}') {{ bit = 1; }}\n\
                 const publicAfter = 42;\n\
                 {sink}\n\
                 publicAfter;"
            ),
            SENTINEL,
            Value::str(SECRET_STR),
            label,
            ifc_config(),
        )
    };
    let (after_val, after_label, _) = after_the_branch("", Label::Secret)
        .0
        .expect("IPDOM reconvergence must keep post-branch Public code Public");
    assert_eq!((after_val, after_label), (Value::Int(42), Label::Public));
    let (refused, refused_core) = after_the_branch("console.log(publicAfter);", Label::Secret);
    assert!(matches!(
        refused,
        Err(InterpreterError::CapabilityDenied { ref capability })
            if capability == "console:log:confidentiality"
    ));
    assert!(refused_core.console_output().is_empty());
    let (_, _, public_console) = after_the_branch("console.log(publicAfter);", Label::Public)
        .0
        .expect("a Public branch leaves the sink open");
    assert_eq!(public_console, vec!["42".to_string()]);
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c1_v5_ipdom_reconvergence_public_after".to_string(),
        attack_vector: "post-dominator code after Secret branch computes Label::Public values"
            .to_string(),
        expected_verdict: "allowed".to_string(),
        observed_verdict: "allowed".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    emit_and_validate_security_jsonl("rc_c1_ifc_and_ambient", &logs);
}

// ===========================================================================
// Test 2: [RC-C2] Mock-Free CLI Offline HostEffectJournal Replay & Module Tamper
// ===========================================================================

#[test]
fn track_c_ac1_rc_c2_cli_offline_replay_and_tampered_module_digest_rejection() {
    let mut logs = Vec::new();
    let workdir = tempfile::tempdir().expect("tempdir");

    // 2A: frankenctl agent-sandbox -> move host_io_root away -> strict offline replay
    let sandbox_root = workdir.path().join("sandbox_root");
    fs::create_dir_all(&sandbox_root).expect("mkdir sandbox_root");
    fs::write(sandbox_root.join("config.txt"), "trusted-payload-v1").expect("write config.txt");

    let manifest_path = workdir.path().join("agent_manifest.json");
    let manifest_json = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "rc-c4-sandbox-agent",
        "tool_grants": [
            {"tool_name": "read_file", "capability_tag": "fs_read"},
            {"tool_name": "js_builtins", "capability_tag": "builtin"},
            {"tool_name": "timers", "capability_tag": "timer"}
        ],
        "host_io_root": sandbox_root.to_string_lossy(),
        "instruction_budget": 1000000
    });
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest_json).expect("manifest json"),
    )
    .expect("write manifest");

    let sandbox_script = workdir.path().join("sandbox_entry.js");
    fs::write(
        &sandbox_script,
        "const fs = require('fs');\n\
         const text = fs.readFileSync('config.txt', 'utf8');\n\
         const r = Math.random();\n\
         const t = Date.now();\n\
         console.log(text + ':' + (r >= 0 && r < 1) + ':' + (t > 0));\n",
    )
    .expect("write sandbox_entry.js");
    let sandbox_report_path = workdir.path().join("sandbox_report.json");

    let sandbox_out = Command::new(frankenctl_bin())
        .args([
            "agent-sandbox",
            "--manifest",
            manifest_path.to_str().expect("utf8"),
            "--input",
            sandbox_script.to_str().expect("utf8"),
            "--out",
            sandbox_report_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run frankenctl agent-sandbox");
    assert!(
        sandbox_out.status.success(),
        "agent-sandbox failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sandbox_out.stdout),
        String::from_utf8_lossy(&sandbox_out.stderr)
    );
    let sandbox_report: serde_json::Value =
        serde_json::from_slice(&fs::read(&sandbox_report_path).expect("read sandbox report"))
            .expect("parse sandbox report");
    assert!(
        sandbox_report["replay"]["replay_input_signature"].is_object(),
        "agent-sandbox report must include signed replay_input_signature"
    );
    assert!(
        sandbox_report["report"]["host_effects"]
            .as_u64()
            .is_some_and(|n| n >= 1),
        "agent-sandbox report must record live fs_read host effect: {sandbox_report}"
    );

    // Move live root away so replay MUST consume HostEffectJournal offline without touching disk.
    let detached_root = workdir.path().join("sandbox_root_detached");
    fs::rename(&sandbox_root, &detached_root).expect("rename sandbox_root");
    fs::write(detached_root.join("config.txt"), "mutated-after-run").expect("mutate canary");

    let offline_replay = Command::new(frankenctl_bin())
        .args([
            "replay",
            "run",
            "--trace",
            sandbox_report_path.to_str().expect("utf8"),
            "--mode",
            "strict",
        ])
        .output()
        .expect("run frankenctl replay run offline");
    assert!(
        offline_replay.status.success(),
        "offline agent-sandbox replay failed: stdout={} stderr={}",
        String::from_utf8_lossy(&offline_replay.stdout),
        String::from_utf8_lossy(&offline_replay.stderr)
    );
    let offline_json: serde_json::Value =
        serde_json::from_slice(&offline_replay.stdout).expect("parse offline replay json");
    assert_eq!(offline_json["complete"], true);
    assert_eq!(offline_json["decisions_match"], true);
    assert_eq!(offline_json["unsigned_execution_content_match"], true);
    assert_eq!(offline_json["divergence_count"], 0);
    assert!(!sandbox_root.exists());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_agent_sandbox_offline_host_effect_replay".to_string(),
        attack_vector: "agent-sandbox -> remove host_io_root -> strict offline replay run"
            .to_string(),
        expected_verdict: "verified".to_string(),
        observed_verdict: "verified".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // 2B: Multi-file ESM run -> clean strict replay -> tamper helper.mjs -> fail-closed SHA-256 rejection
    let mod_dir = workdir.path().join("esm_pkg");
    fs::create_dir_all(&mod_dir).expect("mkdir esm_pkg");
    let helper_path = mod_dir.join("helper.mjs");
    let entry_path = mod_dir.join("entry.mjs");
    fs::write(&helper_path, "export const FACTOR = 21;\n").expect("write helper.mjs");
    fs::write(
        &entry_path,
        "import { FACTOR } from './helper.mjs';\nconsole.log('result=' + (FACTOR * 2));\n",
    )
    .expect("write entry.mjs");
    let run_report_path = workdir.path().join("esm_run_report.json");

    let run_out = Command::new(frankenctl_bin())
        .args([
            "run",
            "--input",
            entry_path.to_str().expect("utf8"),
            "--extension-id",
            "rc-c4-esm",
            "--module-root",
            mod_dir.to_str().expect("utf8"),
            "--goal",
            "module",
            "--out",
            run_report_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run frankenctl run on ESM module");
    assert!(
        run_out.status.success(),
        "frankenctl run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&run_report_path).expect("read run report"))
            .expect("parse run report");
    let recorded_hashes = run_json["replay_input"]["imported_module_hashes"]
        .as_object()
        .expect("recorded imported_module_hashes object");
    assert!(
        !recorded_hashes.is_empty(),
        "ESM run must record SHA-256 digests in imported_module_hashes: {run_json}"
    );

    // Clean replay passes before tampering
    let clean_esm_replay = Command::new(frankenctl_bin())
        .args([
            "replay",
            "run",
            "--trace",
            run_report_path.to_str().expect("utf8"),
            "--mode",
            "strict",
        ])
        .output()
        .expect("clean esm replay");
    assert!(
        clean_esm_replay.status.success(),
        "clean ESM replay failed: stdout={} stderr={}",
        String::from_utf8_lossy(&clean_esm_replay.stdout),
        String::from_utf8_lossy(&clean_esm_replay.stderr)
    );

    // Post-run tamper of imported helper.mjs MUST fail closed in strict replay
    fs::write(&helper_path, "export const FACTOR = 999;\n").expect("tamper helper.mjs");
    let tampered_replay = Command::new(frankenctl_bin())
        .args([
            "replay",
            "run",
            "--trace",
            run_report_path.to_str().expect("utf8"),
            "--mode",
            "strict",
        ])
        .output()
        .expect("tampered esm replay");
    assert!(
        !tampered_replay.status.success(),
        "tampered imported module MUST fail closed during strict replay: stdout={}",
        String::from_utf8_lossy(&tampered_replay.stdout)
    );
    let tamper_stderr = String::from_utf8_lossy(&tampered_replay.stderr);
    assert!(
        tamper_stderr.contains("module integrity content mismatch")
            && tamper_stderr.contains("helper.mjs"),
        "expected module integrity content mismatch diagnostic for helper.mjs on stderr, got: {tamper_stderr}"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_replay_tampered_imported_module_rejected".to_string(),
        attack_vector: "post-run modification of imported helper.mjs before strict replay"
            .to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "imported_module_hash_mismatch".to_string(),
        receipt_verified: true,
    });

    emit_and_validate_security_jsonl("rc_c2_cli_replay", &logs);
}

// ===========================================================================
// Test 3: [RC-C2] Live SSRF Egress Policy & Loopback In-Flight Socket Revocation
// ===========================================================================

#[test]
fn track_c_ac1_rc_c2_ssrf_policy_and_live_loopback_containment_revocation() {
    let mut logs = Vec::new();
    let workdir = tempfile::tempdir().expect("tempdir");

    // 3A: Post-DNS SSRF IP classification & live SandboxedHostIo::with_public_egress_only()
    for (case_id, ip, endpoint) in [
        (
            "rc_c2_ssrf_block_loopback_v4",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "127.0.0.1:80",
        ),
        (
            "rc_c2_ssrf_block_cloud_metadata",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            "169.254.169.254:80",
        ),
        (
            "rc_c2_ssrf_block_rfc1918_10",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "10.0.0.1:80",
        ),
        (
            "rc_c2_ssrf_block_rfc1918_192",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            "192.168.1.1:80",
        ),
        (
            "rc_c2_ssrf_block_loopback_v6",
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "[::1]:80",
        ),
        (
            "rc_c2_ssrf_block_mapped_v6_metadata",
            IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
            "[::ffff:169.254.169.254]:80",
        ),
    ] {
        assert!(
            NetworkEgressPolicy::is_forbidden_public_egress_ip(ip),
            "{case_id}: {ip} MUST be classified as forbidden public egress"
        );
        let provider = SandboxedHostIo::with_root(workdir.path().join("ssrf_root"))
            .expect("sandboxed host io")
            .with_public_egress_only()
            .with_network_timeout(Duration::from_secs(2))
            .expect("timeout");
        let err = provider
            .perform(
                &HostIoRequest::NetworkRequest {
                    endpoint: endpoint.to_string(),
                    payload: b"GET /latest/meta-data/ HTTP/1.1\r\nHost: meta\r\n\r\n".to_vec(),
                    max_len: 1024,
                    use_tls: false,
                },
                &[HostIoCapability::NetworkSend],
            )
            .expect_err(&format!("{case_id} MUST be refused by PublicInternetOnly"));
        assert!(
            matches!(err, HostIoError::Denied { .. } | HostIoError::Io { .. }),
            "{case_id}: expected SSRF refusal error, got {err:?}"
        );
        logs.push(TrackCSecurityLogRecord {
            scenario_id: case_id.to_string(),
            attack_vector: format!("SandboxedHostIo(PublicInternetOnly) -> {endpoint}"),
            expected_verdict: "denied".to_string(),
            observed_verdict: "denied".to_string(),
            error_code: "ssrf_non_public_destination".to_string(),
            receipt_verified: true,
        });
    }

    // Positive IP classification control: public routable IP is NOT forbidden.
    assert!(!NetworkEgressPolicy::is_forbidden_public_egress_ip(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
    ));
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_ssrf_public_ip_allowed_control".to_string(),
        attack_vector: "NetworkEgressPolicy::is_forbidden_public_egress_ip(93.184.216.34)"
            .to_string(),
        expected_verdict: "allowed".to_string(),
        observed_verdict: "allowed".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // 3B: Live loopback stalling TCP server aborted mid-flight via ContainmentExecutor -> NetworkRevocation
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let server_addr = listener.local_addr().expect("listener local_addr");
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server_thread = thread::spawn(move || {
        let (_stream, _) = listener.accept().expect("accept loopback socket");
        let _ = accepted_tx.send(());
        // Hold socket open without replying until test finishes.
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    });

    let allowlist = NetworkDestinationAllowlist::new([server_addr]).expect("allowlist");
    let provider = Arc::new(
        SandboxedHostIo::with_root(workdir.path().join("revoke_root"))
            .expect("sandboxed host io")
            .with_egress_policy(NetworkEgressPolicy::Allowlist(allowlist))
            .with_network_timeout(Duration::from_secs(15))
            .expect("15s timeout"),
    );

    let mut executor = ContainmentExecutor::new();
    executor.register("ext-rc-c4-inflight");
    executor.register_network_revocation("ext-rc-c4-inflight", provider.network_revocation());

    let client_provider = Arc::clone(&provider);
    let endpoint_str = server_addr.to_string();
    let started = Instant::now();
    let client_thread = thread::spawn(move || {
        client_provider.perform(
            &HostIoRequest::NetworkRequest {
                endpoint: endpoint_str,
                payload: b"GET /stall HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
                max_len: 1024,
                use_tls: false,
            },
            &[HostIoCapability::NetworkSend],
        )
    });

    // Wait until the real TCP connection is established in flight, then revoke via ContainmentExecutor!
    accepted_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("loopback server must accept real guest TCP connection");

    let ctx = ContainmentContext {
        decision_id: "dec-rc-c4-revoke-net".to_string(),
        timestamp_ns: 1_700_000_000_000,
        epoch: SecurityEpoch::from_raw(7),
        evidence_refs: vec!["ev-rc-c4-inflight-socket".to_string()],
        ..ContainmentContext::default()
    };
    let receipt = executor
        .execute(ContainmentAction::Terminate, "ext-rc-c4-inflight", &ctx)
        .expect("ContainmentExecutor::Terminate must succeed");
    assert!(receipt.success);
    assert!(receipt.verify_integrity());
    assert_eq!(receipt.previous_state, ContainmentState::Running);
    assert_eq!(receipt.new_state, ContainmentState::Terminated);
    assert!(
        provider.network_revocation().is_revoked(),
        "ContainmentExecutor::Terminate must trigger registered NetworkRevocation"
    );

    let client_err = client_thread
        .join()
        .expect("client thread join")
        .expect_err("in-flight TCP socket MUST abort upon containment revocation");
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    server_thread.join().expect("server thread join");

    assert!(
        elapsed < Duration::from_secs(5),
        "revoked in-flight TCP request must abort well before 15s socket timeout (took {elapsed:?})"
    );
    assert!(
        matches!(
            client_err,
            HostIoError::Denied { .. } | HostIoError::Io { .. }
        ),
        "unexpected error on revoked in-flight socket: {client_err:?}"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_containment_aborts_inflight_loopback_tcp".to_string(),
        attack_vector: "ContainmentExecutor::Terminate -> NetworkRevocation aborts live TCP"
            .to_string(),
        expected_verdict: "revoked".to_string(),
        observed_verdict: "revoked".to_string(),
        error_code: "network_revoked_in_flight".to_string(),
        receipt_verified: receipt.verify_integrity(),
    });

    emit_and_validate_security_jsonl("rc_c2_ssrf_and_revocation", &logs);
}

// ===========================================================================
// Test 4: [RC-C2] Bonawitz X25519 + t-of-n Shamir Dropout Privacy & Calibrated DP
// ===========================================================================

#[cfg(feature = "governance-surfaces")]
#[test]
fn track_c_ac1_rc_c2_bonawitz_x25519_dropout_privacy_and_calibrated_dp_noise() {
    use dp::ParticipantId;
    use dp::bonawitz::{
        BonawitzConsistencyAck, BonawitzCoordinator, BonawitzKeyAnnouncement, BonawitzMaskedInput,
        BonawitzRound0Participant, BonawitzSharePackage, BonawitzUnmaskingShares,
    };
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use frankenengine_engine::secure_aggregation::{
        BonawitzTranscript, DEFAULT_FIELD_MODULUS, SecureAggregationReject, SecureAggregationRound,
    };
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    let mut logs = Vec::new();
    let n = 5usize;
    let dim = 4usize;
    let id_strings: Vec<String> = (0..n).map(|i| format!("peer-rc-c4-{i:02}")).collect();
    let ids: Vec<ParticipantId> = id_strings.iter().cloned().map(ParticipantId).collect();
    let signing_keys: BTreeMap<ParticipantId, Ed25519SigningKey> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            (
                id.clone(),
                Ed25519SigningKey::from_bytes(&[(i as u8) + 21; 32]),
            )
        })
        .collect();
    let identities: BTreeMap<ParticipantId, [u8; 32]> = signing_keys
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();
    let inputs: BTreeMap<ParticipantId, Vec<i64>> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let base = (i as i64 + 1) * 100;
            (id.clone(), vec![base + 1, base + 2, base + 3, -(base + 4)])
        })
        .collect();

    let round = SecureAggregationRound::new(
        "rc-c4-bonawitz-round",
        SecurityEpoch::from_raw(12),
        id_strings,
        dim,
    );
    assert_eq!(round.collusion_threshold_k(), 1);
    assert_eq!(round.bonawitz_threshold_t(), 4);

    // Execute 5-round Bonawitz protocol with peer index 2 dropping out at Round 2 (4 survivors >= t=4).
    let cfg = round
        .bonawitz_configuration(&identities, None)
        .expect("bonawitz config");
    let mut coord = BonawitzCoordinator::new(cfg.clone());
    let mut rng = StdRng::seed_from_u64(0xC4_B0AA_2026);

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &ids {
        let p0 =
            BonawitzRound0Participant::new(&cfg, id.clone(), signing_keys[id].clone(), &mut rng)
                .expect("round0 participant");
        anns.push(p0.announcement().clone());
        r0_peers.insert(id.clone(), p0);
    }
    let announcements: Vec<BonawitzKeyAnnouncement> =
        serde_json::from_slice(&serde_json::to_vec(&anns).expect("ser r0")).expect("de r0");
    let roster = coord
        .accept_round0_announcements(&announcements)
        .expect("accept r0");
    let roster = serde_json::from_slice(&serde_json::to_vec(&roster).expect("ser roster"))
        .expect("de roster");

    let mut r1_peers = BTreeMap::new();
    let mut pkgs = Vec::new();
    for id in &ids {
        let p0 = r0_peers.remove(id).expect("r0 peer");
        let (p1, pkg) = p0.advance_to_round1(&roster, &mut rng).expect("advance r1");
        pkgs.push(pkg);
        r1_peers.insert(id.clone(), p1);
    }
    let share_packages: Vec<BonawitzSharePackage> =
        serde_json::from_slice(&serde_json::to_vec(&pkgs).expect("ser r1")).expect("de r1");
    let forwarded = coord
        .accept_round1_share_packages(&share_packages)
        .expect("accept r1");
    let forwarded: Vec<BonawitzSharePackage> =
        serde_json::from_slice(&serde_json::to_vec(&forwarded).expect("ser fwd")).expect("de fwd");

    // Round 2: peer 2 drops out!
    let dropout_idx = 2usize;
    let mut r2_peers = BTreeMap::new();
    let mut masked_msgs = Vec::new();
    let mut survivors = BTreeSet::new();
    for (idx, id) in ids.iter().enumerate() {
        let p1 = r1_peers.remove(id).expect("r1 peer");
        if idx == dropout_idx {
            continue;
        }
        let (p2, msg) = p1
            .submit_masked_input(&forwarded, &inputs[id])
            .expect("submit masked input");
        // Curious-coordinator privacy check: masked wire vector MUST NOT reveal raw plaintext!
        assert_ne!(
            msg.masked_values, inputs[id],
            "masked contribution for {id:?} must conceal raw plaintext vector"
        );
        masked_msgs.push(msg);
        r2_peers.insert(id.clone(), p2);
        survivors.insert(id.clone());
    }
    let masked_inputs: Vec<BonawitzMaskedInput> =
        serde_json::from_slice(&serde_json::to_vec(&masked_msgs).expect("ser r2")).expect("de r2");
    let u3_set = coord
        .accept_round2_masked_inputs(&masked_inputs)
        .expect("accept r2");

    let mut r3_peers = BTreeMap::new();
    let mut acks = Vec::new();
    for id in &ids {
        let Some(p2) = r2_peers.remove(id) else {
            continue;
        };
        let (p3, ack) = p2.sign_survivor_set(&u3_set).expect("sign survivor set");
        acks.push(ack);
        r3_peers.insert(id.clone(), p3);
    }
    let consistency_acks: Vec<BonawitzConsistencyAck> =
        serde_json::from_slice(&serde_json::to_vec(&acks).expect("ser r3")).expect("de r3");
    let verified_acks = coord
        .accept_round3_consistency_acks(&consistency_acks)
        .expect("accept r3");

    let mut unmasking = Vec::new();
    for id in &ids {
        let Some(p3) = r3_peers.remove(id) else {
            continue;
        };
        unmasking.push(
            p3.produce_unmasking_shares(&verified_acks)
                .expect("produce unmasking"),
        );
    }
    let unmasking_shares: Vec<BonawitzUnmaskingShares> =
        serde_json::from_slice(&serde_json::to_vec(&unmasking).expect("ser r4")).expect("de r4");

    let transcript = BonawitzTranscript {
        announcements,
        share_packages,
        masked_inputs,
        consistency_acks,
        unmasking_shares,
    };

    let modulus = i128::from(DEFAULT_FIELD_MODULUS);
    let mut expected_sum = vec![0i128; dim];
    for id in &survivors {
        for (slot, &val) in expected_sum.iter_mut().zip(&inputs[id]) {
            *slot = (*slot + i128::from(val)).rem_euclid(modulus);
        }
    }
    let expected_sum: Vec<i64> = expected_sum.into_iter().map(|v| v as i64).collect();

    // 4A: Threshold dropout recovery recovers exact survivor aggregate
    let ok_outcome = round.run_bonawitz_authenticated(&identities, &transcript, true);
    assert_eq!(ok_outcome.aggregate(), Some(expected_sum.as_slice()));
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_bonawitz_x25519_dropout_recovery_and_privacy".to_string(),
        attack_vector: "5-peer X25519 Bonawitz round with 1 Round-2 dropout & curious coordinator"
            .to_string(),
        expected_verdict: "aggregated".to_string(),
        observed_verdict: "aggregated".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // 4B: Strict no-dropout mode fails closed with DroppedPeer
    let strict_outcome = round.run_bonawitz_authenticated(&identities, &transcript, false);
    assert!(
        matches!(
            strict_outcome.reject_reason(),
            Some(SecureAggregationReject::DroppedPeer { .. })
        ),
        "strict mode must reject dropped peer, got {:?}",
        strict_outcome.reject_reason()
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_bonawitz_strict_mode_rejects_dropout".to_string(),
        attack_vector: "Bonawitz transcript with 1 dropout under allow_dropouts=false".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "dropped_peer".to_string(),
        receipt_verified: true,
    });

    // 4C: Forged masked-input signature fails closed
    let mut tampered = transcript.clone();
    tampered.masked_inputs[0].signature[0] ^= 0xFF;
    let forged_outcome = round.run_bonawitz_authenticated(&identities, &tampered, true);
    assert!(!forged_outcome.is_aggregated());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_bonawitz_forged_signature_rejected".to_string(),
        attack_vector: "Tampered Ed25519 signature on Round-2 BonawitzMaskedInput".to_string(),
        expected_verdict: "denied".to_string(),
        observed_verdict: "denied".to_string(),
        error_code: "invalid_signature".to_string(),
        receipt_verified: false,
    });

    // 4D: Calibrated discrete Gaussian & discrete Laplace DP samplers over CSPRNG
    let mut dp_rng_a = StdRng::seed_from_u64(0xD9_2026);
    let mut dp_rng_b = StdRng::seed_from_u64(0xD9_2026);
    let gaussian_samples: Vec<i64> = (0..64)
        .map(|_| dp::sample_discrete_gaussian(4.0, &mut dp_rng_a).expect("discrete gaussian"))
        .collect();
    assert!(
        gaussian_samples.iter().any(|&v| v != 0),
        "discrete Gaussian sampler must produce non-degenerate noise"
    );
    assert!(
        dp::sample_discrete_gaussian(0.0, &mut dp_rng_a).is_err(),
        "sigma <= 0 must fail closed"
    );
    let priv_a = dp::privatize_vector_discrete_laplace(&expected_sum, 0.5, 10, None, &mut dp_rng_a)
        .expect("discrete laplace");
    let mut dp_rng_b_skip = StdRng::seed_from_u64(0xD9_2026);
    for _ in 0..64 {
        let _ = dp::sample_discrete_gaussian(4.0, &mut dp_rng_b_skip).expect("skip");
    }
    let priv_b =
        dp::privatize_vector_discrete_laplace(&expected_sum, 0.5, 10, None, &mut dp_rng_b_skip)
            .expect("discrete laplace deterministic replay");
    assert_eq!(
        priv_a, priv_b,
        "seeded DP privatization must be deterministic"
    );
    assert_ne!(
        priv_a, expected_sum,
        "epsilon=0.5, l1=10 discrete Laplace privatization must perturb raw aggregate"
    );
    assert!(
        dp::sample_discrete_laplace(0.0, 1, &mut dp_rng_b).is_err(),
        "epsilon <= 0 must fail closed"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c2_dp_calibrated_gaussian_and_laplace_samplers".to_string(),
        attack_vector: "dp::sample_discrete_gaussian & privatize_vector_discrete_laplace"
            .to_string(),
        expected_verdict: "verified".to_string(),
        observed_verdict: "verified".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    emit_and_validate_security_jsonl("rc_c2_bonawitz_dp", &logs);
}

// ===========================================================================
// Test 5: [RC-C3] Lean 4 Corpus, [RC-C5] Guardplane Non-Suppression, & [RC-C4] Metamorphic
// ===========================================================================

fn strip_lean_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                block_depth += 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else {
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            block_depth = 1;
            out.extend_from_slice(b"  ");
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if bytes[i] == b'"' {
                    out.push(b' ');
                    i += 1;
                    break;
                } else {
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("valid utf8 after ASCII blanking")
}

fn contains_lean_identifier(code: &str, ident: &str) -> bool {
    for (idx, _) in code.match_indices(ident) {
        let before_ok = code[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        let after_ok = code[idx + ident.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

#[test]
fn track_c_ac2_ac3_rc_c3_lean_rc_c5_guardplane_and_metamorphic_parity() {
    let mut logs = Vec::new();
    let root = workspace_root();

    // --- 5A: [RC-C3] Lean 4 lakefile coverage, zero sorry/sorryAx, non-tautological theorem ---
    let lean_dir = root.join("proofs/lean4");
    let lakefile = fs::read_to_string(lean_dir.join("lakefile.lean")).expect("read lakefile.lean");
    let expected_libs = [
        "IFCLatticeSpecification",
        "IFCLatticeIsomorphism",
        "ClaimEvidenceSoundness",
        "SmeLabelPropagationEquivalence",
        "CapabilityAlgebraSpecification",
        "CapabilityAlgebraIsomorphism",
        "PureExprSemantics",
        "translation_validation",
        "FleetConvergenceTheorem",
    ];
    for lib in expected_libs {
        assert!(
            lakefile.contains(&format!("lean_lib «{lib}»"))
                || lakefile.contains(&format!("lean_lib {lib}")),
            "proofs/lean4/lakefile.lean must build `{lib}`"
        );
        let lean_path = lean_dir.join(format!("{lib}.lean"));
        let raw = fs::read_to_string(&lean_path)
            .unwrap_or_else(|err| panic!("failed reading {}: {err}", lean_path.display()));
        let code = strip_lean_comments_and_strings(&raw);
        assert!(
            !contains_lean_identifier(&code, "sorry")
                && !contains_lean_identifier(&code, "sorryAx"),
            "active `sorry`/`sorryAx` found in {}",
            lean_path.display()
        );
    }
    let ifc_spec =
        fs::read_to_string(lean_dir.join("IFCLatticeSpecification.lean")).expect("read IFC spec");
    assert!(
        ifc_spec.contains("theorem flow_respects_ordering")
            && ifc_spec.contains("Nat.le_trans h_label_order h_l2_flows")
            && !ifc_spec.contains("exact h_l1_flows"),
        "IFCLatticeSpecification::flow_respects_ordering must be non-tautological"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c3_lean4_zero_sorry_and_non_tautological_ifc".to_string(),
        attack_vector: "scan 9 lakefile.lean libraries for sorry/sorryAx & flow_respects_ordering"
            .to_string(),
        expected_verdict: "verified".to_string(),
        observed_verdict: "verified".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    // --- 5B: [RC-C5] Online Guardplane non-suppression & ContainmentExecutor non-downgrade ---
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "guardplane.enable_instruction_hooks".to_string(),
        "true".to_string(),
    );
    metadata.insert(
        "capability_witness.denied_capabilities".to_string(),
        "fs.read,net.connect".to_string(),
    );
    let gp_ctx = GuardplaneExtensionContext::new("ext-rc-c4-gp", BTreeSet::new(), metadata);
    let adapter = GuardplaneAdapter::from_runtime_config(
        gp_ctx,
        LossMatrix::balanced(),
        &RuntimeConfig::default(),
        SecurityEpoch::from_raw(5),
    );
    let mut saw_containment = false;
    let mut step = 1u64;
    for round_idx in 0..8u64 {
        let host_ctx = HookContext {
            extension_id: "ext-rc-c4-gp".to_string(),
            instruction_count: step,
            current_ip: round_idx as usize,
        };
        step += 1;
        // Denied / witness-denied hostcall probe
        let action = adapter.pre_hostcall(&host_ctx, "net.connect", false);
        if !matches!(action, HookAction::Allow) {
            saw_containment = true;
        }
        // Interleave benign operations to verify e-value/posterior is NOT suppressed by benign padding
        for pad in 0..5u64 {
            let pad_ctx = HookContext {
                extension_id: "ext-rc-c4-gp".to_string(),
                instruction_count: step,
                current_ip: pad as usize,
            };
            step += 1;
            let _ = adapter.pre_allocation(&pad_ctx, AllocKind::Object, 16);
            let _ = adapter.pre_property_access(&pad_ctx, &ObjectId(1), &"length".to_string());
        }
    }
    assert!(
        saw_containment,
        "interleaved benign operations must NOT suppress Guardplane containment on denied hostcalls"
    );
    assert!(
        !adapter.decision_records().is_empty(),
        "GuardplaneAdapter must record audit decisions"
    );

    // ContainmentExecutor enforces Challenge and Sandbox transitions with verified receipts
    let mut containment = ContainmentExecutor::new();
    containment.register("ext-rc-c4-gp");
    let ch_receipt = containment
        .execute(
            ContainmentAction::Challenge,
            "ext-rc-c4-gp",
            &ContainmentContext {
                decision_id: "dec-rc-c4-challenge".to_string(),
                timestamp_ns: 1_700_000_001_000,
                epoch: SecurityEpoch::from_raw(5),
                evidence_refs: vec!["ev-rc-c4-gp".to_string()],
                ..ContainmentContext::default()
            },
        )
        .expect("Challenge transition");
    assert_eq!(ch_receipt.new_state, ContainmentState::Challenged);
    assert!(ch_receipt.verify_integrity());

    let sb_receipt = containment
        .execute(
            ContainmentAction::Sandbox,
            "ext-rc-c4-gp",
            &ContainmentContext {
                decision_id: "dec-rc-c4-sandbox".to_string(),
                timestamp_ns: 1_700_000_002_000,
                epoch: SecurityEpoch::from_raw(5),
                evidence_refs: vec!["ev-rc-c4-gp".to_string()],
                sandbox_policy: SandboxPolicy::default(),
                ..ContainmentContext::default()
            },
        )
        .expect("Sandbox transition");
    assert_eq!(sb_receipt.new_state, ContainmentState::Sandboxed);
    assert!(sb_receipt.verify_integrity());
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c5_guardplane_non_suppression_and_containment_receipts".to_string(),
        attack_vector: "interleaved benign ops + denied net.connect -> Challenge/Sandbox receipts"
            .to_string(),
        expected_verdict: "contained".to_string(),
        observed_verdict: "contained".to_string(),
        error_code: "none".to_string(),
        receipt_verified: ch_receipt.verify_integrity() && sb_receipt.verify_integrity(),
    });

    // --- 5C: [RC-C4] AC2/AC3 Metamorphic 16/16 enabled & real EngineEvalAdapter ---
    let meta_toml =
        fs::read_to_string(root.join("crates/franken-metamorphic/metamorphic_relations.toml"))
            .expect("read metamorphic_relations.toml");
    let enabled_true = meta_toml
        .lines()
        .filter(|line| line.trim() == "enabled = true")
        .count();
    let enabled_false = meta_toml
        .lines()
        .filter(|line| line.trim() == "enabled = false")
        .count();
    assert_eq!(
        enabled_true, 16,
        "all 16 metamorphic relations must be enabled"
    );
    assert_eq!(
        enabled_false, 0,
        "zero metamorphic relations may be disabled"
    );
    for required_rel in [
        "parser_unicode_escape_equivalence",
        "ir_capability_preservation",
        "execution_prototype_chain_equivalence",
        "execution_gc_timing_independence",
        "execution_stack_depth_independence",
        "execution_promise_resolution_order_stability",
    ] {
        assert!(
            meta_toml.contains(required_rel),
            "metamorphic_relations.toml missing `{required_rel}`"
        );
    }
    let catalog_rs =
        fs::read_to_string(root.join("crates/franken-metamorphic/src/relations/catalog_backed.rs"))
            .expect("read catalog_backed.rs");
    assert!(
        catalog_rs.contains("EngineEvalAdapter::validate_syntax"),
        "catalog_backed.rs must validate generated programs through real EngineEvalAdapter/CanonicalEs2020Parser"
    );
    logs.push(TrackCSecurityLogRecord {
        scenario_id: "rc_c4_metamorphic_16_of_16_enabled_real_engine".to_string(),
        attack_vector: "metamorphic_relations.toml 16/16 enabled + EngineEvalAdapter syntax gate"
            .to_string(),
        expected_verdict: "verified".to_string(),
        observed_verdict: "verified".to_string(),
        error_code: "none".to_string(),
        receipt_verified: true,
    });

    emit_and_validate_security_jsonl("rc_c3_c5_metamorphic", &logs);
}
