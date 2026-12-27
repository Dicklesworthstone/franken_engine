//! bd-2z157 / bd-opsnv: bounded Node `crypto` builtins.
//!
//! Deterministic operations stay compute-only. Authenticated entropy operations
//! require the separate `random_read` capability and cross the typed host-I/O
//! journal; asymmetric, unsupported, escaped, mutated, computed, and inline
//! require uses remain on the ambient-authority denial path.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::InterpreterError;
use frankenengine_engine::declassification_pipeline::{
    AuthenticationPolicy, CryptographicCipherAlgorithm, CryptographicCipherMode,
    CryptographicKeyPurpose, CryptographicReleaseSink, CryptographicTransformOutputClass,
    CryptographicTransformReleaseContext, CryptographicTransformReleaseError,
    CryptographicTransformReleaseGuard, CryptographicTransformReleaseRequest,
    DeclassificationPipeline, LossAssessment,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig, OrchestratorError, OrchestratorResult,
};
use frankenengine_engine::ifc_artifacts::{
    DeclassificationRoute, FlowPolicy, FlowPolicyEnforcement, IfcSchemaVersion, Label,
};
use frankenengine_engine::lowering_pipeline::LoweringPipelineError;
use frankenengine_engine::signature_preimage::{SIGNATURE_SENTINEL, Signature, SigningKey};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoError, HostIoOutcome, HostIoProvider, HostIoRecorder, HostIoRequest,
    HostIoResponse, InMemoryHostIoTranscript,
};

#[path = "support/as_node.rs"]
mod as_node;

fn eval_console(source: &str) -> String {
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval(source)
        .unwrap_or_else(|error| panic!("eval failed for {source:?}: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn eval_error(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => panic!("expected eval failure for {source:?}, got {outcome:?}"),
        Err(error) => error.to_string(),
    }
}

#[derive(Debug)]
struct ScriptedRandomHostIo {
    outcomes: Mutex<VecDeque<HostIoOutcome>>,
    calls: AtomicUsize,
    panic_on_call: bool,
}

impl ScriptedRandomHostIo {
    fn bytes(responses: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            outcomes: Mutex::new(
                responses
                    .into_iter()
                    .map(|bytes| Ok(HostIoResponse::RandomRead { bytes }))
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
            panic_on_call: false,
        }
    }

    fn denying(count: usize) -> Self {
        Self {
            outcomes: Mutex::new(
                (0..count)
                    .map(|_| {
                        Err(HostIoError::Denied {
                            reason: "test entropy source denied".to_string(),
                        })
                    })
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
            panic_on_call: false,
        }
    }

    fn never() -> Self {
        Self {
            outcomes: Mutex::new(VecDeque::new()),
            calls: AtomicUsize::new(0),
            panic_on_call: true,
        }
    }
}

impl HostIoProvider for ScriptedRandomHostIo {
    fn name(&self) -> &str {
        "scripted-random-host-io"
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        assert!(!self.panic_on_call, "replay must not consult live entropy");
        self.calls.fetch_add(1, Ordering::AcqRel);
        assert_eq!(granted, &[HostIoCapability::RandomRead]);
        assert!(matches!(request, HostIoRequest::RandomRead { .. }));
        self.outcomes
            .lock()
            .expect("scripted entropy queue")
            .pop_front()
            .unwrap_or_else(|| {
                Err(HostIoError::Denied {
                    reason: "scripted entropy exhausted".to_string(),
                })
            })
    }
}

fn crypto_package(source: &str, grant_random_read: bool) -> ExtensionPackage {
    let mut capabilities = vec!["builtin".to_string(), "timer".to_string()];
    if grant_random_read {
        capabilities.push("random_read".to_string());
    }
    ExtensionPackage {
        extension_id: "bd-opsnv-crypto-entropy".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities,
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn execute_crypto(
    source: &str,
    provider: Arc<dyn HostIoProvider>,
    recorder: Arc<dyn HostIoRecorder>,
) -> OrchestratorResult {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider, Some(recorder));
    orchestrator
        .execute(&crypto_package(source, true))
        .unwrap_or_else(|error| panic!("orchestrated crypto eval failed for {source:?}: {error}"))
}

fn orchestrated_console(result: &OrchestratorResult) -> String {
    result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

const CRYPTO_RELEASE_TIME_MS: u64 = 1_700_000_000_000;

fn crypto_release_policy() -> FlowPolicy {
    FlowPolicy {
        policy_id: "crypto-release-policy".to_string(),
        extension_id: "crypto-release-extension".to_string(),
        label_classes: [Label::Public, Label::Secret].into_iter().collect(),
        clearance_classes: [Label::Public, Label::Secret].into_iter().collect(),
        allowed_flows: vec![],
        prohibited_flows: vec![],
        declassification_routes: vec![DeclassificationRoute {
            route_id: "crypto.ciphertext.release".to_string(),
            source_label: Label::Secret,
            target_clearance: Label::Public,
            conditions: vec!["authenticated_ciphertext_only".to_string()],
        }],
        enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
        epoch_id: 1,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    }
}

fn low_crypto_release_loss() -> LossAssessment {
    LossAssessment {
        expected_loss_milli: 1_000,
        data_sensitivity_bps: 8_000,
        sink_exposure_bps: 2_000,
        historical_abuse_detected: false,
        summary: "authenticated ciphertext only".to_string(),
    }
}

fn gcm_release_request() -> CryptographicTransformReleaseRequest {
    CryptographicTransformReleaseRequest {
        request_id: "crypto-release-1".to_string(),
        extension_id: "crypto-release-extension".to_string(),
        output_class: CryptographicTransformOutputClass::Ciphertext,
        output_bytes: vec![0xfd, 0xd8, 0x17, 0x51, 0x3d, 0xe8, 0x96, 0x6c],
        source_labels: vec![Label::Secret],
        sink_clearance: Label::Public,
        requested_route_id: "crypto.ciphertext.release".to_string(),
        decision_contract_id: "crypto-release-contract".to_string(),
        algorithm: CryptographicCipherAlgorithm::Aes,
        mode: CryptographicCipherMode::Gcm,
        key_purpose: CryptographicKeyPurpose::DataEncryption,
        key_strength_bits: 256,
        iv_nonce_policy:
            frankenengine_engine::declassification_pipeline::IvNoncePolicy::UniquePerKey,
        iv_or_nonce: vec![2; 12],
        authentication_policy: AuthenticationPolicy::AeadTag128,
        authentication_tag: vec![3; 16],
        sink: CryptographicReleaseSink::Console,
        site: "crypto_builtin_bd_2z157::console.log".to_string(),
        replay_identity: "eval-crypto-release-1".to_string(),
        timestamp_ms: CRYPTO_RELEASE_TIME_MS,
    }
}

fn release_context(
    request: &CryptographicTransformReleaseRequest,
) -> CryptographicTransformReleaseContext {
    CryptographicTransformReleaseContext {
        extension_id: request.extension_id.clone(),
        source_labels: request.source_labels.clone(),
        sink_clearance: request.sink_clearance.clone(),
        declassification_route_ref: request.requested_route_id.clone(),
        decision_contract_id: request.decision_contract_id.clone(),
        algorithm: request.algorithm,
        mode: request.mode,
        key_purpose: request.key_purpose,
        key_strength_bits: request.key_strength_bits,
        iv_nonce_policy: request.iv_nonce_policy,
        iv_or_nonce: request.iv_or_nonce.clone(),
        authentication_policy: request.authentication_policy,
        authentication_tag: request.authentication_tag.clone(),
        sink: request.sink.clone(),
        site: request.site.clone(),
        replay_identity: request.replay_identity.clone(),
    }
}

#[test]
fn hash_algorithms_encodings_copy_and_invalid_algorithm_match_node() {
    let algorithms = eval_console(
        r#"
        const crypto = require('crypto');
        console.log(crypto.createHash('sha256').update('abc').digest('hex'));
        console.log(crypto.createHash('sha1').update('The quick brown fox jumps over the lazy dog').digest('hex'));
        console.log(crypto.createHash('sha512').update('abc').digest('hex').length);
        console.log(crypto.createHash('md5').update('hello world').digest('hex'));
        console.log(crypto.createHash('sha256').update('hello').digest('base64'));
        console.log(crypto.createHash('sha256').update('hello').digest('base64url'));
        "#,
    );
    let lifecycle = eval_console(
        r#"
        const crypto = require('crypto');
        console.log(crypto.createHash('sha256').update('616263', 'hex').digest('hex'));
        const hash = crypto.createHash('sha256').update('partial');
        const copy = hash.copy().update('-more');
        console.log(hash.digest('hex'));
        console.log(copy.digest('hex'));
        const raw = crypto.createHash('sha256').update('x').digest();
        console.log(Buffer.isBuffer(raw), raw.length, raw.toString('hex'));
        "#,
    );
    let invalid_inputs = eval_console(
        r#"
        const crypto = require('crypto');
        console.log(Buffer.isBuffer(crypto.createHash('sha256').update('x').digest('bogus')));
        console.log(Buffer.isBuffer(crypto.createHash('sha256').update('x').digest(7)));
        try { crypto.createHash('not-a-real-hash'); } catch (error) {
          console.log(error instanceof Error, typeof error.message);
        }
        "#,
    );
    let output = format!("{algorithms}\n{lifecycle}\n{invalid_inputs}");
    assert_eq!(
        output,
        concat!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12\n",
            "128\n",
            "5eb63bbbe01eeed093cb22bb8f5acdc3\n",
            "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=\n",
            "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ\n",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
            "9834a14ab9bcaa0f6a8da71073617eac8f004e596a3fa11d807b84631b825d9d\n",
            "a34ce16c09e919d5f545eac79e0e4dd2195a898e2ed131de71ab10618c129365\n",
            "true 32 2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881\n",
            "true\n",
            "true\n",
            "true string",
        )
    );
}

#[test]
fn hmac_algorithms_chaining_and_encodings_match_node() {
    let output = eval_console(
        r#"
        const crypto = require('node:crypto');
        console.log(crypto.createHmac('sha256', 'key').update('The quick brown fox jumps over the lazy dog').digest('hex'));
        console.log(crypto.createHmac('sha512', 'k2').update('part1').update('part2').digest('hex'));
        console.log(crypto.createHmac('sha256', Buffer.from('key1')).update('msg').digest('hex'));
        console.log(crypto.createHmac('sha256', 'abc').update('xyz').digest('base64'));
        const exhausted = crypto.createHmac('sha256', 'k').update('x');
        exhausted.digest('hex');
        console.log('[' + exhausted.digest('hex') + ']');
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8\n",
            "e28bca2595fe7206a0973f874fb20bdbc581b9cdbd91403446b491bae0253cc1076ff827a12fd7e37dc73cc60deae699f7a0f717e2e92ee64d3c122104b3d096\n",
            "9feb8bc6c45130de39f391dd20c0f55054c55b22ce7e476cc41f6c21bc034a31\n",
            "wD0ImLdnMRMPPiE0s5uCTFPE5ipVs8AgpL5tWtpgYQI=\n",
            "[]",
        )
    );
}

/// 12 MiB in pieces: a hash keeps its state, not its input (bd-3i12h). Node
/// v26.15.1 printed the digests.
#[test]
fn a_hash_and_an_hmac_take_more_than_one_buffer_of_input() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        const piece = Buffer.alloc(1048576, 'ab');
        const hash = crypto.createHash('sha256');
        const mac = crypto.createHmac('sha512', 'key');
        for (let i = 0; i < 12; i++) { hash.update(piece); mac.update(piece); }
        const early = hash.copy();
        hash.update('end');
        console.log(early.digest('hex'));
        console.log(hash.digest('hex'));
        console.log(mac.digest('hex'));
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "a08fe8170ef8a97728605e45b74c2512201355e934fff4ff56ae5fae3dc1f528\n",
            "2ace044036a84e961263f9385f5e9498ba52c451b57e28dcc9674447313b3b7c\n",
            "46dd797d46925f3914df5403b3ff2b1c92c9a220336ee2303893753fc5696828db31186ab1a23f6e6fb42bf26ff5ec0412ffab87221e529a158f8eb04abb774b"
        )
    );
}

#[test]
fn bound_hash_and_hmac_aliases_support_fluent_identity_chains() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        const hash = crypto.createHash('sha256');
        console.log(hash.update('abc').digest('hex'));
        const copied = crypto.createHash('sha256');
        console.log(copied.copy().update('def').digest('hex'));
        const hmac = crypto.createHmac('sha256', 'public-key');
        console.log(hmac.update('ghi').digest('hex'));
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
            "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34\n",
            "dff6cc07c467ff666087aa96ad09f909610a018378bac23758b62a20fbfb634c",
        )
    );
}

#[test]
fn hmac_secret_key_remains_fail_closed_pending_authenticator_egress_contract() {
    // bd-9vouw.19: the key is an entropy read (RandomRead: Secret); a literal
    // key's text is not a label source.
    let error = eval_error(
        r#"
        const crypto = require('crypto');
        const key = crypto.randomBytes(16);
        console.log(crypto.createHmac('sha1', key).update('message').digest('hex'));
        "#,
    );
    assert!(error.contains("unauthorized flow detected"));
    assert!(error.contains("Secret -> Internal"));
}

#[test]
fn timing_safe_equal_and_length_error_match_node() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        console.log(crypto.timingSafeEqual(Buffer.from('same'), Buffer.from('same')));
        console.log(crypto.timingSafeEqual(Buffer.from('same'), Buffer.from('diff')));
        try { crypto.timingSafeEqual(Buffer.from('ab'), Buffer.from('abc')); } catch (error) { console.log(error instanceof RangeError, error.code); }
        try { crypto.timingSafeEqual('same', 'same'); } catch (error) { console.log(error instanceof TypeError, error.code); }
        console.log(crypto.timingSafeEqual(new Uint32Array([1, 2]), new Uint32Array([1, 2])));
        const leftBuffer = new ArrayBuffer(4), rightBuffer = new ArrayBuffer(4);
        console.log(crypto.timingSafeEqual(leftBuffer, rightBuffer));
        console.log(crypto.timingSafeEqual(new DataView(leftBuffer), new DataView(rightBuffer)));
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "true\nfalse\ntrue ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH\n",
            "true ERR_INVALID_ARG_TYPE\ntrue\ntrue\ntrue",
        )
    );
}

#[test]
fn typed_array_view_and_binary_like_input_domains_match_node() {
    let words_hash = eval_console(
        r#"
        const crypto = require('crypto');
        const words = new Uint32Array([0x64636261]);
        console.log(crypto.createHash('sha256').update(words).digest('hex'));
        "#,
    );
    let data_view_hash = eval_console(
        r#"
        const crypto = require('crypto');
        const binary = new ArrayBuffer(4);
        const view = new DataView(binary, 1, 2);
        console.log(crypto.createHash('sha256').update(view).digest('hex'));
        "#,
    );
    let raw_array_buffer = eval_console(
        r#"
        const crypto = require('crypto');
        const binary = new ArrayBuffer(4);
        try {
          const arrayBufferHash = crypto.createHash('sha256');
          arrayBufferHash.update(binary);
        } catch (error) {
          console.log(error instanceof TypeError);
        }
        "#,
    );
    let hmac = eval_console(
        r#"
        const crypto = require('crypto');
        const binary = new ArrayBuffer(4);
        console.log(crypto.createHmac('sha256', binary).update(new Uint32Array([0x64636261])).digest('hex'));
        "#,
    );
    let pbkdf2 = eval_console(
        r#"
        const crypto = require('crypto');
        const binary = new ArrayBuffer(4);
        const view = new DataView(binary, 1, 2);
        console.log(crypto.pbkdf2Sync(binary, view, 1, 8, 'sha256').toString('hex'));
        "#,
    );
    let cipher = eval_console(
        r#"
        const crypto = require('crypto');
        const words = new Uint32Array([0x64636261]);
        const key = new ArrayBuffer(16), iv = new ArrayBuffer(16);
        console.log(crypto.createCipheriv('aes-128-ctr', key, iv).update(words).toString('hex'));
        "#,
    );
    let output =
        format!("{words_hash}\n{data_view_hash}\n{raw_array_buffer}\n{hmac}\n{pbkdf2}\n{cipher}");
    assert_eq!(
        output,
        concat!(
            "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589\n",
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7\n",
            "true\n",
            "527ff4c28c22a090fe39908139363e81b8fb10d0695a135518006abfa21cf5a2\n",
            "daeeaa96898b01b2\n",
            "078b28b0",
        )
    );
}

#[test]
fn deterministic_kdfs_and_deferred_pbkdf2_callback_match_node() {
    let sync_output = eval_console(
        r#"
        const crypto = require('crypto');
        console.log(crypto.pbkdf2Sync('public-input', 'salt', 1000, 32, 'sha256').toString('hex'));
        console.log(crypto.pbkdf2Sync('public-input', 'salt', 1, 16, 'md5').toString('hex'));
        console.log(crypto.scryptSync('public-input', 'salt', 24).toString('hex'));
        console.log(crypto.scryptSync('public', 'na', 16, { N: 1024, r: 8, p: 1 }).toString('hex'));
        "#,
    );
    let callback_output = eval_console(
        r#"
        const crypto = require('crypto');
        crypto.pbkdf2('public', 's', 100, 8, 'sha256', (error, key) => {
          console.log(error === null, key.toString('hex'));
        });
        console.log('sync');
        "#,
    );
    let output = format!("{sync_output}\n{callback_output}");
    assert_eq!(
        output,
        concat!(
            "affdbc2c4fc47057c7278bd62bb1c15ed6bca26f05280c54b3d173345fc9c1f1\n",
            "1b6e1bf14f036ef158d04dfa027b3141\n",
            "37cf38cf02b5aa9a8c50dad1a7414d099b00adca7e92b1ef\n",
            "44765af2861d2c8109d1905367567d32\n",
            "sync\n",
            "true 276926b235f3d05b",
        )
    );
}

#[test]
fn aes_cbc_ctr_gcm_and_bad_padding_match_node() {
    let cbc_roundtrip = eval_console(
        r#"
        const crypto = require('crypto');
        const cbcKey = Buffer.alloc(32, 1), cbcIv = Buffer.alloc(16, 2);
        const cbc = crypto.createCipheriv('aes-256-cbc', cbcKey, cbcIv);
        const cbcText = Buffer.concat([cbc.update('plain message', 'utf8'), cbc.final()]);
        console.log(cbcText.toString('hex'), cbcText.length);
        const cbcDec = crypto.createDecipheriv('aes-256-cbc', cbcKey, cbcIv);
        console.log(Buffer.concat([cbcDec.update(cbcText), cbcDec.final()]).toString());
        "#,
    );
    let bad_padding = eval_console(
        r#"
        const crypto = require('crypto');
        const cbcText = Buffer.from('0c276227d7db10379bfbb334ea96a5fc', 'hex');
        const bad = crypto.createDecipheriv('aes-256-cbc', Buffer.alloc(32, 2), Buffer.alloc(16, 2));
        try {
          bad.update(cbcText);
          bad.final();
        } catch (error) { console.log(error instanceof Error); }
        "#,
    );
    let finalized_final = eval_console(
        r#"
        const crypto = require('crypto');
        const cbcText = Buffer.from('0c276227d7db10379bfbb334ea96a5fc', 'hex');
        const bad = crypto.createDecipheriv('aes-256-cbc', Buffer.alloc(32, 2), Buffer.alloc(16, 2));
        try { bad.update(cbcText); bad.final(); } catch (error) {}
        try { bad.final(); } catch (error) { console.log(error.code); }
        "#,
    );
    let finalized_update = eval_console(
        r#"
        const crypto = require('crypto');
        const cbcText = Buffer.from('0c276227d7db10379bfbb334ea96a5fc', 'hex');
        const bad = crypto.createDecipheriv('aes-256-cbc', Buffer.alloc(32, 2), Buffer.alloc(16, 2));
        try { bad.update(cbcText); bad.final(); } catch (error) {}
        try { bad.update('retry'); } catch (error) { console.log(error instanceof Error); }
        "#,
    );
    let wrong_final_length = eval_console(
        r#"
        const crypto = require('crypto');
        const empty = crypto.createDecipheriv('aes-256-cbc', Buffer.alloc(32, 1), Buffer.alloc(16, 2));
        try { empty.final(); } catch (error) { console.log(error.code); }
        "#,
    );
    let cbc_blocks = eval_console(
        r#"
        const crypto = require('crypto');
        const cbcKey = Buffer.alloc(32, 1), cbcIv = Buffer.alloc(16, 2);
        const blocks = crypto.createCipheriv('aes-256-cbc', cbcKey, cbcIv);
        const block1 = blocks.update('1234567890123456');
        const block2 = blocks.update('x');
        const block3 = blocks.final();
        console.log(block1.length, block2.length, block3.length);
        const blockText = Buffer.concat([block1, block2, block3]);
        const blockDec = crypto.createDecipheriv('aes-256-cbc', cbcKey, cbcIv);
        const plain1 = blockDec.update(blockText);
        const plain2 = blockDec.final();
        console.log(plain1.length, plain2.length);
        "#,
    );
    let cbc_output = format!(
        "{cbc_roundtrip}\n{bad_padding}\n{finalized_final}\n{finalized_update}\n{wrong_final_length}\n{cbc_blocks}"
    );
    let ctr_output = eval_console(
        r#"
        const crypto = require('crypto');
        const key = Buffer.alloc(16, 3), iv = Buffer.alloc(16, 4);
        const cipher = crypto.createCipheriv('aes-128-ctr', key, iv);
        const encrypted = Buffer.concat([cipher.update('stream mode'), cipher.final()]);
        console.log(encrypted.toString('hex'));
        const decipher = crypto.createDecipheriv('aes-128-ctr', key, iv);
        console.log(Buffer.concat([decipher.update(encrypted), decipher.final()]).toString());
        const encoded = crypto.createCipheriv('aes-128-ctr', key, iv);
        console.log('[' + encoded.update('a', 'utf8', 'base64') + ']');
        console.log('[' + encoded.update('b', 'utf8', 'base64') + ']');
        console.log(encoded.update('c', 'utf8', 'base64'));
        console.log('[' + encoded.final('base64') + ']');
        const invalidEncoding = crypto.createCipheriv('aes-128-ctr', key, iv);
        try { invalidEncoding.update('a', 'utf8', 'bogus'); } catch (error) { console.log(error.code); }
        console.log(invalidEncoding.update('b').toString('hex'));
        const nonStringEncoding = crypto.createCipheriv('aes-128-ctr', key, iv);
        try { nonStringEncoding.update('a', 'utf8', 7); } catch (error) { console.log(error.code); }
        const utf8Carry = crypto.createCipheriv('aes-128-ctr', key, iv);
        console.log('[' + utf8Carry.update('.', 'latin1', 'utf8') + ']');
        console.log('[' + utf8Carry.final('utf8') + ']');
        "#,
    );
    let gcm_output = eval_console(
        r#"
        const crypto = require('crypto');
        const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32, 5), Buffer.alloc(12, 6));
        const encrypted = Buffer.concat([cipher.update('gcm data'), cipher.final()]);
        const tag = cipher.getAuthTag();
        console.log(encrypted.toString('hex'), tag.toString('hex'));
        const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.alloc(32, 5), Buffer.alloc(12, 6));
        const unauthenticated = decipher.update(encrypted);
        console.log(unauthenticated.length);
        decipher.setAuthTag(tag);
        console.log(Buffer.concat([unauthenticated, decipher.final()]).toString());
        const tampered = crypto.createDecipheriv('aes-256-gcm', Buffer.alloc(32, 5), Buffer.alloc(12, 6));
        tampered.update(encrypted);
        tampered.setAuthTag(Buffer.alloc(16));
        try { tampered.final(); } catch (error) { console.log(error instanceof Error); }
        try { tampered.final(); } catch (error) { console.log(error.code); }
        const missing = crypto.createDecipheriv('aes-256-gcm', Buffer.alloc(32, 5), Buffer.alloc(12, 6));
        missing.update(encrypted);
        try { missing.final(); } catch (error) { console.log(error instanceof Error); }
        try { missing.final(); } catch (error) { console.log(error.code); }
        "#,
    );
    assert_eq!(
        cbc_output,
        concat!(
            "0c276227d7db10379bfbb334ea96a5fc 16\n",
            "plain message\n",
            "true\n",
            "ERR_CRYPTO_INVALID_STATE\n",
            "true\n",
            "ERR_OSSL_WRONG_FINAL_BLOCK_LENGTH\n",
            "16 0 16\n",
            "16 1",
        )
    );
    assert_eq!(
        ctr_output,
        concat!(
            "9d19f8e0ce7d836ac08c67\n",
            "stream mode\n",
            "[]\n",
            "[]\n",
            "jw/p\n",
            "[]\n",
            "ERR_UNKNOWN_ENCODING\n",
            "0f\n",
            "ERR_UNKNOWN_ENCODING\n",
            "[]\n",
            "[�]",
        )
    );
    assert_eq!(
        gcm_output,
        concat!(
            "fdd817513de8966c ed2b3196299afe4fb77be4c29a0eb87f\n",
            "0\n",
            "gcm data\n",
            "true\n",
            "ERR_CRYPTO_INVALID_STATE\n",
            "true\n",
            "ERR_CRYPTO_INVALID_STATE",
        )
    );
}

/// bd-q8kge: AES with each key size, in pieces and back. The answers are
/// those of Node 26.15.1 and 25.9.0, which use OpenSSL.
#[test]
fn every_aes_key_size_matches_node() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        const text = 'attack at dawn, bring forty-two umbrellas';
        for (const name of ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
          'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'aes128', 'AES192', 'aes256', 'id-aes128-GCM']) {
          const bits = name.includes('128') ? 16 : name.includes('192') ? 24 : 32;
          const authenticated = name.toLowerCase().endsWith('gcm');
          const key = Buffer.alloc(bits, 7);
          const iv = Buffer.alloc(authenticated ? 12 : 16, 9);
          const cipher = crypto.createCipheriv(name, key, iv);
          const parts = [cipher.update(text.slice(0, 5)), cipher.update(text.slice(5, 30)), cipher.update(text.slice(30)), cipher.final()];
          const secret = Buffer.concat(parts);
          const decipher = crypto.createDecipheriv(name, key, iv);
          let tag = '';
          if (authenticated) { tag = cipher.getAuthTag(); decipher.setAuthTag(tag); }
          const plain = Buffer.concat([decipher.update(secret.subarray(0, 20)), decipher.update(secret.subarray(20)), decipher.final()]);
          console.log(name, secret.toString('hex'), tag.toString('hex'), plain.toString() === text);
        }
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "aes-128-cbc dcb124df6c981f78d5bbc2e9481c4afdc898cecc5396784c9f3b134ba97613e38ba89d02c969c0c728cbeb1f85d5b12c  true\n",
            "aes-192-cbc 7e0508d97f00d549f71a4131412b96a402fa1263785f5e94ae2a9028e005dcb6fba0b704b5370db68f48547bc881b73b  true\n",
            "aes-256-cbc 617f73912304d7f9d29ae783a6e86ba2640f75c4f7b555aa0fc2b519fa7cbb004343fa9d712f1ce1e599d27fbe81029d  true\n",
            "aes-128-ctr f03b66e1cace0f0a3219351cfba3fe9c2544ee7314f0a36d6d15064470c8a70fa469f2dbdcf4e1050b  true\n",
            "aes-192-ctr a1ca73cec5aa7964a750e8f31532731bfcb0fcf1a0a38aada9a93710a3ce7fbea7af833ff5b59912df  true\n",
            "aes-256-ctr 66cd8c439659fc3eaa40ab9604afbff0dd62e8bb86b494f2f15ca735f406947ebf73c2fb72b1bce967  true\n",
            "aes-128-gcm c3da1e303abeecca7e413c61be2198505b571846fa19240d2c68afa6fac8368a37656904d7c47c70a7 8dc353863246a725468b3dd42261f007 true\n",
            "aes-192-gcm e555f96b2a18514f233710d5fed8a73c4ac7f4794be4fc578a2153cb1e9c7df307ab8382915771b328 6d9dc7cf1d9f15e35ce099cbfd63d6a0 true\n",
            "aes-256-gcm 46f1f0f5dd9be100d442af5991848fffb6c20a9d53ce91af1dda3f8ba1036e5aa68885b1873e46710c 097d10049a8e13813cae3b4b4a4be8a6 true\n",
            "aes128 dcb124df6c981f78d5bbc2e9481c4afdc898cecc5396784c9f3b134ba97613e38ba89d02c969c0c728cbeb1f85d5b12c  true\n",
            "AES192 7e0508d97f00d549f71a4131412b96a402fa1263785f5e94ae2a9028e005dcb6fba0b704b5370db68f48547bc881b73b  true\n",
            "aes256 617f73912304d7f9d29ae783a6e86ba2640f75c4f7b555aa0fc2b519fa7cbb004343fa9d712f1ce1e599d27fbe81029d  true\n",
            "id-aes128-GCM c3da1e303abeecca7e413c61be2198505b571846fa19240d2c68afa6fac8368a37656904d7c47c70a7 8dc353863246a725468b3dd42261f007 true",
        )
    );
}

#[test]
fn cipher_parameters_and_changed_tags_are_refused_as_in_node() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        const shown = (run) => { try { run(); console.log('no error'); } catch (error) { console.log(error.name, error.code, error.message); } };
        shown(() => crypto.createCipheriv('aes-512-cbc', Buffer.alloc(64), Buffer.alloc(16)));
        shown(() => crypto.createCipheriv('aes-128-cbc', Buffer.alloc(32), Buffer.alloc(16)));
        shown(() => crypto.createCipheriv('aes-256-ctr', Buffer.alloc(16), Buffer.alloc(16)));
        shown(() => crypto.createDecipheriv('aes-192-gcm', Buffer.alloc(32), Buffer.alloc(12)));
        shown(() => crypto.createCipheriv('aes-128-cbc', Buffer.alloc(16), Buffer.alloc(12)));
        shown(() => crypto.createCipheriv('aes-192-gcm', Buffer.alloc(24), Buffer.alloc(0)));
        for (const bits of [16, 24]) {
          const name = `aes-${bits * 8}-gcm`;
          const key = Buffer.alloc(bits, 7);
          const iv = Buffer.alloc(12, 9);
          const cipher = crypto.createCipheriv(name, key, iv);
          const secret = Buffer.concat([cipher.update('payload'), cipher.final()]);
          const tag = cipher.getAuthTag();
          tag[15] ^= 1;
          const decipher = crypto.createDecipheriv(name, key, iv);
          decipher.setAuthTag(tag);
          decipher.update(secret);
          try { decipher.final(); console.log('accepted'); } catch (error) { console.log('refused'); }
        }
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "Error ERR_CRYPTO_UNKNOWN_CIPHER Unknown cipher\n",
            "RangeError ERR_CRYPTO_INVALID_KEYLEN Invalid key length\n",
            "RangeError ERR_CRYPTO_INVALID_KEYLEN Invalid key length\n",
            "RangeError ERR_CRYPTO_INVALID_KEYLEN Invalid key length\n",
            "TypeError ERR_CRYPTO_INVALID_IV Invalid initialization vector\n",
            "TypeError ERR_CRYPTO_INVALID_IV Invalid initialization vector\n",
            "refused\n",
            "refused",
        )
    );
}

#[test]
fn sha224_sha384_and_openssl_digest_names_match_node() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        for (const name of ['sha224', 'SHA384', 'sha-384', 'RSA-SHA224', 'RSA-SHA256', 'rsa-md5']) {
          console.log(name, crypto.createHash(name).update('attack at ').update('dawn').digest('hex'));
        }
        for (const name of ['sha224', 'sha384']) {
          console.log(crypto.pbkdf2Sync('public-input', 'salt', 3, 60, name).toString('hex'));
        }
        for (const name of ['sha224', 'sha384']) {
          console.log(crypto.createHmac(name, 'k'.repeat(200)).update('message').digest('hex'));
        }
        "#,
    );
    assert_eq!(
        output,
        concat!(
            "sha224 25533e5c526834a7db90bca92193464dfc74627125585b69f8c5fb37\n",
            "SHA384 62a3ba26b1247ae8d3e0ec5759604688f0d33c528dc21ab52676685f1f006562d74cb75be8eac73857801db51e685f95\n",
            "sha-384 62a3ba26b1247ae8d3e0ec5759604688f0d33c528dc21ab52676685f1f006562d74cb75be8eac73857801db51e685f95\n",
            "RSA-SHA224 25533e5c526834a7db90bca92193464dfc74627125585b69f8c5fb37\n",
            "RSA-SHA256 d502810c71aeb17e5ea1cbf930b46b87bb645a75df45f500230d061992aeb90a\n",
            "rsa-md5 fa961e42a869e6e045cae5f9fd20cadc\n",
            "4e16c2824efce36cc5261df197d015ee79070bc60e579fcd60e1dbda61ad0585963d7469fb5219196511a36884c895e76f75cac49cee77cc4c6e0885\n",
            "c5b1ecf22afae297729bd684cb43a342375cabcc131c749e2b7ba71796538e294e4be9863b33472d3c9350094b4fdf9f4062761162526b696215ad65\n",
            "092aaa7a140482d47e39e13c874c327735ad2c6651dc7ce86174444e\n",
            "88ad23d17655fc698faa8ea2a7d868b941eaba84c622f1ffcc0cd2ea224e10cc99834446a734cb131eb14f05978e2150",
        )
    );
}

#[test]
fn secret_inputs_remain_fail_closed_across_kdf_and_cipher_egress() {
    // bd-9vouw.19: each secret input (password, plaintext) is an entropy read;
    // a literal's text is not a label source. The compiler follows the last one
    // to the console and refuses it. It leaves the others to the run: a key
    // derivation stays in the program, its result has the password's label, and
    // the console refuses that.
    for (source, drawn, sink) in [
        (
            "const c=require('crypto'); const pw=c.randomBytes(8); console.log(c.pbkdf2Sync(pw,'salt',10,8,'sha256').toString('hex'));",
            8,
            "console:log",
        ),
        (
            "const c=require('crypto'); const pw=c.randomBytes(8); console.log(c.scryptSync(pw,'salt',8).toString('hex'));",
            8,
            "console:log",
        ),
        (
            "const c=require('crypto'); const m=c.randomBytes(16); const x=c.createCipheriv('aes-256-cbc',Buffer.alloc(32,1),Buffer.alloc(16,2)); console.log(Buffer.concat([x.update(m),x.final()]).toString('hex'));",
            16,
            "console:log",
        ),
    ] {
        assert_eq!(refusing_sink(source, drawn), sink, "{source}");
    }
    let error = eval_error(
        "const c=require('crypto'); const m=c.randomBytes(16); const x=c.createCipheriv('aes-256-gcm',Buffer.alloc(32,1),Buffer.alloc(12,2)); x.update(m); x.final(); console.log(x.getAuthTag().toString('hex'));",
    );
    assert!(error.contains("unauthorized flow detected"), "{error}");
}

#[test]
fn plaintext_raw_kdf_and_unauthenticated_ciphertext_cannot_obtain_release_receipts() {
    let signing_key = SigningKey::from_bytes([73; 32]).expect("valid signing key");
    let policy = crypto_release_policy();
    let loss = low_crypto_release_loss();
    let mut pipeline = DeclassificationPipeline::default();

    let mut plaintext_request = gcm_release_request();
    plaintext_request.output_class = CryptographicTransformOutputClass::Plaintext;
    assert_eq!(
        pipeline.process_cryptographic_transform_release(
            &plaintext_request,
            &policy,
            &loss,
            &signing_key,
        ),
        Err(CryptographicTransformReleaseError::PlaintextReleaseDenied)
    );

    let mut kdf_request = gcm_release_request();
    kdf_request.output_class = CryptographicTransformOutputClass::DerivedKeyMaterial;
    kdf_request.key_purpose = CryptographicKeyPurpose::KeyDerivation;
    assert_eq!(
        pipeline.process_cryptographic_transform_release(
            &kdf_request,
            &policy,
            &loss,
            &signing_key,
        ),
        Err(CryptographicTransformReleaseError::DerivedKeyMaterialReleaseDenied)
    );

    let mut cbc_request = gcm_release_request();
    cbc_request.mode = CryptographicCipherMode::Cbc;
    cbc_request.iv_nonce_policy =
        frankenengine_engine::declassification_pipeline::IvNoncePolicy::Fixed;
    cbc_request.iv_or_nonce = vec![2; 16];
    cbc_request.authentication_policy = AuthenticationPolicy::None;
    cbc_request.authentication_tag.clear();
    assert_eq!(
        pipeline.process_cryptographic_transform_release(
            &cbc_request,
            &policy,
            &loss,
            &signing_key,
        ),
        Err(CryptographicTransformReleaseError::UnauthenticatedCiphertextReleaseDenied)
    );
    assert!(pipeline.cryptographic_transform_receipts().is_empty());
}

#[test]
fn exact_authenticated_ciphertext_receipt_is_sink_bound_and_one_use() {
    let signing_key = SigningKey::from_bytes([74; 32]).expect("valid signing key");
    let request = gcm_release_request();
    let mut pipeline = DeclassificationPipeline::default();
    let receipt = pipeline
        .process_cryptographic_transform_release(
            &request,
            &crypto_release_policy(),
            &low_crypto_release_loss(),
            &signing_key,
        )
        .expect("valid AES-256-GCM ciphertext should receive exact release authorization");
    assert_eq!(
        pipeline.cryptographic_transform_receipts(),
        std::slice::from_ref(&receipt)
    );
    receipt
        .verify(&signing_key.verification_key())
        .expect("receipt signature must cover the transform contract");

    let mut guard = CryptographicTransformReleaseGuard::default();
    guard.trust_authorizer_for_contract(
        request.decision_contract_id.clone(),
        signing_key.verification_key(),
    );
    let context = release_context(&request);

    let mut wrong_site = context.clone();
    wrong_site.site = "different::network_sink".to_string();
    assert_eq!(
        guard.release_ciphertext(
            &receipt,
            &request.output_bytes,
            &wrong_site,
            CRYPTO_RELEASE_TIME_MS,
        ),
        Err(CryptographicTransformReleaseError::ContextMismatch { field: "site" })
    );
    let mut wrong_route = context.clone();
    wrong_route.declassification_route_ref = "different.route".to_string();
    assert_eq!(
        guard.release_ciphertext(
            &receipt,
            &request.output_bytes,
            &wrong_route,
            CRYPTO_RELEASE_TIME_MS,
        ),
        Err(CryptographicTransformReleaseError::ContextMismatch {
            field: "declassification_route_ref"
        })
    );
    assert_eq!(
        guard.release_ciphertext(
            &receipt,
            b"tampered ciphertext",
            &context,
            CRYPTO_RELEASE_TIME_MS,
        ),
        Err(CryptographicTransformReleaseError::OutputMismatch)
    );

    let released = guard
        .release_ciphertext(
            &receipt,
            &request.output_bytes,
            &context,
            CRYPTO_RELEASE_TIME_MS,
        )
        .expect("exact receipt should release only its bound ciphertext");
    assert_eq!(released, request.output_bytes);
    assert_eq!(
        guard.release_ciphertext(&receipt, &released, &context, CRYPTO_RELEASE_TIME_MS,),
        Err(CryptographicTransformReleaseError::ReplayDetected)
    );

    let mut second_request = request.clone();
    second_request.request_id = "crypto-release-2".to_string();
    let second_receipt = pipeline
        .process_cryptographic_transform_release(
            &second_request,
            &crypto_release_policy(),
            &low_crypto_release_loss(),
            &signing_key,
        )
        .expect("a distinct receipt can be issued for replay rejection coverage");
    assert_eq!(
        guard.release_ciphertext(
            &second_receipt,
            &second_request.output_bytes,
            &release_context(&second_request),
            CRYPTO_RELEASE_TIME_MS,
        ),
        Err(CryptographicTransformReleaseError::ReplayDetected),
        "a new receipt ID must not bypass one-use replay identity consumption"
    );
}

#[test]
fn metadata_constants_and_static_invalid_random_int_match_node() {
    let output = eval_console(
        r#"
        const crypto = require('crypto');
        console.log(crypto.constants.RSA_PKCS1_PADDING);
        console.log(crypto.getHashes().includes('sha256'), crypto.getHashes().includes('sha512'));
        console.log(crypto.getCiphers().includes('aes-256-cbc'), crypto.getCiphers().includes('aes-128-ctr'));
        console.log(crypto.getHashes().includes('sha384'), crypto.getCiphers().includes('aes-256-ctr'));
        try { crypto.randomInt(5, 5); } catch (error) { console.log(error instanceof RangeError, error.code); }
        "#,
    );
    assert_eq!(
        output,
        "1\ntrue true\ntrue true\ntrue true\ntrue ERR_OUT_OF_RANGE"
    );
}

#[test]
fn crypto_constants_entries_are_readonly_and_non_configurable_like_node() {
    let output = eval_console(
        r#"
        'use strict';
        const crypto = require('crypto');
        const c = crypto.constants;
        const d = Object.getOwnPropertyDescriptor(c, 'RSA_PKCS1_PADDING');
        console.log(d.value, d.writable, d.enumerable, d.configurable);
        try { c.RSA_PKCS1_PADDING = 99; } catch (err) { console.log(err instanceof TypeError); }
        try { delete c.RSA_PKCS1_PADDING; } catch (err) { console.log(err instanceof TypeError); }
        console.log(c.RSA_PKCS1_PADDING, c.RSA_NO_PADDING, c.RSA_PKCS1_OAEP_PADDING);
        "#,
    );
    assert_eq!(output, "1 false true false\ntrue\ntrue\n1 3 4");
}

#[test]
fn asymmetric_inline_and_escaped_uses_remain_fail_closed() {
    for source in [
        "require('crypto').randomBytes(8);",
        "require('crypto').randomUUID();",
        "require('crypto').randomFillSync(Buffer.alloc(8));",
        "require('crypto').randomInt(10);",
        // bd-53l89 shipped ed25519/P-256 key generation, sign/verify, and
        // streaming createSign/createVerify, bd-8m6rw the import of keys; other
        // asymmetric functions and raw alias forms must still fail closed.
        "const crypto = require('crypto'); crypto.publicEncrypt({}, Buffer.alloc(1));",
        "const crypto = require('crypto'); crypto.generateKeyPairSync('p256');",
        "const crypto = require('crypto'); crypto;",
        "const crypto = require('crypto'); crypto['createHash']('sha256');",
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("require")
                || error.contains("ambient")
                || error.contains("capability")
                || error.contains("module"),
            "unexpected fail-closed error for {source:?}: {error}"
        );
    }
}

#[test]
fn authenticated_entropy_apis_use_typed_ordered_host_effects_bd_opsnv() {
    let source = r#"
        const crypto = require('crypto');
        crypto.randomBytes(16);
        crypto.randomBytes(0);
        crypto.randomUUID();
        crypto.randomInt(10);
        crypto.randomInt(5, 8);
        crypto.randomFillSync(Buffer.alloc(8));
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0x11; 16],
        vec![0; 16],
        vec![0; 6],
        vec![0; 6],
        vec![0x5a; 8],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
    let result = execute_crypto(source, provider.clone(), recorder_dyn);

    assert_eq!(orchestrated_console(&result), "");
    assert_eq!(provider.calls.load(Ordering::Acquire), 5);
    assert_eq!(result.host_effect_transcript, recorder.recorded_entries());
    let lengths = result
        .host_effect_transcript
        .iter()
        .map(|(request, outcome)| match (request, outcome) {
            (HostIoRequest::RandomRead { byte_len }, Ok(HostIoResponse::RandomRead { bytes })) => {
                assert_eq!(*byte_len as usize, bytes.len());
                *byte_len
            }
            other => panic!("unexpected entropy transcript entry: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(lengths, vec![16, 16, 6, 6, 8]);
}

#[test]
fn entropy_egress_requires_declassification_before_host_effect_bd_z1peg() {
    let provider = Arc::new(ScriptedRandomHostIo::never());
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider.clone(), Some(recorder_dyn));

    let error = orchestrator
        .execute(&crypto_package(
            "const crypto = require('crypto'); console.log(crypto.randomUUID());",
            true,
        ))
        .expect_err("Secret entropy must not flow directly to an Internal console sink");
    let primary_error = error.primary_error();
    assert!(
        matches!(
            primary_error,
            OrchestratorError::Lowering(lowering_error)
                if matches!(
                    lowering_error.as_ref(),
                    LoweringPipelineError::UnauthorizedFlow {
                        source_label: Label::Secret,
                        sink_clearance: Label::Internal,
                        ..
                    }
                )
        ),
        "entropy egress must retain its typed IFC denial, got {primary_error:?}"
    );
    assert_eq!(provider.calls.load(Ordering::Acquire), 0);
    assert!(
        recorder.recorded_entries().is_empty(),
        "static IFC denial must happen before a host entropy request exists"
    );
}

/// Run a program that draws `drawn` random bytes once and must be stopped
/// where they would leave it. Returns the sink that refused them.
fn refusing_sink(source: &str, drawn: usize) -> String {
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x11; drawn]]));
    let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider.clone(), Some(recorder));
    let error = orchestrator
        .execute(&crypto_package(source, true))
        .expect_err(source);
    assert_eq!(provider.calls.load(Ordering::Acquire), 1, "{source}");
    assert!(
        orchestrator.last_failed_console_output().is_empty(),
        "{source}: {:?}",
        orchestrator.last_failed_console_output()
    );
    let primary_error = error.primary_error();
    let OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability }) =
        primary_error
    else {
        panic!("{source}: {primary_error:?}");
    };
    capability
        .strip_suffix(":confidentiality")
        .unwrap_or_else(|| panic!("{source}: {capability}"))
        .to_string()
}

/// bd-9vouw.110: the static flow check recognizes `console.log(...)` by its
/// syntax. An aliased console lowers, the entropy read runs, and the console
/// builtin's live label check refuses the Secret argument before anything is
/// printed. The same aliases print a public value.
#[test]
fn aliased_console_sinks_refuse_secret_arguments_bd_9vouw_110() {
    const ALIASES: [&str; 4] = [
        "const c = console; c.log('len', secret.length);",
        "const log = console.log; log(secret);",
        "const o = { sink: console }; o.sink.error(`id=${secret}`);",
        "[secret].forEach(function (s) { const w = console.warn; w(s); });",
    ];
    for alias in ALIASES {
        let source = format!(
            "const crypto = require('crypto'); const secret = crypto.randomUUID(); {alias}"
        );
        let sink = refusing_sink(&source, 16);
        assert!(sink.starts_with("console:"), "{alias}: {sink}");
    }
    // Control: the same aliases print a public value.
    let expected = ["len 6", "public", "id=public", "public"];
    for (alias, expected) in ALIASES.into_iter().zip(expected) {
        let source = format!("const secret = 'public'; {alias}");
        let result = execute_crypto(
            &source,
            Arc::new(ScriptedRandomHostIo::never()),
            Arc::new(InMemoryHostIoTranscript::recording()),
        );
        assert_eq!(orchestrated_console(&result), expected, "{alias}");
    }
}

/// Exercise the parser/lowering/orchestrator path with a granted, deterministic
/// Secret source. The aliased console sink must refuse at runtime after entropy
/// was read, proving the callback's return label survives the native builtin.
#[test]
fn array_callback_returns_cannot_launder_secrets_bd_9vouw_110() {
    const CASES: [(&str, &str); 9] = [
        ("[0].map(function () { return secret; })[0]", "public"),
        (
            "[secret].map(function (value) { return value; })[0]",
            "public",
        ),
        (
            "[0, 1].map(function (index) { return index === 0 ? secret : 'last'; }).join('|')",
            "public|last",
        ),
        ("[0].flatMap(function () { return secret; })[0]", "public"),
        ("[0].flatMap(function () { return [secret]; })[0]", "public"),
        (
            "['kept'].filter(function () { return secret.length > 0; }).length",
            "1",
        ),
        (
            "['kept'].filter(function () { return secret.length === 0; }).length",
            "0",
        ),
        (
            "[0, 1].some(function (index) { \
             if (index === 0) return secret.length === 0; return false; })",
            "false",
        ),
        (
            "[0, 1].every(function (index) { \
             if (index === 0) return secret.length > 0; return true; })",
            "true",
        ),
    ];
    for (expression, public_output) in CASES {
        let source = format!(
            "const crypto = require('crypto'); const secret = crypto.randomUUID(); \
             const output = {expression}; const print = console.log; print(output);"
        );
        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x11; 16]]));
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(
            provider.clone(),
            Some(Arc::new(InMemoryHostIoTranscript::recording())),
        );
        let error = orchestrator
            .execute(&crypto_package(&source, true))
            .expect_err("Secret callback results must not reach an aliased sink");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.ends_with(":confidentiality")
            ),
            "{expression}: {error:?}"
        );
        assert_eq!(provider.calls.load(Ordering::Acquire), 1, "{expression}");
        assert!(
            orchestrator.last_failed_console_output().is_empty(),
            "{expression}: {:?}",
            orchestrator.last_failed_console_output()
        );

        let source = format!(
            "const secret = 'public'; const output = {expression}; \
             const print = console.log; print(output);"
        );
        let result = execute_crypto(
            &source,
            Arc::new(ScriptedRandomHostIo::never()),
            Arc::new(InMemoryHostIoTranscript::recording()),
        );
        assert_eq!(orchestrated_console(&result), public_output, "{expression}");
    }
}

/// Native aggregate reads use the same first-owning-property provenance as
/// indexed reads, including inherited Secret elements and Public own shadows.
#[test]
fn inherited_array_elements_cannot_launder_secrets_through_aggregates() {
    const AGGREGATES: [(&str, &str); 4] = [
        ("a.join('|')", "public"),
        ("a.indexOf('missing')", "-1"),
        ("a.includes('missing')", "false"),
        ("a.lastIndexOf('missing')", "-1"),
    ];
    const RECEIVERS: [&str; 2] = [
        "const a = []; a.__proto__ = p; a.length = 1;",
        "const a = Object.create(p, { length: { value: 1 } });",
    ];
    for receiver in RECEIVERS {
        for (expression, public_output) in AGGREGATES {
            let source = format!(
                "const crypto = require('crypto'); const p = []; {receiver} \
                 Reflect.set(p, 0, crypto.randomUUID()); const output = {expression}; \
                 const print = console.log; print(output);"
            );
            let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x11; 16]]));
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
            orchestrator.set_host_io(
                provider.clone(),
                Some(Arc::new(InMemoryHostIoTranscript::recording())),
            );
            let error = orchestrator
                .execute(&crypto_package(&source, true))
                .expect_err("an inherited Secret element must taint the aggregate");
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                        if capability.ends_with(":confidentiality")
                ),
                "{receiver} {expression}: {error:?}"
            );
            assert_eq!(
                provider.calls.load(Ordering::Acquire),
                1,
                "{receiver} {expression}"
            );
            assert!(
                orchestrator.last_failed_console_output().is_empty(),
                "{receiver} {expression}: {:?}",
                orchestrator.last_failed_console_output()
            );

            let source = format!(
                "const p = []; {receiver} p[0] = 'public'; \
                 const output = {expression}; const print = console.log; print(output);"
            );
            let result = execute_crypto(
                &source,
                Arc::new(ScriptedRandomHostIo::never()),
                Arc::new(InMemoryHostIoTranscript::recording()),
            );
            assert_eq!(
                orchestrated_console(&result),
                public_output,
                "{receiver} {expression}"
            );

            // Establish the prototype and own Public element before the Secret
            // source mutates the prototype. Reading the shadow does not inspect
            // the inherited element or depend on secret prototype selection.
            let source = format!(
                "const crypto = require('crypto'); const p = []; {receiver} \
                 Reflect.set(a, 0, 'public'); Reflect.set(p, 0, crypto.randomUUID()); \
                 const output = {expression}; const print = console.log; print(output);"
            );
            let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x11; 16]]));
            let result = execute_crypto(
                &source,
                provider.clone(),
                Arc::new(InMemoryHostIoTranscript::recording()),
            );
            assert_eq!(provider.calls.load(Ordering::Acquire), 1);
            assert_eq!(
                orchestrated_console(&result),
                public_output,
                "Public shadow: {receiver} {expression}"
            );
        }
    }
}

#[test]
fn random_int_rejection_sampling_discards_biased_tail_bd_opsnv() {
    let source = "const crypto = require('crypto'); crypto.randomInt(10);";
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0xff; 6], vec![0; 6]]));
    let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(source, provider.clone(), recorder);
    assert_eq!(orchestrated_console(&result), "");
    assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    assert_eq!(result.host_effect_transcript.len(), 2);
}

#[test]
fn entropy_callbacks_are_err_first_and_deferred_bd_opsnv() {
    let source = r#"
        const crypto = require('crypto');
        const order = [];
        crypto.randomBytes(4, (error, bytes) => {
          if (error !== null || !Buffer.isBuffer(bytes) || bytes.length !== 4) {
            throw new Error('invalid randomBytes callback');
          }
          order.push('bytes');
        });
        crypto.randomInt(3, (error, value) => {
          if (error !== null || !Number.isInteger(value) || value < 0 || value >= 3) {
            throw new Error('invalid randomInt callback');
          }
          order.push('int');
        });
        order.push('sync');
        crypto.randomBytes(0, (error, bytes) => {
          if (error !== null || !Buffer.isBuffer(bytes) || bytes.length !== 0) {
            throw new Error('invalid zero-length randomBytes callback');
          }
          if (order.join(',') !== 'sync,bytes,int') {
            throw new Error(`unexpected callback order: ${order.join(',')}`);
          }
          throw new Error('bd-z1peg entropy callbacks completed in order');
        });
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![1, 2, 3, 4], vec![0; 6]]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider.clone(), Some(recorder_dyn));
    let error = orchestrator
        .execute(&crypto_package(source, true))
        .expect_err("the final I/O callback must publish its success sentinel");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::UncaughtException { value })
            if value == "Error: bd-z1peg entropy callbacks completed in order"
    ));
    assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    assert_eq!(recorder.recorded_entries().len(), 2);
}

#[test]
fn entropy_provider_failures_are_redacted_and_err_first_bd_opsnv() {
    let provider = Arc::new(ScriptedRandomHostIo::denying(2));

    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    let synchronous_recorder: Arc<dyn HostIoRecorder> =
        Arc::new(InMemoryHostIoTranscript::recording());
    orchestrator.set_host_io(provider.clone(), Some(synchronous_recorder));
    let error = orchestrator
        .execute(&crypto_package(
            "const crypto = require('crypto'); crypto.randomUUID();",
            true,
        ))
        .expect_err("a denied synchronous entropy request must throw");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::UncaughtException { value })
            if value == "Error: Cryptographic random source unavailable"
    ));
    assert!(
        !error.to_string().contains("test entropy source denied"),
        "the provider's private denial reason must not cross the guest boundary"
    );

    let callback_source = r#"
        const crypto = require('crypto');
        crypto.randomBytes(4, (error, bytes) => {
          console.log(error.code, error.message, bytes === undefined);
        });
    "#;
    let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(callback_source, provider.clone(), recorder);
    assert_eq!(
        orchestrated_console(&result),
        "ERR_CRYPTO_OPERATION_FAILED Cryptographic random source unavailable true"
    );
    assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    assert!(
        result
            .host_effect_transcript
            .iter()
            .all(|(_, outcome)| outcome.is_err())
    );
}

#[test]
fn entropy_recording_replays_exact_bytes_without_live_provider_bd_opsnv() {
    let source = r#"
        const crypto = require('crypto');
        crypto.randomBytes(4);
        crypto.randomInt(100);
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0xde, 0xad, 0xbe, 0xef],
        vec![0, 0, 0, 0, 0, 42],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
    let recorded = execute_crypto(source, provider.clone(), recorder_dyn);
    assert_eq!(orchestrated_console(&recorded), "");
    assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    assert_eq!(
        recorded.host_effect_transcript,
        vec![
            (
                HostIoRequest::RandomRead { byte_len: 4 },
                Ok(HostIoResponse::RandomRead {
                    bytes: vec![0xde, 0xad, 0xbe, 0xef],
                }),
            ),
            (
                HostIoRequest::RandomRead { byte_len: 6 },
                Ok(HostIoResponse::RandomRead {
                    bytes: vec![0, 0, 0, 0, 0, 42],
                }),
            ),
        ]
    );

    let replay = Arc::new(InMemoryHostIoTranscript::replaying(
        recorded.host_effect_transcript.clone(),
    ));
    let replay_dyn: Arc<dyn HostIoRecorder> = replay.clone();
    let never_provider = Arc::new(ScriptedRandomHostIo::never());
    let replayed = execute_crypto(source, never_provider.clone(), replay_dyn);
    assert_eq!(orchestrated_console(&replayed), "");
    assert_eq!(never_provider.calls.load(Ordering::Acquire), 0);
    assert_eq!(
        replayed.host_effect_transcript,
        recorded.host_effect_transcript
    );
}

#[test]
fn entropy_replay_rejects_request_divergence_and_unused_suffix_bd_opsnv() {
    let transcript = vec![
        (
            HostIoRequest::RandomRead { byte_len: 4 },
            Ok(HostIoResponse::RandomRead {
                bytes: vec![1, 2, 3, 4],
            }),
        ),
        (
            HostIoRequest::RandomRead { byte_len: 6 },
            Ok(HostIoResponse::RandomRead { bytes: vec![0; 6] }),
        ),
    ];

    let divergent = Arc::new(InMemoryHostIoTranscript::replaying(transcript.clone()));
    let divergent_dyn: Arc<dyn HostIoRecorder> = divergent.clone();
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(Arc::new(ScriptedRandomHostIo::never()), Some(divergent_dyn));
    let error = orchestrator
        .execute(&crypto_package(
            "const crypto = require('crypto'); crypto.randomBytes(5);",
            true,
        ))
        .expect_err("a changed entropy byte count must diverge before live dispatch");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::UncaughtException { value })
            if value == "Error: Cryptographic random source unavailable"
    ));
    assert!(matches!(
        divergent.finish_execution(),
        Err(HostIoError::SandboxViolation { detail })
            if detail.contains("host I/O replay divergence at index 0")
    ));

    let suffix: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::replaying(transcript));
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(Arc::new(ScriptedRandomHostIo::never()), Some(suffix));
    let error = orchestrator
        .execute(&crypto_package(
            "const crypto = require('crypto'); crypto.randomBytes(4);",
            true,
        ))
        .expect_err("unused entropy replay suffix must fail finalization");
    assert!(error.to_string().contains("unused transcript entries"));
}

#[test]
fn missing_random_read_capability_prevents_provider_dispatch_bd_opsnv() {
    for byte_len in [0, 4] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0; byte_len]]));
        let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(provider.clone(), Some(recorder));
        let error = orchestrator
            .execute(&crypto_package(
                &format!("const crypto = require('crypto'); crypto.randomBytes({byte_len});"),
                false,
            ))
            .expect_err("random_read must be an explicit package grant");
        assert_eq!(provider.calls.load(Ordering::Acquire), 0);
        match error.primary_error() {
            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                if capability == "random_read" => {}
            other => panic!(
                "missing random_read authority returned an unexpected error for {byte_len} bytes: {other:?}"
            ),
        }
    }
}

#[test]
fn computed_escaped_and_excluded_fluent_crypto_objects_cannot_dynamic_dispatch() {
    for source in [
        "const c=require('crypto'); const h=c.createHash('sha256'); h['update']('x');",
        "const c=require('crypto'); const h=c.createHash('sha256'); function id(x){return x} const e=id(h); e.update('x');",
        "const c=require('crypto'); const d=c.createDecipheriv('aes-256-gcm',Buffer.alloc(32),Buffer.alloc(12)); d.setAuthTag(Buffer.alloc(16)).final();",
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("call")
                || error.contains("function")
                || error.contains("undefined")
                || error.contains("ambient")
                || error.contains("capability"),
            "rejected crypto-object use unexpectedly escaped the finite dispatch boundary for {source:?}: {error}"
        );
    }
}

#[test]
fn generate_key_pair_sync_ed25519_consumes_one_typed_entropy_effect_bd_53l89() {
    let source = r#"
        const crypto = require('crypto');
        const pair = crypto.generateKeyPairSync('ed25519', {});
        if (!pair.publicKey || !pair.privateKey || pair.publicKey === pair.privateKey) {
            throw new Error('generateKeyPairSync must return separate public and private keys');
        }
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x42; 32]]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
    let result = execute_crypto(source, provider.clone(), recorder_dyn);

    assert_eq!(orchestrated_console(&result), "");
    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert_eq!(
        result.host_effect_transcript,
        vec![(
            HostIoRequest::RandomRead { byte_len: 32 },
            Ok(HostIoResponse::RandomRead {
                bytes: vec![0x42; 32]
            })
        )]
    );
}

#[test]
fn ed25519_generation_is_deterministic_under_identical_entropy_bd_53l89() {
    // Contract §2: identical provider captures must drive identical
    // pipelines. Private key material never egresses (§3), so the observable
    // identity is the full host-effect transcript plus clean completion.
    let source = r#"
        const crypto = require('crypto');
        crypto.generateKeyPairSync('ed25519');
    "#;
    let run = || {
        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x11; 32]]));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());
        let result = execute_crypto(source, provider.clone(), recorder);
        assert_eq!(provider.calls.load(Ordering::Acquire), 1);
        result.host_effect_transcript
    };
    assert_eq!(run(), run());
}

#[test]
fn generate_key_pair_sync_rejects_unknown_algorithms_and_invalid_options_bd_53l89() {
    for (kind, expected) in [
        (
            "nope",
            "The argument 'type' must be a supported key type. Received 'nope'",
        ),
        ("rsa-pss", "Key pairs of the type rsa-pss are not supported"),
    ] {
        let unknown =
            eval_crypto_error(&format!("require('crypto').generateKeyPairSync('{kind}');"));
        assert!(unknown.contains(expected), "{kind}: {unknown:?}");
    }

    // Node 22 takes `null` apart; the fixtures `error_stacks/crypto_codes` have
    // what each release says.
    let options = eval_crypto_error("require('crypto').generateKeyPairSync('ed25519', 5);");
    assert!(
        options
            .contains("The \"options\" argument must be of type object. Received type number (5)"),
        "non-object options must be refused, got {options:?}"
    );
}

#[test]
fn standard_ec_key_pair_options_and_separate_handles_execute_bd_53l89() {
    let source = r#"
        const crypto = require('crypto');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
            namedCurve: 'prime256v1',
            paramEncoding: 'named',
            publicKeyEncoding: null,
            privateKeyEncoding: undefined
        });
        const data = Buffer.from('P-256 key objects');
        const signature = crypto.sign('sha256', data, privateKey);
        crypto.verify('sha256', data, publicKey, signature);
        crypto.verify('sha256', data, privateKey, signature);
        console.log('key-objects-ok');
    "#;
    // Zero and all-ones scalars are outside [1, n-1]. All three attempts
    // must go through the same ordered, typed entropy journal.
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0; 32],
        vec![0xff; 32],
        vec![0x42; 32],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(source, provider.clone(), recorder.clone());
    assert_eq!(orchestrated_console(&result), "key-objects-ok");
    assert_eq!(provider.calls.load(Ordering::Acquire), 3);
    assert_eq!(result.host_effect_transcript, recorder.recorded_entries());
    assert_eq!(
        result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.clone())
            .collect::<Vec<_>>(),
        vec![HostIoRequest::RandomRead { byte_len: 32 }; 3]
    );
}

#[test]
fn key_generation_observes_inherited_and_proxy_options_before_entropy_bd_53l89() {
    let source = r#"
        const crypto = require('crypto');
        const visits = [];
        const inherited = {
            get publicKeyEncoding() { visits.push('public'); return null; },
            get privateKeyEncoding() { visits.push('private'); return undefined; },
            get namedCurve() { visits.push('curve'); return 'prime256v1'; },
            get paramEncoding() { visits.push('parameters'); return null; }
        };
        const options = new Proxy(Object.create(inherited), {
            get(target, key, receiver) {
                visits.push('get:' + key);
                return Reflect.get(target, key, receiver);
            }
        });
        const pair = crypto.generateKeyPairSync('ec', options);
        if (visits.join(',') !==
            'get:publicKeyEncoding,public,get:privateKeyEncoding,private,get:namedCurve,curve,get:paramEncoding,parameters') {
            throw new Error('incorrect key-generation option observation order');
        }
        const signature = crypto.sign('sha256', Buffer.from('options'), pair.privateKey);
        crypto.verify('sha256', Buffer.from('options'), pair.publicKey, signature);
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x42; 32]]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(source, provider.clone(), recorder);
    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert_eq!(result.host_effect_transcript.len(), 1);
}

#[test]
fn invalid_key_options_and_throwing_getters_do_not_consume_entropy_bd_53l89() {
    for (expression, expected) in [
        (
            "crypto.generateKeyPairSync('ed25519', null)",
            "Cannot destructure property 'publicKeyEncoding' of 'options' as it is null.",
        ),
        (
            "crypto.generateKeyPairSync('ed25519', [])",
            "The \"options\" argument must be of type object. Received an instance of Array",
        ),
        ("crypto.generateKeyPairSync('ec', {})", "namedCurve"),
        (
            "crypto.generateKeyPairSync('ec', { namedCurve: 'P-521' })",
            "Only the named curves P-256 and P-384 are supported",
        ),
        (
            "crypto.generateKeyPairSync('ec', { namedCurve: 'nope' })",
            "Invalid EC curve name",
        ),
        (
            "crypto.generateKeyPairSync('rsa')",
            "The \"options\" argument must be of type object. Received undefined",
        ),
        (
            "crypto.generateKeyPairSync('ec')",
            "The \"options\" argument must be of type object. Received undefined",
        ),
        (
            "crypto.generateKeyPairSync('rsa', {})",
            "options.modulusLength",
        ),
        (
            "crypto.generateKeyPairSync('rsa', { modulusLength: 256 })",
            "key size too small",
        ),
        (
            "crypto.generateKeyPairSync('rsa', { modulusLength: 16385 })",
            "RSA keys of more than 16384 bits are not supported",
        ),
        (
            "crypto.generateKeyPairSync('rsa', { modulusLength: 1024, publicExponent: 4 })",
            "pub exponent out of range",
        ),
        (
            "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1', paramEncoding: 'explicit' })",
            "named EC parameters",
        ),
        (
            "crypto.generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } })",
            "export is not permitted",
        ),
        (
            "crypto.generateKeyPairSync('ed25519', { get privateKeyEncoding() { throw new Error('option-getter-marker'); } })",
            "option-getter-marker",
        ),
    ] {
        let provider = Arc::new(ScriptedRandomHostIo::never());
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(provider.clone(), Some(recorder.clone()));
        let source = format!("const crypto = require('crypto'); {expression};");
        let error = orchestrator
            .execute(&crypto_package(&source, true))
            .expect_err("invalid options must fail before drawing entropy");
        assert!(
            error.primary_error().to_string().contains(expected),
            "{expression}: expected {expected:?}, got {error:?}"
        );
        assert_eq!(provider.calls.load(Ordering::Acquire), 0);
        assert!(recorder.recorded_entries().is_empty());
    }
}

#[test]
fn public_keys_and_result_containers_cannot_acquire_signing_authority_bd_53l89() {
    for (receiver, refusal) in [
        (
            "pair.publicKey",
            "Invalid key object type public, expected private.",
        ),
        ("pair", "The \"key.key\" property must be"),
        (
            "{ type: 'private', privateKey: pair.privateKey }",
            "The \"key.key\" property must be",
        ),
    ] {
        let error = eval_crypto_error(&format!(
            "const crypto = require('crypto'); \
             const pair = crypto.generateKeyPairSync('ed25519'); \
             crypto.sign(null, Buffer.from('x'), {receiver});"
        ));
        assert!(
            error.contains(refusal),
            "{receiver} must not acquire signing authority: {error}"
        );
    }
}

#[test]
fn separate_key_handles_replay_without_live_entropy_bd_53l89() {
    let source = r#"
        const crypto = require('crypto');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {});
        const signature = crypto.sign(null, Buffer.from('replayed key lifecycle'), privateKey);
        crypto.verify(null, Buffer.from('replayed key lifecycle'), publicKey, signature);
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x42; 32]]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorded = execute_crypto(source, provider.clone(), recorder);
    assert_eq!(provider.calls.load(Ordering::Acquire), 1);

    let replay = Arc::new(InMemoryHostIoTranscript::replaying(
        recorded.host_effect_transcript.clone(),
    ));
    let never = Arc::new(ScriptedRandomHostIo::never());
    let replayed = execute_crypto(source, never.clone(), replay);
    assert_eq!(never.calls.load(Ordering::Acquire), 0);
    assert_eq!(
        replayed.host_effect_transcript,
        recorded.host_effect_transcript
    );

    // ExecutionOrchestrator::execute finalizes the replay transcript itself,
    // so an unconsumed trailing entry must fail closed.
    let mut padded = recorded.host_effect_transcript;
    padded.push((
        HostIoRequest::RandomRead { byte_len: 32 },
        Ok(HostIoResponse::RandomRead {
            bytes: vec![0x99; 32],
        }),
    ));
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(
        Arc::new(ScriptedRandomHostIo::never()),
        Some(Arc::new(InMemoryHostIoTranscript::replaying(padded))),
    );
    assert!(
        orchestrator.execute(&crypto_package(source, true)).is_err(),
        "unused replay entropy suffix must be rejected"
    );
}

/// Evaluate one crypto source with a never-serving random provider and return
/// the primary failure text (typed errors surface before any entropy draw).
fn eval_crypto_error(source: &str) -> String {
    // Sources may include generateKeyPairSync, which legitimately draws the
    // scripted entropy; never() would panic on that legal call.
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0x42; 32],
        vec![0x42; 32],
        vec![0x42; 32],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider, Some(recorder));
    let error = orchestrator
        .execute(&crypto_package(source, true))
        .expect_err("expected the source to fail");
    format!("{}", error.primary_error())
}

#[test]
fn ed25519_sign_verify_roundtrip_executes_both_paths_bd_53l89() {
    // §6: verdicts consume the Secret-labeled signature, so guest-side
    // branching or logging is implicit-flow-refused. This script proves the
    // accept and reject paths execute end-to-end; semantic correctness of
    // accept/tamper/length lives in the pure-layer unit tests inside
    // baseline_interpreter.rs.
    let source = r#"
        const crypto = require('crypto');
        const pair = crypto.generateKeyPairSync('ed25519');
        const message = Buffer.from('franken engine signs');
        const tamperedMessage = Buffer.from('franken engine signS');
        const signature = crypto.sign(null, message, pair.privateKey);
        crypto.verify(null, message, pair.publicKey, signature);
        crypto.verify(null, message, pair.privateKey, signature);
        crypto.verify(null, tamperedMessage, pair.publicKey, signature);
        console.log('roundtrip-ok');
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x42; 32]]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(source, provider.clone(), recorder);
    assert_eq!(orchestrated_console(&result), "roundtrip-ok");
}

#[test]
fn streaming_p256_sign_verify_chains_and_replay_bd_53l89() {
    // The private key, signature and verdict remain Secret. The unit tests
    // assert their values; this exercises real parsing, lowering, hostcall
    // authorization, binary encodings, retained state and replay together.
    let source = r#"
        const crypto = require('node:crypto');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
            namedCurve: 'prime256v1'
        });
        const signer = crypto.createSign('SHA256');
        signer.update('61', 'hex');
        const signature = signer.update(Buffer.from('bc')).sign(privateKey, 'base64');
        const verifier = crypto.createVerify('RSA-SHA256');
        verifier.update('a');
        verifier.update('bc').verify(publicKey, signature, 'base64');
        crypto.createVerify('sha256').update('changed').verify(privateKey, signature, 'base64');
        const detached = crypto.sign('sha256', Buffer.from('abc'), privateKey);
        crypto.createVerify('sha256').update('abc').verify(publicKey, detached);
        const streamed = crypto.createSign('sha256').update('abc').sign(privateKey);
        crypto.verify('sha256', Buffer.from('abc'), publicKey, streamed);
        console.log('streaming-signatures-ok');
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x42; 32]]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorded = execute_crypto(source, provider.clone(), recorder);
    assert_eq!(orchestrated_console(&recorded), "streaming-signatures-ok");
    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert_eq!(recorded.host_effect_transcript.len(), 1);

    let never = Arc::new(ScriptedRandomHostIo::never());
    let replay = Arc::new(InMemoryHostIoTranscript::replaying(
        recorded.host_effect_transcript.clone(),
    ));
    let replayed = execute_crypto(source, never.clone(), replay);
    assert_eq!(never.calls.load(Ordering::Acquire), 0);
    assert_eq!(orchestrated_console(&replayed), "streaming-signatures-ok");
    assert_eq!(
        replayed.host_effect_transcript,
        recorded.host_effect_transcript
    );
}

#[test]
fn streaming_p256_lifecycle_and_key_errors_bd_53l89() {
    for (body, expected) in [
        ("crypto.createSign('not-a-digest');", "Invalid digest"),
        (
            "crypto.createSign('sha512').update('abc').sign({ key: pair.privateKey, dsaEncoding: 'x' });",
            "The property 'options.dsaEncoding' is invalid. Received 'x'",
        ),
        (
            "crypto.createSign('sha256').update('abc').sign(pair.publicKey);",
            "Invalid key object type public, expected private.",
        ),
        (
            "const s = crypto.createSign('sha256'); s.sign(pair.privateKey); s.update('late');",
            "Not initialised",
        ),
        (
            "const s = crypto.createSign('sha256'); s.sign(pair.privateKey); s.sign(pair.privateKey);",
            "Not initialised",
        ),
        (
            "const sig = crypto.createSign('sha256').update('other').sign(pair.privateKey); const v = crypto.createVerify('sha256'); v.verify(pair.publicKey, sig); v.update('late');",
            "Not initialised",
        ),
        (
            "const s = crypto.createSign('sha256'); s.sign(pair.privateKey, 'unknown');",
            "Unknown encoding",
        ),
    ] {
        let error = eval_crypto_error(&format!(
            "const crypto = require('crypto'); \
             const pair = crypto.generateKeyPairSync('ec', {{ namedCurve: 'prime256v1' }}); \
             {body}"
        ));
        assert!(
            error.contains(expected),
            "{body}: expected {expected:?}, got {error}"
        );
    }
}

#[test]
fn streaming_p256_signature_and_verdict_cannot_cross_console_bd_53l89() {
    for output in ["signature", "verdict"] {
        let source = format!(
            "const crypto = require('crypto'); \
             const pair = crypto.generateKeyPairSync('ec', {{ namedCurve: 'prime256v1' }}); \
             const signature = crypto.createSign('sha256').update('abc').sign(pair.privateKey); \
             const verdict = crypto.createVerify('sha256').update('abc').verify(pair.publicKey, signature); \
             console.log({output});"
        );
        let never = Arc::new(ScriptedRandomHostIo::never());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(never.clone(), None);
        let error = orchestrator
            .execute(&crypto_package(&source, true))
            .expect_err("streaming signatures and verdicts retain the private-key label");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Lowering(lowering_error)
                    if matches!(lowering_error.as_ref(), LoweringPipelineError::UnauthorizedFlow {
                        source_label: Label::Secret, sink_clearance: Label::Internal, ..
                    })
            ),
            "{output}: expected Secret-to-Internal refusal, got {error:?}"
        );
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
    }

    let source = "const crypto = require('crypto'); \
        const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }); \
        const signer = crypto.createSign('sha256'); signer.update('abc'); \
        signer.sign(pair.privateKey); \
        try { signer.update('late'); } catch (error) { console.log(error); }";
    let never = Arc::new(ScriptedRandomHostIo::never());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(never.clone(), None);
    let error = orchestrator
        .execute(&crypto_package(source, true))
        .expect_err("a finalized context's exception retains the signing-key provenance");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Lowering(lowering_error)
                if matches!(lowering_error.as_ref(), LoweringPipelineError::UnauthorizedFlow {
                    source_label: Label::Secret, sink_clearance: Label::Internal, ..
                })
        ),
        "expected retained Secret lifecycle on catch, got {error:?}"
    );
    assert_eq!(never.calls.load(Ordering::Acquire), 0);
}

#[test]
fn streaming_p256_contexts_require_builtin_but_no_entropy_grant_bd_53l89() {
    let source = "const crypto = require('crypto'); \
        const s = crypto.createSign('sha256'); s.update('abc'); \
        const v = crypto.createVerify('sha256'); v.update('abc'); \
        console.log('contexts-without-entropy');";
    let never = Arc::new(ScriptedRandomHostIo::never());
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(never.clone(), Some(recorder.clone()));
    let result = orchestrator
        .execute(&crypto_package(source, false))
        .expect("context allocation and update only exercise builtin authority");
    assert_eq!(orchestrated_console(&result), "contexts-without-entropy");
    assert_eq!(never.calls.load(Ordering::Acquire), 0);
    assert!(recorder.recorded_entries().is_empty());

    let mut package = crypto_package("require('crypto').createSign('sha256');", false);
    package.capabilities.clear();
    let mut denied = ExecutionOrchestrator::new(OrchestratorConfig::default());
    denied.set_host_io(never.clone(), None);
    assert!(
        denied.execute(&package).is_err(),
        "the factory cannot bypass builtin authorization"
    );
    assert_eq!(never.calls.load(Ordering::Acquire), 0);
}

#[test]
fn ed25519_signature_is_never_public_bd_53l89() {
    // Contract §6: a signature is derivative of Secret-floor key material, so
    // even over a Public message its label is at least Secret and console
    // (Internal clearance) must refuse it at lowering time.
    let source = "const crypto=require('crypto'); \
        const pair=crypto.generateKeyPairSync('ed25519'); \
        const signature=crypto.sign(null, Buffer.from('x'), pair.privateKey); \
        console.log(signature);";
    let provider = Arc::new(ScriptedRandomHostIo::never());
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider, Some(recorder));
    let error = orchestrator
        .execute(&crypto_package(source, true))
        .expect_err("a Secret-labeled signature must not reach an Internal sink");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Lowering(lowering_error)
                if matches!(
                    lowering_error.as_ref(),
                    LoweringPipelineError::UnauthorizedFlow {
                        source_label: Label::Secret,
                        sink_clearance: Label::Internal,
                        ..
                    }
                )
        ),
        "expected UnauthorizedFlow Secret->Internal, got {error:?}"
    );
}

#[test]
fn ed25519_sign_rejects_non_null_algorithm_and_foreign_keys_bd_53l89() {
    let algorithm_error = eval_crypto_error(
        "const pair = require('crypto').generateKeyPairSync('ed25519'); require('crypto').sign('sha256', Buffer.from('x'), pair.privateKey);",
    );
    assert!(
        algorithm_error.contains("error:1C80007A:Provider routines::invalid digest"),
        "non-null Ed25519 algorithm must be refused, got {algorithm_error:?}"
    );

    let foreign_key = eval_crypto_error("require('crypto').sign(null, Buffer.from('x'), {});");
    assert!(
        foreign_key.contains("The \"key.key\" property must be of type string"),
        "an object without a key must be refused, got {foreign_key:?}"
    );
}

#[test]
fn key_object_metadata_properties_and_sha256_case_aliases_bd_53l89() {
    let source = r#"
        const crypto = require('crypto');
        const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        if (ec.publicKey.type !== 'public' || ec.privateKey.type !== 'private') {
            throw new Error('unexpected ec key types');
        }
        if (ec.publicKey.asymmetricKeyType !== 'ec' || ec.privateKey.asymmetricKeyType !== 'ec') {
            throw new Error('unexpected ec asymmetricKeyType');
        }
        if (Object.keys(ec.publicKey).length !== 0 || Object.keys(ec.privateKey).length !== 0) {
            throw new Error('KeyObject metadata properties must be non-enumerable');
        }
        if (!('type' in ec.publicKey) || !('asymmetricKeyType' in ec.publicKey)) {
            throw new Error('KeyObject metadata properties must exist');
        }
        if (Reflect.set(ec.publicKey, 'type', 'private') !== false || ec.publicKey.type !== 'public') {
            throw new Error('KeyObject.type must be non-writable');
        }
        const data = Buffer.from('signed payload');
        const sigUpper = crypto.sign('SHA256', data, ec.privateKey);
        const sigLower = crypto.sign('sha256', data, ec.privateKey);
        if (!sigUpper.equals(sigLower)) {
            throw new Error('RFC 6979 P-256 signatures must match across SHA256 casing aliases');
        }
        if (!crypto.verify('SHA-256', data, ec.publicKey, sigUpper)) {
            throw new Error('verify must accept SHA-256 alias');
        }

        const ed = crypto.generateKeyPairSync('ed25519');
        if (ed.publicKey.type !== 'public' || ed.privateKey.type !== 'private') {
            throw new Error('unexpected ed25519 key types');
        }
        if (ed.publicKey.asymmetricKeyType !== 'ed25519' || ed.privateKey.asymmetricKeyType !== 'ed25519') {
            throw new Error('unexpected ed25519 asymmetricKeyType');
        }
        if (Object.keys(ed.publicKey).length !== 0) {
            throw new Error('ed25519 KeyObject metadata properties must be non-enumerable');
        }
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0x42; 32],
        vec![0x24; 32],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(source, provider.clone(), recorder.clone());
    assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    assert_eq!(result.host_effect_transcript, recorder.recorded_entries());
    assert_eq!(result.host_effect_transcript.len(), 2);
}

/// Runs a CommonJS program that may load modules. `random` answers its requests
/// for random bytes in order.
fn run_commonjs(source: &str, random: Vec<Vec<u8>>) -> Result<String, (OrchestratorError, usize)> {
    let mut package = crypto_package(source, true);
    package.capabilities.push("module_load".to_string());
    package.capabilities.push("console".to_string());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        parse_goal: ParseGoal::Script,
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    });
    orchestrator.set_host_io(
        Arc::new(ScriptedRandomHostIo::bytes(random)),
        Some(Arc::new(InMemoryHostIoTranscript::recording())),
    );
    match orchestrator.execute(&package) {
        Ok(result) => Ok(orchestrated_console(&result)),
        Err(error) => Err((error, orchestrator.last_failed_console_output().len())),
    }
}

/// The bytes are secret. That there are as many as the program asked for, and
/// that the call succeeded, is not.
#[test]
fn a_program_can_use_random_bytes_without_showing_them() {
    let bytes = |count: usize| (0..count).map(|_| vec![0x5a; 4]).collect::<Vec<_>>();
    for (source, draws, expected) in [
        (
            "const b = crypto.randomBytes(4); console.log(b.length, Buffer.isBuffer(b));",
            1,
            "4 true",
        ),
        (
            "crypto.randomBytes(4, (e, b) => { if (e) throw e; console.log(b.length); });",
            1,
            "4",
        ),
        (
            "const { promisify } = require('util'); \
             promisify(crypto.randomBytes)(4).then((b) => console.log(b.length));",
            1,
            "4",
        ),
        (
            "new Promise((ok, no) => crypto.randomBytes(4, (e, b) => (e ? no(e) : ok(b)))) \
             .then((b) => console.log('made', b.length));",
            1,
            "made 4",
        ),
        (
            "const own = Buffer.alloc(4); crypto.randomFillSync(own); crypto.randomFillSync(own); \
             console.log(own.length);",
            2,
            "4",
        ),
        (
            "const own = Buffer.alloc(4); crypto.randomFill(own, (e, b) => { \
             console.log(e, b === own); crypto.randomFill(own, (e, b) => { \
             if (e) throw e; Promise.resolve(b).then(() => console.log('twice')); }); }); \
             console.log('first');",
            2,
            "first\nnull true\ntwice",
        ),
        (
            "const own = Buffer.alloc(8, 7); crypto.randomFill(own, 4, (e, b) => { \
             console.log(crypto.timingSafeEqual === undefined, b.length); }); \
             crypto.randomFill(new Uint32Array(4), 3, 1, (e, words) => \
             console.log(words.length, words.constructor.name));",
            2,
            "false 8\n4 Uint32Array",
        ),
        (
            "for (const rest of [[], [1], [0, 4], [0, 4, 'no']]) try { \
             crypto.randomFill(Buffer.alloc(4), ...rest); } catch (e) { console.log(e.name, e.code); }",
            0,
            "TypeError ERR_INVALID_ARG_TYPE\nTypeError ERR_INVALID_ARG_TYPE\n\
             TypeError ERR_INVALID_ARG_TYPE\nTypeError ERR_INVALID_ARG_TYPE",
        ),
        (
            "Promise.resolve().then(() => crypto.randomBytes(4, () => {})) \
             .then((made) => console.log(made));",
            1,
            "undefined",
        ),
        // A place and a size count elements.
        (
            "const words = new Uint32Array(4); crypto.randomFillSync(words, 3); \
             const raw = new ArrayBuffer(8); crypto.randomFillSync(raw, 1, 4); \
             console.log('filled'); const bytes = new Uint8Array(raw); \
             if (words[2] !== 0 || words[3] !== 0x5a5a5a5a || bytes[0] || !bytes[1] || !bytes[4] \
             || bytes[5]) throw new Error('wrong place');",
            2,
            "filled",
        ),
        (
            "const four = Buffer.alloc(4); const words = new Uint32Array(4); const done = () => {}; \
             for (const wrong of [() => crypto.randomBytes(-1), () => crypto.randomBytes('4'), \
             () => crypto.randomBytes(1e10), () => crypto.randomBytes(4, 5), \
             () => crypto.randomFillSync(words, 100), () => crypto.randomFillSync(words, 2, 3), \
             () => crypto.randomFillSync(four, 1, 3.5), () => crypto.randomFill([1], done), \
             () => crypto.randomFill(four, undefined, 1, done), \
             () => crypto.randomFill(four, 0, NaN, done), \
             () => crypto.randomFill(four, 0, 1, 'x')]) \
             try { wrong(); console.log('nothing thrown'); } catch (e) { console.log(e.code, e.message); }",
            0,
            concat!(
                "ERR_OUT_OF_RANGE The value of \"size\" is out of range. It must be >= 0 && <= 2147483647. Received -1\n",
                "ERR_INVALID_ARG_TYPE The \"size\" argument must be of type number. Received type string ('4')\n",
                "ERR_OUT_OF_RANGE The value of \"size\" is out of range. It must be >= 0 && <= 2147483647. Received 10_000_000_000\n",
                "ERR_INVALID_ARG_TYPE The \"callback\" argument must be of type function. Received type number (5)\n",
                "ERR_OUT_OF_RANGE The value of \"offset\" is out of range. It must be >= 0 && <= 16. Received 400\n",
                "ERR_OUT_OF_RANGE The value of \"size + offset\" is out of range. It must be <= 16. Received 20\n",
                "ERR_OUT_OF_RANGE The value of \"size + offset\" is out of range. It must be <= 4. Received 4.5\n",
                "ERR_INVALID_ARG_TYPE The \"buf\" argument must be an instance of ArrayBuffer or ArrayBufferView. Received an instance of Array\n",
                "ERR_INVALID_ARG_TYPE The \"offset\" argument must be of type number. Received undefined\n",
                "ERR_OUT_OF_RANGE The value of \"size\" is out of range. It must be >= 0 && <= 2147483647. Received NaN\n",
                "ERR_INVALID_ARG_TYPE The \"callback\" argument must be of type function. Received type string ('x')",
            ),
        ),
        // These are Node 26's lengths. Before it `getCipherInfo` has 2, and in
        // Node 22 `hash` has 2; this engine does not tell them apart yet
        // (bd-ltxwg).
        (
            "console.log(Object.keys(crypto).filter((k) => typeof crypto[k] === 'function') \
             .map((k) => k + crypto[k].length).sort().join());",
            0,
            "Cipheriv4,Decipheriv4,Hash2,Hmac3,KeyObject2,Sign2,Verify2,createCipheriv4,createDecipheriv4,createHash2,createHmac3,createPrivateKey1,createPublicKey1,createSecretKey2,createSign2,createVerify2,generateKeyPairSync2,getCipherInfo1,getCiphers0,getHashes0,getRandomValues1,hash3,hkdf6,hkdfSync5,pbkdf26,pbkdf2Sync5,randomBytes2,randomFill4,randomFillSync1,randomInt3,randomUUID1,scrypt4,scryptSync3,sign4,timingSafeEqual0,verify5",
        ),
    ] {
        let source = format!("const crypto = require('crypto'); {source}");
        let printed = run_commonjs(&source, bytes(draws))
            .unwrap_or_else(|(error, _)| panic!("{source}: {error}"));
        assert_eq!(printed, expected, "{source}");
    }
    for shown in [
        "console.log(crypto.randomBytes(4)[0]);",
        "crypto.randomBytes(4, (e, b) => console.log(b.toString('hex')));",
        "crypto.randomBytes(4, (e, b) => { if (b[0] & 1) console.log('odd'); else console.log('even'); });",
        "const own = Buffer.alloc(4); crypto.randomFill(own, () => console.log(own));",
        "const own = Buffer.alloc(4); crypto.randomFill(own, () => {}); console.log(own[3]);",
        "crypto.randomFill(new Uint8Array(4), (e, b) => console.log(b.join()));",
        "crypto.randomInt(9, (e, n) => console.log(n));",
        "const own = Buffer.alloc(4); crypto.randomFillSync(own); \
         console.log([1, 2, 3].slice(own[0] & 1).length);",
    ] {
        let source = format!("const crypto = require('crypto'); {shown}");
        let draw = if shown.contains("randomInt") {
            vec![vec![0; 6]]
        } else {
            bytes(1)
        };
        let (error, printed) = run_commonjs(&source, draw).expect_err(shown);
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.ends_with(":confidentiality")
            ),
            "{shown}: {error:?}"
        );
        assert_eq!(printed, 0, "{shown}");
    }
}

/// Keys of RFC 6979 (P-256) and RFC 8032 (Ed25519) and small helpers.
const KEYS: &str = r#"
const crypto = require('crypto');
const { KeyObject, createSecretKey, createPrivateKey, createPublicKey } = crypto;
const ecJwk = { kty: 'EC', x: 'YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y', y: 'eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk', crv: 'P-256', d: 'ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE' };
const edJwk = { kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo', d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A' };
const ec = createPrivateKey({ key: ecJwk, format: 'jwk' });
const ed = createPrivateKey({ key: edJwk, format: 'jwk' });
const ecOpen = createPublicKey(ec);
const edOpen = createPublicKey(ed);
const pem = ec.export({ type: 'pkcs8', format: 'pem' });
const openPem = ecOpen.export({ type: 'spki', format: 'pem' });
const der = ec.export({ type: 'pkcs8', format: 'der' });
const secret = createSecretKey('top', 'utf8');
const text = Buffer.from('text');
const signed = (key) => crypto.sign('sha256', text, key);
const holds = (key, signature) => crypto.verify('sha256', text, key, signature);
const getter = (owner, name) => Object.getOwnPropertyDescriptor(owner, name).get;
const chain = (value) => {
  const names = [];
  for (let p = Object.getPrototypeOf(value); names.at(-1) !== 'KeyObject2'; p = Object.getPrototypeOf(p)) names.push(p.constructor.name + p.constructor.length);
  return names.join();
};
"#;

/// Each program line is followed by what Node 26.15.1 answers.
fn answers_like_node(table: &str) {
    let lines: Vec<_> = table.trim().lines().collect();
    let mut source = format!(
        "{KEYS}\nconst show = (run) => {{ let text; try {{ text = String(run()); }} catch (error) \
         {{ text = error.name + ' ' + error.code + ' ' + error.message; }} \
         console.log(text.replaceAll('\\n', '\\\\n')); }};\n"
    );
    for row in lines.as_chunks::<2>().0 {
        source += &format!("show(() => {});\n", row[0]);
    }
    let printed =
        run_commonjs(&source, Vec::new()).unwrap_or_else(|(error, _)| panic!("{error:?}"));
    let printed: Vec<_> = printed.lines().collect();
    assert_eq!(printed.len() * 2, lines.len());
    let wrong: Vec<_> = lines
        .as_chunks::<2>()
        .0
        .iter()
        .zip(printed)
        .filter(|(row, printed)| row[1].trim_start() != *printed)
        .map(|(row, printed)| format!("{}\n  Node {}\n  here {printed}", row[0], row[1].trim()))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// bd-8m6rw. What a key object is and shows. A program cannot make one of its own.
#[test]
fn the_classes_of_keys_match_node() {
    answers_like_node(
        r#"
[secret.type, secret.symmetricKeySize, secret.asymmetricKeyType, secret.asymmetricKeyDetails].join()
    secret,3,,
[ec.type, ecOpen.type, ec.asymmetricKeyType, edOpen.asymmetricKeyType, ec.symmetricKeySize].join()
    private,public,ec,ed25519,
JSON.stringify([ecOpen.asymmetricKeyDetails, ed.asymmetricKeyDetails])
    [{"namedCurve":"prime256v1"},{}]
chain(secret) + ' ' + chain(ec) + ' ' + chain(edOpen)
    SecretKeyObject1,KeyObject2 PrivateKeyObject1,AsymmetricKeyObject0,KeyObject2 PublicKeyObject1,AsymmetricKeyObject0,KeyObject2
[secret, ec, edOpen, {}].map((key) => key instanceof KeyObject).join()
    true,true,true,false
Object.getPrototypeOf(secret.constructor) === KeyObject && Object.getPrototypeOf(Object.getPrototypeOf(ec.constructor)) === KeyObject
    true
JSON.stringify([Object.getOwnPropertyNames(ec), Object.getOwnPropertyNames(Object.getPrototypeOf(secret)), { ec, secret }])
    [[],["constructor","symmetricKeySize","export"],{"ec":{},"secret":{}}]
['type', 'equals'].map((name) => { const d = Object.getOwnPropertyDescriptor(KeyObject.prototype, name); return [d.enumerable, d.configurable, d.writable, (d.get || d.value).name, (d.get || d.value).length].join(':'); }).join()
    false:true::get type:0,false:true:true:equals:1
Object.prototype.toString.call(ec) + JSON.stringify(Object.getOwnPropertyDescriptor(KeyObject.prototype, Symbol.toStringTag))
    [object KeyObject]{"value":"KeyObject","writable":false,"enumerable":false,"configurable":true}
{ { ec.type = 'x'; }; return ec.type; }
    private
typeof globalThis.KeyObject
    undefined
new KeyObject('x', {})
    TypeError ERR_INVALID_ARG_VALUE The argument 'type' is invalid. Received 'x'
new KeyObject('secret')
    TypeError ERR_INVALID_ARG_TYPE The "handle" argument must be of type object. Received undefined
new (secret.constructor)()
    TypeError ERR_INVALID_ARG_TYPE The "handle" argument must be of type object. Received undefined
KeyObject('secret')
    TypeError undefined Class constructor KeyObject cannot be invoked without 'new'
{ class Mine extends KeyObject {}; return new Mine('secret', 5); }
    TypeError ERR_INVALID_ARG_TYPE The "handle" argument must be of type object. Received type number (5)
KeyObject.prototype.type
    TypeError ERR_INVALID_THIS Value of "this" must be of type KeyObject
getter(KeyObject.prototype, 'type').call({ type: 'secret' })
    TypeError ERR_INVALID_THIS Value of "this" must be of type KeyObject
getter(Object.getPrototypeOf(secret), 'symmetricKeySize').call({})
    TypeError ERR_INVALID_THIS Value of "this" must be of type KeyObject
KeyObject.prototype.equals.call({}, ec)
    TypeError ERR_INVALID_THIS Value of "this" must be of type KeyObject
{ const copy = structuredClone(ec); return [copy === ec, copy instanceof KeyObject, copy.type, copy.equals(ec), holds(ecOpen, signed(copy))].join(); }
    false,true,private,true,true
"#,
    );
}

/// bd-8m6rw. PEM, DER, JWK and plain bytes, in and out, and what is refused. The
/// texts with `options.` are those of Node 22, whose names `crypto` has here.
#[test]
fn keys_are_read_and_written_as_in_node() {
    answers_like_node(
        r#"
pem
    -----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFX\nZ7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth\n+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\n-----END PRIVATE KEY-----\n
openPem
    -----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7\nYfps5mliLmDyn7Z5A/4QCLi8maQa6elWKLxk8vGyDC1+n1F3o8KU1EYimQ==\n-----END PUBLIC KEY-----\n
ec.export({ type: 'sec1', format: 'pem' })
    -----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIMmvqdhFunUWa1whV2ex1pNOUMPbNuibEnuKYisSD2choAoGCCqGSM49\nAwEHoUQDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A/4QCLi8\nmaQa6elWKLxk8vGyDC1+n1F3o8KU1EYimQ==\n-----END EC PRIVATE KEY-----\n
ed.export({ type: 'pkcs8', format: 'pem' }) + edOpen.export({ type: 'spki', format: 'pem' })
    -----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n
der.toString('hex')
    308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721a1440342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
ec.export({ type: 'sec1', format: 'der' }).toString('hex')
    30770201010420c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721a00a06082a8648ce3d030107a1440342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
ed.export({ type: 'pkcs8', format: 'der' }).toString('hex') + ' ' + edOpen.export({ type: 'spki', format: 'der' }).toString('hex')
    302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60 302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
JSON.stringify([ec, ecOpen, ed, edOpen, secret].map((key) => key.export({ format: 'jwk' })))
    [{"kty":"EC","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk","crv":"P-256","d":"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE"},{"kty":"EC","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk","crv":"P-256"},{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"},{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},{"kty":"oct","k":"dG9w"}]
[secret.export(), secret.export({}), secret.export({ format: 'buffer' }), createSecretKey('746f70', 'hex').export(), createSecretKey(new Uint8Array([116, 111, 112]).buffer).export()].join()
    top,top,top,top,top
createSecretKey(Buffer.alloc(0)).symmetricKeySize
    0
[createPrivateKey(pem), createPrivateKey(Buffer.from(pem)), createPrivateKey({ key: pem, passphrase: 'unused' }), createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }), createPrivateKey({ key: der, format: 'der', type: 'sec1' }), createPrivateKey(ec.export({ type: 'sec1', format: 'pem' })), createPrivateKey({ key: ec.export({ type: 'sec1', format: 'der' }), format: 'der', type: 'sec1' })].map((key) => key.equals(ec)).join()
    true,true,true,true,true,true,true
[createPublicKey(pem), createPublicKey(openPem), createPublicKey({ key: ec }), createPublicKey({ key: ecOpen.export({ type: 'spki', format: 'der' }), format: 'der', type: 'spki' }), createPublicKey({ key: ecJwk, format: 'jwk' })].map((key) => key.equals(ecOpen)).join()
    true,true,true,true,true
createPrivateKey('note\r\n' + pem.replaceAll('\n', '\r\n') + 'end').equals(ec)
    true
createPrivateKey(pem.replaceAll('\n', '').replace('KEY-----M', 'KEY-----\nM').replace('-----END', '\n-----END')).equals(ec)
    true
createPublicKey({ key: { ...edJwk, x: edJwk.x.replaceAll('_', '/') + '=' }, format: 'jwk' }).equals(edOpen)
    true
[ec.equals(ecOpen), ec.equals(ed), secret.equals(ec), secret.equals(createSecretKey('tip')), secret.equals(createSecretKey('to'))].join()
    false,false,false,false,false
secret.equals('top')
    TypeError ERR_INVALID_ARG_TYPE The "otherKeyObject" argument must be an instance of KeyObject. Received type string ('top')
createPrivateKey(pem.slice(0, 80))
    Error ERR_OSSL_UNSUPPORTED error:1E08010C:DECODER routines::unsupported
createPrivateKey(pem.replaceAll('\n', ''))
    Error ERR_OSSL_UNSUPPORTED error:1E08010C:DECODER routines::unsupported
createPrivateKey(pem.replace('MIG', 'AIG'))
    Error ERR_OSSL_UNSUPPORTED error:1E08010C:DECODER routines::unsupported
createPrivateKey(openPem)
    Error ERR_OSSL_UNSUPPORTED error:1E08010C:DECODER routines::unsupported
createPublicKey('k')
    Error ERR_OSSL_UNSUPPORTED error:1E08010C:DECODER routines::unsupported
createPrivateKey({ key: der, format: 'der' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.type' is invalid. Received undefined
createPublicKey({ key: der, format: 'der', type: 'x' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.type' is invalid. Received 'x'
createPublicKey({ key: pem, format: 'x' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.format' is invalid. Received 'x'
createPrivateKey({ key: pem, passphrase: 5 })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.passphrase' is invalid. Received 5
createPublicKey(null)
    TypeError undefined Cannot destructure property 'key' of 'key' as it is null.
createPublicKey({ key: 'k', format: 'jwk' })
    TypeError ERR_INVALID_ARG_TYPE The "key.key" property must be of type object. Received type string ('k')
createPublicKey(edOpen)
    TypeError ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE Invalid key object type public, expected private.
createPublicKey(secret)
    TypeError ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE Invalid key object type secret, expected private.
createSecretKey(5)
    TypeError ERR_INVALID_ARG_TYPE The "key" argument must be an instance of ArrayBuffer, Buffer, TypedArray, or DataView. Received type number (5)
createSecretKey('top', 'nope')
    TypeError ERR_UNKNOWN_ENCODING Unknown encoding: nope
ec.export()
    TypeError ERR_INVALID_ARG_TYPE The "options" argument must be of type object. Received undefined
ec.export({ type: 'pkcs8' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.format' is invalid. Received undefined
ec.export({ format: 'pem' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.type' is invalid. Received undefined
ecOpen.export({ type: 'pkcs8', format: 'pem' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.type' is invalid. Received 'pkcs8'
ec.export({ type: 'pkcs1', format: 'pem' })
    Error ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS The selected key encoding pkcs1 can only be used for RSA keys.
ed.export({ type: 'sec1', format: 'pem' })
    Error ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS The selected key encoding sec1 can only be used for EC keys.
ec.export({ format: 'jwk', passphrase: 'x' })
    Error ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS The selected key encoding jwk does not support encryption.
secret.export({ format: 'pem' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.format' must be one of: undefined, 'buffer', 'jwk'. Received 'pem'
secret.export(null)
    TypeError ERR_INVALID_ARG_TYPE The "options" argument must be of type object. Received null
"#,
    );
}

#[test]
fn a_malformed_jwk_is_refused_as_in_node() {
    answers_like_node(
        r#"
createPublicKey({ key: {}, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK format
createPublicKey({ key: { kty: 'xx' }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK xx is not a supported JWK key type
createPublicKey({ key: { kty: 'EC' }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK EC key
createPublicKey({ key: { ...ecJwk, crv: 'P-999' }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_CURVE Invalid EC curve name
createPublicKey({ key: { ...ecJwk, x: 'AA' }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK EC key
createPublicKey({ key: { ...ecJwk, y: ecJwk.x }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK EC key
createPrivateKey({ key: { ...ecJwk, d: undefined }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK JWK does not contain private key material
createPrivateKey({ key: { ...ecJwk, d: edJwk.d }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK EC key
createPrivateKey({ key: { ...ecJwk, d: 'A'.repeat(43) }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK EC key
createPublicKey({ key: { ...edJwk, crv: 'Ed999' }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK OKP key
createPrivateKey({ key: { ...edJwk, d: 'AA' }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK OKP key
createPrivateKey({ key: { ...edJwk, x: edJwk.d }, format: 'jwk' })
    TypeError ERR_CRYPTO_INVALID_JWK Invalid JWK OKP key
"#,
    );
}

/// bd-8m6rw. Every function that takes a key takes it in each form.
#[test]
fn keys_sign_verify_and_encrypt_as_in_node() {
    answers_like_node(
        r#"
[holds(openPem, signed(pem)), holds({ key: openPem }, signed({ key: pem })), holds(pem, signed({ key: der, format: 'der', type: 'pkcs8' })), holds({ key: ecOpen }, signed({ key: ec }))].join()
    true,true,true,true
crypto.verify(null, text, edOpen.export({ type: 'spki', format: 'pem' }), crypto.sign(null, text, ed)) + crypto.sign(null, text, ed).toString('hex')
    true30369eea4fbbb68f5e59f60616e6d455733f078eec27289873174ae7470957c4d700e86eeefb9fe96acdf8530e600f135598c6a37b0713729e45c5f08ad8f908
{ const raw = signed({ key: ec, dsaEncoding: 'ieee-p1363' }); return [raw.length, holds({ key: ecOpen, dsaEncoding: 'ieee-p1363' }, raw), holds(ecOpen, raw)].join(); }
    64,true,false
[Buffer.alloc(3), Buffer.alloc(0), signed(ec).subarray(1)].map((signature) => [holds(ecOpen, signature), holds({ key: ecOpen, dsaEncoding: 'ieee-p1363' }, signature), crypto.verify(null, text, edOpen, signature), crypto.createVerify('sha256').update(text).verify(ecOpen, signature), crypto.createVerify('RSA-SHA256').update(text).verify(ecOpen, signature)].join()).join(' ')
    false,false,false,false,false false,false,false,false,false false,false,false,false,false
['sha256', 'RSA-SHA256'].map((name) => crypto.createVerify(name).update('text').verify({ key: openPem }, crypto.createSign(name).update('text').sign(pem, 'base64'), 'base64')).join()
    true,true
crypto.createSign('sha256').update(text).sign({ key: pem, dsaEncoding: 'ieee-p1363' }).length + ' ' + crypto.createSign('RSA-SHA256').update(text).sign({ key: pem, dsaEncoding: 'ieee-p1363' }).length
    64 64
['sha256', 'RSA-SHA256'].map((name) => { const signer = crypto.createSign(name).update('te'); return holds(ecOpen, signer.sign({ get key() { signer.update('xt'); return pem; } })); }).join()
    true,true
{ const seen = []; const key = { get dsaEncoding() { seen.push('dsaEncoding'); }, get key() { seen.push('key'); return pem; } }; return holds(ecOpen, signed(key)) + seen.filter((name, index) => seen.indexOf(name) === index).sort().join(); }
    truedsaEncoding,key
signed({ key: ec, dsaEncoding: 'x' })
    TypeError ERR_INVALID_ARG_VALUE The property 'options.dsaEncoding' is invalid. Received 'x'
signed(ecOpen)
    TypeError ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE Invalid key object type public, expected private.
signed(openPem)
    Error ERR_OSSL_UNSUPPORTED error:1E08010C:DECODER routines::unsupported
signed(null)
    Error ERR_CRYPTO_SIGN_KEY_REQUIRED No key provided to sign
crypto.createSign('sha256').update(text).sign()
    Error ERR_CRYPTO_SIGN_KEY_REQUIRED No key provided to sign
crypto.createSign('RSA-SHA256').update(text).sign('')
    Error ERR_CRYPTO_SIGN_KEY_REQUIRED No key provided to sign
holds(secret, Buffer.alloc(64))
    TypeError ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE Invalid key object type secret, expected private or public.
holds(undefined, Buffer.alloc(64))
    TypeError undefined Cannot read properties of undefined (reading 'padding')
crypto.createHmac('sha256', secret).update('x').digest('hex')
    6732350941ea55d799b4404c48cac9b46518ca428b2a3f1d3d41664261182f1d
crypto.createHmac('sha256', secret).update('x').digest('hex') === crypto.createHmac('sha256', 'top').update('x').digest('hex')
    true
{ const cipher = crypto.createCipheriv('aes-128-cbc', createSecretKey(Buffer.alloc(16, 7)), Buffer.alloc(16, 9)); return cipher.update('attack', 'utf8', 'hex') + cipher.final('hex'); }
    fbd7c329baeb8118e7bc473ffd7c9618
crypto.createCipheriv('aes-128-cbc', secret, Buffer.alloc(16))
    RangeError ERR_CRYPTO_INVALID_KEYLEN Invalid key length
crypto.createHmac('sha256', ecOpen)
    TypeError ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE Invalid key object type public, expected secret.
crypto.createCipheriv('aes-128-cbc', ec, Buffer.alloc(16))
    TypeError ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE Invalid key object type private, expected secret.
"#,
    );
}

#[test]
fn hkdf_and_scrypt_match_node() {
    answers_like_node(
        r#"
{ const k = crypto.hkdfSync('sha512', 'key', 'salt', 'info', 64); return Object.prototype.toString.call(k) + Buffer.from(k).toString('hex'); }
    [object ArrayBuffer]24156e2c35525baaf3d0fbb92b734c8032a110a3f12e2596e441e1924870d84c3a500652a723738024432451046fd237efad8392fb686c5277a59e0105391653
Buffer.from(crypto.hkdfSync('sha256', createSecretKey('key'), Buffer.from('salt'), new Uint8Array(0), 10)).toString('hex')
    8919a18556d85961cfc3
['sha1', 'sha224', 'sha384', 'md5'].map((name) => Buffer.from(crypto.hkdfSync(name, 'key', '', '', 70)).toString('hex')).join()
    1673780341338b6ebb5c5249ea3e75e43465606e7ebc21b0be143b73885bfbcaaa3ff880a9c4ea242dc311db8027db3018a0a41a4d9859536d8f13d5f6a0a9e511230f749fec,262a9bd034d7229629373dd053a8aa24b7019ada5cb1e5e8d0d1990d1c7bd483c7f0009b2b8e1bb5c6655722488faf321e24d420df261fbe995ffe3cc6317fa5da7a5e041a7e,a9e9565cf0d3618b1b3e7a76a18c46b714b6a7cca3091a037b1b80f8286e05b27b988ebe96a5c7dd9638b7bdff973a6e61d64afb4ba244f5666266d6f53564f2aaed075e992c,12ac1927b61e93be26db73d69fbe61f5322c51964efcd78c6dfebc6a394ed996ef30406f6c8bae05e989c9cf2f57407c199c4d40c27cbc28b7b9c8ff19b8320280a2d82f1b73
crypto.hkdfSync('nope', 'key', 'salt', 'info', 10)
    TypeError ERR_CRYPTO_INVALID_DIGEST Invalid digest: nope
crypto.hkdfSync(5, 'key', 'salt', 'info', 10)
    TypeError ERR_INVALID_ARG_TYPE The "digest" argument must be of type string. Received type number (5)
crypto.hkdfSync('sha256', 5, 'salt', 'info', 10)
    TypeError ERR_INVALID_ARG_TYPE The "ikm" argument must be of type string or an instance of SecretKeyObject, ArrayBuffer, TypedArray, DataView, or Buffer. Received type number (5)
crypto.hkdfSync('sha256', 'key', 5, 'info', 10)
    TypeError ERR_INVALID_ARG_TYPE The "salt" argument must be of type string or an instance of ArrayBuffer, TypedArray, DataView, or Buffer. Received type number (5)
crypto.hkdfSync('sha256', 'key', 'salt', undefined, 10)
    TypeError ERR_INVALID_ARG_TYPE The "info" argument must be of type string or an instance of ArrayBuffer, TypedArray, DataView, or Buffer. Received undefined
crypto.hkdfSync('sha256', 'key', 'salt', 'info', -1)
    RangeError ERR_OUT_OF_RANGE The value of "length" is out of range. It must be >= 0 && <= 9007199254740991. Received -1
crypto.hkdfSync('sha256', 'key', 'salt', 'info', 1.5)
    RangeError ERR_OUT_OF_RANGE The value of "length" is out of range. It must be an integer. Received 1.5
crypto.hkdfSync('sha256', 'key', 'salt', 'info', 'x')
    TypeError ERR_INVALID_ARG_TYPE The "length" argument must be of type number. Received type string ('x')
crypto.hkdfSync('sha256', 'key', 'salt', 'info', 255 * 32 + 1)
    RangeError ERR_CRYPTO_INVALID_KEYLEN Invalid key length
crypto.hkdfSync('sha256', 'key', 'salt', Buffer.alloc(1025), 10)
    RangeError ERR_OUT_OF_RANGE The value of "info" is out of range. It must be must not contain more than 1024 bytes. Received 1025
crypto.hkdfSync('sha256', 'key', 'salt', 'info', 0)
    Error undefined Deriving bits failed
crypto.hkdf('sha256', 'key', 'salt', 'info', 10)
    TypeError ERR_INVALID_ARG_TYPE The "callback" argument must be of type function. Received undefined
crypto.scrypt('key', 'salt', 10)
    TypeError ERR_INVALID_ARG_TYPE The "callback" argument must be of type function. Received undefined
crypto.scrypt('key', 'salt', 10, { N: 16 })
    TypeError ERR_INVALID_ARG_TYPE The "callback" argument must be of type function. Received an instance of Object
"#,
    );
}

#[test]
fn hkdf_and_scrypt_answer_their_callback_after_the_program() {
    let printed = run_commonjs(
        r#"
const crypto = require('crypto');
crypto.hkdf('sha512', 'key', 'salt', 'info', 8, (error, key) => {
  console.log('hkdf', error, Object.prototype.toString.call(key), Buffer.from(key).toString('hex'));
  crypto.scrypt('password', 'salt', 16, (failure, made) => {
    console.log('scrypt', failure, made.toString('hex'), Buffer.isBuffer(made));
    crypto.scrypt('password', 'salt', 16, { N: 1024, p: 2 }, (_, other) => {
      console.log('options', other.toString('hex'), crypto.scryptSync('password', 'salt', 16, { cost: 1024, parallelization: 2 }).equals(other));
    });
  });
});
console.log('first');
"#,
        Vec::new(),
    )
    .unwrap_or_else(|(error, _)| panic!("{error:?}"));
    assert_eq!(
        printed,
        "first\n\
         hkdf null [object ArrayBuffer] 24156e2c35525baa\n\
         scrypt null 745731af4484f323968969eda289aeee true\n\
         options 1765486cf4c5597fb5308d16b99794d7 true"
    );
}

/// The lifecycle contract, section 4: the private part of a key the engine
/// made stays inside, also through a copy, and it signs all the same.
#[test]
fn the_private_part_of_a_generated_key_is_not_exported() {
    let make = "const crypto = require('crypto'); \
                const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });";
    for attempt in [
        "pair.privateKey.export({ type: 'pkcs8', format: 'pem' });",
        "pair.privateKey.export({ type: 'sec1', format: 'der' });",
        "pair.privateKey.export({ format: 'jwk' });",
        "structuredClone(pair.privateKey).export({ format: 'jwk' });",
        "Object.getPrototypeOf(pair.privateKey).export.call(pair.privateKey, { format: 'jwk' });",
    ] {
        let (error, printed) =
            run_commonjs(&format!("{make} {attempt}"), vec![vec![0x42; 32]]).expect_err(attempt);
        assert!(
            error
                .primary_error()
                .to_string()
                .contains("The private part of a generated key cannot be exported"),
            "{attempt}: {error:?}"
        );
        assert_eq!(printed, 0, "{attempt}");
    }
    run_commonjs(
        &format!(
            "{make} const pem = pair.publicKey.export({{ type: 'spki', format: 'pem' }}); \
             const text = Buffer.from('text'); \
             const signature = crypto.sign('sha256', text, structuredClone(pair.privateKey)); \
             if (!crypto.verify('sha256', text, pem, signature)) throw new Error('not signed'); \
             if (!crypto.createPublicKey(pair.privateKey).equals(crypto.createPublicKey(pem))) \
             throw new Error('another key');"
        ),
        vec![vec![0x42; 32]],
    )
    .unwrap_or_else(|(error, _)| panic!("{error:?}"));
}

/// bd-s5f2l and bd-zfyw9. RSA and P-384 keys in every form that Node reads and
/// writes, their signatures (byte for byte where Node's do not change from one
/// call to the next), the options, the errors and the callbacks.
#[test]
fn rsa_and_p384_keys_work_as_in_node() {
    use as_node::Different;
    const DIFFERENT: &[Different] = &[
        Different {
            program: "rsa",
            releases: &[],
            rows: &["PSS sha1: 128"],
            why: "the rsa crate has no PSS with SHA-1; the engine refuses it by name",
        },
        Different {
            program: "rsa",
            releases: &["node22"],
            rows: &["P-384 jwk with another d: private"],
            why: "the engine never takes a private number that does not fit the point",
        },
        Different {
            program: "derive",
            releases: &["node22", "node24"],
            rows: &[
                "gcm tag 4 declared undefined =>",
                "gcm tag 8 declared undefined =>",
                "gcm tag 12 declared undefined =>",
                "gcm tag 13 declared undefined =>",
                "gcm tag 14 declared undefined =>",
                "gcm tag 15 declared undefined =>",
                "gcm wrong short tag !! Error",
            ],
            why: "a shortened tag that nobody declared is easier to forge; Node 26 \
                  refuses it, and the engine does so for all releases",
        },
    ];
    as_node::matches_node("crypto", "rsa", DIFFERENT);
    as_node::matches_node("crypto", "derive", DIFFERENT);
}

/// bd-s5f2l. An RSA key made here signs, a run that made one can be replayed,
/// and its private part stays inside like that of every other new key.
#[test]
fn a_new_rsa_key_signs_and_replays() {
    let source = r#"
        const crypto = require('crypto');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
        const { modulusLength, publicExponent } = publicKey.asymmetricKeyDetails;
        if (modulusLength !== 1024 || publicExponent !== 65537n) throw new Error('another key');
        const text = Buffer.from('text');
        const signatures = [];
        for (const padding of [1, 6]) {
            const made = crypto.sign('sha256', text, { key: privateKey, padding });
            signatures.push(made.toString('hex'));
            if (!crypto.verify('sha256', text, { key: publicKey, padding }, made)) throw new Error('not signed');
        }
        const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
        if (!crypto.verify('sha384', text, other.publicKey, crypto.sign('sha384', text, other.privateKey))) {
            throw new Error('not signed with P-384');
        }
        let refused = '';
        try { privateKey.export({ type: 'pkcs1', format: 'pem' }); } catch (error) { refused = error.message; }
        if (!refused.includes('cannot be exported')) throw new Error('exported');
        signatures.join(' ');
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0x31; 32],
        vec![0x32; 48],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorded = execute_crypto(source, provider.clone(), recorder);
    assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    // Two signatures of 128 bytes each.
    assert_eq!(recorded.execution_value.len(), 513);

    let never = Arc::new(ScriptedRandomHostIo::never());
    let replay = Arc::new(InMemoryHostIoTranscript::replaying(
        recorded.host_effect_transcript.clone(),
    ));
    let replayed = execute_crypto(source, never.clone(), replay);
    assert_eq!(never.calls.load(Ordering::Acquire), 0);
    assert_eq!(replayed.execution_value, recorded.execution_value);
}

/// bd-zfyw9. `publicKeyEncoding` gives the public part of a new pair as text,
/// bytes or a JWK, which verify what the private part signs.
#[test]
fn a_new_key_pair_gives_out_its_public_part() {
    let source = r#"
        const crypto = require('crypto');
        const text = Buffer.from('text');
        const forms = [
            [{ type: 'spki', format: 'pem' }, (key) => key.startsWith('-----BEGIN PUBLIC KEY-----'), {}],
            [{ type: 'spki', format: 'der' }, (key) => Buffer.isBuffer(key), { format: 'der', type: 'spki' }],
            [{ format: 'jwk' }, (key) => key.kty === 'EC' && key.d === undefined, { format: 'jwk' }],
        ];
        for (const [publicKeyEncoding, fits, how] of forms) {
            const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding });
            if (!fits(pair.publicKey)) throw new Error('another form');
            const made = crypto.sign('sha256', text, pair.privateKey);
            if (!crypto.verify('sha256', text, { key: pair.publicKey, ...how }, made)) throw new Error('another key');
        }
        const { publicKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 1024, publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
        });
        if (!publicKey.startsWith('-----BEGIN RSA PUBLIC KEY-----')) throw new Error('another form');
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes(
        (0x41..0x45).map(|byte| vec![byte; 32]),
    ));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    execute_crypto(source, provider.clone(), recorder);
    assert_eq!(provider.calls.load(Ordering::Acquire), 4);

    // It is made of secret random data, like the pair itself.
    for read in ["pair.publicKey", "[...Object.values(pair)][0]"] {
        let source = format!(
            "const pair = require('crypto').generateKeyPairSync('ec', {{ namedCurve: 'P-256', \
             publicKeyEncoding: {{ type: 'spki', format: 'pem' }} }}); console.log({read});"
        );
        let (error, printed) = run_commonjs(&source, vec![vec![0x41; 32]]).expect_err(read);
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.ends_with(":confidentiality")
            ),
            "{read}: {error:?}"
        );
        assert_eq!(printed, 0, "{read}");
    }
}

/// What a signature or a verdict was made of labels it, and so does what chose
/// the key, the digest or an option.
#[test]
fn rsa_signatures_keep_the_labels_of_what_they_come_from() {
    const MAKE: &str = r#"
const crypto = require('crypto');
const key = crypto.createPrivateKey(`-----BEGIN PRIVATE KEY-----
MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA++Yj8zMJUOzjKi9l
JIWoASefovpDDlwPkIWxRqi17XIhkZ1Dhr6rF2Euv+ktTVXiPRWA+R3h0AM0db/d
MGUJCQIBAwJBAKfuwqIiBjXzQhwfmMMDxVYaamym117oCmBZINnFzp5Kw8nYytXp
SrmO98YI4yqa5gZqloK2OGFbREGIqOnD8WMCIQD+6OoRQyqVKEBp4VQ+8HXSPrOo
8xaZzJ7mPAxSveT6/wIhAPz57gICtiXYylE1h5mc97b0wfZB9fNxW2fXZo0T2iP3
AiEAqfCcC4IcY3Aq8UDi1KBOjCnNG0y5u92/RCgINylDUf8CIQCopp6sAc7D5dw2
I6+7vfp5+IFO1qP3oOeaj5mzYpFtTwIgCBG/IbynrB7O/klwXy8aAk6BC4aKhU8o
95cd9eh2G6E=
-----END PRIVATE KEY-----
`);
const open = crypto.createPublicKey(key);
const drawn = crypto.randomBytes(32);
const bit = drawn[0] & 1;
const made = crypto.sign('sha256', 'text', key);
"#;
    let draw = || vec![vec![0x11; 32]];
    let printed = run_commonjs(
        &format!("{MAKE} console.log(made.length, crypto.verify('sha256', 'text', open, made));"),
        draw(),
    )
    .unwrap_or_else(|(error, _)| panic!("{error:?}"));
    assert_eq!(printed, "64 true");
    for shown in [
        "crypto.sign('sha256', drawn, key).toString('hex')",
        "crypto.createSign('sha256').update(drawn).sign(key, 'hex')",
        "crypto.sign(['sha256', 'sha1'][bit], 'text', key).toString('hex')",
        "crypto.sign('sha256', 'text', { key, padding: [6, 1][bit] }).toString('hex')",
        "crypto.sign('sha256', 'text', { key, padding: 6, saltLength: [1, 2][bit] }).toString('hex')",
        "crypto.createSign('sha256').update('text').sign({ key, padding: [6, 1][bit] }, 'hex')",
        "crypto.verify('sha256', drawn, open, made)",
        "crypto.createVerify('sha256').update(drawn).verify(open, made)",
        "crypto.verify(['sha256', 'sha1'][bit], 'text', open, made)",
        "crypto.verify('sha256', 'text', { key: open, padding: [6, 1][bit] }, made)",
        "crypto.createVerify('sha256').update('text').verify({ key: open, padding: [6, 1][bit] }, made)",
        "crypto.verify('sha256', 'text', open, [Buffer.alloc(64), made][bit])",
        "(() => { try { crypto.sign('sha256', 'text', { key, padding: [1, 7][bit] }); } catch { return 1; } })()",
        // An option that only the prototype has.
        "(() => { try { crypto.generateKeyPairSync('ed25519', { __proto__: { privateKeyEncoding: [undefined, {}][bit] } }); } catch { return 1; } return 0; })()",
        "(() => { try { crypto.generateKeyPairSync('ec', { namedCurve: 'P-256', __proto__: { paramEncoding: ['named', 'other'][bit] } }); } catch { return 1; } return 0; })()",
    ] {
        let (error, printed) =
            run_commonjs(&format!("{MAKE} console.log({shown});"), draw()).expect_err(shown);
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.ends_with(":confidentiality")
            ),
            "{shown}: {error:?}"
        );
        assert_eq!(printed, 0, "{shown}");
    }
}

/// A key keeps the label of what it was made of; which kind it is stays public.
#[test]
fn a_key_keeps_the_label_of_its_material() {
    let make = "const crypto = require('crypto'); const drawn = crypto.randomBytes(32); \
                const secret = crypto.createSecretKey(drawn); \
                const known = crypto.createSecretKey(Buffer.alloc(32, 1)); \
                const signer = crypto.createPrivateKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', \
                d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A', \
                x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' } });";
    let draw = || vec![vec![0x11; 32]];
    let printed = run_commonjs(
        &format!(
            "{make} console.log(secret.type, known.export().length, \
             known.equals(crypto.createSecretKey(Buffer.alloc(32, 1))), \
             crypto.sign(null, Buffer.from('text'), signer).length);"
        ),
        draw(),
    )
    .unwrap_or_else(|(error, _)| panic!("{error:?}"));
    assert_eq!(printed, "secret 32 true 64");
    for shown in [
        "secret.export().toString('hex')",
        "secret.export({ format: 'jwk' }).k",
        "structuredClone(secret).export().toString('hex')",
        "known.equals(secret)",
        "secret.equals(known)",
        "crypto.createCipheriv('aes-256-cbc', secret, Buffer.alloc(16)).final().toString('hex')",
        "Buffer.from(crypto.hkdfSync('sha256', secret, '', '', 8)).toString('hex')",
        "crypto.sign(null, drawn, signer).toString('hex')",
    ] {
        let (error, printed) =
            run_commonjs(&format!("{make} console.log({shown});"), draw()).expect_err(shown);
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.ends_with(":confidentiality")
            ),
            "{shown}: {error:?}"
        );
        assert_eq!(printed, 0, "{shown}");
    }
}

/// bd-9vouw.113: a legacy RegExp static holds a copy of the last matched
/// string, so it carries that match's label. A secret matched by `test`
/// cannot reach the console through `RegExp.$1`: the static check sees a
/// read of a global, and the console builtin's live check refuses it. The
/// same program on a public string prints.
#[test]
fn legacy_regexp_statics_carry_the_matched_string_label_bd_9vouw_113() {
    let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x11; 16]]));
    let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider.clone(), Some(recorder));
    let error = orchestrator
        .execute(&crypto_package(
            "const crypto = require('crypto'); const secret = crypto.randomUUID(); \
             /([0-9a-f]+)-/.test(secret); console.log(RegExp.$1.length);",
            true,
        ))
        .expect_err("a secret must not reach the console through RegExp.$1");
    let primary_error = error.primary_error();
    assert!(
        matches!(
            primary_error,
            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                if capability.ends_with(":confidentiality")
        ),
        "{primary_error:?}"
    );
    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert!(orchestrator.last_failed_console_output().is_empty());

    let result = execute_crypto(
        "/([0-9a-f]+)-/.test('abc-def'); console.log(RegExp.$1, RegExp.lastMatch);",
        Arc::new(ScriptedRandomHostIo::never()),
        Arc::new(InMemoryHostIoTranscript::recording()),
    );
    assert_eq!(orchestrated_console(&result), "abc abc-");
}

#[test]
fn hmac_authenticator_ingress_denies_secret_key_message_backing_and_generic_receipts_bd_vw7s1() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{
        IfcRuntimeFlowDecision, InterpreterConfig, InterpreterCore,
    };
    use frankenengine_engine::capability::CapabilityProfile;
    use frankenengine_engine::ifc_artifacts::{DeclassificationDecision, DeclassificationReceipt};
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};

    // 1. hmac.update refuses a Secret message even without any downstream
    //    console/network sink.
    assert_eq!(
        refusing_sink(
            "const crypto = require('crypto'); \
             const secret = crypto.randomUUID(); \
             crypto.createHmac('sha256', 'public-key').update(secret).digest('hex');",
            16,
        ),
        "builtin:CryptoObjectUpdate"
    );

    // 2. Runtime-mutated Secret Buffer backing storage (randomFillSync) is
    //    refused at runtime on BOTH createHmac(alg, buf) and hmac.update(buf),
    //    even if a signed generic Secret -> Internal DeclassificationReceipt
    //    and permissive FlowPolicy are installed on InterpreterConfig.
    let authorizer = SigningKey::from_bytes([0x5a; 32]).expect("signing key");
    let route_id = "generic-secret-to-internal".to_string();
    let policy = FlowPolicy {
        policy_id: "policy-generic-declass-bd-vw7s1".to_string(),
        extension_id: "ext-bd-vw7s1".to_string(),
        label_classes: [Label::Public, Label::Internal, Label::Secret]
            .into_iter()
            .collect(),
        clearance_classes: [Label::Public, Label::Internal, Label::Secret]
            .into_iter()
            .collect(),
        allowed_flows: Vec::new(),
        declassification_routes: vec![DeclassificationRoute {
            route_id: route_id.clone(),
            source_label: Label::Secret,
            target_clearance: Label::Internal,
            conditions: vec!["generic_console_audit".to_string()],
        }],
        prohibited_flows: Vec::new(),
        enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
        epoch_id: 1,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    };
    let mut generic_receipt = DeclassificationReceipt {
        receipt_id: "rcpt-generic-bd-vw7s1".to_string(),
        source_label: Label::Secret,
        sink_clearance: Label::Internal,
        content_binding: None,
        declassification_route_ref: route_id,
        decision_contract_id: "contract-generic-bd-vw7s1".to_string(),
        policy_evaluation_summary: "generic Secret -> Internal receipt".to_string(),
        loss_assessment_milli: 1_000,
        decision: DeclassificationDecision::Allow,
        authorized_by: authorizer.verification_key(),
        replay_linkage: "trace-generic-bd-vw7s1".to_string(),
        timestamp_ms: 1_700_000_000_000,
        not_before_ms: 1_699_999_000_000,
        not_after_ms: 1_700_001_000_000,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    };
    generic_receipt
        .sign(&authorizer)
        .expect("sign generic receipt");

    for (case_name, source, expected_cap) in [
        (
            "secret_buffer_key",
            "const crypto = require('crypto'); \
             const key = Buffer.alloc(16); \
             crypto.randomFillSync(key); \
             crypto.createHmac('sha256', key);",
            "builtin:CryptoCreateHmac:confidentiality",
        ),
        (
            "secret_buffer_update",
            "const crypto = require('crypto'); \
             const msg = Buffer.alloc(16); \
             crypto.randomFillSync(msg); \
             const hmac = crypto.createHmac('sha256', 'public-key'); \
             hmac.update(msg);",
            "builtin:CryptoObjectUpdate:confidentiality",
        ),
        (
            "secret_branch_pc_context_update",
            "const crypto = require('crypto'); \
             const hmac = crypto.createHmac('sha256', 'public-key'); \
             const coin = Buffer.alloc(16); \
             crypto.randomFillSync(coin); \
             if (coin[0] === 99) { hmac.update('unreachable'); } else { hmac.update('public-msg'); }",
            "builtin:CryptoObjectUpdate:confidentiality",
        ),
    ] {
        let parser = CanonicalEs2020Parser;
        let tree = parser.parse(source, ParseGoal::Script).expect("parse case");
        let ir0 = Ir0Module::from_syntax_tree(tree, format!("{case_name}.js"));
        let lowered = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-vw7s1", "decision-vw7s1", "policy-vw7s1"),
        )
        .expect("runtime-mutated buffer / PC case lowers to IR3");

        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = CapabilityProfile::full().capabilities().clone();
        config.ifc_flow_policy = Some(policy.clone());
        config.declassification_receipts = vec![generic_receipt.clone()];

        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x33; 16]]));
        let mut core = InterpreterCore::new(config, "trace-vw7s1");
        core.set_host_io(provider, None);
        let err = core
            .execute(&lowered.ir3)
            .expect_err("HMAC runtime ingress must reject Secret input even with generic receipt");
        assert_eq!(
            err,
            InterpreterError::CapabilityDenied {
                capability: expected_cap.to_string(),
            },
            "unexpected error for {case_name}"
        );
        let expected_base = expected_cap.trim_end_matches(":confidentiality");
        assert!(
            core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == expected_base
                    && entry.source_label == Label::Secret
                    && entry.sink_clearance == Label::Internal
                    && entry.decision == IfcRuntimeFlowDecision::Denied
                    && entry.receipt_id.is_none()
            }),
            "audit trail for {case_name} must record non-bypassed Denied decision: {:?}",
            core.ifc_runtime_flow_audit()
        );
    }
}

/// bd-9vouw.128: deterministic crypto hash/HMAC/cipher chains must not be
/// refused at lowering (`TopSecret -> Internal`) merely because another
/// function in the program (or an inlined pure module like `require('util')`
/// whose helpers contain `try`/`catch` and property stores) sets properties.
/// Mutating a crypto object (`h.update = f`) still revokes its authenticated
/// alias and fails closed.
#[test]
fn hash_hmac_cipher_chains_coexist_with_property_setting_functions_and_util_bd_9vouw_128() {
    // 1. Minimal repro from bd-9vouw.128: unused function setting a property,
    //    called before/after, and split chain.
    for source in [
        "const crypto = require('crypto');\n\
         function outer() { var o = {}; o.k = 1; return o; }\n\
         console.log(crypto.createHash('sha256').update('a').digest('hex').length);",
        "const crypto = require('crypto');\n\
         function outer() { var o = {}; o.k = 1; return o; }\n\
         outer();\n\
         console.log(crypto.createHash('sha256').update('a').digest('hex').length);\n\
         outer();",
        "const crypto = require('crypto');\n\
         function outer() { var o = {}; o.k = 1; return o; }\n\
         const h = crypto.createHash('sha256');\n\
         h.update('a');\n\
         console.log(h.digest('hex').length);",
        "const crypto = require('crypto');\n\
         function f(o) { o.k = 1; }\n\
         f({});\n\
         console.log(crypto.createHash('sha256').update('a').digest('hex').length);",
    ] {
        assert_eq!(eval_console(source), "64", "source failed: {source}");
    }

    // 2. The `require('util')` + `require('crypto')` variant (Node v26.3.0:
    //    `64 64 7fbf ok:1`). `util_module` has internal `try` blocks and
    //    functions that set properties (`inspect.custom`, `log.enabled`, ...).
    let util_and_crypto = eval_console(
        r#"
        const util = require('util');
        const crypto = require('crypto');
        console.log(
            crypto.createHash('sha256').update('a').digest('hex').length,
            crypto.createHmac('sha256', 'k').update('a').digest('hex').length,
            crypto.createCipheriv('aes-128-ctr', Buffer.alloc(16, 1), Buffer.alloc(16, 2)).update('hi').toString('hex'),
            util.format('%s:%d', 'ok', 1)
        );
        "#,
    );
    assert_eq!(util_and_crypto, "64 64 7fbf ok:1");

    let util_and_split_hash = eval_console(
        r#"
        const util = require('util');
        const crypto = require('crypto');
        const h = crypto.createHash('sha256');
        h.update('a');
        console.log(util.format('%d', h.digest('hex').length));
        "#,
    );
    assert_eq!(util_and_split_hash, "64");

    // 3. Negative controls: a property store that reaches the crypto object
    //    (`h.update = f`) revokes the authenticated crypto-object alias so it
    //    cannot dispatch private lifecycle methods and fails high under a
    //    sensitive source.
    let mutated_digest_error = eval_error(
        "const crypto = require('crypto');\n\
         const h = crypto.createHash('sha256');\n\
         function f() { return 'hijacked'; }\n\
         h.update = f;\n\
         h.update('a');\n\
         console.log(h.digest('hex'));",
    );
    assert!(
        mutated_digest_error.contains("function")
            || mutated_digest_error.contains("undefined")
            || mutated_digest_error.contains("unauthorized flow"),
        "mutated crypto object must not dispatch private digest: {mutated_digest_error}"
    );

    let mutated_under_secret = "const crypto = require('crypto');\n\
         const secret = crypto.randomUUID();\n\
         const h = crypto.createHash('sha256');\n\
         function f(x) { return x; }\n\
         h.update = f;\n\
         console.log(h.update(secret));";
    assert_eq!(refusing_sink(mutated_under_secret, 16), "console:log");
}

/// bd-53l89: streaming `crypto.createSign` and `crypto.createVerify` over
/// authenticated P-256 KeyObjects (contract §§1–9):
/// - multi-chunk `.update(chunk[, encoding])` + `.end([chunk])` + `.sign(key[, enc])`
///   produces RFC 6979 signatures identical to one-shot `crypto.sign('sha256', ...)`;
/// - `createVerify` accepts Buffer or encoded signatures and both publicKey/privateKey;
/// - failed operations (wrong key type, Ed25519 unsupported, malformed DER) leave
///   the active object intact and reusable; finalized objects throw
///   `ERR_CRYPTO_INVALID_STATE`; invalid digests throw `ERR_CRYPTO_INVALID_DIGEST`;
/// - forged/prototype-polluted objects cannot sign or verify;
/// - IFC labels match contract §6 (signatures are Secret; all-public verify verdict
///   is Public; Secret-message verify verdict is Secret and denied at public console).
#[test]
fn streaming_create_sign_and_create_verify_p256_lifecycle_and_ifc_bd_53l89() {
    let source = r#"
        const crypto = require('crypto');
        const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const otherEc = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const ed = crypto.generateKeyPairSync('ed25519');

        const s1 = crypto.createSign('SHA256');
        s1.update('68656c6c6f20', 'hex');
        s1.end('world');
        const sigHex = s1.sign(ec.privateKey, 'hex');

        const s2 = crypto.createSign('sha-256');
        s2.update('hello ');
        s2.update('world');
        s2.end();
        const sigBuf = s2.sign(ec.privateKey);
        const syncSig = crypto.sign('sha256', Buffer.from('hello world'), ec.privateKey);
        if (!sigBuf.equals(syncSig)) {
            throw new Error('streaming createSign must match one-shot RFC 6979 crypto.sign');
        }
        if (sigBuf.toString('hex') !== sigHex) {
            throw new Error('hex encoding must match raw DER signature buffer');
        }

        const vHex = crypto.createVerify('SHA-256');
        vHex.update('hello ');
        vHex.end('world');
        if (!vHex.verify(ec.publicKey, sigHex, 'hex')) {
            throw new Error('streaming createVerify hex should verify');
        }

        const vBuf = crypto.createVerify('sha256');
        vBuf.update('hello world');
        if (!vBuf.verify(ec.publicKey, sigBuf)) {
            throw new Error('streaming createVerify buffer should verify');
        }

        const vPriv = crypto.createVerify('SHA256');
        vPriv.update('hello world');
        if (!vPriv.verify(ec.privateKey, sigHex, 'hex')) {
            throw new Error('createVerify must accept privateKey handle like Node');
        }

        const vTampered = crypto.createVerify('sha256');
        vTampered.update('hello WORLD');
        if (vTampered.verify(ec.publicKey, sigHex, 'hex') !== false) {
            throw new Error('tampered message must not verify');
        }

        const vWrongKey = crypto.createVerify('sha256');
        vWrongKey.update('hello world');
        if (vWrongKey.verify(otherEc.publicKey, sigHex, 'hex') !== false) {
            throw new Error('wrong key must not verify');
        }

        // Contract §5 + §8: failed sign/verify leaves active object intact and reusable.
        const reusableSign = crypto.createSign('sha256');
        reusableSign.update('hello world');
        let pubErr = '';
        try { reusableSign.sign(ec.publicKey); } catch (e) { pubErr = e.name; }
        let edSignCode = '';
        try { reusableSign.sign(ed.privateKey); } catch (e) { edSignCode = e.code || e.name; }
        let forgedErr = '';
        try { reusableSign.sign({ type: 'private', asymmetricKeyType: 'ec' }); } catch (e) { forgedErr = e.name; }
        let badEncCode = '';
        try { reusableSign.sign(ec.privateKey, 'bogus'); } catch (e) { badEncCode = e.name + ':' + e.code; }
        const recoveredSig = reusableSign.sign(ec.privateKey);
        if (!recoveredSig.equals(syncSig)) {
            throw new Error('reusableSign must remain intact after failed attempts');
        }

        let postSignUpdateCode = '';
        try { reusableSign.update('more'); } catch (e) { postSignUpdateCode = e.code || e.name; }
        let postSignRepeatCode = '';
        try { reusableSign.sign(ec.privateKey); } catch (e) { postSignRepeatCode = e.code || e.name; }
        let postSignEndCode = '';
        try { reusableSign.end(); } catch (e) { postSignEndCode = e.code || e.name; }

        const reusableVerify = crypto.createVerify('sha256');
        reusableVerify.update('hello world');
        let edVerifyCode = '';
        try { reusableVerify.verify(ed.publicKey, sigBuf); } catch (e) { edVerifyCode = e.code || e.name; }
        // As in Node, a signature that is not one does not match, and that is
        // an answer: it ends the object.
        const badDer = crypto.createVerify('sha256').update('hello world').verify(ec.publicKey, '00', 'hex');
        if (!reusableVerify.verify(ec.publicKey, sigBuf)) {
            throw new Error('reusableVerify must remain intact after failed attempts');
        }

        let postVerifyUpdateCode = '';
        try { reusableVerify.update('more'); } catch (e) { postVerifyUpdateCode = e.code || e.name; }
        let postVerifyRepeatCode = '';
        try { reusableVerify.verify(ec.publicKey, sigBuf); } catch (e) { postVerifyRepeatCode = e.code || e.name; }

        let badSignAlg = '';
        try { crypto.createSign('not-a-digest'); } catch (e) { badSignAlg = e.name + ':' + e.code; }
        let badVerifyAlg = '';
        try { crypto.createVerify('not-a-digest'); } catch (e) { badVerifyAlg = e.name + ':' + e.code; }

        if (pubErr !== 'TypeError') {
            throw new Error('createSign.sign(publicKey) must throw TypeError');
        }
        if (edSignCode !== 'ERR_CRYPTO_UNSUPPORTED_OPERATION') {
            throw new Error('createSign.sign(ed25519) must throw ERR_CRYPTO_UNSUPPORTED_OPERATION');
        }
        if (forgedErr !== 'TypeError') {
            throw new Error('createSign.sign(forgedObject) must throw TypeError');
        }
        if (badEncCode !== 'TypeError:ERR_UNKNOWN_ENCODING') {
            throw new Error('createSign.sign(key, bogus) must throw TypeError:ERR_UNKNOWN_ENCODING');
        }
        if (postSignUpdateCode !== 'ERR_CRYPTO_INVALID_STATE') {
            throw new Error('finalized Sign.update must throw ERR_CRYPTO_INVALID_STATE');
        }
        if (postSignRepeatCode !== 'ERR_CRYPTO_INVALID_STATE') {
            throw new Error('finalized Sign.sign must throw ERR_CRYPTO_INVALID_STATE');
        }
        if (postSignEndCode !== 'ERR_CRYPTO_INVALID_STATE') {
            throw new Error('finalized Sign.end must throw ERR_CRYPTO_INVALID_STATE');
        }
        if (edVerifyCode !== 'ERR_CRYPTO_UNSUPPORTED_OPERATION') {
            throw new Error('createVerify.verify(ed25519) must throw ERR_CRYPTO_UNSUPPORTED_OPERATION');
        }
        if (badDer !== false) {
            throw new Error('createVerify.verify(badDer) must be false');
        }
        if (postVerifyUpdateCode !== 'ERR_CRYPTO_INVALID_STATE') {
            throw new Error('finalized Verify.update must throw ERR_CRYPTO_INVALID_STATE');
        }
        if (postVerifyRepeatCode !== 'ERR_CRYPTO_INVALID_STATE') {
            throw new Error('finalized Verify.verify must throw ERR_CRYPTO_INVALID_STATE');
        }
        if (badSignAlg !== 'TypeError:ERR_CRYPTO_INVALID_DIGEST') {
            throw new Error('createSign(invalid) must throw TypeError:ERR_CRYPTO_INVALID_DIGEST');
        }
        if (badVerifyAlg !== 'TypeError:ERR_CRYPTO_INVALID_DIGEST') {
            throw new Error('createVerify(invalid) must throw TypeError:ERR_CRYPTO_INVALID_DIGEST');
        }
    "#;
    let provider = Arc::new(ScriptedRandomHostIo::bytes([
        vec![0x33; 32],
        vec![0x55; 32],
        vec![0x77; 32],
    ]));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let result = execute_crypto(source, provider.clone(), recorder.clone());
    assert_eq!(provider.calls.load(Ordering::Acquire), 3);
    assert_eq!(result.host_effect_transcript, recorder.recorded_entries());
    assert_eq!(result.host_effect_transcript.len(), 3);

    // Contract §6 IFC: signature derived from PrivateKey is Secret and cannot
    // reach public console.log without declassification.
    let leak_sig_error = eval_crypto_error(
        "const crypto = require('crypto'); \
         const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
         const sig = crypto.createSign('sha256').update('public-msg').sign(privateKey, 'hex'); \
         console.log(sig);",
    );
    assert!(
        leak_sig_error.contains("unauthorized flow") || leak_sig_error.contains("confidentiality"),
        "createSign output must remain Secret at public sink: {leak_sig_error}"
    );

    // Contract §6 IFC: verify verdict over a Secret message is Secret and denied
    // at public console.log.
    let leak_verify_error = eval_crypto_error(
        "const crypto = require('crypto'); \
         const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
         const secret = crypto.randomUUID(); \
         const sig = crypto.createSign('sha256').update(secret).sign(privateKey); \
         const ok = crypto.createVerify('sha256').update(secret).verify(publicKey, sig); \
         console.log(ok);",
    );
    assert!(
        leak_verify_error.contains("unauthorized flow")
            || leak_verify_error.contains("confidentiality"),
        "createVerify verdict over Secret input must remain Secret: {leak_verify_error}"
    );
}

/// bd-53l89: caught TypeError / RangeError paths across streaming
/// `createSign`/`createVerify` and one-shot `sign`/`verify` must preserve
/// key/lifecycle/invocation IFC labels on the thrown exception so secret
/// provenance cannot escape through a `catch (e)` binding to a public sink,
/// while keeping all-public errors at `Label::Public`.
#[test]
fn asymmetric_crypto_error_paths_preserve_ifc_exception_labels_bd_53l89() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::CapabilityProfile;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};

    // 1. Direct runtime InterpreterCore completion_label check across every
    //    fixed error path: static lowering succeeds (no sink), the catch block
    //    executes at runtime and returns `e.name + ':' + e.code`, and
    //    `result.completion_label` proves the exact runtime exception label.
    for (case_name, entropy, expected_tag, expected_label, source) in [
        (
            "public_control_wrong_key_stays_public",
            vec![],
            "TypeError:ERR_INVALID_ARG_TYPE",
            Label::Public,
            "const crypto = require('crypto'); \
             const s = crypto.createSign('sha256'); \
             s.update('public'); \
             let out = ''; \
             try { s.sign(123); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "createSign_rsa_padding_secret",
            vec![vec![0x42; 32]],
            "Error:ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE",
            Label::Secret,
            "const crypto = require('crypto'); \
             const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 512 }); \
             const s = crypto.createSign('sha512'); \
             s.update('public-msg'); \
             let out = ''; \
             try { s.sign({ key: rsa.privateKey, padding: 7 }); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "createVerify_rsa_padding_secret",
            vec![vec![0x42; 32]],
            "false",
            Label::Secret,
            "const crypto = require('crypto'); \
             const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 512 }); \
             const v = crypto.createVerify('sha256'); \
             v.update('msg'); \
             let out = ''; \
             try { out = String(v.verify({ key: rsa.publicKey, padding: 7 }, Buffer.alloc(64))); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "createSign_wrong_key_with_runtime_secret_input",
            vec![vec![0x33; 16]],
            "TypeError:ERR_INVALID_ARG_TYPE",
            Label::Secret,
            "const crypto = require('crypto'); \
             const secret = Buffer.alloc(16); \
             crypto.randomFillSync(secret); \
             const s = crypto.createSign('sha256'); \
             s.update(secret); \
             let out = ''; \
             try { s.sign(123); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "createVerify_invalid_signature_encoding_with_runtime_secret_input",
            vec![vec![0x42; 32], vec![0x33; 16]],
            "TypeError:ERR_INVALID_ARG_TYPE",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             const secret = Buffer.alloc(16); \
             crypto.randomFillSync(secret); \
             const v = crypto.createVerify('sha256'); \
             v.update(secret); \
             let out = ''; \
             try { v.verify(ec.publicKey, 'abcd', 'bogus-enc'); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "sync_sign_rsa_salt_secret",
            vec![vec![0x42; 32]],
            "Error:ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE",
            Label::Secret,
            "const crypto = require('crypto'); \
             const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 512 }); \
             let out = ''; \
             try { crypto.sign('sha256', Buffer.from('public'), { key: rsa.privateKey, padding: 6, saltLength: 1000 }); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "sync_verify_rsa_padding_secret",
            vec![vec![0x42; 32]],
            "Error:ERR_OSSL_INVALID_PADDING_MODE",
            Label::Secret,
            "const crypto = require('crypto'); \
             const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 512 }); \
             let out = ''; \
             try { crypto.verify('sha512', Buffer.from('public'), { key: rsa.publicKey, padding: 3 }, Buffer.from([1])); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "sync_sign_ed25519_non_null_digest_secret",
            vec![vec![0x42; 32]],
            "Error:ERR_OSSL_INVALID_DIGEST",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ed = crypto.generateKeyPairSync('ed25519'); \
             let out = ''; \
             try { crypto.sign('sha256', Buffer.from('public'), ed.privateKey); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "sync_verify_p256_malformed_der_secret_key",
            vec![vec![0x42; 32]],
            "false",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             let out = ''; \
             try { out = String(crypto.verify('sha256', Buffer.from('public'), ec.publicKey, Buffer.from([0x00]))); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
    ] {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse(source, ParseGoal::Script)
            .unwrap_or_else(|err| panic!("{case_name}: parse failed: {err}"));
        let ir0 = Ir0Module::from_syntax_tree(tree, format!("{case_name}.js"));
        let lowered = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-53l89-ifc", "decision-53l89-ifc", "policy-53l89-ifc"),
        )
        .unwrap_or_else(|err| panic!("{case_name}: lowering failed: {err}"));

        let expected_calls = entropy.len();
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = CapabilityProfile::full().capabilities().clone();
        let provider = Arc::new(ScriptedRandomHostIo::bytes(entropy));
        let mut core = InterpreterCore::new(config, "trace-53l89-ifc");
        core.set_host_io(provider.clone(), None);
        let result = core
            .execute(&lowered.ir3)
            .unwrap_or_else(|err| panic!("{case_name}: execution failed: {err:?}"));
        assert_eq!(
            provider.calls.load(Ordering::Acquire),
            expected_calls,
            "{case_name}: unexpected entropy draw count"
        );
        assert_eq!(
            result.value,
            Value::str(expected_tag),
            "{case_name}: unexpected caught error tag"
        );
        assert_eq!(
            result.value_label, expected_label,
            "{case_name}: caught error completion label mismatch"
        );
    }

    // 2. End-to-end runtime sink denial via ExecutionOrchestrator: statically
    //    Public `Buffer.alloc(16)` mutated by `randomFillSync` lowers cleanly
    //    to IR3, enters `catch (e)` at runtime, and is refused at `console.log`
    //    with `CapabilityDenied` (`:confidentiality`) and zero leaked output.
    for (case_name, leak_source) in [
        (
            "orchestrated_createSign_wrong_key_runtime_secret_sink_denial",
            "const crypto = require('crypto'); \
             const secret = Buffer.alloc(16); \
             crypto.randomFillSync(secret); \
             const s = crypto.createSign('sha256'); \
             s.update(secret); \
             try { s.sign(123); } catch (e) { console.log(e.name); }",
        ),
        (
            "orchestrated_createVerify_wrong_key_runtime_secret_sink_denial",
            "const crypto = require('crypto'); \
             const secret = Buffer.alloc(16); \
             crypto.randomFillSync(secret); \
             const v = crypto.createVerify('sha256'); \
             v.update(secret); \
             try { v.verify(123, 'abcd'); } catch (e) { console.log(e.name); }",
        ),
    ] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x33; 16]]));
        let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(provider.clone(), Some(recorder));
        let error = orchestrator
            .execute(&crypto_package(leak_source, true))
            .expect_err("caught Secret-labeled crypto error must not reach public console");
        let primary_error = error.primary_error();
        assert!(
            matches!(
                primary_error,
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.ends_with(":confidentiality")
            ),
            "{case_name}: expected runtime confidentiality CapabilityDenied, got {primary_error:?}"
        );
        assert_eq!(
            provider.calls.load(Ordering::Acquire),
            1,
            "{case_name}: entropy draw must have occurred before runtime IFC denial"
        );
        assert!(
            orchestrator.last_failed_console_output().is_empty(),
            "{case_name}: console output must remain empty on IFC denial"
        );
    }
}
