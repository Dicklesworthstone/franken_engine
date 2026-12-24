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
        // streaming createSign/createVerify; unsupported key-import and raw
        // alias forms below must still fail closed.
        "const crypto = require('crypto'); crypto.createPublicKey({});",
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
    let unknown = eval_crypto_error("require('crypto').generateKeyPairSync('rsa');");
    assert!(
        unknown.contains("Unknown key pair algorithm"),
        "unknown curve must raise the typed argument error, got {unknown:?}"
    );

    let options = eval_crypto_error("require('crypto').generateKeyPairSync('ed25519', null);");
    assert!(
        options.contains("options argument must be an object"),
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
            "options argument",
        ),
        (
            "crypto.generateKeyPairSync('ed25519', [])",
            "options argument",
        ),
        ("crypto.generateKeyPairSync('ec', {})", "namedCurve"),
        (
            "crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' })",
            "P-256 named curve",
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
    for receiver in [
        "pair.publicKey",
        "pair",
        "{ type: 'private', privateKey: pair.privateKey }",
    ] {
        let error = eval_crypto_error(&format!(
            "const crypto = require('crypto'); \
             const pair = crypto.generateKeyPairSync('ed25519'); \
             crypto.sign(null, Buffer.from('x'), {receiver});"
        ));
        assert!(
            error.contains("private key handle"),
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
        // 4b74e0914 kept SignActive's Node-compliant digest parsing: unknown
        // digests fail at createSign(), while valid non-SHA-256 digests like
        // sha512 are rejected when signing with a P-256 key (matching
        // `createSign_p256_non_sha256_digest_secret`).
        ("crypto.createSign('not-a-digest');", "Invalid digest"),
        (
            "crypto.createSign('sha512').update('abc').sign(pair.privateKey);",
            "Expected a SHA-256 digest",
        ),
        (
            "crypto.createSign('sha256').update('abc').sign(pair.publicKey);",
            "private key handle",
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
        algorithm_error.contains("null algorithm for Ed25519 sign"),
        "non-null Ed25519 algorithm must be refused, got {algorithm_error:?}"
    );

    let foreign_key = eval_crypto_error("require('crypto').sign(null, Buffer.from('x'), {});");
    assert!(
        foreign_key.contains("private key handle"),
        "a non-handle key argument must raise the handle type error, got {foreign_key:?}"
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
        let badDerCode = '';
        try { reusableVerify.verify(ec.publicKey, '00', 'hex'); } catch (e) { badDerCode = e.code || e.name; }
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
        if (badDerCode !== 'ERR_CRYPTO_INVALID_SIGNATURE') {
            throw new Error('createVerify.verify(badDer) must throw ERR_CRYPTO_INVALID_SIGNATURE');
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
            "createSign_p256_non_sha256_digest_secret",
            vec![vec![0x42; 32]],
            "TypeError:ERR_CRYPTO_INVALID_DIGEST",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             const s = crypto.createSign('sha512'); \
             s.update('public-msg'); \
             let out = ''; \
             try { s.sign(ec.privateKey); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "createVerify_p256_non_sha256_digest_secret",
            vec![vec![0x42; 32]],
            "TypeError:ERR_CRYPTO_INVALID_DIGEST",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             const sig = crypto.sign('sha256', Buffer.from('msg'), ec.privateKey); \
             const v = crypto.createVerify('sha512'); \
             v.update('msg'); \
             let out = ''; \
             try { v.verify(ec.publicKey, sig); } catch (e) { out = e.name + ':' + e.code; } \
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
            "sync_sign_p256_non_sha256_digest_secret",
            vec![vec![0x42; 32]],
            "TypeError:ERR_CRYPTO_INVALID_DIGEST",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             let out = ''; \
             try { crypto.sign('sha512', Buffer.from('public'), ec.privateKey); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "sync_verify_p256_non_sha256_digest_secret",
            vec![vec![0x42; 32]],
            "TypeError:ERR_CRYPTO_INVALID_DIGEST",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             let out = ''; \
             try { crypto.verify('sha512', Buffer.from('public'), ec.publicKey, Buffer.from([1])); } catch (e) { out = e.name + ':' + e.code; } \
             out;",
        ),
        (
            "sync_sign_ed25519_non_null_digest_secret",
            vec![vec![0x42; 32]],
            "TypeError:ERR_INVALID_ARG_VALUE",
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
            "RangeError:ERR_CRYPTO_INVALID_SIGNATURE",
            Label::Secret,
            "const crypto = require('crypto'); \
             const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); \
             let out = ''; \
             try { crypto.verify('sha256', Buffer.from('public'), ec.publicKey, Buffer.from([0x00])); } catch (e) { out = e.name + ':' + e.code; } \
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
            result.completion_label, expected_label,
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
