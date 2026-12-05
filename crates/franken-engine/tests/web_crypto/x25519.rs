//! X25519 public reference fixtures and native authority/replay regressions.

use super::*;

// RFC 7748 section 6.1: neither expected public keys nor shared secret come
// from the engine. These same public fixtures also execute on Node.
const X25519_HELPERS: &str = r#"
const xA = {
  d:'77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
  x:'8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
};
const xB = {
  d:'5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
  x:'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'
};
const xSecret = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
function xPkcs8(pair) { return '302e020100300506032b656e04220420' + pair.d; }
function xSpki(pair) { return '302a300506032b656e032100' + pair.x; }
function xBase64url(value) {
  let text = '';
  for (const byte of new Uint8Array(value)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function xJwk(pair, isPrivate, usages = ['deriveBits','deriveKey']) {
  const jwk = {kty:'OKP',crv:'X25519',x:xBase64url(unhex(pair.x)),
    ext:true,key_ops:isPrivate ? usages.slice() : []};
  if (isPrivate) jwk.d = xBase64url(unhex(pair.d));
  return jwk;
}
async function xKeys(pair, extractable = true, usages = ['deriveBits','deriveKey']) {
  return {
    privateKey:await crypto.subtle.importKey('pkcs8',unhex(xPkcs8(pair)),'X25519',extractable,usages),
    publicKey:await crypto.subtle.importKey('raw',unhex(pair.x),'X25519',extractable,[])
  };
}
"#;

fn x25519_public_case(source: &str, expected: &str) {
    public_case(&format!("{X25519_HELPERS}\n{source}"), &[expected]);
}

const X25519_VECTORS: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await xKeys(xA), b = await xKeys(xB);
  check(hex(await subtle.deriveBits({name:'X25519',public:b.publicKey},a.privateKey)) === xSecret,
    'RFC7748 initiator agrees without a length');
  check(hex(await subtle.deriveBits({name:'x25519',public:a.publicKey},b.privateKey,null)) === xSecret,
    'RFC7748 responder agrees with null length and normalized name');
  for (const [format,data] of [['pkcs8',unhex(xPkcs8(xA))],['jwk',xJwk(xA,true)]]) {
    const base = await subtle.importKey(format,data,'X25519',false,['deriveBits']);
    for (const [peerFormat,peerData] of [['raw',unhex(xB.x)],['spki',unhex(xSpki(xB))],['jwk',xJwk(xB,false)]]) {
      const peer = await subtle.importKey(peerFormat,peerData,'X25519',false,[]);
      check(hex(await subtle.deriveBits({name:'X25519',public:peer},base,256)) === xSecret,
        'all key formats preserve un-hashed agreement');
    }
  }
  for (const length of [0,1,7,8,9,127,128,129,255,256]) {
    const expected = unhex(xSecret).slice(0,Math.ceil(length / 8));
    if (length % 8) expected[expected.length - 1] &= 255 << (8 - length % 8);
    check(hex(await subtle.deriveBits({name:'X25519',public:b.publicKey},a.privateKey,length)) === hex(expected),
      'exact high-bit truncation: ' + length);
  }
  const highBit = unhex(xB.x); highBit[31] |= 128;
  const peer = await subtle.importKey('raw',highBit,'X25519',true,[]);
  check(hex(await subtle.exportKey('raw',peer)) === hex(highBit),'import preserves peer encoding');
  check(hex(await subtle.deriveBits({name:'X25519',public:peer},a.privateKey,256)) === xSecret,
    'RFC7748 masks the public high bit during multiplication');
  // p + 9 is a noncanonical encoding of the base point u = 9.
  const noncanonical = unhex('f6' + 'ff'.repeat(30) + '7f');
  const basePoint = await subtle.importKey('raw',noncanonical,'X25519',false,[]);
  check(hex(await subtle.deriveBits({name:'X25519',public:basePoint},a.privateKey,256)) === xA.x,
    'RFC7748 accepts noncanonical field encodings');
  console.log('X25519 matches RFC7748 across formats lengths and noncanonical public encodings');
})();
"#;

#[test]
fn x25519_rfc7748_formats_partial_bits_and_public_encodings() {
    x25519_public_case(
        X25519_VECTORS,
        "X25519 matches RFC7748 across formats lengths and noncanonical public encodings",
    );
}

const X25519_DERIVED_KEYS: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await xKeys(xA,false), b = await xKeys(xB,false);
  const fromA = {name:'X25519',public:b.publicKey}, fromB = {name:'X25519',public:a.publicKey};
  const message = new TextEncoder().encode('native X25519 agreement');
  for (const name of ['AES-GCM','AES-CBC','AES-CTR']) {
    for (const length of [128,192,256]) {
      const encryptor = await subtle.deriveKey(fromA,a.privateKey,{name,length},true,['encrypt']);
      const decryptor = await subtle.deriveKey(fromB,b.privateKey,{name,length},false,['decrypt']);
      check(hex(await subtle.exportKey('raw',encryptor)) === xSecret.slice(0,length / 4),
        'derived AES material is the exact shared-secret prefix');
      const cipher = name === 'AES-GCM' ? {name,iv:new Uint8Array(12)} :
        name === 'AES-CBC' ? {name,iv:new Uint8Array(16)} : {name,counter:new Uint8Array(16),length:64};
      check(hex(await subtle.decrypt(cipher,decryptor,await subtle.encrypt(cipher,encryptor,message))) === hex(message),
        'independent peers derive functional ' + name + ' keys');
    }
  }
  const hmac = await subtle.deriveKey(fromA,a.privateKey,{name:'HMAC',hash:'SHA-256',length:256},true,['sign']);
  const verifier = await subtle.importKey('raw',unhex(xSecret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  check(await subtle.verify('HMAC',verifier,await subtle.sign('HMAC',hmac,message),message),
    'derived HMAC interoperates with independent raw key');
  const hkdf = await subtle.deriveKey(fromA,a.privateKey,'HKDF',false,['deriveBits']);
  check((await subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(),info:message},hkdf,128)).byteLength === 16,
    'full X25519 output can become a nonextractable HKDF base');
  console.log('X25519 derives operational AES HMAC and HKDF keys without implicit hashing');
})();
"#;

#[test]
fn x25519_derives_functional_symmetric_keys_without_entropy() {
    x25519_public_case(
        X25519_DERIVED_KEYS,
        "X25519 derives operational AES HMAC and HKDF keys without implicit hashing",
    );
}

const X25519_LIFECYCLE: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await xKeys(xA), b = await xKeys(xB);
  const params = {name:'X25519',public:b.publicKey};
  for (const format of ['raw','spki','jwk']) {
    const encoded = await subtle.exportKey(format,a.publicKey);
    const restored = await subtle.importKey(format,encoded,'X25519',true,[]);
    check(hex(await subtle.exportKey('raw',restored)) === xA.x,'public format roundtrip');
    check(restored.type === 'public' && restored.algorithm.name === 'X25519' && restored.usages.length === 0,
      'public key role and metadata');
  }
  for (const format of ['pkcs8','jwk']) {
    const encoded = await subtle.exportKey(format,a.privateKey);
    if (format === 'pkcs8') check(hex(encoded) === xPkcs8(xA),'RFC8410 private bytes preserved');
    else {
      check(encoded.kty === 'OKP' && encoded.crv === 'X25519' && !('alg' in encoded),
        'X25519 JWK does not assign a signature algorithm');
      check(encoded.d === xJwk(xA,true).d && encoded.x === xJwk(xA,true).x,'JWK preserves raw private bytes');
    }
    const restored = await subtle.importKey(format,encoded,'X25519',false,['deriveBits']);
    check(hex(await subtle.deriveBits(params,structuredClone(restored),256)) === xSecret,
      'cloned private format roundtrip retains functional authority');
    await rejectsCrypto(() => subtle.exportKey(format,restored),'InvalidAccessError','private export policy');
    for (const name of ['AES-GCM','AES-KW']) {
      const wrapper = await subtle.importKey('raw',new Uint8Array(16),name,false,['wrapKey','unwrapKey']);
      const wrapAlgorithm = name === 'AES-GCM' ? {name,iv:new Uint8Array(12)} : name;
      const oldStringify = JSON.stringify, oldParse = JSON.parse;
      JSON.stringify = () => {throw new Error('private serialization exposed');};
      JSON.parse = () => {throw new Error('private parsing exposed');};
      let wrapped, unwrapped;
      try {
        wrapped = await subtle.wrapKey(format,a.privateKey,wrapper,wrapAlgorithm);
        unwrapped = await subtle.unwrapKey(format,wrapped,wrapper,wrapAlgorithm,'X25519',false,['deriveBits']);
      } finally { JSON.stringify = oldStringify; JSON.parse = oldParse; }
      check(hex(await subtle.deriveBits(params,unwrapped,256)) === xSecret,
        'wrapped private key remains usable without guest plaintext hooks');
      check(unwrapped.extractable === false && unwrapped.usages.join(',') === 'deriveBits','unwrap target authority');
    }
  }
  console.log('X25519 formats clones and private wrapping retain material and immutable authority');
})();
"#;

#[test]
fn x25519_key_formats_clone_and_private_wrapping() {
    x25519_public_case(
        X25519_LIFECYCLE,
        "X25519 formats clones and private wrapping retain material and immutable authority",
    );
}

const X25519_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await xKeys(xA), b = await xKeys(xB);
  const params = {name:'X25519',public:b.publicKey};
  for (const usage of ['sign','verify','encrypt','decrypt','wrapKey','unwrapKey']) {
    await rejectsCrypto(() => subtle.generateKey('X25519',true,[usage]),'SyntaxError','invalid generation usage');
    await rejectsCrypto(() => subtle.importKey('pkcs8',unhex(xPkcs8(xA)),'X25519',true,[usage]),'SyntaxError','invalid private usage');
  }
  await rejectsCrypto(() => subtle.generateKey('X25519',true,[]),'SyntaxError','empty private usages before entropy');
  await rejectsCrypto(() => subtle.importKey('raw',unhex(xA.x),'X25519',true,['deriveBits']),'SyntaxError','public has no usages');
  for (const length of [0,1,31,33,64]) {
    await rejectsCrypto(() => subtle.importKey('raw',new Uint8Array(length),'X25519',true,[]),'DataError','exact raw key size');
  }
  for (const publicHex of ['00'.repeat(32),'01'+'00'.repeat(31),'ed'+'ff'.repeat(30)+'7f']) {
    const peer = await subtle.importKey('raw',unhex(publicHex),'X25519',true,[]);
    for (const length of [0,1,256,null]) {
      await rejectsCrypto(() => subtle.deriveBits({name:'X25519',public:peer},a.privateKey,length),
        'OperationError','all-zero shared secret rejected before truncation');
    }
    await rejectsCrypto(() => subtle.deriveKey({name:'X25519',public:peer},a.privateKey,{name:'AES-GCM',length:128},false,['encrypt']),
      'OperationError','low-order peer cannot produce a symmetric key');
  }
  await rejectsCrypto(() => subtle.deriveBits(params,a.privateKey,257),'OperationError','no shared secret extension');
  for (const length of [-1,Infinity,NaN,4294967296]) {
    await rejectsCrypto(() => subtle.deriveBits(params,a.privateKey,length),'TypeError','length EnforceRange');
  }
  await rejectsCrypto(() => subtle.deriveBits(params,a.publicKey,256),'InvalidAccessError','private base required');
  await rejectsCrypto(() => subtle.deriveBits({name:'X25519',public:b.privateKey},a.privateKey,256),'InvalidAccessError','public peer required');
  const ed = await subtle.importKey('raw',unhex(xB.x),'Ed25519',true,['verify']);
  ed.algorithm.name = 'X25519';
  await rejectsCrypto(() => subtle.deriveBits({name:'X25519',public:ed},a.privateKey,256),'InvalidAccessError','native peer algorithm required');
  await rejectsCrypto(() => subtle.exportKey('spki',a.privateKey),'InvalidAccessError','private public-format export denied');
  await rejectsCrypto(() => subtle.exportKey('pkcs8',a.publicKey),'InvalidAccessError','public private-format export denied');
  a.privateKey.algorithm.name = 'Ed25519'; a.privateKey.usages.push('sign');
  check(hex(await subtle.deriveBits(params,a.privateKey,256)) === xSecret,'metadata does not change native X25519 authority');
  await rejectsCrypto(() => subtle.sign('Ed25519',a.privateKey,new Uint8Array()),'InvalidAccessError','metadata cannot grant signing');
  for (const mutation of [j => j.crv='Ed25519',j => j.kty='EC',j => j.x=xJwk(xB,false).x,
    j => j.ext=false,j => j.key_ops=[],j => j.key_ops=['deriveBits','deriveBits'],j => j.use='sig',j => j.d='AA']) {
    const jwk = xJwk(xA,true); mutation(jwk);
    await rejectsCrypto(() => subtle.importKey('jwk',jwk,'X25519',true,['deriveBits']),'DataError','private JWK policy and material');
  }
  const ignoredAlg = xJwk(xA,true); ignoredAlg.alg = 'not-a-signature-algorithm';
  check(hex(await subtle.deriveBits(params,await subtle.importKey('jwk',ignoredAlg,'X25519',false,['deriveBits']),256)) === xSecret,
    'X25519 does not bind JWK alg');
  const wrongOid = unhex(xPkcs8(xA)); wrongOid[11] = 112;
  await rejectsCrypto(() => subtle.importKey('pkcs8',wrongOid,'X25519',true,['deriveBits']),'DataError','Ed25519 OID is not X25519');
  console.log('X25519 rejects low-order peers malformed keys and forged native permissions');
})();
"#;

#[test]
fn x25519_low_order_peers_key_validation_and_immutable_permissions() {
    public_case_with_authority(
        &format!("{X25519_HELPERS}\n{X25519_POLICY}"),
        &["X25519 rejects low-order peers malformed keys and forged native permissions"],
        true,
    );
}

#[test]
fn x25519_private_raw_export_follows_webcrypto_error_contract() {
    // WebCrypto 26.3.4, raw step 1, requires InvalidAccessError. Node 24.22.3
    // instead reports NotSupportedError for this one format/type pair. Keep
    // the normative native regression separate from the shared Node fixtures.
    x25519_public_case(
        "(async function () {
          const key = (await xKeys(xA)).privateKey;
          await rejectsCrypto(() => crypto.subtle.exportKey('raw',key),'InvalidAccessError','private raw export');
          console.log('X25519 private raw export follows the WebCrypto contract');
        })();",
        "X25519 private raw export follows the WebCrypto contract",
    );
}

const X25519_SNAPSHOTS: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await xKeys(xA), b = await xKeys(xB);
  const source = unhex(xB.x), pending = subtle.importKey('raw',source,
    {name:'X25519',get namedCurve(){throw new Error('unregistered curve');},get hash(){throw new Error('unregistered hash');}},true,[]);
  source.fill(0);
  const peer = await pending;
  check(hex(await subtle.deriveBits({name:'X25519',public:peer},a.privateKey,256)) === xSecret,'raw snapshot is stable');
  const params = {name:'X25519',public:b.publicKey};
  const target = {get name(){params.public = a.publicKey; return 'AES-GCM';},length:128};
  const key = await subtle.deriveKey(params,a.privateKey,target,true,['encrypt']);
  check(hex(await subtle.exportKey('raw',key)) === xSecret.slice(0,32),'peer captured before target normalization');
  const marker = {identity:'peer getter rejection'};
  await subtle.deriveBits({name:'X25519',get public(){throw marker;}},a.privateKey,8).then(
    () => {throw new Error('getter unexpectedly succeeded');}, error => check(error === marker,'thrown identity'));
  const jwk = xJwk(xA,true), captured = subtle.importKey('jwk',jwk,'X25519',true,['deriveBits']);
  jwk.d = xJwk(xB,true).d;
  check(hex(await subtle.deriveBits({name:'X25519',public:b.publicKey},await captured,256)) === xSecret,'JWK conversion captures private bytes');
  const unread = {get name(){throw new Error('peer must be authenticated first');}};
  await rejectsCrypto(() => subtle.deriveKey({name:'X25519',public:{}},a.privateKey,unread,true,['encrypt']),
    'TypeError','peer brand validation precedes target getters');
  console.log('X25519 snapshots inputs and authenticates peer identity before target getters');
})();
"#;

#[test]
fn x25519_observable_conversions_and_peer_snapshots() {
    x25519_public_case(
        X25519_SNAPSHOTS,
        "X25519 snapshots inputs and authenticates peer identity before target getters",
    );
}

const GENERATED_X25519_MATERIAL: &str = r#"
async function generatedX25519Material() {
  const subtle = crypto.subtle, peer = await xKeys(xB,false);
  for (const extractable of [true,false]) {
    const pair = await subtle.generateKey('x25519',extractable,['deriveBits','deriveKey','deriveBits']);
    check(pair.privateKey instanceof CryptoKey && pair.publicKey instanceof CryptoKey && pair.privateKey !== pair.publicKey,
      'independent opaque generated key roles');
    check(pair.privateKey.type === 'private' && pair.publicKey.type === 'public' &&
      pair.privateKey.algorithm.name === 'X25519' && Object.keys(pair.privateKey.algorithm).join(',') === 'name',
      'X25519 KeyAlgorithm metadata');
    check(pair.privateKey.extractable === extractable && pair.publicKey.extractable && pair.publicKey.usages.length === 0 &&
      pair.privateKey.usages.length === 2,'generated private policy and public extractability');
    const publicKey = await subtle.importKey('raw',await subtle.exportKey('raw',pair.publicKey),'X25519',false,[]);
    const fromA = {name:'X25519',public:peer.publicKey}, fromB = {name:'X25519',public:publicKey};
    const secret = await subtle.deriveBits(fromA,structuredClone(pair.privateKey));
    check(hex(secret) === hex(await subtle.deriveBits(fromB,peer.privateKey)),'generated keys agree bilaterally');
    if (extractable) {
      const restored = await subtle.importKey('pkcs8',await subtle.exportKey('pkcs8',pair.privateKey),'X25519',false,['deriveBits']);
      check(hex(await subtle.deriveBits(fromA,restored)) === hex(secret),'generated private DER roundtrip');
    } else await rejectsCrypto(() => subtle.exportKey('jwk',pair.privateKey),'InvalidAccessError','generated nonextractability');
  }
  return 'X25519 generated';
}
"#;

#[test]
fn x25519_generation_and_agreement_replay_without_live_entropy() {
    let module = lower(&format!(
        "{X25519_HELPERS}\n{GENERATED_X25519_MATERIAL}\ngeneratedX25519Material();"
    ));
    // All 32-byte seeds are valid: no rejection sampling, including zero.
    let material = vec![vec![0; 32], vec![0xff; 32]];
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-x25519-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("X25519 generation and agreement complete");
        assert_fulfilled_crypto_result(&core, &result.value, "X25519 generated");
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 2);
        let entries = recorder.finish_execution().unwrap();
        assert_eq!(
            entries,
            material
                .iter()
                .map(|bytes| (
                    HostIoRequest::RandomRead { byte_len: 32 },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone()
                    }),
                ))
                .collect::<Vec<_>>()
        );
        assert_accounting(&core);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-x25519-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed.execute(&module).expect("X25519 agreement replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, "X25519 generated");
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn x25519_generation_authority_and_cancellation_remain_host_fatal() {
    let module = lower("try { crypto.subtle.generateKey('X25519',true,['deriveBits']).catch(() => console.log('caught')); }
        catch (error) { console.log('caught'); } console.log('continued');");
    for v8_profile in [false, true] {
        for cancel in [false, true] {
            let token = CancellationToken::new();
            let mut settings = config(v8_profile, cancel);
            settings.checkpoint_density = 1;
            settings.cancellation_token = Some(token.clone());
            let mut provider = if cancel {
                ScriptedRandomHostIo::bytes([vec![0; 32]])
            } else {
                ScriptedRandomHostIo::never()
            };
            if cancel {
                provider.cancel_on_read = Some(token);
            }
            let provider = Arc::new(provider);
            let recorder = recording();
            let mut core = InterpreterCore::new(settings, "web-crypto-x25519-fatal");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("host failure is not a guest rejection");
            if cancel {
                assert!(matches!(error, InterpreterError::Cancelled), "{error}");
            } else {
                assert!(
                    matches!(error, InterpreterError::CapabilityDenied { .. }),
                    "{error}"
                );
            }
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), usize::from(cancel));
            assert_eq!(
                recorder.finish_execution().unwrap().len(),
                usize::from(cancel)
            );
            assert_accounting(&core);
        }
    }
}

#[test]
fn x25519_base_peer_derived_key_and_rejection_labels_cannot_be_released() {
    for (secret, operation) in [
        ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
         "const key = xJwk(xA,true); key.d=xBase64url(unhex(secret));
          const base=await crypto.subtle.importKey('jwk',key,'X25519',false,['deriveBits']);
          console.log(hex(await crypto.subtle.deriveBits({name:'X25519',public:(await xKeys(xB)).publicKey},base)));"),
        ("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
         "const peer=await crypto.subtle.importKey('raw',unhex(secret),'X25519',false,[]);
          console.log((await crypto.subtle.deriveBits({name:'X25519',public:peer},(await xKeys(xA)).privateKey,0)).byteLength);"),
        ("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
         "const peer=await crypto.subtle.importKey('raw',unhex(secret),'X25519',false,[]);
          const key=await crypto.subtle.deriveKey({name:'X25519',public:peer},(await xKeys(xA)).privateKey,{name:'AES-GCM',length:128},true,['encrypt']);
          console.log(hex(await crypto.subtle.exportKey('raw',key)));"),
        ("0000000000000000000000000000000000000000000000000000000000000000",
         "const peer=await crypto.subtle.importKey('raw',unhex(secret),'X25519',false,[]);
          await crypto.subtle.deriveBits({name:'X25519',public:peer},(await xKeys(xA)).privateKey,0).catch(error=>console.log(error.name));"),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "{X25519_HELPERS}\nconst secret='__web_crypto_key_secret__'; (async function () {{ {operation} }})();"));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-x25519-secret");
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core.execute(&module).expect_err("agreement and errors preserve both key labels");
            assert!(matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"), "{error}");
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}
