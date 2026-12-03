#!/usr/bin/env node
'use strict';

// Reference behavior only. This runner uses Node's WebCrypto implementation;
// native coverage lives in crates/franken-engine/tests/web_crypto.rs.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const nativePath = path.resolve(__dirname, '../crates/franken-engine/tests/web_crypto.rs');
const native = [nativePath, path.join(path.dirname(nativePath), 'web_crypto/x25519.rs')]
  .map(file => fs.readFileSync(file, 'utf8')).join('\n');
const fixtures = new Map();
for (const match of native.matchAll(/\bconst\s+([A-Z0-9_]+):\s*&str\s*=\s*r#"([\s\S]*?)"#;/g)) {
  fixtures.set(match[1], match[2]);
}
const helpers = fixtures.get('JS_HELPERS');
assert.ok(helpers, 'native fixture helper must exist');
const abc = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const empty = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const cases = [
  ['GLOBALS', [
    'true true function function function',
    'true true true true',
    '[object Crypto] [object SubtleCrypto]',
    'brands',
  ]],
  ['INVALID_ENTROPY', ['invalid inputs rejected before entropy']],
  ['DIGEST_VECTORS', [
    'a9993e364706816aba3e25717850c26c9cd0d89d',
    abc,
    'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
  ]],
  ['DIGEST_RANGES', [[abc, abc, abc].join(','), empty + ' true']],
  ['DIGEST_NORMALIZATION', ['get:name,name,string ' + abc]],
  ['DIGEST_ERRORS', ['rejected promises preserve errors']],
  ['DIGEST_TURNS', ['sync,reject,promise,microtask']],
  ['KEY_IDENTITY', ['CryptoKey identity and authenticated receivers']],
  ['HMAC_VECTORS', ['HMAC SHA1 SHA256 SHA384 SHA512 known vectors']],
  ['KEY_ROUNDTRIPS', ['HMAC raw and JWK roundtrips preserve material and bit lengths']],
  ['KEY_PRIVATE_STATE', ['CryptoKey internal permissions survive metadata tampering']],
  ['KEY_CLONE', ['structuredClone preserves opaque CryptoKey policy and aliases']],
  ['KEY_ERRORS', ['key validation rejects native Promises before entropy']],
  ['KEY_JWK_ERRORS', ['JWK policy and key material validation']],
  ['KEY_CONVERSION_SNAPSHOTS', ['key and HMAC conversions snapshot after observable getters']],
  ['AES_GCM_VECTORS', ['AES-GCM published vectors and tag lengths']],
  ['AES_GCM_AUTH_FAILURES', ['AES-GCM rejects unauthenticated plaintext']],
  ['AES_KEY_LIFECYCLE', ['AES keys preserve material policy and clone identity']],
  ['AES_GCM_ERRORS', ['AES validation rejects before entropy and authenticates keys']],
  ['AES_GCM_SNAPSHOTS', ['AES snapshots follow getters and preserve async rejection identity']],
  ['AES_CBC_VECTORS', ['AES-CBC matches NIST blocks and independent PKCS7 boundary vectors']],
  ['AES_CTR_VECTORS', ['AES-CTR matches NIST vectors for all key widths and partial blocks']],
  ['AES_CTR_COUNTERS', ['AES-CTR preserves nonce bits across rollover and rejects counter reuse']],
  ['AES_CBC_PADDING', ['AES-CBC checks every PKCS7 padding byte and rejects malformed blocks']],
  ['AES_BLOCK_MODE_KEYS', ['CBC and CTR raw JWK and cloned keys preserve immutable native policy']],
  ['AES_BLOCK_MODE_ERRORS', ['CBC and CTR reject invalid parameters key material and authority before entropy']],
  ['AES_BLOCK_MODE_SNAPSHOTS', ['CBC and CTR snapshot after observable conversions and retain thrown identity']],
  ['AES_BLOCK_MODE_DERIVE_WRAP', ['CBC and CTR derived keys and private raw JWK wrapping complete functional roundtrips']],
  ['WRAP_VECTORS', ['AES-GCM wrapping matches independent vectors and HMAC material']],
  ['WRAP_POLICY', ['key wrapping enforces independent usages brands and extractability']],
  ['WRAP_PRIVATE_JWK', ['JWK wrapping keeps plaintext private from guest serialization hooks']],
  ['WRAP_SNAPSHOTS', ['key wrapping observes conversion order and snapshots native inputs']],
  ['UNWRAP_VECTORS', ['key unwrapping restores functional keys across formats sizes and usages']],
  ['UNWRAP_POLICY', ['unwrapping authenticates before import and enforces independent native authority']],
  ['UNWRAP_JWK_POLICY', ['wrapped JWK import rejects malformed material and enforces embedded policy']],
  ['UNWRAP_PRIVATE_JWK', ['JWK unwrapping keeps authenticated plaintext private from guest hooks']],
  ['UNWRAP_SNAPSHOTS', ['key unwrapping preserves conversion order snapshots and thrown identity']],
  ['AES_KW_VECTORS', ['AES-KW matches all six RFC3394 wrapping and unwrapping vectors']],
  ['AES_KW_LIFECYCLE', ['AES-KW import export clone and derivation preserve material and native policy']],
  ['AES_KW_POLICY', ['AES-KW rejects tampering invalid lengths and unauthorized key usage']],
  ['AES_KW_PRIVATE_JWK', ['AES-KW aligns private JWK serialization without exposing plaintext to guest hooks']],
  ['AES_KW_NORMALIZATION', ['AES-KW normalizes only its registered parameters and snapshots ciphertext']],
  ['ED25519_VECTORS', ['Ed25519 matches RFC8032 signatures across raw and DER key formats']],
  ['ED25519_KEY_FORMATS', ['Ed25519 raw SPKI PKCS8 and JWK keys retain native type usages and extractability']],
  ['ED25519_POLICY', ['Ed25519 validates key material formats and independent public private authority']],
  ['ED25519_WRAPPING', ['Ed25519 keys wrap and unwrap through authenticated AES formats without guest plaintext hooks']],
  ['ED25519_SNAPSHOTS', ['Ed25519 snapshots native inputs and preserves normalization and rejection identity']],
  ['ECDSA_VECTORS', ['ECDSA P-256 verifies RFC6979 vectors for all four hashes and uses raw signatures']],
  ['ECDSA_KEY_FORMATS', ['ECDSA raw SPKI PKCS8 JWK and clones preserve key material and native policy']],
  ['ECDSA_POLICY', ['ECDSA validates curves material usages and immutable CryptoKey authority']],
  ['ECDSA_WRAPPING', ['ECDSA wrapping preserves private key policy and validates both JWK coordinates']],
  ['ECDSA_SNAPSHOTS', ['ECDSA normalizes registered parameters and snapshots native inputs after getters']],
  ['ECDH_VECTORS', ['ECDH matches RFC5903 in both directions and preserves exact bit lengths and leading zeros']],
  ['ECDH_DERIVED_KEYS', ['ECDH derives usable AES and HMAC keys with independent target policy and no implicit KDF']],
  ['ECDH_POLICY', ['ECDH authenticates independent key roles usages algorithms and immutable native authority']],
  ['ECDH_LIFECYCLE', ['ECDH formats clones and authenticated wrapping preserve usable private material and policy']],
  ['ECDH_SNAPSHOTS', ['ECDH captures peer identity before target getters and preserves input snapshots and thrown values']],
  ['X25519_VECTORS', ['X25519 matches RFC7748 across formats lengths and noncanonical public encodings']],
  ['X25519_DERIVED_KEYS', ['X25519 derives operational AES HMAC and HKDF keys without implicit hashing']],
  ['X25519_LIFECYCLE', ['X25519 formats clones and private wrapping retain material and immutable authority']],
  ['X25519_POLICY', ['X25519 rejects low-order peers malformed keys and forged native permissions']],
  ['X25519_SNAPSHOTS', ['X25519 snapshots inputs and authenticates peer identity before target getters']],
  ['PBKDF_VECTORS', ['PBKDF2 independent vectors cover every hash empty inputs and multiple blocks']],
  ['HKDF_VECTORS', ['HKDF RFC5869 and independent hash vectors cover empty inputs and expansion limit']],
  ['KDF_KEY_LIFECYCLE', ['KDF raw-only base keys preserve private material usages and clone identity']],
  ['KDF_DERIVED_KEYS', ['PBKDF2 and HKDF derive functional AES and HMAC keys with enforced policy']],
  ['KDF_ERRORS', ['derivation validation authenticates keys parameters bounds and target policy']],
  ['KDF_SNAPSHOTS', ['derivation snapshots honor getter order source isolation and Promise identity']],
];

let passed = 0;
function run(name, body, expected, goal = 'commonjs') {
  assert.equal(typeof body, 'string', name + ' fixture must exist');
  // Node's CommonJS -e mode injects a legacy node:crypto binding that
  // shadows globalThis.crypto. Standard-input scripts keep the real global.
  const result = spawnSync(process.execPath, ['--input-type=' + goal], {
    input: helpers + '\n' + body,
    encoding: 'utf8',
    timeout: 15_000,
    maxBuffer: 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, name + ' failed:\n' + result.stderr);
  assert.equal(result.stdout.trimEnd(), expected.join('\n'), name + ' observations differ');
  passed++;
  console.log('PASS reference ' + name);
}
for (const [name, expected] of cases) {
  const prefix = name.startsWith('ED25519_') ? fixtures.get('ED25519_HELPERS') + '\n' :
    name.startsWith('ECDSA_') ? fixtures.get('ECDSA_HELPERS') + '\n' :
    name.startsWith('ECDH_') ? fixtures.get('ECDH_HELPERS') + '\n' :
    name.startsWith('X25519_') ? fixtures.get('X25519_HELPERS') + '\n' : '';
  run(name, prefix + fixtures.get(name), expected);
}

run('GENERATED_HMAC_MATERIAL', fixtures.get('GENERATED_HMAC_MATERIAL') +
  '\ngeneratedHmacMaterial().then(() => console.log("HMAC key generation shape"));',
  ['HMAC key generation shape']);

run('GENERATED_AES_MATERIAL', fixtures.get('GENERATED_AES_MATERIAL') +
  '\ngeneratedAesMaterial().then(() => console.log("AES-GCM generation and private roundtrip"));',
  ['AES-GCM generation and private roundtrip']);

run('GENERATED_AES_BLOCK_MODE_MATERIAL', fixtures.get('GENERATED_AES_BLOCK_MODE_MATERIAL') +
  '\ngeneratedAesBlockModeMaterial().then(() => console.log("CBC and CTR generation and private roundtrips"));',
  ['CBC and CTR generation and private roundtrips']);

run('GENERATED_AES_KW_MATERIAL', fixtures.get('GENERATED_AES_KW_MATERIAL') +
  '\ngeneratedAesKwMaterial().then(() => console.log("AES-KW generation and private roundtrip"));',
  ['AES-KW generation and private roundtrip']);

run('GENERATED_ED25519_MATERIAL', fixtures.get('ED25519_HELPERS') + '\n' +
  fixtures.get('GENERATED_ED25519_MATERIAL') +
  '\ngeneratedEd25519Material().then(() => console.log("Ed25519 key pair generation and private roundtrip"));',
  ['Ed25519 key pair generation and private roundtrip']);

run('GENERATED_ECDSA_MATERIAL', fixtures.get('ECDSA_HELPERS') + '\n' +
  fixtures.get('GENERATED_ECDSA_MATERIAL') +
  '\ngeneratedEcdsaMaterial().then(() => console.log("ECDSA key pair generation and private roundtrip"));',
  ['ECDSA key pair generation and private roundtrip']);

run('GENERATED_ECDH_MATERIAL', fixtures.get('ECDH_HELPERS') + '\n' +
  fixtures.get('GENERATED_ECDH_MATERIAL') +
  '\ngeneratedEcdhMaterial().then(() => console.log("ECDH key pair generation and private agreement"));',
  ['ECDH key pair generation and private agreement']);

run('GENERATED_X25519_MATERIAL', fixtures.get('X25519_HELPERS') + '\n' +
  fixtures.get('GENERATED_X25519_MATERIAL') +
  '\ngeneratedX25519Material().then(() => console.log("X25519 key pair generation and private agreement"));',
  ['X25519 key pair generation and private agreement']);

for (const [name, goal] of [['MODULE_CJS', 'commonjs'], ['MODULE_ESM', 'module']]) {
  const source = fixtures.get(name) + '\n' + fixtures.get('MODULE_IDENTITIES') +
    '\n' + fixtures.get('MODULE_DIGEST');
  run(name, source, ['module digest ' + abc], goal);
}

run('ENTROPY_SHAPE', [
  'for (const C of [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, BigInt64Array, BigUint64Array]) {',
  '  const bytes = new Uint8Array(40); bytes.fill(17);',
  '  const view = new C(bytes.buffer, 8, 2);',
  '  check(crypto.getRandomValues(view) === view, "same typed view");',
  '  for (let i = 0; i < 8; i++) check(bytes[i] === 17, "prefix unchanged");',
  '  for (let i = 8 + view.byteLength; i < bytes.length; i++) check(bytes[i] === 17, "suffix unchanged");',
  '}',
  'const empty = new Uint8Array(0); check(crypto.getRandomValues(empty) === empty, "empty view identity");',
  'const limit = new Uint8Array(65536); check(crypto.getRandomValues(limit) === limit, "inclusive quota");',
  'const uuid = crypto.randomUUID({get disableEntropyCache() { throw new Error("extra argument observed"); }});',
  'check(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(uuid), "UUID v4");',
  'console.log("entropy shape");',
].join('\n'), ['entropy shape']);

console.log(passed + '/' + passed + ' Node ' + process.version +
  ' reference cases passed; native Rust tests are a separate validation step.');
