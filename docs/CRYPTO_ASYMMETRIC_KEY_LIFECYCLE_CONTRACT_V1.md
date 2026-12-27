# CRYPTO_ASYMMETRIC_KEY_LIFECYCLE_CONTRACT_V1

bd-53l89 phase 1 deliverable. Governs the EC (P-256 and, since bd-s5f2l,
P-384), RSA (bd-s5f2l) and Ed25519
`generateKeyPairSync` / `sign` / `verify` surface. Implementation may not land
in slices that violate any section below; each section names the existing
engine mechanism it binds to and the test that must encode it.

Creation gate (AGENTS.md Honest Work):
- **Consumer**: implementers of bd-53l89 follow-up slices; reviewers of any
  diff touching the asymmetric surface or its lowering summaries.
- **Gate**: no lowering recognition, registry row, or interpreter dispatch for
  `generateKeyPairSync`/`createSign`/sign/verify may land unless the sections
  it exercises are implemented and tested. The fail-closed pin
  (`asymmetric_inline_and_escaped_uses_remain_fail_closed`) shrinks only as
  specific forms ship.
- **Observed defect class**: franken_node compat fixtures 0041–0043 red;
  ambient-denial currently masks the entire surface; an ad-hoc implementation
  would bypass the zeroization/IFC precedents the symmetric lane already sets.
- **Deletion condition**: when the surface ships and per-section tests encode
  these properties at HEAD, this document is trimmed to a pointer at the next
  docs pass.

## 1. Authenticated non-forgeable key-object state

Key pairs are engine objects in `InterpreterCore::crypto_objects`
(`baseline_interpreter.rs`, "ObjectId membership ... is the authority"). New
variants:

```text
KeyPairActive { algorithm: Ed25519 | EcP256 | EcP384 | Rsa,
                private_key: Zeroizing<Vec<u8>>,
                public_key: Vec<u8>,          // not secret
                lifecycle_label: Label }
SignActive   { algorithm, private_key ref by ObjectId, input buffer Zeroizing, lifecycle_label }
```

No guest-writable heap property participates in branding or lifecycle
decisions. JS code receives only `Value::Object(ObjectId)` handles. A finalized
or absent ObjectId must yield the typed compatibility error of §5, never a
fallback path. Test: forge attempt via prototype pollution on the handle object
changes nothing (membership check).

## 2. Secure entropy ingress

All key-generation randomness enters exclusively through the audited
RandomRead host effect (`builtin:CryptoRandomBytes` provider path) — the same
typed, journaled channel as `randomBytes`. No direct RNG call anywhere in the
generation path. Consequences:

- Ed25519 seed = exactly 32 provider bytes; P-256 scalar = 32 and P-384 scalar
  = 48 provider bytes, rejected-and-redrawn per range check, draws recorded in
  order. An RSA key = one draw of 32 provider bytes. Its primes are searched
  with the HMAC-SHA-256 of a counter under them.
- ECDSA signing MUST use RFC 6979 deterministic nonces so signing adds **zero**
  entropy draws (replay-stable signatures under fixed inputs). The salt of an
  RSA-PSS signature and the numbers that blind the private operation come from
  the same construction, each from a seed of its own: an HMAC, under the private
  key, of what the seed is for, the padding, the length of the salt and the
  digest. So the same input gives the same PSS signature here, while Node draws a
  new salt each time.
- Test: two runs over the same scripted provider capture produce identical
  keypairs and identical signatures; witness events show one RandomRead effect
  per generation.

## 3. Private-key zeroization

Private material lives only inside `Zeroizing` storage (§1 fields) and is
wiped on: finalize/drop of the object, `crypto_objects.clear()` on run end,
and replacement during redraw loops. Private bytes are never copied into
guest-visible values, console output, evidence payloads, or error strings.
Test: post-drop memory assertions mirroring `crypto_kdf_zeroized` patterns;
grep-level gate that no `Vec<u8>` private field exists outside `Zeroizing`.
Not covered are the numbers inside the `rsa` crate: it does not wipe what it
computes with, nor the numbers of a key that it refuses.

(Revision note: a draft of this section briefly carried a mis-anchored
verify-label edit; the authoritative verify rule lives in §6.)

## 4. Export / receipt / replay policy

v1 posture: **private-key export is denied** with a typed error (§5). The public
part of a generated pair can be exported, and carries the label of the entropy
that it was made of (§6), so it is not public. Every generation and sign
effect already lands in the host-effect journal via §2, which is the receipt
layer; replay determinism follows from RFC 6979 plus scripted entropy.
Exporting later requires a new audited capability grant and its own bead — out
of scope here, deliberately.

This rule is about keys the engine generated. A key the program supplied itself
(`createSecretKey`, `createPrivateKey`, `createPublicKey`, bd-8m6rw) tells it
nothing new when it is exported, so `KeyObject.export` returns it, with the
label of the material it was made of. `PrivateKey.exportable` records the
difference; a copy made by `structuredClone` keeps it. Tests:
`the_private_part_of_a_generated_key_is_not_exported`,
`a_key_keeps_the_label_of_its_material`.

## 5. Algorithm/key compatibility errors

Typed errors with the codes and texts of the Node release in use, compared line
by line in `crates/franken-engine/tests/fixtures/crypto/rsa.cjs`: unknown curve →
`ERR_CRYPTO_INVALID_CURVE`; a digest for an Ed25519 key →
`ERR_OSSL_INVALID_DIGEST`; an Ed25519 key in a Sign or Verify object, and the
curves, key types and PSS digests that Node has and the engine has not →
`ERR_CRYPTO_UNSUPPORTED_OPERATION`; operation on finalized/expired ObjectId → the established
finalized-object error family. Errors carry no secret bytes (§3).

## 6. Labels

- Keypair objects take `lifecycle_label` = join of all entropy-derived inputs'
  labels. Under §2 entropy is Secret-sourced
  (`result_contract_for_authority(RandomRead)` = SourceFloor(Secret)), so
  keypair objects are born ≥ Internal only if a future contract says otherwise
  — v1 pins them at the entropy floor actually applied, i.e. **Secret**.
- `sign()` result label = join(lifecycle_label, message label) — a signature is
  derivative of both.
- `verify()` result label = the JoinInputs epilogue join of its operand
  labels (message, signature; the public key is Public). Rationale: a boolean
  verdict over a Secret-labeled message is itself a predicate on secret data,
  so with an all-Public call the verdict is Public and with any Secret
  operand it is at least Secret.
- Lowering summaries mirror these exactly (bd-dign3 pattern); any divergence
  between summary and runtime label is a bug, resolved toward runtime truth.

## 7. Resource budgets

Keypair and sign objects charge `crypto_objects_memory_bytes()` like existing
crypto objects; generation draws and sign operations decrement the instruction
budget through the standard hostcall accounting. No new budget class.

## 8. Rollback/reset behavior

State machine is forward-only: Active → Finalized (per-operation completion)
with no guest-triggered transition back. Failed operations leave the prior
state intact (single atomic state swap on success only), with one exception that
Node has too: once the key is read, a padding, salt length or key size that does
not fit ends the object. Sign throws, Verify answers `false`. A PSS signature with
MD5 or SHA-1, which Node has, ends a Sign object as well, while Verify throws and
stays usable. Run teardown clears
all key material (§3). Test: a refused key leaves the object reusable; finalize
twice yields §5 errors.

## 9. Product capability grants

Registry rows bind: generation → `builtin:CryptoRandomBytes`-style
**RandomRead** authority (entropy is the grant); sign/verify lifecycle calls →
the existing internal-builtin `JoinInputs` row family with
`supports_lifecycle_capability` extended to the new states. No new
`RuntimeCapability` variant in v1 (avoids perturbing the canonical profile
partition tests); introducing one later is a separate bead with its own
algebra tests.

## Acceptance order

Slices land in this order, each green before the next starts:
1. ed25519 generate (§1,2,3,7,8,9) + ambient-denial pin narrowed to exclude
   only shipped forms;
2. ed25519 sign/verify (§5,6) incl. lowering summaries + Node-vector parity;
3. P-256 generation (§2 redraw rule) then ECDSA sign/verify (§5,6, RFC 6979);
4. fixture parity sweep against `/dp/franken_node` 0041–0043.
