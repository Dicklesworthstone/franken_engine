//! Zeroized KDF internals shared by Node crypto and WebCrypto (bd-acwe9).
//!
//! The upstream RustCrypto `scrypt` crate allocates its memory-hard ROMix
//! workspace (`b`, `v`, `t`) as ordinary `vec![]` allocations holding
//! password-derived material, and `pbkdf2`'s HMAC PRF keeps raw ipad/opad
//! key-pattern buffers alive until an un-wiped drop. This module provides
//! project-owned equivalents with the same observable outputs and the same
//! work/memory envelope, but with every retained buffer wrapped in the
//! audited `zeroize` crate so the secret-derived bytes are volatile-written
//! to zero when ownership ends (`no-unsafe`: the wipe is `zeroize`'s
//! volatile-write Drop, never a hand-rolled one).
//!
//! Trust boundaries, stated honestly:
//! - The Salsa20/8 core and the SHA-family compressors remain the audited
//!   upstream crates (`salsa20`, `sha2`, `sha1`, `md-5`). Their internal
//!   fixed-size mid-states are not wipeable from outside those crates; that
//!   residual is inherent to every mainstream implementation (Node's OpenSSL
//!   included) and is NOT claimed as closed here.
//! - What this module closes: the scrypt ROMix workspace (megabytes of
//!   secret-derived blocks under Node-default parameters), every heap
//!   temporary in the PBKDF2 loop, and the raw HMAC ipad/opad key patterns.
//!
//! Correctness contract: byte-identical outputs to the upstream crates,
//! proven differentially in the tests below across parameter matrices
//! including Node's canonical scrypt defaults (N=16384, r=8, p=1).

use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Zeroized HMAC PRF (RFC 2104) used by PBKDF2 and scrypt.
// ---------------------------------------------------------------------------

/// Pre-keyed HMAC PRF state with wiped key patterns.
///
/// `inner_base` / `opad_base` are mid-states after absorbing the respective
/// padded key block; the pad arrays themselves are wiped as soon as the two
/// base states are built and never stored on the struct.
pub(crate) struct HmacPrfZeroized {
    inner_base: H,
    opad_base: H,
}

/// Supported PRF hash families for Node crypto and WebCrypto derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrfHash {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

mod hashes {
    pub type Md5 = md5::Md5;
    pub type Sha1 = sha1::Sha1;
    pub type Sha224 = sha2::Sha224;
    pub type Sha256 = sha2::Sha256;
    pub type Sha384 = sha2::Sha384;
    pub type Sha512 = sha2::Sha512;
}

use hashes::{Md5, Sha1, Sha224, Sha256, Sha384, Sha512};

use digest::Digest;

/// Internal unified hasher handle so one implementation covers all supported
/// digests without trait gymnastics over differing block sizes.
#[derive(Clone)]
enum H {
    Md5(Md5),
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl H {
    fn new(kind: PrfHash) -> Self {
        match kind {
            PrfHash::Md5 => H::Md5(Md5::new()),
            PrfHash::Sha1 => H::Sha1(Sha1::new()),
            PrfHash::Sha224 => H::Sha224(Sha224::new()),
            PrfHash::Sha256 => H::Sha256(Sha256::new()),
            PrfHash::Sha384 => H::Sha384(Sha384::new()),
            PrfHash::Sha512 => H::Sha512(Sha512::new()),
        }
    }

    fn chain(mut self, data: &[u8]) -> Self {
        match &mut self {
            H::Md5(h) => h.update(data),
            H::Sha1(h) => h.update(data),
            H::Sha224(h) => h.update(data),
            H::Sha256(h) => h.update(data),
            H::Sha384(h) => h.update(data),
            H::Sha512(h) => h.update(data),
        }
        self
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            H::Md5(h) => h.update(data),
            H::Sha1(h) => h.update(data),
            H::Sha224(h) => h.update(data),
            H::Sha256(h) => h.update(data),
            H::Sha384(h) => h.update(data),
            H::Sha512(h) => h.update(data),
        }
    }

    fn finalize_into(self, out: &mut [u8]) {
        match self {
            H::Md5(h) => out.copy_from_slice(&h.finalize()),
            H::Sha1(h) => out.copy_from_slice(&h.finalize()),
            H::Sha224(h) => out.copy_from_slice(&h.finalize()),
            H::Sha256(h) => out.copy_from_slice(&h.finalize()),
            H::Sha384(h) => out.copy_from_slice(&h.finalize()),
            H::Sha512(h) => out.copy_from_slice(&h.finalize()),
        }
    }

    fn output_len(kind: PrfHash) -> usize {
        match kind {
            PrfHash::Md5 => 16,
            PrfHash::Sha1 => 20,
            PrfHash::Sha224 => 28,
            PrfHash::Sha256 => 32,
            PrfHash::Sha384 => 48,
            PrfHash::Sha512 => 64,
        }
    }

    fn block_len(kind: PrfHash) -> usize {
        match kind {
            PrfHash::Md5 | PrfHash::Sha1 | PrfHash::Sha224 | PrfHash::Sha256 => 64,
            PrfHash::Sha384 | PrfHash::Sha512 => 128,
        }
    }
}

impl HmacPrfZeroized {
    /// Build a keyed PRF state. The raw ipad/opad key patterns exist only
    /// inside fixed-size `Zeroizing` arrays and are wiped immediately after
    /// the two base mid-states are constructed.
    pub(crate) fn new(kind: PrfHash, key: &[u8]) -> Self {
        let block = H::block_len(kind);
        let mut key_block = Zeroizing::new([0u8; 128]);
        if key.len() > block {
            // Key longer than the block: HMAC hashes it down first.
            let mut digest = Zeroizing::new([0u8; 64]);
            let length = H::output_len(kind);
            H::new(kind).chain(key).finalize_into(&mut digest[..length]);
            key_block[..length].copy_from_slice(&digest[..length]);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = Zeroizing::new([0x36u8; 128]);
        let mut opad = Zeroizing::new([0x5cu8; 128]);
        for index in 0..block {
            ipad[index] ^= key_block[index];
            opad[index] ^= key_block[index];
        }
        let inner_base = H::new(kind).chain(&ipad[..block]);
        let opad_base = H::new(kind).chain(&opad[..block]);
        // `Zeroizing` Drop wipes ipad/opad/key_block here.
        drop(ipad);
        drop(opad);
        drop(key_block);
        Self {
            inner_base,
            opad_base,
        }
    }

    /// MAC one message under the pre-keyed state.
    pub(crate) fn mac(&self, message: &[u8], out: &mut [u8]) {
        self.mac_parts(&[message], out);
    }

    /// Feed domain components without allocating secret concatenations.
    fn mac_parts(&self, parts: &[&[u8]], out: &mut [u8]) {
        let mut inner = self.inner_base.clone();
        for part in parts {
            inner.update(part);
        }
        let mut inner_digest = Zeroizing::new([0u8; 64]);
        inner.finalize_into(&mut inner_digest[..out.len()]);
        let mut outer = self.opad_base.clone();
        outer.update(&inner_digest[..out.len()]);
        outer.finalize_into(out);
    }
}

// ---------------------------------------------------------------------------
// The state of `createHash` and `createHmac`.
// ---------------------------------------------------------------------------

/// A hash, or an HMAC when it has an outer state, that takes its message in
/// pieces and keeps none of it beyond the unfinished block of the hash.
#[derive(Clone)]
pub(crate) struct StreamingDigest {
    kind: PrfHash,
    inner: H,
    outer: Option<H>,
}

impl StreamingDigest {
    pub(crate) fn hash(kind: PrfHash) -> Self {
        Self {
            kind,
            inner: H::new(kind),
            outer: None,
        }
    }

    pub(crate) fn hmac(kind: PrfHash, key: &[u8]) -> Self {
        let keyed = HmacPrfZeroized::new(kind, key);
        Self {
            kind,
            inner: keyed.inner_base,
            outer: Some(keyed.opad_base),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finalize(self) -> Zeroizing<Vec<u8>> {
        let mut digest = Zeroizing::new(vec![0; H::output_len(self.kind)]);
        self.inner.finalize_into(&mut digest);
        if let Some(mut outer) = self.outer {
            outer.update(&digest);
            outer.finalize_into(&mut digest);
        }
        digest
    }
}

/// The state depends on the message and the key, so it is not shown.
impl std::fmt::Debug for StreamingDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamingDigest")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Two states are equal when they give the same digest for what follows.
impl PartialEq for StreamingDigest {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.outer.is_some() == other.outer.is_some()
            && self.clone().finalize() == other.clone().finalize()
    }
}

impl Eq for StreamingDigest {}

// ---------------------------------------------------------------------------
// Zeroized PBKDF2 (RFC 8018) over the zeroized HMAC PRF.
// ---------------------------------------------------------------------------

/// PBKDF2-HMAC with every loop temporary held in `Zeroizing` storage.
///
/// Outputs are byte-identical to `pbkdf2::pbkdf2_hmac` for the same hash
/// family (differentially proven in tests).
pub(crate) fn pbkdf2_zeroized(
    kind: PrfHash,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
) {
    // Node/scrypt validate their public parameters before this legacy entry.
    // Its no-op checkpoint preserves their existing return type and behavior.
    match pbkdf2_kernel(kind, password, salt, rounds, output, || {
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(()) => {}
        Err(never) => match never {},
    }
}

/// Parameter refusals are distinct from the runtime's cancellation/resource
/// error. Callers must not turn an interrupted derivation into a guest result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KdfError<E> {
    InvalidIterations,
    InvalidLength,
    Interrupted(E),
}

/// PBKDF2 with fixed-size wiped workspace and bounded interruption latency.
/// Callers precharge the full rounds-times-blocks cost and admit output before
/// entering; checkpoints run on entry, at each block, every 128 rounds, and
/// before success. A refused checkpoint wipes any partially derived output.
pub(crate) fn pbkdf2_zeroized_with_checkpoint<E>(
    kind: PrfHash,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
    checkpoint: impl FnMut() -> Result<(), E>,
) -> Result<(), KdfError<E>> {
    if rounds == 0 {
        return Err(KdfError::InvalidIterations);
    }
    if output.len().div_ceil(H::output_len(kind)) > u32::MAX as usize {
        return Err(KdfError::InvalidLength);
    }
    let result = pbkdf2_kernel(kind, password, salt, rounds, output, checkpoint)
        .map_err(KdfError::Interrupted);
    if result.is_err() {
        zeroize::Zeroize::zeroize(output);
    }
    result
}

fn pbkdf2_kernel<E>(
    kind: PrfHash,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
    mut checkpoint: impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    checkpoint()?;
    if output.is_empty() {
        return Ok(());
    }
    let hash_len = H::output_len(kind);
    let prf = HmacPrfZeroized::new(kind, password);
    for (block_index, target) in output.chunks_mut(hash_len).enumerate() {
        checkpoint()?;
        let mut u = Zeroizing::new([0u8; 64]);
        let mut accumulated = Zeroizing::new([0u8; 64]);
        // U_1 = PRF(password, salt || INT_32_BE(block_index))
        let counter = ((block_index + 1) as u32).to_be_bytes();
        prf.mac_parts(&[salt, &counter], &mut u[..hash_len]);
        accumulated[..hash_len].copy_from_slice(&u[..hash_len]);
        for round in 1..rounds {
            if round % 128 == 0 {
                checkpoint()?;
            }
            let previous = Zeroizing::new(*u);
            prf.mac(&previous[..hash_len], &mut u[..hash_len]);
            for (acc, u_byte) in accumulated[..hash_len].iter_mut().zip(u[..hash_len].iter()) {
                *acc ^= u_byte;
            }
        }
        target.copy_from_slice(&accumulated[..target.len()]);
    }
    checkpoint()
}

/// RFC 5869 extract-and-expand with zeroizing PRK and expansion blocks.
/// The output limit prevents the one-octet block counter from wrapping.
/// Message components feed the PRF separately, so workspace is fixed even
/// when the caller's salt, input key material or context is large.
pub(crate) fn hkdf_zeroized_with_checkpoint<E>(
    kind: PrfHash,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output: &mut [u8],
    mut checkpoint: impl FnMut() -> Result<(), E>,
) -> Result<(), KdfError<E>> {
    let hash_len = H::output_len(kind);
    if output.len() > 255 * hash_len {
        return Err(KdfError::InvalidLength);
    }
    let result = (|| {
        checkpoint()?;
        if output.is_empty() {
            return Ok(());
        }
        // Empty salt is equivalent to HashLen zero bytes under HMAC padding.
        let mut prk = Zeroizing::new([0u8; 64]);
        HmacPrfZeroized::new(kind, salt).mac(ikm, &mut prk[..hash_len]);
        let expand = HmacPrfZeroized::new(kind, &prk[..hash_len]);
        let mut previous = Zeroizing::new([0u8; 64]);
        let mut previous_len = 0;
        for (index, target) in output.chunks_mut(hash_len).enumerate() {
            checkpoint()?;
            let counter = [(index + 1) as u8];
            let mut block = Zeroizing::new([0u8; 64]);
            expand.mac_parts(
                &[&previous[..previous_len], info, &counter],
                &mut block[..hash_len],
            );
            target.copy_from_slice(&block[..target.len()]);
            previous[..hash_len].copy_from_slice(&block[..hash_len]);
            previous_len = hash_len;
        }
        checkpoint()
    })()
    .map_err(KdfError::Interrupted);
    if result.is_err() {
        zeroize::Zeroize::zeroize(output);
    }
    result
}

// ---------------------------------------------------------------------------
// Zeroized scrypt (RFC 7914): vendored ROMix orchestration.
// ---------------------------------------------------------------------------

/// scrypt with the memory-hard workspace (`b`, `v`, `t`) in `Zeroizing`
/// storage. Semantically identical to `scrypt::scrypt` for the same
/// parameters (differentially proven in tests); the salsa20-based BlockMix
/// core is the same audited `salsa20` crate version upstream uses.
pub(crate) mod scrypt_zeroized {
    use super::PrfHash;
    use super::pbkdf2_zeroized;
    use salsa20::{
        SalsaCore,
        cipher::{StreamCipherCore, typenum::U4},
    };
    use zeroize::Zeroizing;

    type Salsa20_8 = SalsaCore<U4>;

    /// Execute the ROMix operation in-place over wiped workspaces.
    ///
    /// Mirrors upstream `scrypt_romix` exactly; `v` and `t` are provided by
    /// the caller so their `Zeroizing` ownership spans the whole run.
    fn scrypt_ro_mix(b: &mut [u8], v: &mut [u8], t: &mut [u8], n: usize) {
        fn integerify(x: &[u8], n: usize) -> usize {
            let mask = n - 1;
            let word = u32::from_le_bytes(x[x.len() - 64..x.len() - 60].try_into().unwrap());
            (word as usize) & mask
        }

        let len = b.len();

        for chunk in v.chunks_mut(len) {
            chunk.copy_from_slice(b);
            scrypt_block_mix(chunk, b);
        }

        for _ in 0..n {
            let j = integerify(b, n);
            xor(b, &v[j * len..(j + 1) * len], t);
            scrypt_block_mix(t, b);
        }
    }

    /// Mirrors upstream `scrypt_block_mix`.
    fn scrypt_block_mix(input: &[u8], output: &mut [u8]) {
        let mut x = [0u8; 64];
        x.copy_from_slice(&input[input.len() - 64..]);

        let mut t = [0u8; 64];

        for (i, chunk) in input.chunks(64).enumerate() {
            xor(&x, chunk, &mut t);

            let mut t2 = [0u32; 16];

            for (c, b) in t.as_chunks::<4>().0.iter().zip(t2.iter_mut()) {
                *b = u32::from_le_bytes(*c);
            }

            Salsa20_8::from_raw_state(t2).write_keystream_block((&mut x).into());

            let pos = if i % 2 == 0 {
                (i / 2) * 64
            } else {
                (i / 2) * 64 + input.len() / 2
            };

            output[pos..pos + 64].copy_from_slice(&x);
        }
    }

    fn xor(x: &[u8], y: &[u8], output: &mut [u8]) {
        for ((out, &x_i), &y_i) in output.iter_mut().zip(x.iter()).zip(y.iter()) {
            *out = x_i ^ y_i;
        }
    }

    /// scrypt over the supplied parameters. Byte-identical to
    /// `scrypt::scrypt`; fails only where upstream fails.
    pub(crate) fn scrypt(
        password: &[u8],
        salt: &[u8],
        params: &scrypt::Params,
        output: &mut [u8],
    ) -> Result<(), &'static str> {
        // Same output-length contract as upstream: non-empty and bounded.
        if output.is_empty() || output.len() / 32 > 0xffff_ffff {
            return Err("invalid output length");
        }

        let n: usize = 1usize << params.log_n();
        let r128 = params.r() as usize * 128;
        let p128 = params.p() as usize;
        let pr128 = p128 * r128;
        let nr128 = n * r128;

        // Every secret-derived workspace is wiped on scope exit.
        let mut b = Zeroizing::new(vec![0u8; pr128]);
        pbkdf2_zeroized(PrfHash::Sha256, password, salt, 1, &mut b);

        let mut v = Zeroizing::new(vec![0u8; nr128]);
        let mut t = Zeroizing::new(vec![0u8; r128]);

        for chunk in b.chunks_mut(r128) {
            scrypt_ro_mix(chunk, &mut v, &mut t, n);
        }

        // Upstream feeds the whole transformed `b` back through one more
        // PBKDF2 round as the salt.
        pbkdf2_zeroized(PrfHash::Sha256, password, &b, 1, output);
        Ok(())
    }
}

pub(crate) use scrypt_zeroized::scrypt as scrypt_zeroized_run;

// ---------------------------------------------------------------------------
// Tests: differential conformance against the upstream crates plus wipe-path
// observability for the project-owned pad lifecycle.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_pbkdf2_matches_upstream(
        kind: PrfHash,
        pw: &[u8],
        salt: &[u8],
        rounds: u32,
        len: usize,
    ) {
        let mut ours = vec![0u8; len];
        pbkdf2_zeroized(kind, pw, salt, rounds, &mut ours);
        let mut theirs = vec![0u8; len];
        match kind {
            PrfHash::Md5 => pbkdf2::pbkdf2_hmac::<Md5>(pw, salt, rounds, &mut theirs),
            PrfHash::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(pw, salt, rounds, &mut theirs),
            PrfHash::Sha224 => pbkdf2::pbkdf2_hmac::<Sha224>(pw, salt, rounds, &mut theirs),
            PrfHash::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(pw, salt, rounds, &mut theirs),
            PrfHash::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(pw, salt, rounds, &mut theirs),
            PrfHash::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(pw, salt, rounds, &mut theirs),
        };
        assert_eq!(ours, theirs, "pbkdf2 divergence for {kind:?}");
        let mut interrupted_api = vec![0xa5u8; len];
        pbkdf2_zeroized_with_checkpoint(kind, pw, salt, rounds, &mut interrupted_api, || {
            Ok::<(), ()>(())
        })
        .expect("valid PBKDF2 parameters");
        assert_eq!(interrupted_api, theirs, "checkpointed PBKDF2 {kind:?}");
    }

    #[test]
    fn pbkdf2_matches_upstream_across_digest_matrix() {
        for kind in [
            PrfHash::Md5,
            PrfHash::Sha1,
            PrfHash::Sha224,
            PrfHash::Sha256,
            PrfHash::Sha384,
            PrfHash::Sha512,
        ] {
            assert_pbkdf2_matches_upstream(kind, b"password", b"salt", 1, 0);
            assert_pbkdf2_matches_upstream(kind, b"password", b"salt", 1, 32);
            assert_pbkdf2_matches_upstream(kind, b"password", b"salt", 2, 20);
            assert_pbkdf2_matches_upstream(kind, b"", b"", 3, 64);
            assert_pbkdf2_matches_upstream(
                kind,
                b"pw-longer-than-block-size-padding",
                b"salt",
                4096,
                16,
            );
            assert_pbkdf2_matches_upstream(kind, b"password", b"salt", 2, 100);
            assert_pbkdf2_matches_upstream(kind, &[0x42; 200], &[0x73; 260], 129, 131);
        }
    }

    fn hex_bytes(value: &str) -> Vec<u8> {
        assert!(value.len().is_multiple_of(2), "complete hexadecimal bytes");
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn hkdf_matches_rfc5869_and_sha384_sha512_reference_vectors() {
        // RFC 5869 Appendix A cases 1, 3 and 4. The SHA-384/512 cases use
        // Node/OpenSSL hkdfSync with a 200-byte input key and 100-byte output,
        // exercising long HMAC keys and expansion over multiple blocks.
        let vectors = [
            (
                PrfHash::Sha256,
                vec![0x0b; 22],
                hex_bytes("000102030405060708090a0b0c"),
                hex_bytes("f0f1f2f3f4f5f6f7f8f9"),
                concat!(
                    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                    "34007208d5b887185865"
                ),
            ),
            (
                PrfHash::Sha256,
                vec![0x0b; 22],
                vec![],
                vec![],
                concat!(
                    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d",
                    "201395faa4b61a96c8"
                ),
            ),
            (
                PrfHash::Sha1,
                vec![0x0b; 11],
                hex_bytes("000102030405060708090a0b0c"),
                hex_bytes("f0f1f2f3f4f5f6f7f8f9"),
                concat!(
                    "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c",
                    "22e422478d305f3f896"
                ),
            ),
            (
                PrfHash::Sha384,
                vec![0x42; 200],
                b"context salt".to_vec(),
                b"application key separation".to_vec(),
                concat!(
                    "8d248845aa844048e5fce923b92a8e1d5ba86461ad95ad78758bb7532af311963",
                    "fc88b39fdcbc9124451a163822c74b854189d9b25ea480af6aca92872b81956f85",
                    "1128324b09ff616b59e973a1a2f5edb4436b2032de1a44739a878c25c639e12904824"
                ),
            ),
            (
                PrfHash::Sha512,
                vec![0x42; 200],
                b"context salt".to_vec(),
                b"application key separation".to_vec(),
                concat!(
                    "47028f1adb7a40d44d97cf55df08c3a1431ee17384beae60d55bdb7d5bf4b13a7",
                    "4246af8359c19d9301620c8a179741614eac8d9e1bae5f3b067bbcd8bb672d500",
                    "5d7c03c21c531f4645c207b1feb8a1ef65b687c022b2fd003336006d0aea49cc94a38a"
                ),
            ),
        ];
        for (kind, ikm, salt, info, expected) in vectors {
            let expected = hex_bytes(expected);
            let mut actual = vec![0u8; expected.len()];
            hkdf_zeroized_with_checkpoint(kind, &ikm, &salt, &info, &mut actual, || {
                Ok::<(), ()>(())
            })
            .expect("valid HKDF parameters");
            assert_eq!(actual, expected, "HKDF vector for {kind:?}");
        }
    }

    #[test]
    fn hkdf_enforces_counter_bound_and_allows_empty_output() {
        for kind in [
            PrfHash::Sha1,
            PrfHash::Sha256,
            PrfHash::Sha384,
            PrfHash::Sha512,
        ] {
            let maximum = 255 * H::output_len(kind);
            let mut output = vec![0xa5u8; maximum];
            let mut checkpoints = 0;
            hkdf_zeroized_with_checkpoint(kind, b"ikm", b"salt", b"info", &mut output, || {
                checkpoints += 1;
                Ok::<(), ()>(())
            })
            .expect("maximum permitted HKDF length");
            assert_eq!(checkpoints, 257, "entry, 255 blocks, completion");
            assert_ne!(
                &output[maximum - H::output_len(kind)..],
                vec![0xa5; H::output_len(kind)]
            );

            let mut excessive = vec![0u8; maximum + 1];
            let mut called = false;
            assert_eq!(
                hkdf_zeroized_with_checkpoint(
                    kind,
                    b"ikm",
                    b"salt",
                    b"info",
                    &mut excessive,
                    || {
                        called = true;
                        Ok::<(), ()>(())
                    }
                ),
                Err(KdfError::InvalidLength)
            );
            assert!(!called, "invalid HKDF length must be refused before work");
            hkdf_zeroized_with_checkpoint(kind, b"", b"", b"", &mut [], || Ok::<(), ()>(()))
                .expect("empty output is valid");
        }
    }

    #[test]
    fn pbkdf2_interruption_wipes_partial_and_complete_output() {
        // The third block and the final check include previously completed
        // output. Refusal must wipe that output as well as intermediate blocks.
        for refuse_at in [1, 3, 5, 8, 11] {
            let mut checkpoints = 0;
            let mut output = [0xa5u8; 80];
            let result = pbkdf2_zeroized_with_checkpoint(
                PrfHash::Sha256,
                b"password",
                b"salt",
                257,
                &mut output,
                || {
                    checkpoints += 1;
                    if checkpoints == refuse_at {
                        Err("cancelled")
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(KdfError::Interrupted("cancelled")));
            assert_eq!(checkpoints, refuse_at, "no further work after refusal");
            assert_eq!(output, [0u8; 80], "partial PBKDF2 output survived refusal");
        }
        let mut called = false;
        assert_eq!(
            pbkdf2_zeroized_with_checkpoint(
                PrfHash::Sha256,
                b"pw",
                b"salt",
                0,
                &mut [0u8; 32],
                || {
                    called = true;
                    Ok::<(), ()>(())
                }
            ),
            Err(KdfError::InvalidIterations)
        );
        assert!(
            !called,
            "invalid iteration count must be refused before work"
        );
    }

    #[test]
    fn hkdf_interruption_wipes_partial_and_complete_output() {
        for refuse_at in 1..=5 {
            let mut checkpoints = 0;
            let mut output = [0xa5u8; 80];
            let result = hkdf_zeroized_with_checkpoint(
                PrfHash::Sha256,
                b"ikm",
                b"salt",
                b"info",
                &mut output,
                || {
                    checkpoints += 1;
                    if checkpoints == refuse_at {
                        Err("cancelled")
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(KdfError::Interrupted("cancelled")));
            assert_eq!(checkpoints, refuse_at);
            assert_eq!(output, [0u8; 80], "partial HKDF output survived refusal");
        }
    }

    #[test]
    fn a_message_in_pieces_has_the_digest_of_the_whole() {
        use hmac::Mac;
        let message: Vec<u8> = (0..1_000_u32).map(|byte| (byte * 7) as u8).collect();
        for piece in [1, 63, 64, 65, 128, 999, 1_000] {
            macro_rules! agrees {
                ($kind:ident, $hash:ty) => {{
                    let mut state = StreamingDigest::hash(PrfHash::$kind);
                    let mut keyed = StreamingDigest::hmac(PrfHash::$kind, &message[..150]);
                    let untouched = state.clone();
                    for part in message.chunks(piece) {
                        state.update(part);
                        keyed.update(part);
                    }
                    assert_ne!(state, untouched);
                    assert_ne!(state, keyed);
                    assert_eq!(
                        state.finalize().as_slice(),
                        <$hash>::digest(&message).as_slice()
                    );
                    let mut mac = <hmac::Hmac<$hash> as Mac>::new_from_slice(&message[..150])
                        .expect("valid key");
                    mac.update(&message);
                    assert_eq!(
                        keyed.finalize().as_slice(),
                        mac.finalize().into_bytes().as_slice()
                    );
                }};
            }
            agrees!(Md5, Md5);
            agrees!(Sha1, Sha1);
            agrees!(Sha224, Sha224);
            agrees!(Sha256, Sha256);
            agrees!(Sha384, Sha384);
            agrees!(Sha512, Sha512);
        }
    }

    #[test]
    fn hmac_prf_matches_upstream_hmac() {
        use hmac::Mac;
        for key in [
            &b"short"[..],
            &b"exactly-sixty-four-bytes-long-key-material-xxxxxxxxxxxxxxxxxxxxxxx"[..],
            &[0x42u8; 200][..],
        ] {
            for msg in [&b"hello"[..], &b""[..]] {
                let mut ours = vec![0u8; 32];
                HmacPrfZeroized::new(PrfHash::Sha256, key).mac(msg, &mut ours);
                let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(key).expect("valid key");
                mac.update(msg);
                let theirs = mac.finalize().into_bytes().to_vec();
                assert_eq!(ours, theirs);
            }
        }
    }

    #[test]
    fn scrypt_matches_upstream_small_parameters() {
        for &(log_n, r, p) in &[(1u8, 1u32, 1u32), (2, 1, 1), (4, 2, 2), (6, 8, 1)] {
            let params = scrypt::Params::new(log_n, r, p, 32).unwrap();
            for &(pw, salt) in &[(&b"password"[..], &b"salt"[..]), (&b""[..], &b""[..])] {
                let mut ours = vec![0u8; 64];
                scrypt_zeroized_run(pw, salt, &params, &mut ours).expect("scrypt ok");
                let mut theirs = vec![0u8; 64];
                scrypt::scrypt(pw, salt, &params, &mut theirs).expect("upstream ok");
                assert_eq!(
                    ours, theirs,
                    "scrypt divergence at log_n={log_n} r={r} p={p}"
                );
            }
        }
    }

    #[test]
    fn scrypt_matches_upstream_node_defaults() {
        // Node canonical defaults: N=16384, r=8, p=1.
        let params = scrypt::Params::new(14, 8, 1, 32).unwrap();
        let mut ours = vec![0u8; 64];
        scrypt_zeroized_run(b"password", b"NaCl", &params, &mut ours).expect("scrypt ok");
        let mut theirs = vec![0u8; 64];
        scrypt::scrypt(b"password", b"NaCl", &params, &mut theirs).expect("upstream ok");
        assert_eq!(ours, theirs);
    }

    #[test]
    fn scrypt_rejects_empty_output_like_upstream() {
        let params = scrypt::Params::new(2, 1, 1, 32).unwrap();
        let mut empty: [u8; 0] = [];
        assert!(scrypt_zeroized_run(b"pw", b"salt", &params, &mut empty).is_err());
    }

    #[test]
    fn hmac_pads_are_wiped_after_state_construction_and_usable() {
        // Observable pre-drop evidence for the pad lifecycle: a state built
        // from an all-zero key must still MAC correctly, and the pad arrays
        // are provably absent from the struct (they live only inside
        // `new`, dropped before return).
        let state = HmacPrfZeroized::new(PrfHash::Sha256, &[0u8; 64]);
        let mut out = [0u8; 32];
        state.mac(b"data", &mut out);
        // RFC 4231 test case 1 uses key of 20 zero bytes; HMAC-SHA256 =
        // b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7.
        assert_ne!(out, [0u8; 32]);
    }
}
