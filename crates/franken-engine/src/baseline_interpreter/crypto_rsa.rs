//! RSA keys and their signatures, PKCS#1 v1.5 and PSS, with the arithmetic of
//! the `rsa` crate.
//!
//! A key is kept as the PKCS#1 structure of its numbers, which have been
//! checked when it was read. The host is asked for random data only for a new
//! key, once. The salt of a PSS signature and the blinding of the private
//! operation follow from the key and the message, as the nonces of the ECDSA
//! signatures do, so a run that signs can be replayed (contract §2).

use super::crypto_keys::{INTEGER, KeyMaterial, Refusal, SEQUENCE, Unread, der, der_tagged};
use super::*;
use crate::crypto_kdf_zeroized::{PrfHash, StreamingDigest};
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, Pss, PublicKey};
use std::convert::Infallible;

/// The sizes of a modulus. OpenSSL makes no key below them. It has larger ones,
/// which take too long here.
pub(super) const MODULUS_BITS: std::ops::RangeInclusive<usize> = 512..=16_384;

const PKCS1_PADDING: i32 = 1;
const NO_PADDING: i32 = 3;
const PSS_PADDING: i32 = 6;

/// `padding` and `saltLength`, which a program may give beside a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Scheme {
    pub padding: Option<i32>,
    pub salt_length: Option<i32>,
}

enum Padding {
    Pkcs1,
    Pss,
}

impl Scheme {
    fn padding(self) -> Result<Padding, Refusal> {
        match self.padding {
            // -1 is OpenSSL's own way to say that none was chosen.
            None | Some(-1 | PKCS1_PADDING) => Ok(Padding::Pkcs1),
            Some(PSS_PADDING) => Ok(Padding::Pss),
            Some(NO_PADDING) => Err(Refusal::InvalidPaddingMode),
            Some(_) => Err(Refusal::UnsupportedPaddingMode),
        }
    }

    /// The bytes of salt in a PSS signature, `None` for "as many as there are".
    /// `room` is the most that fits.
    fn salt(self, digest: usize, room: usize, signing: bool) -> Result<Option<usize>, Refusal> {
        let length = match self.salt_length {
            Some(-1) => digest,
            Some(-3) => room,
            Some(-4) if signing => digest.min(room),
            None | Some(-2) if signing => room,
            None | Some(-2 | -4) => return Ok(None),
            Some(length) => usize::try_from(length).map_err(|_| Refusal::InvalidSaltLength)?,
        };
        if signing && length > room {
            return Err(Refusal::TooLargeForKey);
        }
        Ok(Some(length))
    }
}

/// Random numbers for one operation, all of them from one seed: the HMAC-SHA-256
/// of a counter. A generator of the `rand` crate may give other numbers in its
/// next version, and then a recorded run would not replay.
struct Seeded {
    /// What is given out before anything else.
    first: Zeroizing<Vec<u8>>,
    mac: StreamingDigest,
    blocks: u64,
    block: Zeroizing<Vec<u8>>,
    used: usize,
}

impl Seeded {
    /// For a signature: the same input gives the same numbers, which nobody
    /// without the key can tell. A signature shows its salt, so what blinds the
    /// private operation comes from another seed.
    fn for_signature(
        private_key: &[u8],
        padding: &Padding,
        digest: CryptoHashAlgorithm,
        hash: &[u8],
        salt: usize,
    ) -> Self {
        let seed = |purpose: &[u8]| {
            let mut mac = StreamingDigest::hmac(PrfHash::Sha256, private_key);
            mac.update(purpose);
            mac.update(&(salt as u64).to_be_bytes());
            mac.update(digest_prefix(digest));
            mac.update(hash);
            mac.finalize()
        };
        let mut first = Zeroizing::new(vec![0; salt]);
        Self::new(&seed(b"RSA PSS salt")).fill(&mut first);
        let blinding = match padding {
            Padding::Pkcs1 => seed(b"RSA PKCS#1 blinding"),
            Padding::Pss => seed(b"RSA PSS blinding"),
        };
        Self {
            first,
            ..Self::new(&blinding)
        }
    }

    fn new(seed: &[u8]) -> Self {
        Self {
            first: Zeroizing::new(Vec::new()),
            mac: StreamingDigest::hmac(PrfHash::Sha256, seed),
            blocks: 0,
            block: Zeroizing::new(Vec::new()),
            used: 0,
        }
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        if !self.first.is_empty() {
            // The crate draws the salt before it blinds, and in one piece.
            debug_assert_eq!(bytes.len(), self.first.len());
            let first = std::mem::take(&mut *self.first);
            let first = Zeroizing::new(first);
            if bytes.len() == first.len() {
                bytes.copy_from_slice(&first);
                return;
            }
        }
        for byte in bytes {
            if self.used == self.block.len() {
                let mut mac = self.mac.clone();
                mac.update(&self.blocks.to_be_bytes());
                self.block = mac.finalize();
                self.blocks += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }
}

impl rsa::rand_core::TryRng for Seeded {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
        self.fill(bytes);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for Seeded {}

/// What stands before the digest in a PKCS#1 v1.5 signature (RFC 8017, 9.2).
fn digest_prefix(digest: CryptoHashAlgorithm) -> &'static [u8] {
    match digest {
        CryptoHashAlgorithm::Md5 => &[
            0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
            0x05, 0x00, 0x04, 0x10,
        ],
        CryptoHashAlgorithm::Sha1 => &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ],
        CryptoHashAlgorithm::Sha224 => &[
            0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x04, 0x05, 0x00, 0x04, 0x1c,
        ],
        CryptoHashAlgorithm::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        CryptoHashAlgorithm::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        CryptoHashAlgorithm::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    }
}

fn pkcs1_scheme(digest: CryptoHashAlgorithm) -> Pkcs1v15Sign {
    Pkcs1v15Sign {
        hash_len: Some(digest.output_len()),
        prefix: digest_prefix(digest).into(),
    }
}

/// Call `$run` with the type of the digest. PSS uses the digest again inside.
macro_rules! with_pss_digest {
    ($digest:expr, $run:ident($($argument:expr),*)) => {
        match $digest {
            CryptoHashAlgorithm::Sha224 => $run::<rsa::sha2::Sha224>($($argument),*),
            CryptoHashAlgorithm::Sha256 => $run::<rsa::sha2::Sha256>($($argument),*),
            CryptoHashAlgorithm::Sha384 => $run::<rsa::sha2::Sha384>($($argument),*),
            CryptoHashAlgorithm::Sha512 => $run::<rsa::sha2::Sha512>($($argument),*),
            CryptoHashAlgorithm::Md5 | CryptoHashAlgorithm::Sha1 => Err(Refusal::PssDigest),
        }
    };
}

fn sign_pss<D>(
    key: &PrivateKey,
    numbers: &mut Seeded,
    hash: &[u8],
    salt: usize,
) -> Result<Vec<u8>, Refusal>
where
    D: rsa::sha2::Digest + rsa::sha2::digest::FixedOutputReset,
{
    // The salt has been compared with the room for it.
    key.sign_with_rng(numbers, Pss::<D>::new_with_salt(salt), hash)
        .map_err(|_| Refusal::BrokenKey)
}

fn verify_pss<D>(
    key: &PublicKey,
    hash: &[u8],
    signature: &[u8],
    salt: Option<usize>,
) -> Result<bool, Refusal>
where
    D: rsa::sha2::Digest + rsa::sha2::digest::FixedOutputReset,
{
    let scheme = Pss {
        blinded: false,
        digest: D::new(),
        salt_len: salt,
    };
    Ok(key.verify(scheme, hash, signature).is_ok())
}

/// The bytes that a PSS signature has for its salt, `None` if not even the
/// digest fits.
fn room_for_salt(key: &PublicKey, digest: usize) -> Option<usize> {
    let encoded = (key.n().bit_width_vartime() as usize - 1).div_ceil(8);
    encoded.checked_sub(digest + 2)
}

/// `private_key` and `public_key` are the structures that a key is kept as.
pub(super) fn sign(
    private_key: &[u8],
    scheme: Scheme,
    digest: CryptoHashAlgorithm,
    hash: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let padding = scheme.padding()?;
    let key = read_numbers(private_key).map_err(|_| Refusal::BrokenKey)?;
    let numbers = |salt| Seeded::for_signature(private_key, &padding, digest, hash, salt);
    match padding {
        Padding::Pkcs1 => key
            .sign_with_rng(&mut numbers(0), pkcs1_scheme(digest), hash)
            .map_err(|error| match error {
                rsa::Error::MessageTooLong => Refusal::DigestTooLargeForKey,
                _ => Refusal::BrokenKey,
            }),
        Padding::Pss => {
            let room = room_for_salt(key.as_public_key(), digest.output_len())
                .ok_or(Refusal::TooLargeForKey)?;
            let salt = scheme
                .salt(digest.output_len(), room, true)?
                .unwrap_or(room);
            with_pss_digest!(digest, sign_pss(&key, &mut numbers(salt), hash, salt))
        }
    }
}

pub(super) fn verify(
    public_key: &[u8],
    scheme: Scheme,
    digest: CryptoHashAlgorithm,
    hash: &[u8],
    signature: &[u8],
) -> Result<bool, Refusal> {
    let padding = scheme.padding()?;
    let key = read_public_numbers(public_key).map_err(|_| Refusal::BrokenKey)?;
    match padding {
        Padding::Pkcs1 => Ok(key.verify(pkcs1_scheme(digest), hash, signature).is_ok()),
        Padding::Pss => {
            let Some(room) = room_for_salt(&key, digest.output_len()) else {
                return Ok(false);
            };
            let salt = scheme.salt(digest.output_len(), room, false)?;
            with_pss_digest!(digest, verify_pss(&key, hash, signature, salt))
        }
    }
}

/// A new key with a modulus of `bits` bits, of which `seed` decides everything.
pub(super) fn generate(bits: usize, exponent: u32, seed: &[u8; 32]) -> Option<KeyMaterial> {
    let mut numbers = Seeded::new(seed);
    let exponent = BoxedUint::from(exponent);
    // The size has been compared with MODULUS_BITS. The function with a check
    // of its own knows no way to make the small keys that OpenSSL still makes.
    let key = PrivateKey::new_with_exp_unchecked(&mut numbers, bits, exponent).ok()?;
    material(&key)
}

/// The instructions that one operation with the key counts as. The time of a
/// private one grows with the third power of the size, that of a new key with
/// the fourth. With 2,048 bits and the usual exponent they count as 1,280 and
/// 20,480.
pub(super) fn private_work(modulus_bytes: usize) -> u64 {
    let words = work_words(modulus_bytes);
    words.saturating_pow(3).saturating_mul(20)
}

pub(super) fn public_work(modulus_bytes: usize) -> u64 {
    let words = work_words(modulus_bytes);
    words.saturating_pow(2).saturating_mul(4)
}

pub(super) fn generation_work(modulus_bytes: usize, exponent: u32) -> u64 {
    let words = work_words(modulus_bytes);
    words
        .saturating_pow(4)
        .saturating_mul(80)
        .saturating_mul(prime_pairs(exponent))
        / 1_000_000
}

/// How many pairs of primes `generate` tries on average, in millionths. It
/// starts again while `exponent` shares a factor with one of the primes less 1,
/// and a factor f divides one of f - 1 such numbers.
fn prime_pairs(exponent: u32) -> u64 {
    let mut rest = u64::from(exponent);
    let mut pairs = 1_000_000;
    let mut found = |factor: u64| {
        for _ in 0..2 {
            pairs = pairs * (factor - 1) / (factor - 2);
        }
    };
    let mut factor = 3;
    while factor * factor <= rest {
        if rest.is_multiple_of(factor) {
            found(factor);
            while rest.is_multiple_of(factor) {
                rest /= factor;
            }
        }
        factor += 2;
    }
    if rest > 2 {
        found(rest);
    }
    pairs
}

fn work_words(modulus_bytes: usize) -> u64 {
    u64::try_from(modulus_bytes.div_ceil(64)).unwrap_or(u64::MAX)
}

/// A number, without the zero that keeps it positive. A key has no negative
/// ones, and DER has one way to write each.
fn number(bytes: &[u8]) -> Result<(&[u8], &[u8]), Unread> {
    let (content, rest) = der_tagged(bytes, INTEGER)?;
    match content {
        [] | [0x80..=0xff, ..] | [0, 0..=0x7f, ..] => Err(Unread::Malformed),
        _ => Ok((without_zeros(content), rest)),
    }
}

fn without_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    &bytes[zeros..]
}

fn number_element(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let bytes = without_zeros(bytes);
    // A set first bit would make it negative, and zero has one byte.
    let zero: &[u8] = match bytes.first() {
        None | Some(0x80..) => &[0],
        Some(_) => &[],
    };
    der(INTEGER, &[zero, bytes])
}

fn structure(numbers: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let elements: Vec<_> = numbers.iter().map(|bytes| number_element(bytes)).collect();
    let parts: Vec<&[u8]> = elements.iter().map(|element| element.as_slice()).collect();
    der(SEQUENCE, &parts)
}

/// The first two numbers of a PKCS#1 public key.
pub(super) fn public_numbers(der: &[u8]) -> Result<[&[u8]; 2], Unread> {
    let (numbers, _) = der_tagged(der, SEQUENCE)?;
    let (modulus, rest) = number(numbers)?;
    let (exponent, rest) = number(rest)?;
    if rest.is_empty() {
        Ok([modulus, exponent])
    } else {
        Err(Unread::Malformed)
    }
}

/// The numbers n, e, d, p, q, d mod p-1, d mod q-1 and 1/q mod p.
pub(super) fn private_numbers(der: &[u8]) -> Result<[&[u8]; 8], Unread> {
    let (numbers, _) = der_tagged(der, SEQUENCE)?;
    let (version, mut rest) = der_tagged(numbers, INTEGER)?;
    match version {
        [0] => {}
        // More than two primes.
        [1] => return Err(Unread::UnsupportedNumbers),
        _ => return Err(Unread::Malformed),
    }
    let mut found: [&[u8]; 8] = [&[]; 8];
    for place in &mut found {
        (*place, rest) = number(rest)?;
    }
    Ok(found)
}

fn read_public_numbers(der: &[u8]) -> Result<PublicKey, Unread> {
    let [modulus, exponent] = public_numbers(der)?;
    public_key(modulus, exponent)
}

fn read_numbers(der: &[u8]) -> Result<PrivateKey, Unread> {
    let [modulus, exponent, private, p, q, ..] = private_numbers(der)?;
    // Refuses a size that would keep the private numbers busy for long.
    public_key(modulus, exponent)?;
    let width = u32::try_from(modulus.len() * 8).map_err(|_| Unread::Malformed)?;
    let secret =
        |bytes: &[u8]| BoxedUint::from_be_slice(bytes, width).map_err(|_| Unread::Malformed);
    let longest_prime = bit_length(p).max(bit_length(q));
    PrivateKey::from_components(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(exponent),
        secret(private)?,
        vec![secret(p)?, secret(q)?],
    )
    .map_err(|error| match error {
        // Their product has been compared with the modulus by then.
        rsa::Error::InvalidPrime if longest_prime > bit_length(modulus).div_ceil(2) => {
            Unread::UnsupportedNumbers
        }
        _ => Unread::Mismatched {
            work: private_work(modulus.len()),
        },
    })
}

fn public_key(modulus: &[u8], exponent: &[u8]) -> Result<PublicKey, Unread> {
    if modulus.is_empty() || exponent.is_empty() {
        return Err(Unread::Malformed);
    }
    PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(exponent),
        MODULUS_BITS,
    )
    .map_err(|error| match error {
        rsa::Error::ModulusTooSmall
        | rsa::Error::ModulusTooLarge
        | rsa::Error::PublicExponentTooLarge => Unread::UnsupportedNumbers,
        _ => Unread::Malformed,
    })
}

/// A public key out of its PKCS#1 structure.
pub(super) fn read_public(der: &[u8]) -> Result<KeyMaterial, Unread> {
    let [modulus, exponent] = public_numbers(der)?;
    public_material(modulus, exponent)
}

pub(super) fn public_material(modulus: &[u8], exponent: &[u8]) -> Result<KeyMaterial, Unread> {
    let (modulus, exponent) = (without_zeros(modulus), without_zeros(exponent));
    public_key(modulus, exponent)?;
    Ok(KeyMaterial {
        algorithm: CryptoKeyPairAlgorithm::Rsa,
        private_key: Zeroizing::new(Vec::new()),
        public_key: structure(&[modulus, exponent]).to_vec(),
    })
}

/// A private key out of its PKCS#1 structure. The last three numbers are
/// worked out again, so they fit the others whatever the structure said.
pub(super) fn read_private(der: &[u8]) -> Result<KeyMaterial, Unread> {
    material(&read_numbers(der)?).ok_or(Unread::Malformed)
}

/// `numbers` are n, e, d, p and q.
pub(super) fn private_material(numbers: [&[u8]; 5]) -> Result<KeyMaterial, Unread> {
    let mut all: Vec<&[u8]> = vec![&[]];
    all.extend(numbers);
    all.extend([&[] as &[u8]; 3]);
    read_private(&structure(&all))
}

fn material(key: &PrivateKey) -> Option<KeyMaterial> {
    let [p, q] = key.primes() else {
        return None;
    };
    let (modulus, exponent) = (key.n_bytes(), key.e_bytes());
    let secret = |number: &BoxedUint| Zeroizing::new(number.to_be_bytes().into_vec());
    let coefficient = Zeroizing::new(key.crt_coefficient()?);
    let numbers = [
        secret(key.d()),
        secret(p),
        secret(q),
        secret(key.dp()?),
        secret(key.dq()?),
        secret(&coefficient),
    ];
    let mut all: Vec<&[u8]> = vec![&[], &modulus, &exponent];
    all.extend(numbers.iter().map(|number| number.as_slice()));
    Some(KeyMaterial {
        algorithm: CryptoKeyPairAlgorithm::Rsa,
        private_key: structure(&all),
        public_key: structure(&[&modulus, &exponent]).to_vec(),
    })
}

/// The bytes of the modulus of a public or a private key, 0 without one. A
/// signature has as many.
pub(super) fn modulus_bytes(key: &[u8]) -> usize {
    let public = public_numbers(key).map(|[modulus, _]| modulus.len());
    let private = || private_numbers(key).map(|[modulus, ..]| modulus.len());
    public.or_else(|_| private()).unwrap_or(0)
}

/// The bits of a number that has no zeros in front of it.
fn bit_length(bytes: &[u8]) -> usize {
    let unused = bytes.first().map_or(0, |first| first.leading_zeros());
    bytes.len() * 8 - unused as usize
}

/// The size of the modulus in bits, and the public exponent.
pub(super) fn details(public_key: &[u8]) -> Result<(usize, u64), Unread> {
    let [modulus, exponent] = public_numbers(public_key)?;
    let exponent = exponent
        .iter()
        .try_fold(0u64, |value, byte| {
            Some(value.checked_mul(256)? | u64::from(*byte))
        })
        .ok_or(Unread::UnsupportedNumbers)?;
    Ok((bit_length(modulus), exponent))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(bits: usize) -> KeyMaterial {
        generate(bits, 65_537, &[7; 32]).expect("a new key")
    }

    /// One seed gives one key, and what is written is what is read.
    #[test]
    fn a_new_key_follows_from_its_seed_and_reads_back() {
        let made = key(1024);
        assert_eq!(made.private_key, key(1024).private_key);
        assert_ne!(
            made.private_key,
            generate(1024, 65_537, &[8; 32])
                .expect("a new key")
                .private_key
        );
        assert!(matches!(details(&made.public_key), Ok((1024, 65_537))));
        let private = read_private(&made.private_key).unwrap_or_else(|_| panic!("just written"));
        assert_eq!(private.private_key, made.private_key);
        assert_eq!(private.public_key, made.public_key);
        let public = read_public(&made.public_key).unwrap_or_else(|_| panic!("just written"));
        assert_eq!(public.public_key, made.public_key);
        assert!(public.private_key.is_empty());
    }

    /// Nothing is read outside the input, and numbers that do not belong
    /// together are no key.
    #[test]
    fn a_shortened_or_changed_key_is_refused_without_a_panic() {
        let made = key(512);
        for length in 0..made.private_key.len() {
            assert!(
                read_private(&made.private_key[..length]).is_err(),
                "{length}"
            );
        }
        for length in 0..made.public_key.len() {
            assert!(read_public(&made.public_key[..length]).is_err(), "{length}");
        }
        for place in (0..made.private_key.len()).step_by(5) {
            let mut changed = made.private_key.to_vec();
            changed[place] ^= 0x01;
            if let Ok(read) = read_private(&changed) {
                // The last three numbers are not taken from the input.
                assert_eq!(read.private_key, made.private_key, "byte {place}");
            }
        }
    }

    /// Throwaway keys of 512 bits, as PKCS#1.
    fn odd_key(name: &str) -> Vec<u8> {
        hex::decode(match name {
            "balanced" => {
                "3082013b020100024100c60dbd97b73efdd175a5416cb65746f8006fe8f1d1644624ae082d8a1bc4\
             e102fa27b864481cbc29d9187be64e1844956796fed58b2339d97373d942e43e4147020301000102\
             4010d147e12329512a4120283f0ff8b74905d87ae255d27af65064d7611bdc8af2ac3e0ca0ba13c5\
             dc5948503c9f7fb5fb06f1078b218e954b3e4c1e39a70bfb69022100c7340c3ddab8a9646bbbb78f\
             71895537fede0c1b41b6c7b07b382989d990d175022100fe85c7b7299b765c07ce524dc3ee98c16b\
             a9f9aaa43e8b024d0b38f4ec6cd44b022100c559641357800099733dfac1ca8a72f9d1aeec3188ad\
             eb31853183bd84e4bb0d02210083781edd2184c7f269a5cd25961b5c942c44b44dcc60f1f4d24f05\
             b09d9ee9590220264af368700942e81e246cd1802e74a203559fc8e2b93800e675d86a72da110a"
            }
            "primes of 200 and 312 bits" => {
                "30820135020100024100d5b2b4e686045566c7b347898fa7ceec6e50208062fdb7fc5e3715cf7e2f\
             3a9d7f751cfadf98dc916d811e153a78f995f2398bfecf1dec19cf429db3b238e46f020301000102\
             4007d9c9e03cda2f3d0311d360a560c284586fcf2732fbce8f91ea7a6e9c3f56d867f6a52cbee3cc\
             5d3ff7a00959004df247c7dce0520a418e3d921bde2fa65479021a00f9f58442bc90dc374be6f58d\
             bae267c19002639d07390699dd022800dadcd86337ddf5e9517a9ccd76b32597b8cea01c3c01c670\
             afb419b8c3407ec3a7863067d880bb021a00b38596f94b6f0b0a97f407f643fbe9a3066800dd3ddb\
             c216ed022800a742a1e86998aac78daa5bcd360ac10f0b8075a23e45c906f3707b3bd594238c9929\
             9732b5a5e3021a00c08f581508be67fea1f4feddf56e1d5517fa2f5f6ffe556af4"
            }
            "an exponent of 41 bits" => {
                "3082013e020100024100b88930f58bd2df60dbaf329065ef799ae7c99a5605e5ff817461e6148f66\
             2de9ac0c1a283919c7884f92a035d7428c5cafc806328bba6636077aa28c092838fb020601000000\
             000f02404dd9a179b7093482b68ce6fc168717ea8d2ddbf4e835d6f42f0315aebd71aeb114e8c8a9\
             969abb87bcab45640a53e25871f8cb8d85f8db9aee13eecd16076a4f022100cfb539480994981925\
             f4cb3fa158b4b88bfa0b9557020fbe41683e1ab294795b022100e370c50dbe752dc39306b1ce0271\
             1acdcd1758348a298ec2ad4fe14c3da1b0e102206e22a5faf6a873f2ed45e5644d1771a99d556048\
             60338d9638012d4dfabddc630221009dcce2468bdae7a59b71fc2eb47fb5e7f036206bfb7cbd2c78\
             43f30fcd4cf76f022100a37fbf3782d5adae940677b16e4898e31273884147c61bae1609c685a8cb\
             5862"
            }
            "a prime that is none" => {
                "3082013a020100024100be8a040415503c7d95f17830f524467c6d7bfbedfd19e8b397c653ff467e\
             085d83dcc9544a41824fb632b4ca21d66d1d204be951ec761b977d00515cd7f6f695020301000102\
             4011b7486f4ec20295d4b2ba6fa6e364105ea7a80175468aede3df4361195f4f8ca537d962f84c99\
             cc3c542da1e564d8f2d69a5c24f6289a743a74152bbdd1f9e1022100eac955fa059e9aedb07e9e76\
             f91d9365af5daeec384cc1064bfc5589095a4785022100cfc13a8f5d0ad65ffab890280dbd7a77b4\
             f08ca4aabf8557a8f25abd64e137d1022012875915a623e22e27e39635e56b041ade401271e9ef84\
             bc2e7af7751d1bd6d102205fa8b92e09c953ac1de59d7ad3d8caeb13852f3d22e1cca3f046a7414d\
             91e601022100bead204732bbc3c3426455d5ebba56b890c68e71702e01afb50b1f1bab7bfaf0"
            }
            _ => unreachable!("{name}"),
        })
        .expect("hexadecimal digits")
    }

    /// Numbers that fit together and that the crate does not take are named as
    /// such. One zero more in front of a number is no DER.
    #[test]
    fn a_key_with_odd_numbers_is_refused_by_name() {
        let read = |name| read_private(&odd_key(name)).err();
        assert_eq!(read("balanced"), None);
        assert_eq!(
            read("primes of 200 and 312 bits"),
            Some(Unread::UnsupportedNumbers)
        );
        assert_eq!(
            read("an exponent of 41 bits"),
            Some(Unread::UnsupportedNumbers)
        );
        for (bytes, value) in [
            (&[INTEGER, 1, 0] as &[u8], Some(&[] as &[u8])),
            (&[INTEGER, 1, 0x7f], Some(&[0x7f])),
            (&[INTEGER, 2, 0, 0x80], Some(&[0x80])),
            (&[INTEGER, 2, 0, 0x7f], None),
            (&[INTEGER, 3, 0, 0, 0x80], None),
            (&[INTEGER, 1, 0x80], None),
            (&[INTEGER, 0], None),
        ] {
            assert_eq!(
                number(bytes).ok().map(|(value, _)| value),
                value,
                "{bytes:?}"
            );
        }
    }

    /// Such a key passes every check of its numbers. What it signs is no
    /// signature, and that is noticed.
    #[test]
    fn a_key_with_a_composite_prime_signs_nothing() {
        let key = read_private(&odd_key("a prime that is none")).expect("the numbers fit");
        let digest = CryptoHashAlgorithm::Sha256;
        for padding in [PKCS1_PADDING, PSS_PADDING] {
            let scheme = Scheme {
                padding: Some(padding),
                salt_length: None,
            };
            assert_eq!(
                sign(&key.private_key, scheme, digest, &[1; 32]),
                Err(Refusal::BrokenKey)
            );
        }
        // 64 bytes hold no SHA-512 digest with its prefix.
        let balanced = read_private(&odd_key("balanced")).expect("a key");
        let digest = CryptoHashAlgorithm::Sha512;
        assert_eq!(
            sign(&balanced.private_key, Scheme::default(), digest, &[1; 64]),
            Err(Refusal::DigestTooLargeForKey)
        );
    }

    /// A PSS signature shows its salt. The numbers that blind the same key for
    /// the same message are others.
    #[test]
    fn a_salt_tells_nothing_about_the_blinding() {
        let take = |padding: Padding, salt| {
            let digest = CryptoHashAlgorithm::Sha256;
            let mut numbers = Seeded::for_signature(&[3; 64], &padding, digest, &[1; 32], salt);
            let mut parts = [[0; 32]; 3];
            for part in &mut parts {
                numbers.fill(part);
            }
            parts
        };
        let signed = [take(Padding::Pkcs1, 0), take(Padding::Pss, 32)];
        assert_eq!(signed[1], take(Padding::Pss, 32));
        let parts: std::collections::BTreeSet<_> = signed.iter().flatten().collect();
        assert_eq!(parts.len(), 6);
    }

    /// The usual exponent takes one pair of primes, one with many small factors
    /// more than twenty.
    #[test]
    fn a_new_key_costs_more_with_an_exponent_that_few_primes_fit() {
        assert_eq!(prime_pairs(65_537), 1_000_030);
        assert_eq!(prime_pairs(3), 4_000_000);
        assert_eq!(prime_pairs(9), 4_000_000);
        let many = 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29;
        assert!((22_000_000..23_500_000).contains(&prime_pairs(many)));
        assert_eq!(prime_pairs(u32::MAX - 4), 1_000_000);
        assert_eq!(generation_work(256, 65_537), 20_480);
        assert_eq!(generation_work(256, 3), 81_920);
    }

    /// A signature holds for its message, its digest and its padding only.
    #[test]
    fn a_signature_fits_one_message_digest_and_padding() {
        let made = key(1024);
        let pss = |salt_length| Scheme {
            padding: Some(PSS_PADDING),
            salt_length,
        };
        let hash = |byte: u8| [byte; 32];
        let digest = CryptoHashAlgorithm::Sha256;
        let check = |scheme, digest, hash: &[u8], signature: &[u8]| {
            verify(&made.public_key, scheme, digest, hash, signature)
        };
        for (scheme, other) in [
            (Scheme::default(), pss(None)),
            (pss(Some(-1)), pss(Some(20))),
            (pss(None), pss(Some(0))),
            (pss(Some(0)), Scheme::default()),
        ] {
            let signature = sign(&made.private_key, scheme, digest, &hash(1)).expect("signed");
            assert_eq!(signature.len(), 128);
            let again = sign(&made.private_key, scheme, digest, &hash(1)).expect("signed");
            assert_eq!(signature, again, "no random data is asked for");
            assert_eq!(check(scheme, digest, &hash(1), &signature), Ok(true));
            assert_eq!(check(scheme, digest, &hash(2), &signature), Ok(false));
            assert_eq!(check(other, digest, &hash(1), &signature), Ok(false));
            let wrong = CryptoHashAlgorithm::Sha512;
            assert_eq!(check(scheme, wrong, &[1; 64], &signature), Ok(false));
            for length in [0, 127] {
                assert_eq!(
                    check(scheme, digest, &hash(1), &signature[..length]),
                    Ok(false)
                );
            }
        }
        // 128 bytes hold a digest of 32, two more bytes and a salt of 94.
        let longest = |length| sign(&made.private_key, pss(Some(length)), digest, &hash(1));
        assert!(longest(94).is_ok());
        assert_eq!(longest(95), Err(Refusal::TooLargeForKey));
        assert_eq!(longest(-5), Err(Refusal::InvalidSaltLength));
    }
}
