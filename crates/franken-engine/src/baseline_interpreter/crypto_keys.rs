//! Node's `KeyObject` and its classes: reading and writing the keys a program
//! supplies, and the keys that `sign`, `verify`, `createHmac` and the ciphers
//! accept.
//!
//! What a key object is and holds lives in `crypto_objects`; no property a
//! program can write decides either (contract §1). Its label stays on the key:
//! `type` follows from the function that made it and is public, everything else
//! that can be asked carries the label. A key the program supplied can be
//! exported, a generated private key cannot (contract §4).
//!
//! Supported are secret keys, and RSA, P-256, P-384 and Ed25519 keys in PEM, DER
//! (PKCS#1, PKCS#8, SEC1, SPKI) and JWK, not encrypted, and the public key of an
//! X.509 certificate. Every other kind is refused by name.

use super::*;
use crate::crypto_kdf_zeroized::StreamingDigest;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

type ResultOf<T> = Result<T, InterpreterError>;

pub(super) struct KeyClass {
    pub name: &'static str,
    pub length: i64,
    pub parent: Option<&'static str>,
    getters: &'static [(&'static str, &'static str)],
    methods: &'static [(&'static str, i64)],
}

pub(super) static CLASSES: [KeyClass; 5] = [
    KeyClass {
        name: "KeyObject",
        length: 2,
        parent: None,
        getters: &[("type", "get type")],
        methods: &[("equals", 1)],
    },
    KeyClass {
        name: "SecretKeyObject",
        length: 1,
        parent: Some("KeyObject"),
        getters: &[("symmetricKeySize", "get symmetricKeySize")],
        methods: &[("export", 1)],
    },
    KeyClass {
        name: "AsymmetricKeyObject",
        length: 0,
        parent: Some("KeyObject"),
        getters: &[
            ("asymmetricKeyType", "get asymmetricKeyType"),
            ("asymmetricKeyDetails", "get asymmetricKeyDetails"),
        ],
        methods: &[],
    },
    KeyClass {
        name: "PublicKeyObject",
        length: 1,
        parent: Some("AsymmetricKeyObject"),
        getters: &[],
        methods: &[("export", 1)],
    },
    KeyClass {
        name: "PrivateKeyObject",
        length: 1,
        parent: Some("AsymmetricKeyObject"),
        getters: &[],
        methods: &[("export", 1)],
    },
];

pub(super) fn class(name: &str) -> Option<&'static KeyClass> {
    CLASSES.iter().find(|class| class.name == name)
}

/// The `name` and `length` of the member `owner.key`.
pub(super) fn metadata(specifier: &str) -> Option<(&'static str, i64)> {
    let (owner, member) = specifier.split_once('.')?;
    let owner = class(owner)?;
    owner
        .methods
        .iter()
        .find(|(name, _)| *name == member)
        .copied()
        .or_else(|| {
            owner
                .getters
                .iter()
                .find(|(name, _)| *name == member)
                .map(|(_, name)| (*name, 0))
        })
}

impl KeyClass {
    fn holds(&self, state: &CryptoObjectState) -> bool {
        use CryptoObjectState::{PrivateKey, PublicKey, SecretKey};
        match self.name {
            "KeyObject" => matches!(
                state,
                SecretKey { .. } | PublicKey { .. } | PrivateKey { .. }
            ),
            "SecretKeyObject" => matches!(state, SecretKey { .. }),
            "AsymmetricKeyObject" => matches!(state, PublicKey { .. } | PrivateKey { .. }),
            "PublicKeyObject" => matches!(state, PublicKey { .. }),
            _ => matches!(state, PrivateKey { .. }),
        }
    }
}

/// What a key argument is read for. It decides which kinds are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyUse {
    CreatePublic,
    CreatePrivate,
    Sign,
    Verify,
}

impl KeyUse {
    fn needs_private(self) -> bool {
        matches!(self, Self::CreatePrivate | Self::Sign)
    }
}

/// An asymmetric key a program handed to a crypto function.
pub(super) struct KeyArgument {
    pub algorithm: CryptoKeyPairAlgorithm,
    /// Empty for a public key, and where only the public part is used.
    pub private_key: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
    /// The key object's own label and what reading the argument observed. The
    /// labels of the call's arguments are the caller's to add.
    pub label: Label,
    /// `dsaEncoding: 'ieee-p1363'`: an ECDSA signature is `r || s`.
    pub ieee_p1363: bool,
    /// How an RSA key signs.
    pub scheme: crypto_rsa::Scheme,
}

/// Why a key does not sign or verify what it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Its numbers passed every check and still do not work. The program may
    /// call a number a prime that is none.
    BrokenKey,
    InvalidDigest,
    InvalidPaddingMode,
    UnsupportedPaddingMode,
    InvalidSaltLength,
    TooLargeForKey,
    DigestTooLargeForKey,
    /// OpenSSL has these, the `rsa` crate does not.
    PssDigest,
}

impl Refusal {
    /// The code and the text of Node's error.
    fn node_error(self) -> (&'static str, &'static str) {
        match self {
            Self::BrokenKey => (
                "ERR_CRYPTO_OPERATION_FAILED",
                "The numbers of the key do not work together",
            ),
            Self::InvalidDigest => (
                "ERR_OSSL_INVALID_DIGEST",
                "error:1C80007A:Provider routines::invalid digest",
            ),
            Self::InvalidPaddingMode => (
                "ERR_OSSL_INVALID_PADDING_MODE",
                "error:1C8000A8:Provider routines::invalid padding mode",
            ),
            Self::UnsupportedPaddingMode => (
                "ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE",
                "error:1C8000A5:Provider routines::illegal or unsupported padding mode",
            ),
            Self::InvalidSaltLength => (
                "ERR_OSSL_INVALID_SALT_LENGTH",
                "error:1C800070:Provider routines::invalid salt length",
            ),
            Self::TooLargeForKey => (
                "ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE",
                "error:0200006E:rsa routines::data too large for key size",
            ),
            Self::DigestTooLargeForKey => (
                "ERR_OSSL_RSA_DIGEST_TOO_BIG_FOR_RSA_KEY",
                "error:02000070:rsa routines::digest too big for rsa key",
            ),
            Self::PssDigest => (
                "ERR_CRYPTO_UNSUPPORTED_OPERATION",
                "PSS signatures with MD5 or SHA-1 are not supported",
            ),
        }
    }
}

/// The digest of `message`, with zeros in front of one that is shorter than
/// `size`. As a number, which is what ECDSA takes it for, it stays the same.
fn digest_of(digest: CryptoHashAlgorithm, message: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
    let mut hash = StreamingDigest::hash(InterpreterCore::crypto_prf_hash(digest));
    hash.update(message);
    let hash = hash.finalize();
    let mut bytes = Zeroizing::new(vec![0; size.saturating_sub(hash.len())]);
    bytes.extend_from_slice(&hash);
    bytes
}

/// ECDSA with the curve of the crate `$curve`. It makes its nonces as RFC 6979
/// does, always with the hash that belongs to the curve, so signing draws no
/// random data.
macro_rules! sign_ecdsa {
    ($curve:ident, $key:expr, $hash:expr) => {{
        use $curve::ecdsa::signature::hazmat::PrehashSigner as _;
        let key = $curve::ecdsa::SigningKey::from_slice(&$key.private_key)
            .map_err(|_| Refusal::BrokenKey)?;
        let signature: $curve::ecdsa::Signature =
            key.sign_prehash($hash).map_err(|_| Refusal::BrokenKey)?;
        if $key.ieee_p1363 {
            signature.to_bytes().to_vec()
        } else {
            signature.to_der().as_bytes().to_vec()
        }
    }};
}

macro_rules! verify_ecdsa {
    ($curve:ident, $key:expr, $hash:expr, $signature:expr) => {{
        use $curve::ecdsa::signature::hazmat::PrehashVerifier as _;
        let key = $curve::ecdsa::VerifyingKey::from_sec1_bytes(&$key.public_key)
            .map_err(|_| Refusal::BrokenKey)?;
        let signature = if $key.ieee_p1363 {
            $curve::ecdsa::Signature::from_slice($signature)
        } else {
            $curve::ecdsa::Signature::from_der($signature)
        };
        signature.is_ok_and(|signature| key.verify_prehash($hash, &signature).is_ok())
    }};
}

impl KeyArgument {
    /// The signature of `message`. A key that needs a digest uses SHA-256 if the
    /// program named none.
    pub fn sign(
        &self,
        digest: Option<CryptoHashAlgorithm>,
        message: &[u8],
    ) -> Result<Vec<u8>, Refusal> {
        let named = digest.unwrap_or(CryptoHashAlgorithm::Sha256);
        Ok(match self.algorithm {
            CryptoKeyPairAlgorithm::Ed25519 if digest.is_some() => {
                return Err(Refusal::InvalidDigest);
            }
            CryptoKeyPairAlgorithm::Ed25519 => {
                let seed = <&[u8; 32]>::try_from(self.private_key.as_slice())
                    .map_err(|_| Refusal::BrokenKey)?;
                InterpreterCore::ed25519_sign_detached(seed, message).to_vec()
            }
            CryptoKeyPairAlgorithm::EcP256 => {
                sign_ecdsa!(p256, self, &digest_of(named, message, 32))
            }
            CryptoKeyPairAlgorithm::EcP384 => {
                sign_ecdsa!(p384, self, &digest_of(named, message, 48))
            }
            CryptoKeyPairAlgorithm::Rsa => crypto_rsa::sign(
                &self.private_key,
                self.scheme,
                named,
                &digest_of(named, message, 0),
            )?,
        })
    }

    /// Whether `signature` is one of `message`. A malformed one is not.
    pub fn verifies(
        &self,
        digest: Option<CryptoHashAlgorithm>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Refusal> {
        let named = digest.unwrap_or(CryptoHashAlgorithm::Sha256);
        Ok(match self.algorithm {
            CryptoKeyPairAlgorithm::Ed25519 if digest.is_some() => {
                return Err(Refusal::InvalidDigest);
            }
            CryptoKeyPairAlgorithm::Ed25519 => {
                let public_key = <[u8; 32]>::try_from(self.public_key.as_slice())
                    .map_err(|_| Refusal::BrokenKey)?;
                // An imported key can hold 32 bytes that are no point.
                InterpreterCore::ed25519_verify_detached(public_key, message, signature)
                    .unwrap_or(false)
            }
            CryptoKeyPairAlgorithm::EcP256 => {
                verify_ecdsa!(p256, self, &digest_of(named, message, 32), signature)
            }
            CryptoKeyPairAlgorithm::EcP384 => {
                verify_ecdsa!(p384, self, &digest_of(named, message, 48), signature)
            }
            CryptoKeyPairAlgorithm::Rsa => crypto_rsa::verify(
                &self.public_key,
                self.scheme,
                named,
                &digest_of(named, message, 0),
                signature,
            )?,
        })
    }

    /// The instructions that one use of the key with `input` bytes counts as.
    pub fn work(&self, input: usize) -> u64 {
        key_work(self.algorithm, &self.private_key, &self.public_key)
            .saturating_add(InterpreterCore::crypto_byte_work(input))
    }

    /// A bound for what a signature and the numbers of its making need.
    pub fn scratch_bytes(&self) -> u64 {
        let numbers = match self.algorithm {
            CryptoKeyPairAlgorithm::Rsa => self.private_key.len().max(self.public_key.len()),
            _ => 0,
        };
        u64::try_from(numbers)
            .unwrap_or(u64::MAX)
            .saturating_mul(8)
            .saturating_add(160)
    }

    /// A bound for the bytes of a signature.
    pub fn signature_bytes(&self) -> u64 {
        match self.algorithm {
            // A key is longer than its modulus.
            CryptoKeyPairAlgorithm::Rsa => {
                u64::try_from(self.public_key.len().max(self.private_key.len())).unwrap_or(u64::MAX)
            }
            _ => 160,
        }
    }
}

/// The work of one operation on a curve. For two of them it is what Web Crypto
/// counts.
pub(super) fn curve_work(algorithm: CryptoKeyPairAlgorithm) -> u64 {
    match algorithm {
        CryptoKeyPairAlgorithm::Ed25519 => 64,
        CryptoKeyPairAlgorithm::EcP256 => 256,
        CryptoKeyPairAlgorithm::EcP384 => 1024,
        // Its work depends on its length.
        CryptoKeyPairAlgorithm::Rsa => 0,
    }
}

fn key_work(algorithm: CryptoKeyPairAlgorithm, private_key: &[u8], public_key: &[u8]) -> u64 {
    if algorithm != CryptoKeyPairAlgorithm::Rsa {
        return curve_work(algorithm);
    }
    if private_key.is_empty() {
        crypto_rsa::public_work(crypto_rsa::modulus_bytes(public_key))
    } else {
        crypto_rsa::private_work(crypto_rsa::modulus_bytes(private_key))
    }
}

/// The numbers of a key as they are kept: the scalar or seed and the point of
/// a key on a curve, the PKCS#1 structures of an RSA key.
pub(super) struct KeyMaterial {
    pub algorithm: CryptoKeyPairAlgorithm,
    /// Empty for a public key.
    pub private_key: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unread {
    Malformed,
    /// A well-formed key of a kind this engine does not have.
    Unsupported,
    /// An RSA key with numbers that the `rsa` crate does not take.
    UnsupportedNumbers,
    /// Numbers that do not belong together. Finding that out is work which has
    /// to be counted.
    Mismatched {
        work: u64,
    },
}

pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_IDENTIFIER: u8 = 0x06;
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

struct Curve {
    algorithm: CryptoKeyPairAlgorithm,
    /// Its object identifier.
    object: &'static [u8],
    /// OpenSSL's name for it, and the one in a JWK.
    names: [&'static str; 2],
    /// The bytes of a number.
    size: usize,
}

static CURVES: [Curve; 2] = [
    Curve {
        algorithm: CryptoKeyPairAlgorithm::EcP256,
        object: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        names: ["prime256v1", "P-256"],
        size: 32,
    },
    Curve {
        algorithm: CryptoKeyPairAlgorithm::EcP384,
        object: &[0x2b, 0x81, 0x04, 0x00, 0x22],
        names: ["secp384r1", "P-384"],
        size: 48,
    },
];

fn curve(algorithm: CryptoKeyPairAlgorithm) -> Option<&'static Curve> {
    CURVES.iter().find(|curve| curve.algorithm == algorithm)
}

/// The keys on the curve that `generateKeyPairSync` calls `name`.
pub(super) fn named_curve(name: &str) -> Option<CryptoKeyPairAlgorithm> {
    CURVES
        .iter()
        .find(|curve| curve.names.contains(&name))
        .map(|curve| curve.algorithm)
}

/// The bytes of the secret number of a key that is not an RSA key.
pub(super) fn secret_bytes(algorithm: CryptoKeyPairAlgorithm) -> usize {
    curve(algorithm).map_or(32, |curve| curve.size)
}

/// One element with the content `parts`.
pub(super) fn der(tag: u8, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let digits = length.to_be_bytes();
    let digits = &digits[length.leading_zeros() as usize / 8..];
    let mut bytes = Zeroizing::new(Vec::with_capacity(length + digits.len() + 2));
    bytes.push(tag);
    if length < 0x80 {
        bytes.push(length as u8);
    } else {
        bytes.push(0x80 | digits.len() as u8);
        bytes.extend_from_slice(digits);
    }
    for part in parts {
        bytes.extend_from_slice(part);
    }
    bytes
}

/// One element: its tag, its content and what follows it.
fn der_element(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), Unread> {
    let (header, rest) = bytes.split_at_checked(2).ok_or(Unread::Malformed)?;
    let (length, rest) = match header[1] {
        short @ 0..=0x7f => (usize::from(short), rest),
        long @ 0x81..=0x84 => {
            let (digits, rest) = rest
                .split_at_checked(usize::from(long & 0x7f))
                .ok_or(Unread::Malformed)?;
            let length = digits
                .iter()
                .fold(0u32, |length, digit| (length << 8) | u32::from(*digit));
            (
                usize::try_from(length).map_err(|_| Unread::Malformed)?,
                rest,
            )
        }
        _ => return Err(Unread::Malformed),
    };
    let (content, rest) = rest.split_at_checked(length).ok_or(Unread::Malformed)?;
    Ok((header[0], content, rest))
}

/// The content of the element with this tag, and what follows it.
pub(super) fn der_tagged(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Unread> {
    match der_element(bytes)? {
        (found, content, rest) if found == tag => Ok((content, rest)),
        _ => Err(Unread::Malformed),
    }
}

fn read_algorithm(identifier: &[u8]) -> Result<CryptoKeyPairAlgorithm, Unread> {
    let (algorithm, parameters) = der_tagged(identifier, OBJECT_IDENTIFIER)?;
    match algorithm {
        ED25519 => Ok(CryptoKeyPairAlgorithm::Ed25519),
        RSA_ENCRYPTION => Ok(CryptoKeyPairAlgorithm::Rsa),
        EC_PUBLIC_KEY => match der_element(parameters) {
            Ok((OBJECT_IDENTIFIER, object, _)) => curve_of(object),
            _ => Err(Unread::Unsupported),
        },
        _ => Err(Unread::Unsupported),
    }
}

fn curve_of(object: &[u8]) -> Result<CryptoKeyPairAlgorithm, Unread> {
    CURVES
        .iter()
        .find(|curve| curve.object == object)
        .map(|curve| curve.algorithm)
        .ok_or(Unread::Unsupported)
}

/// PKCS#8 `PrivateKeyInfo`, SEC1 `ECPrivateKey`, PKCS#1 `RSAPrivateKey` or
/// `RSAPublicKey`, or `SubjectPublicKeyInfo`. As in OpenSSL, the structure tells
/// which, not what the program called it.
fn read_der(bytes: &[u8]) -> Result<KeyMaterial, Unread> {
    let (outer, _) = der_tagged(bytes, SEQUENCE)?;
    let (tag, _, rest) = der_element(outer)?;
    if tag == SEQUENCE {
        return read_public_info(outer);
    }
    if tag != INTEGER {
        return Err(Unread::Malformed);
    }
    match der_element(rest)? {
        (SEQUENCE, identifier, rest) => {
            let algorithm = read_algorithm(identifier)?;
            let (key, _) = der_tagged(rest, OCTET_STRING)?;
            match algorithm {
                CryptoKeyPairAlgorithm::Ed25519 => {
                    let (seed, _) = der_tagged(key, OCTET_STRING)?;
                    key_material(algorithm, Some(seed), None)
                }
                CryptoKeyPairAlgorithm::Rsa => crypto_rsa::read_private(key),
                CryptoKeyPairAlgorithm::EcP256 | CryptoKeyPairAlgorithm::EcP384 => {
                    read_sec1(key, Some(algorithm))
                }
            }
        }
        (OCTET_STRING, _, _) => read_sec1(bytes, None),
        (INTEGER, _, []) => crypto_rsa::read_public(bytes),
        (INTEGER, _, _) => crypto_rsa::read_private(bytes),
        _ => Err(Unread::Malformed),
    }
}

/// How a key is written.
#[derive(Debug, Clone, Copy)]
pub(super) enum KeyForm {
    Jwk,
    /// The DER of a structure, or its PEM text. `older` stands for the
    /// structure of the algorithm itself: PKCS#1 or SEC 1.
    Der {
        pem: bool,
        older: bool,
    },
}

/// What DER bytes are, as far as their first elements tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DerShape {
    Nothing,
    /// The bytes end before the outermost element does.
    Cut,
    Pkcs8,
    /// A private key as PKCS#1 or SEC 1 has it.
    Private,
    PublicInfo,
    PublicNumbers,
    Other,
}

impl DerShape {
    fn of(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::Nothing;
        }
        let Ok((tag, content, _)) = der_element(bytes) else {
            return Self::Cut;
        };
        match (tag, der_element(content)) {
            (SEQUENCE, Ok((SEQUENCE, ..))) => Self::PublicInfo,
            (SEQUENCE, Ok((INTEGER, _, rest))) => match der_element(rest) {
                Ok((SEQUENCE, ..)) => Self::Pkcs8,
                Ok((INTEGER, _, [])) => Self::PublicNumbers,
                Ok((INTEGER | OCTET_STRING, ..)) => Self::Private,
                _ => Self::Other,
            },
            _ => Self::Other,
        }
    }

    /// Whether Node reads this as the type that the program named.
    fn fits(self, named: &str, needs_private: bool) -> bool {
        match named {
            "pkcs8" => self == Self::Pkcs8,
            "spki" => self == Self::PublicInfo,
            "sec1" => !matches!(self, Self::PublicInfo | Self::PublicNumbers),
            _ => needs_private || self != Self::PublicInfo,
        }
    }
}

/// Whether DER bytes start like a private key, also if the end is missing: with
/// a version, which is 0 or 1.
fn has_key_version(bytes: &[u8]) -> bool {
    let header = match bytes.get(1).copied() {
        Some(length @ 0x81..=0x84) => 2 + usize::from(length & 0x7f),
        _ => 2,
    };
    matches!(bytes.get(header..), Some([INTEGER, 1, 0 | 1, ..]))
}

/// The content of a `SubjectPublicKeyInfo`.
fn read_public_info(content: &[u8]) -> Result<KeyMaterial, Unread> {
    let (identifier, rest) = der_tagged(content, SEQUENCE)?;
    let algorithm = read_algorithm(identifier)?;
    let (bits, _) = der_tagged(rest, BIT_STRING)?;
    let key = bits.strip_prefix(&[0]).ok_or(Unread::Malformed)?;
    if algorithm == CryptoKeyPairAlgorithm::Rsa {
        crypto_rsa::read_public(key)
    } else {
        key_material(algorithm, None, Some(key))
    }
}

/// The key in an X.509 certificate. Nothing else in it is looked at.
fn read_certificate(bytes: &[u8]) -> Result<KeyMaterial, Unread> {
    let (certificate, _) = der_tagged(bytes, SEQUENCE)?;
    let (mut fields, _) = der_tagged(certificate, SEQUENCE)?;
    if let (0xa0, _, rest) = der_element(fields)? {
        fields = rest;
    }
    (_, fields) = der_tagged(fields, INTEGER)?;
    // The algorithm of the signature, the issuer, the dates and the subject.
    for _ in 0..4 {
        (_, fields) = der_tagged(fields, SEQUENCE)?;
    }
    read_public_info(der_tagged(fields, SEQUENCE)?.0)
}

/// `known`: what the PKCS#8 envelope has said about the curve already.
fn read_sec1(bytes: &[u8], known: Option<CryptoKeyPairAlgorithm>) -> Result<KeyMaterial, Unread> {
    let (outer, _) = der_tagged(bytes, SEQUENCE)?;
    let (version, rest) = der_tagged(outer, INTEGER)?;
    let (scalar, mut rest) = der_tagged(rest, OCTET_STRING)?;
    if version != [1] {
        return Err(Unread::Malformed);
    }
    let mut algorithm = known;
    let mut point = None;
    while !rest.is_empty() {
        let (tag, content, following) = der_element(rest)?;
        match tag {
            0xa0 => {
                let found = curve_of(der_tagged(content, OBJECT_IDENTIFIER)?.0)?;
                if known.is_some_and(|known| known != found) {
                    return Err(Unread::Malformed);
                }
                algorithm = Some(found);
            }
            0xa1 => {
                let (bits, _) = der_tagged(content, BIT_STRING)?;
                point = Some(bits.strip_prefix(&[0]).ok_or(Unread::Malformed)?);
            }
            _ => return Err(Unread::Malformed),
        }
        rest = following;
    }
    key_material(algorithm.ok_or(Unread::Malformed)?, Some(scalar), point)
}

/// The point of a public key on the curve of the crate `$curve`, uncompressed.
macro_rules! point {
    ($curve:ident, $bytes:expr) => {
        $curve::ecdsa::VerifyingKey::from_sec1_bytes($bytes)
            .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
            .map_err(|_| Unread::Malformed)
    };
}

/// The point that belongs to a secret number.
macro_rules! point_of {
    ($curve:ident, $secret:expr) => {
        $curve::ecdsa::SigningKey::from_slice($secret)
            .map(|key| {
                key.verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec()
            })
            .map_err(|_| Unread::Malformed)
    };
}

/// Check the numbers of a key that is not an RSA key.
pub(super) fn key_material(
    algorithm: CryptoKeyPairAlgorithm,
    secret: Option<&[u8]>,
    public: Option<&[u8]>,
) -> Result<KeyMaterial, Unread> {
    use CryptoKeyPairAlgorithm::{EcP256, EcP384, Ed25519, Rsa};
    let public = public
        .map(|bytes| match algorithm {
            EcP256 => point!(p256, bytes),
            EcP384 => point!(p384, bytes),
            Ed25519 if bytes.len() == 32 => Ok(bytes.to_vec()),
            Ed25519 | Rsa => Err(Unread::Malformed),
        })
        .transpose()?;
    let Some(secret) = secret else {
        return Ok(KeyMaterial {
            algorithm,
            private_key: Zeroizing::new(Vec::new()),
            public_key: public.ok_or(Unread::Malformed)?,
        });
    };
    let size = secret_bytes(algorithm);
    let missing = size.checked_sub(secret.len()).ok_or(Unread::Malformed)?;
    let mut private_key = Zeroizing::new(vec![0; size]);
    private_key[missing..].copy_from_slice(secret);
    let public_key = match algorithm {
        EcP256 => point_of!(p256, &private_key)?,
        EcP384 => point_of!(p384, &private_key)?,
        Ed25519 if missing == 0 => {
            let seed =
                <&[u8; 32]>::try_from(private_key.as_slice()).map_err(|_| Unread::Malformed)?;
            crate::crypto_ed25519::ed25519_public_key(seed).to_vec()
        }
        Ed25519 | Rsa => return Err(Unread::Malformed),
    };
    if public.is_some_and(|public| public != public_key) {
        return Err(Unread::Mismatched {
            work: curve_work(algorithm),
        });
    }
    Ok(KeyMaterial {
        algorithm,
        private_key,
        public_key,
    })
}

/// The first key in a text. Anything around the blocks is ignored.
fn read_pem(text: &str, needs_private: bool) -> Result<KeyMaterial, Unread> {
    let mut lines = text.split('\n').map(str::trim_end);
    let mut failure = Unread::Malformed;
    let mut body = Zeroizing::new(String::with_capacity(text.len()));
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|line| line.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut closed = false;
        body.clear();
        for line in lines.by_ref() {
            if line == end {
                closed = true;
                break;
            }
            body.push_str(line.trim_start());
        }
        if !closed {
            return Err(Unread::Malformed);
        }
        let certificate = label.ends_with("CERTIFICATE");
        match label {
            "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY" => {}
            "PUBLIC KEY" | "RSA PUBLIC KEY" if !needs_private => {}
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" if !needs_private => {}
            "DSA PRIVATE KEY" | "ENCRYPTED PRIVATE KEY" | "OPENSSH PRIVATE KEY" => {
                failure = Unread::Unsupported;
                continue;
            }
            _ => continue,
        }
        // `Proc-Type: 4,ENCRYPTED`
        if body.contains(':') {
            return Err(Unread::Unsupported);
        }
        let der = Zeroizing::new(
            STANDARD
                .decode(body.as_bytes())
                .map_err(|_| Unread::Malformed)?,
        );
        return if certificate {
            read_certificate(&der)
        } else {
            read_labelled(label, &der)
        };
    }
    Err(failure)
}

/// The key in a PEM block, if it is what the label says. The labels of the
/// older structures also stand around a PKCS#8 one.
fn read_labelled(label: &str, der: &[u8]) -> Result<KeyMaterial, Unread> {
    let fits = match (label, DerShape::of(der)) {
        ("PRIVATE KEY", shape) => shape == DerShape::Pkcs8,
        ("PUBLIC KEY", shape) => shape == DerShape::PublicInfo,
        ("RSA PUBLIC KEY", shape) => shape == DerShape::PublicNumbers,
        (_, shape) => matches!(shape, DerShape::Pkcs8 | DerShape::Private),
    };
    if !fits {
        return Err(Unread::Malformed);
    }
    let key = read_der(der)?;
    let fits = match label {
        "EC PRIVATE KEY" => curve(key.algorithm).is_some(),
        "RSA PRIVATE KEY" => key.algorithm == CryptoKeyPairAlgorithm::Rsa,
        _ => true,
    };
    if fits {
        Ok(key)
    } else {
        Err(Unread::Malformed)
    }
}

fn write_pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let body = Zeroizing::new(STANDARD.encode(der));
    let mut text = Zeroizing::new(String::with_capacity(body.len() + body.len() / 64 + 80));
    text.push_str("-----BEGIN ");
    text.push_str(label);
    text.push_str("-----\n");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, following) = rest.split_at(rest.len().min(64));
        text.push_str(line);
        text.push('\n');
        rest = following;
    }
    text.push_str("-----END ");
    text.push_str(label);
    text.push_str("-----\n");
    text
}

/// What a PKCS#8 or SPKI structure says about the kind of its key.
fn write_algorithm(algorithm: CryptoKeyPairAlgorithm) -> Zeroizing<Vec<u8>> {
    let object = |object: &[u8]| der(OBJECT_IDENTIFIER, &[object]);
    match (curve(algorithm), algorithm) {
        (Some(curve), _) => der(SEQUENCE, &[&object(EC_PUBLIC_KEY), &object(curve.object)]),
        (None, CryptoKeyPairAlgorithm::Rsa) => {
            der(SEQUENCE, &[&object(RSA_ENCRYPTION), &der(NULL, &[])])
        }
        (None, _) => der(SEQUENCE, &[&object(ED25519)]),
    }
}

/// `public_key` with the byte in front that says how many of its last bits
/// count for nothing.
fn write_bits(public_key: &[u8]) -> Zeroizing<Vec<u8>> {
    der(BIT_STRING, &[&[0], public_key])
}

fn write_spki(algorithm: CryptoKeyPairAlgorithm, public_key: &[u8]) -> Zeroizing<Vec<u8>> {
    der(
        SEQUENCE,
        &[&write_algorithm(algorithm), &write_bits(public_key)],
    )
}

/// PKCS#8, or the older structure for keys of the kind: SEC1 for one on a
/// curve, PKCS#1 for an RSA key.
fn write_private(
    algorithm: CryptoKeyPairAlgorithm,
    older: bool,
    private_key: &[u8],
    public_key: &[u8],
) -> Zeroizing<Vec<u8>> {
    let key = if let Some(curve) = curve(algorithm) {
        let named = der(0xa0, &[&der(OBJECT_IDENTIFIER, &[curve.object])]);
        der(
            SEQUENCE,
            &[
                &der(INTEGER, &[&[1]]),
                &der(OCTET_STRING, &[private_key]),
                // PKCS#8 has named the curve already.
                if older { named.as_slice() } else { &[] },
                &der(0xa1, &[&write_bits(public_key)]),
            ],
        )
    } else if algorithm == CryptoKeyPairAlgorithm::Rsa {
        Zeroizing::new(private_key.to_vec())
    } else {
        der(OCTET_STRING, &[private_key])
    };
    if older {
        return key;
    }
    der(
        SEQUENCE,
        &[
            &der(INTEGER, &[&[0]]),
            &write_algorithm(algorithm),
            &der(OCTET_STRING, &[&key]),
        ],
    )
}

/// The bytes of a JWK member. As in Node, padding and the other alphabet pass.
fn jwk_bytes(value: &Value) -> Option<Zeroizing<Vec<u8>>> {
    let Value::Str(text) = value else {
        return None;
    };
    let text = Zeroizing::new(
        text.as_str()?
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_"),
    );
    URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .ok()
        .map(Zeroizing::new)
}

/// Node's list of what an argument may be.
const KEY_TYPES: &str = "of type string or an instance of ArrayBuffer, Buffer, TypedArray, \
                         DataView, KeyObject, or CryptoKey";
pub(super) const KEY_TEXT_TYPES: &str =
    "of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView";

fn text(value: &Value) -> Option<&str> {
    match value {
        Value::Str(text) => text.as_str(),
        _ => None,
    }
}

impl InterpreterCore {
    pub(super) fn install_key_prototype(
        &mut self,
        owner: &KeyClass,
        prototype: ObjectId,
    ) -> ResultOf<()> {
        let method = |key: &str| {
            Value::BuiltinFunction(BuiltinFunction {
                kind: BuiltinFunctionKind::KeyObjectMethod,
                module_specifier: format!("{}.{key}", owner.name).into(),
                iterator_handle: None,
                bound_object: None,
            })
        };
        let read_only = PropertyAttributes {
            writable: false,
            enumerable: false,
            configurable: true,
        };
        self.install_prototype_constructor(
            prototype,
            Value::BuiltinFunction(BuiltinFunction::standard_constructor(owner.name)),
        )?;
        for (name, _) in owner.getters {
            let key = RuntimePropertyKey::String((*name).into());
            self.define_accessor_property(prototype, key.clone(), method(name), AccessorKind::Get)?;
            self.set_own_property_attributes(prototype, &key, read_only)?;
        }
        for (name, _) in owner.methods {
            let key = RuntimePropertyKey::String((*name).into());
            self.set_object_runtime_property(prototype, key.clone(), method(name))?;
            self.set_own_property_attributes(prototype, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
        }
        if owner.parent.is_none() {
            let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
            self.set_object_runtime_property(prototype, key.clone(), Value::str(owner.name))?;
            self.set_own_property_attributes(prototype, &key, read_only)?;
        }
        Ok(())
    }

    /// `new KeyObject(type, handle)` and its subclasses. A program never holds
    /// the native handle, so all of them refuse, as they do in Node.
    pub(super) fn construct_key_object(
        &mut self,
        owner: &KeyClass,
        args: RegRange,
    ) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let mut handle = self.key_arg(args, 0)?;
        if matches!(owner.name, "KeyObject" | "AsymmetricKeyObject") {
            if !matches!(text(&handle), Some("secret" | "public" | "private")) {
                let received = self.inspected_argument(&handle)?;
                return Err(self.key_error(
                    &label,
                    "TypeError",
                    "ERR_INVALID_ARG_VALUE",
                    format!("The argument 'type' is invalid. Received {received}"),
                ));
            }
            handle = self.key_arg(args, 1)?;
        }
        Err(self.key_type_error(&label, "\"handle\" argument", "of type object", &handle))
    }

    /// The label of the key in a key object, `None` for any other object.
    pub(super) fn key_object_label_ref(&self, id: ObjectId) -> Option<&Label> {
        self.crypto_objects
            .get(&id)
            .filter(|state| CLASSES[0].holds(state))
            .map(CryptoObjectState::lifecycle_label)
    }

    pub(super) fn key_arg(&self, args: RegRange, index: u32) -> ResultOf<Value> {
        Ok(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined))
    }

    /// The label of an error whose cause may have been read out of a labelled
    /// value: `label` and that of all that was observed. The run has it from
    /// here on.
    pub(super) fn crypto_error_label(&mut self, label: &Label) -> ResultOf<Label> {
        let label = label.join(&self.json_parse_context_label()?);
        self.raise_run_label(&label)?;
        Ok(label)
    }

    /// An error with the [`Self::crypto_error_label`].
    pub(super) fn key_error(
        &mut self,
        label: &Label,
        name: &str,
        code: &str,
        message: impl Into<String>,
    ) -> InterpreterError {
        match self.crypto_error_label(label) {
            Ok(label) => self.crypto_throw_node_error(name, code, message.into(), &label),
            Err(error) => error,
        }
    }

    pub(super) fn key_type_error(
        &mut self,
        label: &Label,
        subject: &str,
        expected: &str,
        value: &Value,
    ) -> InterpreterError {
        let received = self.node_received_description(value);
        self.key_error(
            label,
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!("The {subject} must be {expected}. Received {received}"),
        )
    }

    /// `value` as a whole number from 0 to 2^32 - 1. `name` is that of an
    /// argument, or `options.` and the name of an option.
    pub(super) fn crypto_uint32_argument(
        &mut self,
        name: &str,
        value: &Value,
        label: &Label,
    ) -> ResultOf<u32> {
        let number = self.crypto_integer_argument(name, value, 0..=i64::from(u32::MAX), label)?;
        Ok(number as u32)
    }

    /// The argument `name` at `index`, which has to be a string.
    pub(super) fn crypto_string_argument(
        &mut self,
        args: RegRange,
        index: u32,
        name: &str,
        label: &Label,
    ) -> ResultOf<JsString> {
        match self.key_arg(args, index)? {
            Value::Str(text) => Ok(text),
            other => {
                let subject = format!("\"{name}\" argument");
                Err(self.key_type_error(label, &subject, "of type string", &other))
            }
        }
    }

    /// The argument `name` at `index`, which has to be a string or bytes.
    pub(super) fn crypto_input_argument(
        &mut self,
        args: RegRange,
        index: u32,
        name: &str,
        label: &Label,
    ) -> ResultOf<Value> {
        let value = self.key_arg(args, index)?;
        if self.is_text_or_bytes(&value) {
            return Ok(value);
        }
        let subject = format!("\"{name}\" argument");
        Err(self.key_type_error(label, &subject, KEY_TEXT_TYPES, &value))
    }

    /// The `options` argument, which must be an object that is not a list.
    /// `None` for one that has no properties of its own here.
    pub(super) fn crypto_options_object(
        &mut self,
        options: &Value,
        label: &Label,
    ) -> ResultOf<Option<ObjectId>> {
        match options {
            Value::Object(id)
                if !self
                    .heap
                    .get(id.0 as usize)
                    .is_some_and(|object| object.is_array) =>
            {
                Ok(Some(*id))
            }
            other
                if matches!(other, Value::Object(_))
                    || other.is_callable()
                    || !other.is_object_like() =>
            {
                Err(self.key_type_error(label, "\"options\" argument", "of type object", other))
            }
            _ => Ok(None),
        }
    }

    /// `util.inspect(value)`, cut as in `ERR_INVALID_ARG_VALUE`.
    pub(super) fn inspected_argument(&mut self, value: &Value) -> ResultOf<String> {
        let inspected = self.inspect_with_depth(None, value, 2)?;
        if inspected.chars().count() <= 128 {
            return Ok(inspected);
        }
        Ok(inspected.chars().take(128).chain("...".chars()).collect())
    }

    pub(super) fn key_property_error(
        &mut self,
        label: &Label,
        property: &str,
        complaint: &str,
        value: &Value,
    ) -> InterpreterError {
        match self.inspected_argument(value) {
            Ok(received) => self.key_error(
                label,
                "TypeError",
                "ERR_INVALID_ARG_VALUE",
                format!("The property '{property}' {complaint}. Received {received}"),
            ),
            Err(error) => error,
        }
    }

    /// Count the work of finding out that a key is none.
    fn charge_unread_key(&mut self, unread: Unread) -> ResultOf<()> {
        match unread {
            Unread::Mismatched { work } => self.charge_crypto_work(work),
            Unread::Malformed | Unread::Unsupported | Unread::UnsupportedNumbers => Ok(()),
        }
    }

    fn unread_key_error(&mut self, label: &Label, unread: Unread) -> InterpreterError {
        match unread {
            Unread::Malformed | Unread::Mismatched { .. } => self.key_error(
                label,
                "Error",
                "ERR_OSSL_UNSUPPORTED",
                "error:1E08010C:DECODER routines::unsupported",
            ),
            Unread::Unsupported => self.key_error(
                label,
                "Error",
                "ERR_CRYPTO_UNSUPPORTED_OPERATION",
                "Only RSA, P-256, P-384 and Ed25519 keys that are not encrypted are supported",
            ),
            Unread::UnsupportedNumbers => self.key_error(
                label,
                "Error",
                "ERR_CRYPTO_UNSUPPORTED_OPERATION",
                "Only RSA keys with a modulus of 512 to 16384 bits, two primes of half its \
                 length and an exponent below 2 ** 33 are supported",
            ),
        }
    }

    /// The error of DER bytes that are no key of the type `named`.
    fn der_key_error(
        &mut self,
        label: &Label,
        bytes: &[u8],
        named: &str,
        needs_private: bool,
    ) -> InterpreterError {
        let shape = DerShape::of(bytes);
        let reads_public =
            named == "spki" || named == "pkcs1" && !needs_private && !has_key_version(bytes);
        let (code, message) = if reads_public {
            // Before Node 26 this error has no code.
            let code = match shape {
                _ if self.config.node_builtins.major() < 26 => None,
                _ if named == "pkcs1" => Some("ERR_OSSL_UNSUPPORTED"),
                DerShape::Nothing => Some("ERR_OSSL_ASN1_TOO_SMALL"),
                DerShape::Cut => Some("ERR_OSSL_ASN1_TOO_LONG"),
                _ => Some("ERR_OSSL_ASN1_WRONG_TAG"),
            };
            (code, "Failed to read asymmetric key")
        } else {
            match shape {
                DerShape::Nothing => (None, "Failed to read private key"),
                DerShape::Cut => (
                    Some("ERR_OSSL_ASN1_NOT_ENOUGH_DATA"),
                    "error:0680008E:asn1 encoding routines::not enough data",
                ),
                _ if named == "pkcs8" => (
                    Some("ERR_OSSL_ASN1_WRONG_TAG"),
                    "error:068000A8:asn1 encoding routines::wrong tag",
                ),
                _ => (
                    Some("ERR_OSSL_UNSUPPORTED"),
                    "error:1E08010C:DECODER routines::unsupported",
                ),
            }
        };
        match self.crypto_error_label(label) {
            Ok(label) => self.crypto_throw_native_error("Error", code, message, &label),
            Err(error) => error,
        }
    }

    /// The error of a key that does not sign or verify what it was given.
    /// `with_code` is false where Node's error has no `code`.
    pub(super) fn signature_error(
        &mut self,
        refusal: Refusal,
        with_code: bool,
        label: &Label,
    ) -> InterpreterError {
        let (code, message) = refusal.node_error();
        match self.crypto_error_label(label) {
            Ok(label) => {
                self.crypto_throw_native_error("Error", with_code.then_some(code), message, &label)
            }
            Err(error) => error,
        }
    }

    /// `key.sign`, counted as the instructions it takes.
    pub(super) fn crypto_sign_with(
        &mut self,
        key: &KeyArgument,
        digest: Option<CryptoHashAlgorithm>,
        message: &[u8],
    ) -> ResultOf<Result<Zeroizing<Vec<u8>>, Refusal>> {
        self.charge_crypto_work(key.work(message.len()))?;
        Ok(key.sign(digest, message).map(Zeroizing::new))
    }

    /// `key.verifies`, counted as the instructions it takes.
    pub(super) fn crypto_verify_with(
        &mut self,
        key: &KeyArgument,
        digest: Option<CryptoHashAlgorithm>,
        message: &[u8],
        signature: &[u8],
    ) -> ResultOf<Result<bool, Refusal>> {
        self.charge_crypto_work(key.work(message.len().saturating_add(signature.len())))?;
        Ok(key.verifies(digest, message, signature))
    }

    /// What a Verify context answers: where the one-shot function throws because
    /// of the options, it calls every signature a wrong one.
    pub(super) fn crypto_context_verdict(
        &mut self,
        verdict: Result<bool, Refusal>,
        label: &Label,
    ) -> ResultOf<bool> {
        match verdict {
            Ok(holds) => Ok(holds),
            Err(refusal @ (Refusal::BrokenKey | Refusal::PssDigest)) => {
                Err(self.signature_error(refusal, true, label))
            }
            Err(_) => Ok(false),
        }
    }

    /// Call `callback` later with the error of `refusal`.
    pub(super) fn crypto_refuse_later(
        &mut self,
        callback: u32,
        refusal: Refusal,
        label: &Label,
    ) -> ResultOf<Value> {
        // Only Node 26 gives the errors of its jobs a code.
        let with_code = self.config.node_builtins.major() >= 26;
        let error = self.signature_error(refusal, with_code, label);
        self.crypto_tell_later(callback, error, label)
    }

    /// A key of no bytes, which OpenSSL does not derive. The error of
    /// `function` has no code.
    pub(super) fn crypto_derives_nothing(
        &mut self,
        function: &str,
        callback: Option<u32>,
        label: &Label,
    ) -> ResultOf<Value> {
        let message = if self.config.node_builtins.major() < 26 {
            "Deriving bits failed".to_string()
        } else {
            format!("{function} derivation failed")
        };
        let label = self.crypto_error_label(label)?;
        let error = self.crypto_throw_native_error("Error", None, message, &label);
        match callback {
            Some(callback) => self.crypto_tell_later(callback, error, &label),
            None => Err(error),
        }
    }

    /// Call `callback` later with the error that was just made.
    fn crypto_tell_later(
        &mut self,
        callback: u32,
        error: InterpreterError,
        label: &Label,
    ) -> ResultOf<Value> {
        let Some((thrown, thrown_label)) = self.take_pending_exception_slot() else {
            return Err(error);
        };
        self.schedule_io_callback_with_label(callback, vec![thrown], label.join(&thrown_label))?;
        Ok(Value::Undefined)
    }

    /// The digest that `sign` or `verify` got a name for, `None` without one.
    pub(super) fn crypto_named_digest(
        &mut self,
        name: Option<&Value>,
        label: &Label,
    ) -> ResultOf<Option<CryptoHashAlgorithm>> {
        let Some(Value::Str(name)) = name else {
            return Ok(None);
        };
        match CryptoHashAlgorithm::parse(name) {
            Some(digest) => Ok(Some(digest)),
            None => Err(self.key_error(
                label,
                "TypeError",
                "ERR_CRYPTO_INVALID_DIGEST",
                format!("Invalid digest: {}", Self::crypto_diagnostic_fragment(name)),
            )),
        }
    }

    /// The option `name`, which has to be a whole number of 32 bits if it is
    /// there at all.
    fn int32_option(&mut self, name: &str, value: &Value, label: &Label) -> ResultOf<Option<i32>> {
        let number = match value {
            Value::Undefined => return Ok(None),
            Value::Int(number) => i32::try_from(*number).ok(),
            Value::Float(number) => {
                let number = number.inner();
                let whole = number as i32;
                (f64::from(whole) == number).then_some(whole)
            }
            _ => None,
        };
        match number {
            Some(number) => Ok(Some(number)),
            None => Err(self.key_property_error(label, name, "is invalid", value)),
        }
    }

    pub(super) fn is_text_or_bytes(&self, value: &Value) -> bool {
        matches!(value, Value::Str(_)) || self.crypto_binary_view_range(value, true).is_ok()
    }

    pub(super) fn key_bytes(
        &self,
        value: &Value,
        encoding: Option<&Value>,
        label: &Label,
    ) -> ResultOf<Zeroizing<Vec<u8>>> {
        self.check_temporary_memory_budget(
            self.crypto_input_allocation_bound(value, encoding)?
                .saturating_add(Self::estimate_label_bytes(label)),
        )?;
        let bytes = Zeroizing::new(self.crypto_input_bytes(value, encoding)?);
        if bytes.len() > CRYPTO_MAX_INPUT_BYTES {
            return Err(InterpreterError::RangeError {
                message: "crypto key exceeds engine input limit".to_string(),
            });
        }
        Ok(bytes)
    }

    /// The bytes of a string or buffer that has passed `is_text_or_bytes`.
    pub(super) fn text_or_bytes(
        &mut self,
        value: &Value,
        encoding: &Value,
        label: &Label,
    ) -> ResultOf<Zeroizing<Vec<u8>>> {
        let encoding = match (value, encoding) {
            (Value::Str(_), Value::Str(name)) if !matches!(name.as_str(), Some("" | "buffer")) => {
                let Some(known) = Self::crypto_canonical_buffer_encoding(name) else {
                    let name = Self::crypto_diagnostic_fragment(name);
                    return Err(self.key_error(
                        label,
                        "TypeError",
                        "ERR_UNKNOWN_ENCODING",
                        format!("Unknown encoding: {name}"),
                    ));
                };
                Some(Value::str(known))
            }
            _ => None,
        };
        let bytes = self.key_bytes(value, encoding.as_ref(), label)?;
        self.charge_crypto_work(Self::crypto_byte_work(bytes.len()))?;
        if let Value::Object(id) = value
            && let Some(stored) = self.binary_storage_label_ref(*id)
        {
            let stored = stored.clone();
            self.json_observe_label(stored)?;
        }
        Ok(bytes)
    }

    /// A new object of the class that fits its state.
    pub(super) fn crypto_alloc_key_object(&mut self, state: CryptoObjectState) -> ResultOf<Value> {
        let class = match &state {
            CryptoObjectState::SecretKey { .. } => "SecretKeyObject",
            CryptoObjectState::PublicKey { .. } => "PublicKeyObject",
            CryptoObjectState::PrivateKey { .. } => "PrivateKeyObject",
            _ => {
                return Err(InterpreterError::InternalError {
                    details: "a key object needs the state of a key".to_string(),
                });
            }
        };
        let prototype = self.ensure_builtin_prototype(class)?;
        self.crypto_alloc_object_with_prototype(state, Some(prototype), 0)
    }

    pub(super) fn crypto_create_secret_key(&mut self, args: RegRange) -> ResultOf<Value> {
        self.observe_arguments(None, args, |core| core.read_secret_key(args))
    }

    /// Run `read` with the labels of `args` and of the bytes that it reads
    /// through them counted for its result, and for nothing after it.
    pub(super) fn observe_arguments(
        &mut self,
        receiver: Option<u32>,
        args: RegRange,
        read: impl FnOnce(&mut Self) -> ResultOf<Value>,
    ) -> ResultOf<Value> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation =
            self.begin_property_observation(receiver.into_iter().chain(args.start..end))?;
        let outcome = read(self);
        self.finish_property_read_observation(observation, outcome)
    }

    fn read_secret_key(&mut self, args: RegRange) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let key = self.key_arg(args, 0)?;
        let encoding = self.key_arg(args, 1)?;
        if !self.is_text_or_bytes(&key) {
            return Err(self.key_type_error(
                &label,
                "\"key\" argument",
                "an instance of ArrayBuffer, Buffer, TypedArray, or DataView",
                &key,
            ));
        }
        let material = self.text_or_bytes(&key, &encoding, &label)?;
        self.crypto_alloc_key_object(CryptoObjectState::SecretKey {
            material,
            lifecycle_label: label,
        })
    }

    /// `createPrivateKey` and `createPublicKey`.
    pub(super) fn crypto_create_asymmetric_key(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        wanted: KeyUse,
    ) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let value = self.key_arg(args, 0)?;
        let key = self.crypto_key_argument(module, &value, wanted, &label)?;
        let lifecycle_label = label.join(&key.label);
        self.crypto_alloc_key_object(if wanted == KeyUse::CreatePrivate {
            CryptoObjectState::PrivateKey {
                algorithm: key.algorithm,
                private_key: key.private_key,
                public_key: key.public_key,
                exportable: true,
                lifecycle_label,
            }
        } else {
            CryptoObjectState::PublicKey {
                algorithm: key.algorithm,
                public_key: key.public_key,
                lifecycle_label,
            }
        })
    }

    /// The key handed to `createHmac` or a cipher: a string, which is in
    /// `encoding`, a buffer or a secret key object. Its label is part of the
    /// call's.
    pub(super) fn crypto_symmetric_key_argument(
        &mut self,
        value: &Value,
        encoding: &Value,
        label: &Label,
    ) -> ResultOf<Zeroizing<Vec<u8>>> {
        let state = match value {
            Value::Object(id) => self.crypto_objects.get(id),
            _ => None,
        };
        let kind = match state {
            Some(CryptoObjectState::SecretKey { material, .. }) => {
                self.check_temporary_memory_budget(
                    u64::try_from(material.len()).unwrap_or(u64::MAX),
                )?;
                return Ok(material.clone());
            }
            Some(CryptoObjectState::PublicKey { .. }) => "public",
            Some(CryptoObjectState::PrivateKey { .. }) => "private",
            _ if self.is_text_or_bytes(value) => {
                return self.text_or_bytes(value, encoding, label);
            }
            _ => return Err(self.key_type_error(label, "\"key\" argument", KEY_TYPES, value)),
        };
        Err(self.key_kind_error(label, kind, "secret"))
    }

    fn key_kind_error(&mut self, label: &Label, kind: &str, expected: &str) -> InterpreterError {
        self.key_error(
            label,
            "TypeError",
            "ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE",
            format!("Invalid key object type {kind}, expected {expected}."),
        )
    }

    /// Read an asymmetric key: a key object, a PEM text, or an object with one
    /// of these or a DER or JWK key in `key`. A key object is read without
    /// running anything; the members of an options object may be getters.
    pub(super) fn crypto_key_argument(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<KeyArgument> {
        if let Some(key) = self.held_key(value, wanted, label)? {
            return Ok(key);
        }
        let observation = self.begin_property_observation([])?;
        let pins = self.gc_pin_network_values([]);
        let outcome = self.read_key_argument(module, value, wanted, label);
        self.gc_unpin_network_values(pins);
        self.finish_property_read_observation(observation, outcome)
    }

    fn read_key_argument(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<KeyArgument> {
        let types = if wanted == KeyUse::CreatePrivate {
            KEY_TEXT_TYPES
        } else {
            KEY_TYPES
        };
        if wanted == KeyUse::Sign && !value.is_truthy() {
            return Err(self.key_error(
                label,
                "Error",
                "ERR_CRYPTO_SIGN_KEY_REQUIRED",
                "No key provided to sign",
            ));
        }
        if matches!(value, Value::Null)
            || wanted == KeyUse::Verify && matches!(value, Value::Undefined)
        {
            let message = match (wanted, value) {
                (KeyUse::Verify, Value::Null) => {
                    "Cannot read properties of null (reading 'padding')"
                }
                (KeyUse::Verify, _) => "Cannot read properties of undefined (reading 'padding')",
                _ => "Cannot destructure property 'key' of 'key' as it is null.",
            }
            .to_string();
            return Err(self.throw_js_error("TypeError", message));
        }
        if self.is_text_or_bytes(value) {
            let pem = self.text_or_bytes(value, &Value::Undefined, label)?;
            return self.known_key(read_pem_bytes(&pem, wanted), wanted, label);
        }
        let Value::Object(options) = value else {
            return Err(self.key_type_error(label, "\"key\" argument", types, value));
        };
        let options = *options;
        let read = |core: &mut Self, name: &str| {
            core.crypto_key_generation_option(module, Some(options), name)
        };
        let mut scheme = crypto_rsa::Scheme::default();
        let ieee_p1363 = if matches!(wanted, KeyUse::Sign | KeyUse::Verify) {
            // Checked for every key, used by an RSA key.
            for (name, place) in [
                ("padding", &mut scheme.padding),
                ("saltLength", &mut scheme.salt_length),
            ] {
                let value = read(self, name)?;
                *place = self.int32_option(&format!("options.{name}"), &value, label)?;
            }
            let encoding = read(self, "dsaEncoding")?;
            match text(&encoding) {
                Some("ieee-p1363") => true,
                Some("der") => false,
                None if matches!(encoding, Value::Undefined) => false,
                _ => {
                    return Err(self.key_property_error(
                        label,
                        "options.dsaEncoding",
                        "is invalid",
                        &encoding,
                    ));
                }
            }
        } else {
            false
        };
        let mut key = self.read_key_in_options(module, options, types, wanted, label)?;
        key.ieee_p1363 = ieee_p1363;
        key.scheme = scheme;
        Ok(key)
    }

    /// The key that an options object describes.
    fn read_key_in_options(
        &mut self,
        module: Option<&Ir3Module>,
        options: ObjectId,
        types: &str,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<KeyArgument> {
        let read = |core: &mut Self, name: &str| {
            core.crypto_key_generation_option(module, Some(options), name)
        };
        let data = read(self, "key")?;
        self.gc_pin_network_values([data.clone()]);
        let encoding = read(self, "encoding")?;
        let format = read(self, "format")?;
        if let Some(key) = self.held_key(&data, wanted, label)? {
            return Ok(key);
        }
        if text(&format) == Some("jwk") {
            let jwk = match &data {
                Value::Object(id) if !self.generic_is_array(*id)? => *id,
                _ => {
                    return Err(self.key_type_error(
                        label,
                        "\"key.key\" property",
                        "of type object",
                        &data,
                    ));
                }
            };
            let key = self.read_jwk(module, jwk, wanted, label)?;
            return self.known_key(Ok(key), wanted, label);
        }
        if !self.is_text_or_bytes(&data) {
            return Err(self.key_type_error(label, "\"key.key\" property", types, &data));
        }
        let owner = if self.config.node_builtins.major() < 24 {
            "options"
        } else {
            "key"
        };
        let der = match text(&format) {
            Some("der") => true,
            Some("pem") => false,
            None if matches!(format, Value::Undefined) => false,
            _ => {
                let property = format!("{owner}.format");
                return Err(self.key_property_error(label, &property, "is invalid", &format));
            }
        };
        let kind = read(self, "type")?;
        let known = match text(&kind) {
            Some("pkcs1" | "pkcs8" | "sec1") => true,
            Some("spki") => !wanted.needs_private(),
            _ => matches!(kind, Value::Undefined) && !der,
        };
        if !known {
            let property = format!("{owner}.type");
            return Err(self.key_property_error(label, &property, "is invalid", &kind));
        }
        // An unencrypted key needs none; Node checks its type all the same.
        let passphrase = read(self, "passphrase")?;
        if !matches!(passphrase, Value::Undefined) && !self.is_text_or_bytes(&passphrase) {
            let property = format!("{owner}.passphrase");
            return Err(self.key_property_error(label, &property, "is invalid", &passphrase));
        }
        let bytes = self.text_or_bytes(&data, &encoding, label)?;
        if !der {
            return self.known_key(read_pem_bytes(&bytes, wanted), wanted, label);
        }
        let named = text(&kind).unwrap_or_default();
        let needs_private = wanted.needs_private();
        let key = if DerShape::of(&bytes).fits(named, needs_private) {
            read_der(&bytes)
        } else {
            Err(Unread::Malformed)
        };
        if matches!(key, Err(Unread::Malformed)) {
            return Err(self.der_key_error(label, &bytes, named, needs_private));
        }
        self.known_key(key, wanted, label)
    }

    fn known_key(
        &mut self,
        key: Result<KeyMaterial, Unread>,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<KeyArgument> {
        let key = key.and_then(|key| {
            if wanted.needs_private() && key.private_key.is_empty() {
                Err(Unread::Malformed)
            } else {
                Ok(key)
            }
        });
        match key {
            Ok(key) => {
                // Checking its numbers takes about as long as one use of it.
                self.charge_crypto_work(key_work(
                    key.algorithm,
                    &key.private_key,
                    &key.public_key,
                ))?;
                Ok(KeyArgument {
                    algorithm: key.algorithm,
                    private_key: if wanted.needs_private() {
                        key.private_key
                    } else {
                        Zeroizing::new(Vec::new())
                    },
                    public_key: key.public_key,
                    label: self.json_parse_context_label()?,
                    ieee_p1363: false,
                    scheme: crypto_rsa::Scheme::default(),
                })
            }
            Err(unread) => {
                self.charge_unread_key(unread)?;
                Err(self.unread_key_error(label, unread))
            }
        }
    }

    /// The key of a key object, if `value` is one.
    fn held_key(
        &mut self,
        value: &Value,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<Option<KeyArgument>> {
        let Value::Object(id) = value else {
            return Ok(None);
        };
        let kind = match self.crypto_objects.get(id) {
            Some(CryptoObjectState::SecretKey { .. }) => "secret",
            Some(CryptoObjectState::PublicKey { .. }) => "public",
            Some(CryptoObjectState::PrivateKey { .. }) => "private",
            _ => return Ok(None),
        };
        match (wanted, kind) {
            (KeyUse::CreatePrivate, _) => {
                return Err(self.key_type_error(label, "\"key\" argument", KEY_TEXT_TYPES, value));
            }
            (KeyUse::CreatePublic | KeyUse::Sign, "secret" | "public") => {
                return Err(self.key_kind_error(label, kind, "private"));
            }
            (KeyUse::Verify, "secret") => {
                return Err(self.key_kind_error(label, kind, "private or public"));
            }
            _ => {}
        }
        let (algorithm, private_key, public_key, key_label) = if wanted == KeyUse::Sign {
            let (algorithm, private_key, label) = self.crypto_key_pair_private(value)?;
            (algorithm, private_key, Vec::new(), label)
        } else {
            let (algorithm, public_key, label) = self.crypto_key_pair_public(value)?;
            (algorithm, Zeroizing::new(Vec::new()), public_key, label)
        };
        Ok(Some(KeyArgument {
            algorithm,
            private_key,
            public_key,
            label: key_label.join(&self.json_parse_context_label()?),
            ieee_p1363: false,
            scheme: crypto_rsa::Scheme::default(),
        }))
    }

    fn read_jwk(
        &mut self,
        module: Option<&Ir3Module>,
        jwk: ObjectId,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<KeyMaterial> {
        let member = |core: &mut Self, name: &str| {
            core.crypto_key_generation_option(module, Some(jwk), name)
        };
        let invalid = |core: &mut Self, message: String| {
            core.key_error(label, "TypeError", "ERR_CRYPTO_INVALID_JWK", message)
        };
        let kind = match member(self, "kty")? {
            Value::Str(kind) => kind.to_string(),
            _ => return Err(invalid(self, "Invalid JWK format".to_string())),
        };
        if kind == "RSA" {
            return self.read_rsa_jwk(module, jwk, wanted, label);
        }
        if !matches!(kind.as_str(), "EC" | "OKP") {
            let kind = Self::crypto_diagnostic_fragment(&kind);
            return Err(invalid(
                self,
                format!("{kind} is not a supported JWK key type"),
            ));
        }
        let malformed = format!("Invalid JWK {kind} key");
        let curve = member(self, "crv")?;
        let algorithm = match (kind.as_str(), text(&curve)) {
            ("EC", Some("P-256")) => CryptoKeyPairAlgorithm::EcP256,
            ("EC", Some("P-384")) => CryptoKeyPairAlgorithm::EcP384,
            ("OKP", Some("Ed25519")) => CryptoKeyPairAlgorithm::Ed25519,
            ("EC", Some("P-521" | "secp256k1")) | ("OKP", Some("Ed448" | "X25519" | "X448")) => {
                return Err(self.unread_key_error(label, Unread::Unsupported));
            }
            ("EC", _) if matches!(curve, Value::Str(_)) => {
                return Err(self.key_error(
                    label,
                    "TypeError",
                    "ERR_CRYPTO_INVALID_CURVE",
                    "Invalid EC curve name",
                ));
            }
            _ => return Err(invalid(self, malformed)),
        };
        let size = secret_bytes(algorithm);
        let (mut public_key, coordinates): (Vec<u8>, &[&str]) = if kind == "EC" {
            (vec![4], &["x", "y"])
        } else {
            (Vec::new(), &["x"])
        };
        for name in coordinates {
            match jwk_bytes(&member(self, name)?) {
                Some(bytes) if bytes.len() == size => public_key.extend_from_slice(&bytes),
                _ => return Err(invalid(self, malformed)),
            }
        }
        let secret = match member(self, "d")? {
            Value::Undefined if wanted.needs_private() => {
                return Err(invalid(
                    self,
                    "JWK does not contain private key material".to_string(),
                ));
            }
            Value::Undefined => None,
            secret => match jwk_bytes(&secret) {
                Some(bytes) if bytes.len() == size => Some(bytes),
                _ => return Err(invalid(self, malformed)),
            },
        };
        let key = key_material(
            algorithm,
            secret.as_deref().map(Vec::as_slice),
            Some(&public_key),
        );
        if let Err(unread) = &key {
            self.charge_unread_key(*unread)?;
        }
        key.map_err(|_| invalid(self, malformed))
    }

    fn read_rsa_jwk(
        &mut self,
        module: Option<&Ir3Module>,
        jwk: ObjectId,
        wanted: KeyUse,
        label: &Label,
    ) -> ResultOf<KeyMaterial> {
        let needs_private = wanted.needs_private();
        let named_in_errors = self.config.node_builtins.major() < 24;
        let mut numbers = Vec::with_capacity(8);
        for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
            let optional = name == "d" && !needs_private;
            if optional && named_in_errors {
                break;
            }
            let value = self.crypto_key_generation_option(module, Some(jwk), name)?;
            if optional && matches!(value, Value::Undefined) {
                break;
            }
            if named_in_errors && !matches!(value, Value::Str(_)) {
                let subject = format!("\"key.{name}\" property");
                return Err(self.key_type_error(label, &subject, "of type string", &value));
            }
            let Some(number) = jwk_bytes(&value) else {
                let message = if name == "d" && matches!(value, Value::Undefined) {
                    "JWK does not contain private key material"
                } else {
                    "Invalid JWK RSA key"
                };
                return Err(self.key_error(label, "TypeError", "ERR_CRYPTO_INVALID_JWK", message));
            };
            numbers.push(number);
        }
        // The last three follow from the others.
        let key = match numbers.as_slice() {
            [n, e, d, p, q, ..] if needs_private => crypto_rsa::private_material([n, e, d, p, q]),
            [n, e, ..] => crypto_rsa::public_material(n, e),
            _ => Err(Unread::Malformed),
        };
        if let Err(unread) = &key {
            self.charge_unread_key(*unread)?;
        }
        key.map_err(|unread| match unread {
            Unread::Malformed | Unread::Mismatched { .. } => self.key_error(
                label,
                "TypeError",
                "ERR_CRYPTO_INVALID_JWK",
                "Invalid JWK RSA key",
            ),
            unread => self.unread_key_error(label, unread),
        })
    }

    /// A getter or method of a key object.
    pub(super) fn key_object_method(
        &mut self,
        module: Option<&Ir3Module>,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> ResultOf<Value> {
        let specifier = &*builtin.module_specifier;
        let (owner, member) = specifier
            .split_once('.')
            .and_then(|(owner, member)| Some((class(owner)?, member)))
            .ok_or_else(|| InterpreterError::InternalError {
                details: format!("unknown key object member {specifier}"),
            })?;
        self.observe_arguments(receiver_register, args, |core| {
            core.invoke_key_object_member(module, owner, member, args, receiver)
        })
    }

    fn invoke_key_object_member(
        &mut self,
        module: Option<&Ir3Module>,
        owner: &KeyClass,
        member: &str,
        args: RegRange,
        receiver: Option<Value>,
    ) -> ResultOf<Value> {
        let held = match &receiver {
            Some(Value::Object(id)) => self.crypto_objects.get(id).map(|state| (*id, state)),
            _ => None,
        };
        let Some((id, state)) = held.filter(|(_, state)| owner.holds(state)) else {
            let is_key = held.is_some_and(|(_, state)| CLASSES[0].holds(state));
            let expected = if is_key { owner.name } else { "KeyObject" };
            return Err(self.key_error(
                &Label::Public,
                "TypeError",
                "ERR_INVALID_THIS",
                format!("Value of \"this\" must be of type {expected}"),
            ));
        };
        if member == "type" {
            return Ok(Value::str(match state {
                CryptoObjectState::SecretKey { .. } => "secret",
                CryptoObjectState::PublicKey { .. } => "public",
                _ => "private",
            }));
        }
        if member == "export"
            && matches!(
                state,
                CryptoObjectState::PrivateKey {
                    exportable: false,
                    ..
                }
            )
        {
            return Err(self.key_error(
                &Label::Public,
                "Error",
                "ERR_CRYPTO_UNSUPPORTED_OPERATION",
                "The private part of a generated key cannot be exported",
            ));
        }
        let state = self.crypto_state_snapshot(id)?;
        self.json_observe_label(state.lifecycle_label().clone())?;
        match (member, &state) {
            ("symmetricKeySize", CryptoObjectState::SecretKey { material, .. }) => Ok(Value::Int(
                i64::try_from(material.len()).unwrap_or(i64::MAX),
            )),
            (
                "asymmetricKeyType",
                CryptoObjectState::PublicKey { algorithm, .. }
                | CryptoObjectState::PrivateKey { algorithm, .. },
            ) => Ok(Value::str(match algorithm {
                CryptoKeyPairAlgorithm::Ed25519 => "ed25519",
                CryptoKeyPairAlgorithm::EcP256 | CryptoKeyPairAlgorithm::EcP384 => "ec",
                CryptoKeyPairAlgorithm::Rsa => "rsa",
            })),
            (
                "asymmetricKeyDetails",
                CryptoObjectState::PublicKey {
                    algorithm,
                    public_key,
                    ..
                }
                | CryptoObjectState::PrivateKey {
                    algorithm,
                    public_key,
                    ..
                },
            ) => {
                let details = if let Some(curve) = curve(*algorithm) {
                    vec![("namedCurve", Value::str(curve.names[0]))]
                } else if *algorithm == CryptoKeyPairAlgorithm::Rsa {
                    let (bits, exponent) = crypto_rsa::details(public_key).map_err(|_| {
                        InterpreterError::InternalError {
                            details: "a stored RSA key was refused".to_string(),
                        }
                    })?;
                    let bits = i64::try_from(bits).unwrap_or(i64::MAX);
                    vec![
                        ("modulusLength", Value::Int(bits)),
                        ("publicExponent", Value::BigInt(exponent.to_string().into())),
                    ]
                } else {
                    Vec::new()
                };
                Ok(Value::Object(self.alloc_object_with_properties(&details)?))
            }
            ("equals", _) => {
                let other = self.key_arg(args, 0)?;
                let theirs = match &other {
                    Value::Object(id)
                        if self
                            .crypto_objects
                            .get(id)
                            .is_some_and(|state| CLASSES[0].holds(state)) =>
                    {
                        self.crypto_state_snapshot(*id)?
                    }
                    _ => {
                        return Err(self.key_type_error(
                            &Label::Public,
                            "\"otherKeyObject\" argument",
                            "an instance of KeyObject",
                            &other,
                        ));
                    }
                };
                self.json_observe_label(theirs.lifecycle_label().clone())?;
                self.keys_are_equal(&state, &theirs)
            }
            ("export", _) => {
                let options = self.key_arg(args, 0)?;
                self.export_key(module, &state, options)
            }
            _ => Err(InterpreterError::InternalError {
                details: format!("{}.{member} does not fit the key", owner.name),
            }),
        }
    }

    fn keys_are_equal(
        &mut self,
        ours: &CryptoObjectState,
        theirs: &CryptoObjectState,
    ) -> ResultOf<Value> {
        use CryptoObjectState::{PrivateKey, PublicKey, SecretKey};
        let (ours, theirs): (&[u8], &[u8]) = match (ours, theirs) {
            (SecretKey { material: a, .. }, SecretKey { material: b, .. }) => (a, b),
            // Two private keys with one public key are the same key, also if
            // the primes of an RSA key stand in another order.
            (
                PrivateKey {
                    algorithm: kind,
                    public_key: a,
                    ..
                },
                PrivateKey {
                    algorithm,
                    public_key: b,
                    ..
                },
            )
            | (
                PublicKey {
                    algorithm: kind,
                    public_key: a,
                    ..
                },
                PublicKey {
                    algorithm,
                    public_key: b,
                    ..
                },
            ) if kind == algorithm => (a, b),
            _ => return Ok(Value::Bool(false)),
        };
        self.charge_crypto_work(Self::crypto_byte_work(ours.len()))?;
        // Every byte is looked at, wherever the first difference is.
        let difference = ours
            .iter()
            .zip(theirs)
            .fold(0, |difference, (a, b)| difference | (a ^ b));
        Ok(Value::Bool(ours.len() == theirs.len() && difference == 0))
    }

    fn export_key(
        &mut self,
        module: Option<&Ir3Module>,
        state: &CryptoObjectState,
        options: Value,
    ) -> ResultOf<Value> {
        let label = state.lifecycle_label();
        let options_id = match &options {
            Value::Object(id) if !self.generic_is_array(*id)? => Some(*id),
            Value::Undefined if matches!(state, CryptoObjectState::SecretKey { .. }) => None,
            _ => {
                return Err(self.key_type_error(
                    label,
                    "\"options\" argument",
                    "of type object",
                    &options,
                ));
            }
        };
        let read = |core: &mut Self, name: &str| {
            core.crypto_key_generation_option(module, options_id, name)
        };
        let format = read(self, "format")?;
        let is_jwk = text(&format) == Some("jwk");
        if let CryptoObjectState::SecretKey { material, .. } = state {
            if is_jwk {
                return self.export_jwk(label, &[("kty", None, "oct"), ("k", Some(material), "")]);
            }
            if !matches!(format, Value::Undefined) && text(&format) != Some("buffer") {
                return Err(self.key_property_error(
                    label,
                    "options.format",
                    "must be one of: undefined, 'buffer', 'jwk'",
                    &format,
                ));
            }
            return self.export_bytes(label, material);
        }
        let (algorithm, private_key, public_key) = match state {
            CryptoObjectState::PublicKey {
                algorithm,
                public_key,
                ..
            } => (*algorithm, None, public_key),
            CryptoObjectState::PrivateKey {
                algorithm,
                private_key,
                public_key,
                ..
            } => (*algorithm, Some(private_key), public_key),
            _ => {
                return Err(InterpreterError::InternalError {
                    details: "only a key can be exported".to_string(),
                });
            }
        };
        let passphrase = if private_key.is_some() {
            read(self, "passphrase")?
        } else {
            Value::Undefined
        };
        if is_jwk {
            if !matches!(passphrase, Value::Undefined) {
                return Err(self.key_error(
                    label,
                    "Error",
                    "ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS",
                    "The selected key encoding jwk does not support encryption.",
                ));
            }
            return self.write_key(label, algorithm, private_key, public_key, KeyForm::Jwk);
        }
        let pem = match text(&format) {
            Some("pem") => true,
            Some("der") => false,
            _ => {
                return Err(self.key_property_error(
                    label,
                    "options.format",
                    "is invalid",
                    &format,
                ));
            }
        };
        let kind = read(self, "type")?;
        let older = match (text(&kind), private_key) {
            (Some("spki"), None) | (Some("pkcs8"), Some(_)) => false,
            (Some("sec1"), Some(_)) if curve(algorithm).is_some() => true,
            (Some("pkcs1"), _) if algorithm == CryptoKeyPairAlgorithm::Rsa => true,
            (Some(kind @ "pkcs1"), _) | (Some(kind @ "sec1"), Some(_)) => {
                return Err(self.key_form_error(label, kind));
            }
            _ => {
                return Err(self.key_property_error(label, "options.type", "is invalid", &kind));
            }
        };
        let cipher = if private_key.is_some() {
            read(self, "cipher")?
        } else {
            Value::Undefined
        };
        if !matches!(cipher, Value::Undefined | Value::Null) {
            return Err(self.key_error(
                label,
                "Error",
                "ERR_CRYPTO_UNSUPPORTED_OPERATION",
                "Exporting an encrypted private key is not supported",
            ));
        }
        if !matches!(passphrase, Value::Undefined) {
            return Err(self.key_property_error(label, "options.cipher", "is invalid", &cipher));
        }
        let form = KeyForm::Der { pem, older };
        self.write_key(label, algorithm, private_key, public_key, form)
    }

    fn key_form_error(&mut self, label: &Label, form: &str) -> InterpreterError {
        let only = if form == "pkcs1" { "RSA" } else { "EC" };
        self.key_error(
            label,
            "Error",
            "ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS",
            format!("The selected key encoding {form} can only be used for {only} keys."),
        )
    }

    /// The option `publicKeyEncoding` of a new key pair.
    pub(super) fn public_key_encoding(
        &mut self,
        module: Option<&Ir3Module>,
        encoding: &Value,
        is_rsa: bool,
        label: &Label,
    ) -> ResultOf<Option<KeyForm>> {
        const OWNER: &str = "options.publicKeyEncoding";
        let id = match encoding {
            Value::Undefined | Value::Null => return Ok(None),
            Value::Object(id) if !self.generic_is_array(*id)? => Some(*id),
            Value::Object(_) => {
                let subject = "\"options\" argument";
                return Err(self.key_type_error(label, subject, "of type object", encoding));
            }
            _ => return Err(self.key_property_error(label, OWNER, "is invalid", encoding)),
        };
        let format = self.crypto_key_generation_option(module, id, "format")?;
        let pem = match text(&format) {
            Some("jwk") => return Ok(Some(KeyForm::Jwk)),
            Some("pem") => true,
            Some("der") => false,
            _ => {
                let property = format!("{OWNER}.format");
                return Err(self.key_property_error(label, &property, "is invalid", &format));
            }
        };
        let kind = self.crypto_key_generation_option(module, id, "type")?;
        let older = match text(&kind) {
            Some("spki") => false,
            Some("pkcs1") if is_rsa => true,
            Some("pkcs1") => return Err(self.key_form_error(label, "pkcs1")),
            _ => {
                let property = format!("{OWNER}.type");
                return Err(self.key_property_error(label, &property, "is invalid", &kind));
            }
        };
        Ok(Some(KeyForm::Der { pem, older }))
    }

    pub(super) fn write_key(
        &mut self,
        label: &Label,
        algorithm: CryptoKeyPairAlgorithm,
        private_key: Option<&Zeroizing<Vec<u8>>>,
        public_key: &[u8],
        form: KeyForm,
    ) -> ResultOf<Value> {
        let KeyForm::Der { pem, older } = form else {
            let broken = |_| InterpreterError::InternalError {
                details: "a stored RSA key was refused".to_string(),
            };
            let mut members: Vec<(&str, Option<&[u8]>, &str)> = Vec::new();
            if let Some(curve) = curve(algorithm) {
                let (x, y) = public_key[1..].split_at(curve.size);
                members.extend([
                    ("kty", None, "EC"),
                    ("x", Some(x), ""),
                    ("y", Some(y), ""),
                    ("crv", None, curve.names[1]),
                ]);
            } else if algorithm == CryptoKeyPairAlgorithm::Rsa {
                members.push(("kty", None, "RSA"));
                let names = ["n", "e", "d", "p", "q", "dp", "dq", "qi"];
                let numbers = match private_key {
                    Some(key) => crypto_rsa::private_numbers(key).map_err(broken)?.to_vec(),
                    None => crypto_rsa::public_numbers(public_key)
                        .map_err(broken)?
                        .to_vec(),
                };
                members.extend(
                    names
                        .into_iter()
                        .zip(numbers)
                        .map(|(name, number)| (name, Some(number), "")),
                );
                return self.export_jwk(label, &members);
            } else {
                members.extend([
                    ("kty", None, "OKP"),
                    ("crv", None, "Ed25519"),
                    ("x", Some(public_key), ""),
                ]);
            }
            members.extend(private_key.map(|key| ("d", Some(key.as_slice()), "")));
            return self.export_jwk(label, &members);
        };
        let is_rsa = algorithm == CryptoKeyPairAlgorithm::Rsa;
        let (name, der) = match private_key {
            Some(private_key) => (
                match (older, is_rsa) {
                    (false, _) => "PRIVATE KEY",
                    (true, false) => "EC PRIVATE KEY",
                    (true, true) => "RSA PRIVATE KEY",
                },
                write_private(algorithm, older, private_key, public_key),
            ),
            None if older => ("RSA PUBLIC KEY", Zeroizing::new(public_key.to_vec())),
            None => ("PUBLIC KEY", write_spki(algorithm, public_key)),
        };
        if !pem {
            return self.export_bytes(label, &der);
        }
        self.charge_crypto_work(Self::crypto_byte_work(der.len()))?;
        Ok(Value::str(write_pem(name, &der).as_str()))
    }

    fn export_bytes(&mut self, label: &Label, bytes: &[u8]) -> ResultOf<Value> {
        self.charge_crypto_work(Self::crypto_byte_work(bytes.len()))?;
        self.crypto_output_value_with_temporary_budget(bytes, None, label, true, 0)
    }

    /// A JWK. Each member is bytes, written as base64url, or a fixed text.
    fn export_jwk(
        &mut self,
        label: &Label,
        members: &[(&str, Option<&[u8]>, &str)],
    ) -> ResultOf<Value> {
        let jwk = self.alloc_object_with_properties(&[])?;
        for (name, bytes, fixed) in members {
            let key = RuntimePropertyKey::String((*name).into());
            let value = match bytes {
                Some(bytes) => {
                    self.charge_crypto_work(Self::crypto_byte_work(bytes.len()))?;
                    Value::str(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes)).as_str())
                }
                None => Value::str(*fixed),
            };
            self.set_object_runtime_property(jwk, key.clone(), value)?;
            if *label != Label::Public {
                self.set_own_runtime_property_label(jwk, &key, label)?;
            }
        }
        if *label != Label::Public {
            self.join_object_mutation_label(jwk, label)?;
        }
        Ok(Value::Object(jwk))
    }

    /// `structuredClone` of a key object. The copy can do what the original can.
    pub(super) fn clone_key_object(
        &mut self,
        source: ObjectId,
        context: &Label,
    ) -> ResultOf<Option<ObjectId>> {
        if !self
            .crypto_objects
            .get(&source)
            .is_some_and(|state| CLASSES[0].holds(state))
        {
            return Ok(None);
        }
        let mut state = self.crypto_state_snapshot(source)?;
        if let CryptoObjectState::SecretKey {
            lifecycle_label, ..
        }
        | CryptoObjectState::PublicKey {
            lifecycle_label, ..
        }
        | CryptoObjectState::PrivateKey {
            lifecycle_label, ..
        } = &mut state
        {
            *lifecycle_label = lifecycle_label.join(context);
        }
        match self.crypto_alloc_key_object(state)? {
            Value::Object(clone) => Ok(Some(clone)),
            _ => Ok(None),
        }
    }

    /// The callback of an asynchronous crypto function.
    pub(super) fn crypto_callback(&mut self, value: &Value, label: &Label) -> ResultOf<u32> {
        match value {
            Value::Closure(callback) => Ok(*callback),
            value if value.is_callable() => Err(InterpreterError::TypeError {
                expected: "a callback function of the program".to_string(),
                got: value.type_name().to_string(),
            }),
            value => {
                Err(self.key_type_error(label, "\"callback\" argument", "of type function", value))
            }
        }
    }

    /// `hkdfSync` and `hkdf`: the derived key is an ArrayBuffer.
    pub(super) fn crypto_hkdf(&mut self, args: RegRange, asynchronous: bool) -> ResultOf<Value> {
        self.observe_arguments(None, args, |core| core.derive_hkdf(args, asynchronous))
    }

    fn derive_hkdf(&mut self, args: RegRange, asynchronous: bool) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let digest_name = self.crypto_string_argument(args, 0, "digest", &label)?;
        let key = self.key_arg(args, 1)?;
        let held = match &key {
            Value::Object(id) => match self.crypto_objects.get(id) {
                Some(CryptoObjectState::SecretKey { material, .. }) => Some(material.clone()),
                _ => None,
            },
            _ => None,
        };
        let key = match held {
            Some(material) => material,
            None if self.is_text_or_bytes(&key) => {
                self.text_or_bytes(&key, &Value::Undefined, &label)?
            }
            None => {
                return Err(self.key_type_error(
                    &label,
                    "\"ikm\" argument",
                    "of type string or an instance of SecretKeyObject, ArrayBuffer, TypedArray, \
                     DataView, or Buffer",
                    &key,
                ));
            }
        };
        let mut inputs = [Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new())];
        for (input, (index, name)) in inputs.iter_mut().zip([(2, "salt"), (3, "info")]) {
            let value = self.key_arg(args, index)?;
            if !self.is_text_or_bytes(&value) {
                return Err(self.key_type_error(
                    &label,
                    &format!("\"{name}\" argument"),
                    "of type string or an instance of ArrayBuffer, TypedArray, DataView, or Buffer",
                    &value,
                ));
            }
            *input = self.text_or_bytes(&value, &Value::Undefined, &label)?;
        }
        let [salt, info] = inputs;
        let length = self.key_arg(args, 4)?;
        let length =
            self.crypto_integer_argument("length", &length, 0..=CRYPTO_MAX_SAFE_INTEGER, &label)?;
        if info.len() > 1024 {
            let wanted = "must not contain more than 1024 bytes";
            return Err(self.crypto_out_of_range("info", wanted, info.len() as f64, &label));
        }
        let callback = if asynchronous {
            let callback = self.key_arg(args, 5)?;
            Some(self.crypto_callback(&callback, &label)?)
        } else {
            None
        };
        let Some(hash) = CryptoHashAlgorithm::parse(&digest_name) else {
            let digest = Self::crypto_diagnostic_fragment(&digest_name);
            return Err(self.key_error(
                &label,
                "TypeError",
                "ERR_CRYPTO_INVALID_DIGEST",
                format!("Invalid digest: {digest}"),
            ));
        };
        if length > (255 * hash.output_len()) as i64 {
            return Err(self.key_error(
                &label,
                "RangeError",
                "ERR_CRYPTO_INVALID_KEYLEN",
                "Invalid key length",
            ));
        }
        let length = length as usize;
        if length == 0 {
            return self.crypto_derives_nothing("HKDF", callback, &label);
        }
        // One HMAC over the salt and key, then one for each block of output.
        let blocks = u64::try_from(length.div_ceil(hash.output_len())).unwrap_or(u64::MAX);
        self.charge_crypto_work(
            Self::crypto_byte_work(key.len().saturating_add(salt.len())).saturating_add(
                blocks.saturating_mul(Self::crypto_byte_work(info.len().saturating_add(65))),
            ),
        )?;
        self.check_temporary_memory_budget(u64::try_from(length).unwrap_or(u64::MAX))?;
        let mut output = Zeroizing::new(vec![0u8; length]);
        crate::crypto_kdf_zeroized::hkdf_zeroized_with_checkpoint(
            Self::crypto_prf_hash(hash),
            &key,
            &salt,
            &info,
            &mut output,
            || Ok::<(), InterpreterError>(()),
        )
        .map_err(|_| InterpreterError::InternalError {
            details: "HKDF failed after its parameters were checked".to_string(),
        })?;
        let buffer = self.alloc_array_buffer_object(length)?;
        self.join_binary_storage_label(buffer, &label)?;
        self.with_array_buffer_bytes_mut(buffer, |bytes| bytes.copy_from_slice(&output))?;
        let result = Value::Object(buffer);
        let Some(callback) = callback else {
            self.replace_pending_hostcall_result_label(Some(label))?;
            return Ok(result);
        };
        self.schedule_io_callback_with_label(callback, vec![Value::Null, result], label)?;
        Ok(Value::Undefined)
    }
}

/// Text that is not UTF-8 may stand around a PEM block, not in it.
fn read_pem_bytes(bytes: &[u8], wanted: KeyUse) -> Result<KeyMaterial, Unread> {
    match std::str::from_utf8(bytes) {
        Ok(text) => read_pem(text, wanted.needs_private()),
        Err(_) => {
            let text = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
            read_pem(&text, wanted.needs_private())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unread(text: &str, needs_private: bool) -> Unread {
        read_pem(text, needs_private)
            .err()
            .expect("the text holds no usable key")
    }

    /// The names of what is refused and what is merely broken are different
    /// errors for the program.
    #[test]
    fn a_pem_text_names_the_kind_it_cannot_use() {
        let block = |label: &str, body: &str| {
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        for label in ["DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            assert_eq!(unread(&block(label, "AAAA"), true), Unread::Unsupported);
        }
        for label in ["RSA PRIVATE KEY", "CERTIFICATE"] {
            assert_eq!(unread(&block(label, "AAAA"), false), Unread::Malformed);
        }
        assert_eq!(
            unread(&block("PUBLIC KEY", "AAAA"), true),
            Unread::Malformed
        );
        let encrypted = block("EC PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\n\nAAAA");
        assert_eq!(unread(&encrypted, true), Unread::Unsupported);
        for text in ["", "text", "-----BEGIN PRIVATE KEY-----\nAAAA"] {
            assert_eq!(unread(text, true), Unread::Malformed);
        }
    }

    /// Which label may stand around which structure, as in Node 22, 24 and 26.
    #[test]
    fn a_pem_label_fits_its_structure() {
        use CryptoKeyPairAlgorithm::{EcP256, Ed25519};
        let rsa = crypto_rsa::generate(512, 65_537, &[7; 32]).expect("a new key");
        let curve = |algorithm| key_material(algorithm, Some(&[7; 32]), None).expect("a key");
        let (ec, ed) = (curve(EcP256), curve(Ed25519));
        let private = |key: &KeyMaterial, older| {
            write_private(key.algorithm, older, &key.private_key, &key.public_key).to_vec()
        };
        let public = |key: &KeyMaterial| write_spki(key.algorithm, &key.public_key).to_vec();
        const P: &str = "PRIVATE KEY";
        const E: &str = "EC PRIVATE KEY";
        const R: &str = "RSA PRIVATE KEY";
        for (name, der, labels) in [
            ("RSA, PKCS#8", private(&rsa, false), &[P, R] as &[&str]),
            ("RSA, PKCS#1", private(&rsa, true), &[R]),
            ("EC, PKCS#8", private(&ec, false), &[P, E]),
            ("EC, SEC 1", private(&ec, true), &[E]),
            ("Ed25519, PKCS#8", private(&ed, false), &[P]),
            ("RSA, SPKI", public(&rsa), &["PUBLIC KEY"]),
            (
                "RSA, public PKCS#1",
                rsa.public_key.clone(),
                &["RSA PUBLIC KEY"],
            ),
            ("EC, SPKI", public(&ec), &["PUBLIC KEY"]),
            ("Ed25519, SPKI", public(&ed), &["PUBLIC KEY"]),
        ] {
            for label in [P, E, R, "PUBLIC KEY", "RSA PUBLIC KEY"] {
                let read = read_pem(&write_pem(label, &der), false);
                assert_eq!(read.is_ok(), labels.contains(&label), "{name} as {label}");
            }
        }
    }

    /// A point that belongs to another number is found out by a multiplication,
    /// which counts.
    #[test]
    fn a_private_number_with_another_point_costs_its_check() {
        let [key, other] = [7, 8].map(|byte| {
            key_material(CryptoKeyPairAlgorithm::EcP384, Some(&[byte; 48]), None).expect("a key")
        });
        let read = key_material(
            key.algorithm,
            Some(&key.private_key),
            Some(&other.public_key),
        );
        assert_eq!(read.err(), Some(Unread::Mismatched { work: 1024 }));
    }

    /// Lengths that point outside the input, at any place, are refused.
    #[test]
    fn a_shortened_or_changed_der_key_is_refused_without_a_panic() {
        let made = |algorithm| {
            let secret = vec![7; secret_bytes(algorithm)];
            key_material(algorithm, Some(&secret), None).expect("a valid number")
        };
        let [p256, p384] = [
            CryptoKeyPairAlgorithm::EcP256,
            CryptoKeyPairAlgorithm::EcP384,
        ];
        for (key, older) in [
            (made(p256), false),
            (made(p256), true),
            (made(p384), false),
            (made(p384), true),
        ] {
            let der = write_private(key.algorithm, older, &key.private_key, &key.public_key);
            let read = read_der(&der).expect("the key was just written");
            assert!(read.algorithm == key.algorithm);
            assert_eq!(read.private_key, key.private_key);
            assert_eq!(read.public_key, key.public_key);
            for length in 0..der.len() {
                assert!(read_der(&der[..length]).is_err(), "{length} bytes");
            }
            for place in 0..der.len() {
                let mut changed = der.to_vec();
                changed[place] ^= 0x80;
                // A changed scalar no longer fits the point beside it.
                if let Ok(read) = read_der(&changed) {
                    assert_eq!(read.public_key, key.public_key, "byte {place}");
                }
            }
        }
    }
}
