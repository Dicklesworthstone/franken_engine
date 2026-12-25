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
//! Supported are secret keys, P-256 and Ed25519 in PEM, DER (PKCS#8, SEC1,
//! SPKI) and JWK, not encrypted. Every other kind is refused by name.

use super::*;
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
    /// `dsaEncoding: 'ieee-p1363'`: a P-256 signature is `r || s`.
    pub ieee_p1363: bool,
}

impl KeyArgument {
    /// A signature in the encoding the program asked for.
    pub fn written(&self, der: Vec<u8>) -> Vec<u8> {
        if !self.ieee_p1363 || self.algorithm != CryptoKeyPairAlgorithm::EcP256 {
            return der;
        }
        p256::ecdsa::Signature::from_der(&der)
            .map_or(der, |signature| signature.to_bytes().to_vec())
    }

    /// Whether `signature` is one of `message`. A malformed one is not.
    pub fn verifies(&self, message: &[u8], signature: &[u8]) -> ResultOf<bool> {
        let verdict = match self.algorithm {
            CryptoKeyPairAlgorithm::Ed25519 => {
                let Ok(public_key) = <[u8; 32]>::try_from(self.public_key.as_slice()) else {
                    return Err(InterpreterError::InternalError {
                        details: "ed25519 public key must be exactly 32 bytes".to_string(),
                    });
                };
                InterpreterCore::ed25519_verify_detached(public_key, message, signature)
            }
            CryptoKeyPairAlgorithm::EcP256 if self.ieee_p1363 => {
                match p256::ecdsa::Signature::from_slice(signature) {
                    Ok(signature) => InterpreterCore::p256_verify_detached_der(
                        &self.public_key,
                        message,
                        signature.to_der().as_bytes(),
                    ),
                    Err(_) => Ok(false),
                }
            }
            CryptoKeyPairAlgorithm::EcP256 => {
                InterpreterCore::p256_verify_detached_der(&self.public_key, message, signature)
            }
        };
        match verdict {
            Ok(verdict) => Ok(verdict),
            // An imported Ed25519 key can hold 32 bytes that are no point.
            Err(
                "ERR_CRYPTO_INVALID_SIGNATURE"
                | "ERR_CRYPTO_INVALID_SIGNATURE_LENGTH"
                | "stored Ed25519 public key rejected",
            ) => Ok(false),
            Err(details) => Err(InterpreterError::InternalError {
                details: details.to_string(),
            }),
        }
    }
}

struct KeyMaterial {
    algorithm: CryptoKeyPairAlgorithm,
    /// Empty for a public key.
    private_key: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    Malformed,
    /// A well-formed key of a kind this engine does not have.
    Unsupported,
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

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
fn der_tagged(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Unread> {
    match der_element(bytes)? {
        (found, content, rest) if found == tag => Ok((content, rest)),
        _ => Err(Unread::Malformed),
    }
}

fn read_algorithm(identifier: &[u8]) -> Result<CryptoKeyPairAlgorithm, Unread> {
    let (algorithm, parameters) = der_tagged(identifier, OBJECT_IDENTIFIER)?;
    if algorithm == ED25519 {
        Ok(CryptoKeyPairAlgorithm::Ed25519)
    } else if algorithm == EC_PUBLIC_KEY
        && matches!(der_element(parameters), Ok((OBJECT_IDENTIFIER, curve, _)) if curve == PRIME256V1)
    {
        Ok(CryptoKeyPairAlgorithm::EcP256)
    } else {
        Err(Unread::Unsupported)
    }
}

/// PKCS#8 `PrivateKeyInfo`, SEC1 `ECPrivateKey` or `SubjectPublicKeyInfo`. As
/// in OpenSSL, the structure tells which, not what the program called it.
fn read_der(der: &[u8]) -> Result<KeyMaterial, Unread> {
    let (outer, _) = der_tagged(der, SEQUENCE)?;
    let (tag, first, rest) = der_element(outer)?;
    if tag == SEQUENCE {
        let algorithm = read_algorithm(first)?;
        let (bits, _) = der_tagged(rest, BIT_STRING)?;
        let (unused, point) = bits.split_first().ok_or(Unread::Malformed)?;
        if *unused != 0 {
            return Err(Unread::Malformed);
        }
        return key_material(algorithm, None, Some(point));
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
                CryptoKeyPairAlgorithm::EcP256 => read_sec1(key, true),
            }
        }
        (OCTET_STRING, _, _) => read_sec1(der, false),
        // PKCS#1: two integers and more.
        (INTEGER, _, _) => Err(Unread::Unsupported),
        _ => Err(Unread::Malformed),
    }
}

/// `curve_known`: the PKCS#8 envelope has named the curve already.
fn read_sec1(der: &[u8], curve_known: bool) -> Result<KeyMaterial, Unread> {
    let (outer, _) = der_tagged(der, SEQUENCE)?;
    let (version, rest) = der_tagged(outer, INTEGER)?;
    let (scalar, mut rest) = der_tagged(rest, OCTET_STRING)?;
    if version != [1] {
        return Err(Unread::Malformed);
    }
    let mut curve_known = curve_known;
    let mut point = None;
    while !rest.is_empty() {
        let (tag, content, following) = der_element(rest)?;
        match tag {
            0xa0 => {
                let (curve, _) = der_tagged(content, OBJECT_IDENTIFIER)?;
                if curve != PRIME256V1 {
                    return Err(Unread::Unsupported);
                }
                curve_known = true;
            }
            0xa1 => {
                let (bits, _) = der_tagged(content, BIT_STRING)?;
                point = Some(bits.strip_prefix(&[0]).ok_or(Unread::Malformed)?);
            }
            _ => return Err(Unread::Malformed),
        }
        rest = following;
    }
    if !curve_known {
        return Err(Unread::Malformed);
    }
    key_material(CryptoKeyPairAlgorithm::EcP256, Some(scalar), point)
}

/// Check the numbers of a key. A point is kept uncompressed.
fn key_material(
    algorithm: CryptoKeyPairAlgorithm,
    secret: Option<&[u8]>,
    public: Option<&[u8]>,
) -> Result<KeyMaterial, Unread> {
    let public = public
        .map(|bytes| match algorithm {
            CryptoKeyPairAlgorithm::EcP256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
                .map_err(|_| Unread::Malformed),
            CryptoKeyPairAlgorithm::Ed25519 if bytes.len() == 32 => Ok(bytes.to_vec()),
            CryptoKeyPairAlgorithm::Ed25519 => Err(Unread::Malformed),
        })
        .transpose()?;
    let Some(secret) = secret else {
        return Ok(KeyMaterial {
            algorithm,
            private_key: Zeroizing::new(Vec::new()),
            public_key: public.ok_or(Unread::Malformed)?,
        });
    };
    let missing = 32usize.checked_sub(secret.len()).ok_or(Unread::Malformed)?;
    let mut fixed = Zeroizing::new([0u8; 32]);
    fixed[missing..].copy_from_slice(secret);
    let public_key = match algorithm {
        CryptoKeyPairAlgorithm::EcP256 => p256::ecdsa::SigningKey::from_slice(&fixed[..])
            .map_err(|_| Unread::Malformed)?
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        CryptoKeyPairAlgorithm::Ed25519 if missing == 0 => {
            crate::crypto_ed25519::ed25519_public_key(&fixed).to_vec()
        }
        CryptoKeyPairAlgorithm::Ed25519 => return Err(Unread::Malformed),
    };
    if public.is_some_and(|public| public != public_key) {
        return Err(Unread::Malformed);
    }
    Ok(KeyMaterial {
        algorithm,
        private_key: Zeroizing::new(fixed.to_vec()),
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
        match label {
            "PRIVATE KEY" | "EC PRIVATE KEY" => {}
            "PUBLIC KEY" if !needs_private => {}
            "RSA PRIVATE KEY"
            | "DSA PRIVATE KEY"
            | "ENCRYPTED PRIVATE KEY"
            | "OPENSSH PRIVATE KEY" => {
                failure = Unread::Unsupported;
                continue;
            }
            "RSA PUBLIC KEY" | "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE"
                if !needs_private =>
            {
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
        return read_der(&der);
    }
    Err(failure)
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

const P256_SPKI: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const P256_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];
const P256_SEC1: &[u8] = &[0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20];
const P256_SEC1_CURVE: &[u8] = &[
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const P256_POINT: &[u8] = &[0xa1, 0x44, 0x03, 0x42, 0x00];
const ED25519_SPKI: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const ED25519_PKCS8: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

fn write_spki(algorithm: CryptoKeyPairAlgorithm, public_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let prefix = match algorithm {
        CryptoKeyPairAlgorithm::EcP256 => P256_SPKI,
        CryptoKeyPairAlgorithm::Ed25519 => ED25519_SPKI,
    };
    Zeroizing::new([prefix, public_key].concat())
}

/// PKCS#8, or SEC1 for a P-256 key.
fn write_private(
    algorithm: CryptoKeyPairAlgorithm,
    sec1: bool,
    private_key: &[u8],
    public_key: &[u8],
) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match algorithm {
        CryptoKeyPairAlgorithm::Ed25519 => [ED25519_PKCS8, private_key].concat(),
        CryptoKeyPairAlgorithm::EcP256 if sec1 => [
            P256_SEC1,
            private_key,
            P256_SEC1_CURVE,
            P256_POINT,
            public_key,
        ]
        .concat(),
        CryptoKeyPairAlgorithm::EcP256 => {
            [P256_PKCS8, private_key, P256_POINT, public_key].concat()
        }
    })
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
        let number = match value {
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            other => {
                let kind = if name.contains('.') {
                    "property"
                } else {
                    "argument"
                };
                let subject = format!("\"{name}\" {kind}");
                return Err(self.key_type_error(label, &subject, "of type number", other));
            }
        };
        if number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number) {
            return Ok(number as u32);
        }
        // NaN and the infinities have no whole part either.
        let wanted = if number.fract() == 0.0 {
            ">= 0 && <= 4294967295"
        } else {
            "an integer"
        };
        let received = node_out_of_range_received(number);
        Err(self.key_error(
            label,
            "RangeError",
            "ERR_OUT_OF_RANGE",
            format!(
                "The value of \"{name}\" is out of range. It must be {wanted}. Received {received}"
            ),
        ))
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

    fn unread_key_error(&mut self, label: &Label, unread: Unread) -> InterpreterError {
        match unread {
            Unread::Malformed => self.key_error(
                label,
                "Error",
                "ERR_OSSL_UNSUPPORTED",
                "error:1E08010C:DECODER routines::unsupported",
            ),
            Unread::Unsupported => self.key_error(
                label,
                "Error",
                "ERR_CRYPTO_UNSUPPORTED_OPERATION",
                "Only P-256 and Ed25519 keys that are not encrypted are supported",
            ),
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
            return self.known_key(read_pem_bytes(&pem, wanted), wanted, false, label);
        }
        let Value::Object(options) = value else {
            return Err(self.key_type_error(label, "\"key\" argument", types, value));
        };
        let options = *options;
        let read = |core: &mut Self, name: &str| {
            core.crypto_key_generation_option(module, Some(options), name)
        };
        let ieee_p1363 = if matches!(wanted, KeyUse::Sign | KeyUse::Verify) {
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
        let data = read(self, "key")?;
        self.gc_pin_network_values([data.clone()]);
        let encoding = read(self, "encoding")?;
        let format = read(self, "format")?;
        if let Some(mut key) = self.held_key(&data, wanted, label)? {
            key.ieee_p1363 = ieee_p1363;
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
            return self.known_key(Ok(key), wanted, ieee_p1363, label);
        }
        if !self.is_text_or_bytes(&data) {
            return Err(self.key_type_error(label, "\"key.key\" property", types, &data));
        }
        let der = match text(&format) {
            Some("der") => true,
            Some("pem") => false,
            None if matches!(format, Value::Undefined) => false,
            _ => {
                return Err(self.key_property_error(label, "key.format", "is invalid", &format));
            }
        };
        let kind = read(self, "type")?;
        let known = match text(&kind) {
            Some("pkcs1" | "pkcs8" | "sec1") => true,
            Some("spki") => !wanted.needs_private(),
            _ => matches!(kind, Value::Undefined) && !der,
        };
        if !known {
            return Err(self.key_property_error(label, "key.type", "is invalid", &kind));
        }
        // An unencrypted key needs none; Node checks its type all the same.
        let passphrase = read(self, "passphrase")?;
        if !matches!(passphrase, Value::Undefined) && !self.is_text_or_bytes(&passphrase) {
            return Err(self.key_property_error(
                label,
                "key.passphrase",
                "is invalid",
                &passphrase,
            ));
        }
        let bytes = self.text_or_bytes(&data, &encoding, label)?;
        let key = if der {
            read_der(&bytes)
        } else {
            read_pem_bytes(&bytes, wanted)
        };
        self.known_key(key, wanted, ieee_p1363, label)
    }

    fn known_key(
        &mut self,
        key: Result<KeyMaterial, Unread>,
        wanted: KeyUse,
        ieee_p1363: bool,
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
                // At most two multiplications on the curve.
                self.charge_crypto_work(Self::crypto_byte_work(96))?;
                Ok(KeyArgument {
                    algorithm: key.algorithm,
                    private_key: if wanted.needs_private() {
                        key.private_key
                    } else {
                        Zeroizing::new(Vec::new())
                    },
                    public_key: key.public_key,
                    label: self.json_parse_context_label()?,
                    ieee_p1363,
                })
            }
            Err(unread) => Err(self.unread_key_error(label, unread)),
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
            return Err(self.unread_key_error(label, Unread::Unsupported));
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
            ("OKP", Some("Ed25519")) => CryptoKeyPairAlgorithm::Ed25519,
            ("EC", Some("P-384" | "P-521" | "secp256k1"))
            | ("OKP", Some("Ed448" | "X25519" | "X448")) => {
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
        let (mut public_key, coordinates): (Vec<u8>, &[&str]) = match algorithm {
            CryptoKeyPairAlgorithm::EcP256 => (vec![4], &["x", "y"]),
            CryptoKeyPairAlgorithm::Ed25519 => (Vec::new(), &["x"]),
        };
        for name in coordinates {
            match jwk_bytes(&member(self, name)?) {
                Some(bytes) if bytes.len() == 32 => public_key.extend_from_slice(&bytes),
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
                Some(bytes) if bytes.len() == 32 => Some(bytes),
                _ => return Err(invalid(self, malformed)),
            },
        };
        key_material(
            algorithm,
            secret.as_deref().map(Vec::as_slice),
            Some(&public_key),
        )
        .map_err(|_| invalid(self, malformed))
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
                CryptoKeyPairAlgorithm::EcP256 => "ec",
            })),
            (
                "asymmetricKeyDetails",
                CryptoObjectState::PublicKey { algorithm, .. }
                | CryptoObjectState::PrivateKey { algorithm, .. },
            ) => {
                let details: &[_] = match algorithm {
                    CryptoKeyPairAlgorithm::Ed25519 => &[],
                    CryptoKeyPairAlgorithm::EcP256 => &[("namedCurve", Value::str("prime256v1"))],
                };
                Ok(Value::Object(self.alloc_object_with_properties(details)?))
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
            (
                PrivateKey {
                    algorithm: kind,
                    private_key: a,
                    ..
                },
                PrivateKey {
                    algorithm,
                    private_key: b,
                    ..
                },
            ) if kind == algorithm => (a, b),
            (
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
            let private_key = private_key.map(|key| ("d", Some(key.as_slice()), ""));
            let mut members: Vec<(&str, Option<&[u8]>, &str)> = match algorithm {
                CryptoKeyPairAlgorithm::EcP256 => vec![
                    ("kty", None, "EC"),
                    ("x", Some(&public_key[1..33]), ""),
                    ("y", Some(&public_key[33..]), ""),
                    ("crv", None, "P-256"),
                ],
                CryptoKeyPairAlgorithm::Ed25519 => vec![
                    ("kty", None, "OKP"),
                    ("crv", None, "Ed25519"),
                    ("x", Some(public_key), ""),
                ],
            };
            members.extend(private_key);
            return self.export_jwk(label, &members);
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
        let sec1 = match (text(&kind), private_key) {
            (Some("spki"), None) | (Some("pkcs8"), Some(_)) => false,
            (Some("sec1"), Some(_)) if algorithm == CryptoKeyPairAlgorithm::EcP256 => true,
            (Some(kind @ "pkcs1"), _) | (Some(kind @ "sec1"), Some(_)) => {
                let only = if kind == "pkcs1" { "RSA" } else { "EC" };
                return Err(self.key_error(
                    label,
                    "Error",
                    "ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS",
                    format!("The selected key encoding {kind} can only be used for {only} keys."),
                ));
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
        let (name, der) = match private_key {
            Some(private_key) => (
                if sec1 {
                    "EC PRIVATE KEY"
                } else {
                    "PRIVATE KEY"
                },
                write_private(algorithm, sec1, private_key, public_key),
            ),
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
        let digest = self.key_arg(args, 0)?;
        let Value::Str(digest_name) = &digest else {
            return Err(self.key_type_error(
                &label,
                "\"digest\" argument",
                "of type string",
                &digest,
            ));
        };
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
        let length = match &length {
            Value::Int(length) => *length as f64,
            Value::Float(length) => length.inner(),
            _ => {
                return Err(self.key_type_error(
                    &label,
                    "\"length\" argument",
                    "of type number",
                    &length,
                ));
            }
        };
        let received = self
            .value_to_js_string(&js_number_to_value(length))
            .to_string();
        let refusal = if length.fract() != 0.0 || !length.is_finite() {
            Some(("length", "an integer", received))
        } else if !(0.0..=CRYPTO_MAX_SAFE_INTEGER as f64).contains(&length) {
            Some(("length", ">= 0 && <= 9007199254740991", received))
        } else if info.len() > 1024 {
            Some((
                "info",
                "must not contain more than 1024 bytes",
                info.len().to_string(),
            ))
        } else {
            None
        };
        if let Some((name, rule, received)) = refusal {
            return Err(self.key_error(
                &label,
                "RangeError",
                "ERR_OUT_OF_RANGE",
                format!(
                    "The value of \"{name}\" is out of range. It must be {rule}. Received {received}"
                ),
            ));
        }
        let callback = if asynchronous {
            let callback = self.key_arg(args, 5)?;
            Some(self.crypto_callback(&callback, &label)?)
        } else {
            None
        };
        let Some(hash) = CryptoHashAlgorithm::parse(digest_name) else {
            let digest = Self::crypto_diagnostic_fragment(digest_name);
            return Err(self.key_error(
                &label,
                "TypeError",
                "ERR_CRYPTO_INVALID_DIGEST",
                format!("Invalid digest: {digest}"),
            ));
        };
        if length > (255 * hash.output_len()) as f64 {
            return Err(self.key_error(
                &label,
                "RangeError",
                "ERR_CRYPTO_INVALID_KEYLEN",
                "Invalid key length",
            ));
        }
        let length = length as usize;
        if length == 0 {
            return Err(self.throw_js_error("Error", "HKDF derivation failed".to_string()));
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
        for label in ["RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            assert_eq!(unread(&block(label, "AAAA"), true), Unread::Unsupported);
        }
        assert_eq!(
            unread(&block("CERTIFICATE", "AAAA"), false),
            Unread::Unsupported
        );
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

    /// Lengths that point outside the input, at any place, are refused.
    #[test]
    fn a_shortened_or_changed_der_key_is_refused_without_a_panic() {
        let scalar = [7u8; 32];
        let key = key_material(CryptoKeyPairAlgorithm::EcP256, Some(&scalar), None)
            .unwrap_or_else(|_| panic!("a valid scalar"));
        for sec1 in [false, true] {
            let der = write_private(key.algorithm, sec1, &key.private_key, &key.public_key);
            let read = read_der(&der).unwrap_or_else(|_| panic!("the key was just written"));
            assert_eq!(read.private_key.as_slice(), scalar);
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
