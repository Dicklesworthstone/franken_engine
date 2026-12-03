//! AES-GCM and AES-KW unwrapping with a private, bounded JWK conversion boundary.
//!
//! Authenticated plaintext never becomes a guest ArrayBuffer or object. The
//! native import path consumes zeroizing byte owners and immutable policy facts;
//! guest JSON hooks, prototype pollution and key metadata cannot observe it.

use super::keys::{
    WEB_CRYPTO_USAGE_UNWRAP_KEY, WebCryptoImportParameters, WebCryptoJwkRestrictions,
    recognized_jwk_algorithm, recognized_jwk_use, usage_bit,
};
use super::*;
use base64::Engine as _;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::cmp::Ordering;
use std::fmt;

/// JWK property names only select a fixed ASCII schema. A byte visitor also
/// accepts irrelevant escaped lone surrogates without allocating an owned name.
/// The entire document is syntax-validated before this raw-string conversion.
struct PrivateMemberName(Option<&'static str>);

impl<'de> Deserialize<'de> for PrivateMemberName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameVisitor;
        impl<'de> Visitor<'de> for NameVisitor {
            type Value = PrivateMemberName;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JWK dictionary member name")
            }

            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
                let name = match value {
                    b"alg" => Some("alg"),
                    b"crv" => Some("crv"),
                    b"d" => Some("d"),
                    b"dp" => Some("dp"),
                    b"dq" => Some("dq"),
                    b"e" => Some("e"),
                    b"ext" => Some("ext"),
                    b"k" => Some("k"),
                    b"key_ops" => Some("key_ops"),
                    b"kty" => Some("kty"),
                    b"n" => Some("n"),
                    b"oth" => Some("oth"),
                    b"p" => Some("p"),
                    b"priv" => Some("priv"),
                    b"pub" => Some("pub"),
                    b"q" => Some("q"),
                    b"qi" => Some("qi"),
                    b"r" => Some("r"),
                    b"t" => Some("t"),
                    b"use" => Some("use"),
                    b"x" => Some("x"),
                    b"y" => Some("y"),
                    _ => None,
                };
                Ok(PrivateMemberName(name))
            }
        }
        deserializer.deserialize_bytes(NameVisitor)
    }
}

/// Dictionary string conversion in a fresh JSON realm. Container values cannot
/// supply executable conversion methods, and are rejected without consulting
/// any prototype in the running guest realm.
enum PrivateText {
    Text(Zeroizing<String>),
    Invalid,
}

impl PrivateText {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            Self::Invalid => None,
        }
    }

    fn number(value: f64) -> Self {
        Self::Text(Zeroizing::new(
            ryu_js::Buffer::new().format(value).to_owned(),
        ))
    }
}

impl PartialEq for PrivateText {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for PrivateText {}

impl PartialOrd for PrivateText {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrivateText {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(&other.as_str())
    }
}

impl<'de> Deserialize<'de> for PrivateText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;
        impl<'de> Visitor<'de> for TextVisitor {
            type Value = PrivateText;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JWK dictionary member")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(PrivateText::Text(Zeroizing::new(value.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(PrivateText::Text(Zeroizing::new(value)))
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                self.visit_str(if value { "true" } else { "false" })
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                self.visit_str("null")
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(PrivateText::number(value as f64))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(PrivateText::number(value as f64))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(PrivateText::number(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PrivateText::Invalid)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PrivateText::Invalid)
            }
        }
        deserializer.deserialize_any(TextVisitor)
    }
}

struct PrivateBoolean(bool);

impl<'de> Deserialize<'de> for PrivateBoolean {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BooleanVisitor;
        impl<'de> Visitor<'de> for BooleanVisitor {
            type Value = PrivateBoolean;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JWK boolean")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(PrivateBoolean(value))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivateBoolean(false))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(PrivateBoolean(!value.is_empty()))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(PrivateBoolean(value != 0))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(PrivateBoolean(value != 0))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(PrivateBoolean(value != 0.0 && !value.is_nan()))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PrivateBoolean(true))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PrivateBoolean(true))
            }
        }
        deserializer.deserialize_any(BooleanVisitor)
    }
}

#[derive(Default)]
struct PrivateOperations {
    mask: u8,
    duplicate: bool,
    valid: bool,
}

impl<'de> Deserialize<'de> for PrivateOperations {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OperationsVisitor;
        impl<'de> Visitor<'de> for OperationsVisitor {
            type Value = PrivateOperations;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JWK key_ops sequence")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut operations = PrivateOperations {
                    valid: true,
                    ..PrivateOperations::default()
                };
                let mut seen = BTreeSet::new();
                while let Some(name) = sequence.next_element::<PrivateText>()? {
                    if let Some(text) = name.as_str() {
                        operations.mask |= usage_bit(text).unwrap_or(0);
                        if !seen.insert(name) {
                            operations.duplicate = true;
                        }
                    } else {
                        operations.valid = false;
                    }
                }
                Ok(operations)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PrivateOperations::default())
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivateOperations::default())
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                self.visit_unit()
            }
        }
        deserializer.deserialize_any(OperationsVisitor)
    }
}

/// Even unused RSA members participate in JsonWebKey dictionary conversion.
/// Invalid values are remembered until the final occurrence of a duplicate
/// property, matching JSON.parse's last-property-wins behavior.
struct PrivatePrime(bool);

impl<'de> Deserialize<'de> for PrivatePrime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PrimeVisitor;
        impl<'de> Visitor<'de> for PrimeVisitor {
            type Value = PrivatePrime;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JWK other-prime dictionary")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut invalid = 0u8;
                while let Some(name) = map.next_key::<PrivateMemberName>()? {
                    let bit = match name.0 {
                        Some("d") => 1,
                        Some("r") => 2,
                        Some("t") => 4,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            continue;
                        }
                    };
                    if map.next_value::<PrivateText>()?.as_str().is_none() {
                        invalid |= bit;
                    } else {
                        invalid &= !bit;
                    }
                }
                Ok(PrivatePrime(invalid == 0))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PrivatePrime(true))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivatePrime(true))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PrivatePrime(false))
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(PrivatePrime(false))
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(PrivatePrime(false))
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(PrivatePrime(false))
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PrivatePrime(false))
            }
        }
        deserializer.deserialize_any(PrimeVisitor)
    }
}

struct PrivatePrimes(bool);

impl<'de> Deserialize<'de> for PrivatePrimes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PrimesVisitor;
        impl<'de> Visitor<'de> for PrimesVisitor {
            type Value = PrivatePrimes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JWK other-primes sequence")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut valid = true;
                while let Some(prime) = sequence.next_element::<PrivatePrime>()? {
                    valid &= prime.0;
                }
                Ok(PrivatePrimes(valid))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PrivatePrimes(false))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivatePrimes(false))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                self.visit_unit()
            }
        }
        deserializer.deserialize_any(PrimesVisitor)
    }
}

#[derive(Default)]
struct PrivateJwk {
    algorithm: Option<PrivateText>,
    material: Option<PrivateText>,
    curve: Option<PrivateText>,
    public_material: Option<PrivateText>,
    public_y: Option<PrivateText>,
    private_material: Option<PrivateText>,
    key_type: Option<PrivateText>,
    intended_use: Option<PrivateText>,
    operations: Option<PrivateOperations>,
    extractable: Option<bool>,
    invalid_members: u32,
}

impl<'de> Deserialize<'de> for PrivateJwk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JwkVisitor;
        impl<'de> Visitor<'de> for JwkVisitor {
            type Value = PrivateJwk;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a private JsonWebKey dictionary")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut jwk = PrivateJwk::default();
                const TEXT_FIELDS: [&str; 17] = [
                    "alg", "crv", "d", "dp", "dq", "e", "k", "kty", "n", "p", "priv", "pub", "q",
                    "qi", "use", "x", "y",
                ];
                while let Some(name) = map.next_key::<PrivateMemberName>()? {
                    let Some(name) = name.0 else {
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    };
                    if name == "ext" {
                        jwk.extractable = Some(map.next_value::<PrivateBoolean>()?.0);
                    } else if name == "key_ops" {
                        jwk.operations = Some(map.next_value::<PrivateOperations>()?);
                    } else if name == "oth" {
                        const PRIME_BIT: u32 = 1 << 17;
                        if map.next_value::<PrivatePrimes>()?.0 {
                            jwk.invalid_members &= !PRIME_BIT;
                        } else {
                            jwk.invalid_members |= PRIME_BIT;
                        }
                    } else if let Some(index) = TEXT_FIELDS.iter().position(|field| *field == name)
                    {
                        let value = map.next_value::<PrivateText>()?;
                        let bit = 1u32 << index;
                        if value.as_str().is_some() {
                            jwk.invalid_members &= !bit;
                        } else {
                            jwk.invalid_members |= bit;
                        }
                        match name {
                            "alg" => jwk.algorithm = Some(value),
                            "crv" => jwk.curve = Some(value),
                            "d" => jwk.private_material = Some(value),
                            "x" => jwk.public_material = Some(value),
                            "y" => jwk.public_y = Some(value),
                            "k" => jwk.material = Some(value),
                            "kty" => jwk.key_type = Some(value),
                            "use" => jwk.intended_use = Some(value),
                            _ => {}
                        }
                    } else {
                        // Unknown fields have no semantic role. IgnoredAny
                        // validates their syntax without allocating a value tree.
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(jwk)
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PrivateJwk::default())
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivateJwk::default())
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                self.visit_unit()
            }
        }
        deserializer.deserialize_any(JwkVisitor)
    }
}

impl InterpreterCore {
    fn web_crypto_private_jwk(
        &mut self,
        bytes: &[u8],
        parameters: WebCryptoImportParameters,
        extractable: bool,
        usages: u8,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        // Admit the worst-case retained string/set overhead before serde can
        // allocate. Unknown JSON values are skipped, not materialized. Include
        // comparison work for key_ops duplicate detection before parsing too.
        let work_factor = bytes.len().saturating_add(1).ilog2() as usize + 3;
        self.web_crypto_charge_bytes(bytes.len().saturating_mul(work_factor))?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            (bytes.len() as u64).saturating_mul(64).saturating_add(4096),
        )?;
        if std::str::from_utf8(bytes).is_err() {
            return Err(self.web_crypto_dom_error("DataError", "Invalid wrapped JWK key"));
        }
        // IgnoredAny checks the complete JSON grammar with an iterative
        // delimiter stack, without decoding private strings or numbers. It
        // admits legal UTF-16 escapes and exponent overflow in unused fields.
        let mut syntax = serde_json::Deserializer::from_slice(bytes);
        IgnoredAny::deserialize(&mut syntax)
            .and_then(|_| syntax.end())
            .map_err(|_| self.web_crypto_dom_error("DataError", "Invalid wrapped JWK key"))?;
        drop(syntax);
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        // Typed traversal has a fixed schema depth; arbitrary descendants use
        // iterative IgnoredAny. Keep serde's guard as defense in depth, and do
        // not expose syntax diagnostics or decrypted text in an exception.
        let parsed = PrivateJwk::deserialize(&mut deserializer)
            .and_then(|jwk| deserializer.end().map(|()| jwk));
        self.json_charge_work()?;
        let jwk = parsed
            .map_err(|_| self.web_crypto_dom_error("DataError", "Invalid wrapped JWK key"))?;
        if jwk.invalid_members != 0
            || jwk
                .operations
                .as_ref()
                .is_some_and(|operations| !operations.valid)
        {
            return Err(self.web_crypto_dom_error("DataError", "Invalid wrapped JWK key"));
        }
        let restrictions = WebCryptoJwkRestrictions {
            algorithm: jwk
                .algorithm
                .as_ref()
                .and_then(PrivateText::as_str)
                .map(recognized_jwk_algorithm),
            intended_use: jwk
                .intended_use
                .as_ref()
                .and_then(PrivateText::as_str)
                .map(recognized_jwk_use),
            operations: jwk.operations.as_ref().map(|operations| operations.mask),
            duplicate_operations: jwk
                .operations
                .as_ref()
                .is_some_and(|operations| operations.duplicate),
            extractable: jwk.extractable,
        };
        if matches!(parameters, WebCryptoImportParameters::Ed25519) {
            return self.finish_web_crypto_ed25519_jwk_import(
                super::ed25519::Ed25519Jwk {
                    key_type: jwk.key_type.as_ref().and_then(PrivateText::as_str),
                    curve: jwk.curve.as_ref().and_then(PrivateText::as_str),
                    public: jwk.public_material.as_ref().and_then(PrivateText::as_str),
                    private: jwk.private_material.as_ref().and_then(PrivateText::as_str),
                    is_private: jwk.private_material.is_some(),
                },
                restrictions,
                extractable,
                usages,
                scratch,
            );
        }
        if matches!(parameters, WebCryptoImportParameters::X25519) {
            return self.finish_web_crypto_x25519_jwk_import(
                super::x25519::X25519Jwk {
                    key_type: jwk.key_type.as_ref().and_then(PrivateText::as_str),
                    curve: jwk.curve.as_ref().and_then(PrivateText::as_str),
                    public: jwk.public_material.as_ref().and_then(PrivateText::as_str),
                    private: jwk.private_material.as_ref().and_then(PrivateText::as_str),
                    is_private: jwk.private_material.is_some(),
                },
                restrictions,
                extractable,
                usages,
                scratch,
            );
        }
        if matches!(
            parameters,
            WebCryptoImportParameters::EcdsaP256 | WebCryptoImportParameters::EcdhP256
        ) {
            let algorithm = if matches!(parameters, WebCryptoImportParameters::EcdsaP256) {
                super::ecdsa::P256KeyAlgorithm::Ecdsa
            } else {
                super::ecdsa::P256KeyAlgorithm::Ecdh
            };
            return self.finish_web_crypto_p256_jwk_import(
                algorithm,
                super::ecdsa::P256Jwk {
                    key_type: jwk.key_type.as_ref().and_then(PrivateText::as_str),
                    curve: jwk.curve.as_ref().and_then(PrivateText::as_str),
                    x: jwk.public_material.as_ref().and_then(PrivateText::as_str),
                    y: jwk.public_y.as_ref().and_then(PrivateText::as_str),
                    private: jwk.private_material.as_ref().and_then(PrivateText::as_str),
                    is_private: jwk.private_material.is_some(),
                },
                restrictions,
                extractable,
                usages,
                scratch,
            );
        }
        // JSON and dictionary conversion precede import, while the import
        // algorithm's usage policy precedes kty and material validation.
        self.validate_web_crypto_import_policy(parameters, "jwk", extractable, usages)?;
        if jwk.key_type.as_ref().and_then(PrivateText::as_str) != Some("oct") {
            return Err(self.web_crypto_dom_error("DataError", "Secret JWK kty must be oct"));
        }
        let Some(encoded) = jwk.material.as_ref().and_then(PrivateText::as_str) else {
            return Err(self.web_crypto_dom_error("DataError", "Secret JWK requires key material"));
        };
        self.reserve_web_crypto_key_temporary(scratch, encoded.len() as u64)?;
        self.web_crypto_charge_bytes(encoded.len())?;
        // Own the decode destination before parsing so malformed base64 also
        // wipes any partial key bytes written before the decoder reports error.
        let mut material = Zeroizing::new(vec![0; encoded.len()]);
        let decoded_length = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode_slice(encoded, material.as_mut_slice())
            .map_err(|_| self.web_crypto_dom_error("DataError", "Invalid JWK base64url key"))?;
        material.truncate(decoded_length);
        self.finish_web_crypto_import_key(
            parameters,
            material,
            "jwk",
            Some(restrictions),
            extractable,
            usages,
        )
    }

    pub(super) fn prepare_web_crypto_unwrap_key(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if args.count < 7 {
            return Err(self.web_crypto_missing_args("Seven unwrapKey arguments are required"));
        }
        let format =
            self.web_crypto_key_format(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let wrapped = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([wrapped.clone()]);
        self.web_crypto_validate_buffer_source(&wrapped)?;
        let key = self.arg_or_undefined(args, 2)?;
        self.gc_pin_network_values([key.clone()]);
        let key = self.web_crypto_require_key(&key)?;
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 3)?, scratch)?;
        let imported_algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 4)?, scratch)?;
        let extractable = self.arg_or_undefined(args, 5)?;
        self.json_observe_reachable_value(&extractable)?;
        let extractable = extractable.is_truthy();
        let usages =
            self.web_crypto_key_usages(module, self.arg_or_undefined(args, 6)?, scratch)?;

        // WebIDL argument conversion finishes first. The ciphertext is then
        // copied before either algorithm's getters can mutate or detach it.
        let wrapped = self.web_crypto_snapshot_buffer_source(&wrapped, scratch)?;
        let parameters = self.web_crypto_wrapping_parameters(module, &algorithm, scratch)?;
        let imported_parameters =
            self.normalize_web_crypto_import_parameters(module, imported_algorithm, scratch)?;
        let (algorithm, _, key_usages) = self.web_crypto_key_metadata(key)?;
        if !parameters.matches_key(algorithm) || key_usages & WEB_CRYPTO_USAGE_UNWRAP_KEY == 0 {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey does not permit this key unwrapping operation",
            ));
        }

        // Authentication completes before a key parser or publication runs.
        // A failed tag never releases a plaintext carrier to the guest.
        let plaintext =
            self.web_crypto_wrapping_bytes(key, &parameters, &wrapped, true, scratch)?;
        let format = format.as_str().expect("validated KeyFormat");
        if format == "jwk" {
            return self.web_crypto_private_jwk(
                &plaintext,
                imported_parameters,
                extractable,
                usages,
                scratch,
            );
        }
        self.finish_web_crypto_import_key(
            imported_parameters,
            plaintext,
            format,
            None,
            extractable,
            usages,
        )
    }
}
