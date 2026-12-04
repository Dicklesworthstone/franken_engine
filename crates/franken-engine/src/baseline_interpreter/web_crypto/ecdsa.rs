//! Native WebCrypto P-256 key lifecycle and ECDSA signing. ECDH reuses
//! the key codecs with a distinct immutable algorithm and usage policy.
//! Private scalars remain in zeroizing
//! native owners; CryptoKey authority never comes from writable metadata.
//! The requested hash is applied once and signatures use WebCrypto's fixed
//! width IEEE P1363 encoding, not the DER encoding used by some Node APIs.

use super::keys::{
    WEB_CRYPTO_USAGE_DERIVE_BITS, WEB_CRYPTO_USAGE_DERIVE_KEY, WEB_CRYPTO_USAGE_SIGN,
    WEB_CRYPTO_USAGE_VERIFY, WebCryptoJwkRestrictions, key_type_error, key_usage_names,
};
use super::*;
use base64::Engine as _;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use subtle::ConstantTimeEq;

const ECDSA_TEMPORARY_BYTES: u64 = 8192;
// Admit bounded native curve work before entering RustCrypto and check
// cancellation again before publishing any result.
const ECDSA_ARITHMETIC_WORK_BYTES: usize = 16_384;
const ECDSA_ENTROPY_ATTEMPTS: usize = 64;

/// Only a normalized native algorithm chooses key authority. Shared curve
/// material never turns an ECDSA key into an ECDH key, or the reverse.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum P256KeyAlgorithm {
    Ecdsa,
    Ecdh,
}

impl P256KeyAlgorithm {
    pub(super) fn native(self) -> WebCryptoKeyAlgorithm {
        match self {
            Self::Ecdsa => WebCryptoKeyAlgorithm::EcdsaP256,
            Self::Ecdh => WebCryptoKeyAlgorithm::EcdhP256,
        }
    }

    fn public_usages(self) -> u8 {
        match self {
            Self::Ecdsa => WEB_CRYPTO_USAGE_VERIFY,
            Self::Ecdh => 0,
        }
    }

    fn private_usages(self) -> u8 {
        match self {
            Self::Ecdsa => WEB_CRYPTO_USAGE_SIGN,
            Self::Ecdh => WEB_CRYPTO_USAGE_DERIVE_BITS | WEB_CRYPTO_USAGE_DERIVE_KEY,
        }
    }
}

pub(super) struct P256Jwk<'a> {
    pub(super) key_type: Option<&'a str>,
    pub(super) curve: Option<&'a str>,
    pub(super) x: Option<&'a str>,
    pub(super) y: Option<&'a str>,
    pub(super) private: Option<&'a str>,
    pub(super) is_private: bool,
}

struct EcdsaExportJwk {
    x: Zeroizing<String>,
    y: Zeroizing<String>,
    private: Option<Zeroizing<String>>,
    usages: u8,
    extractable: bool,
}

impl InterpreterCore {
    pub(super) fn web_crypto_p256_named_curve(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<(), InterpreterError> {
        if !algorithm.is_object_like() {
            return Err(key_type_error(
                "an EC algorithm dictionary with a namedCurve",
            ));
        }
        let curve = self.web_crypto_key_property(module, algorithm, "namedCurve")?;
        if matches!(curve, Value::Undefined) {
            return Err(key_type_error(
                "an EC algorithm dictionary with a namedCurve",
            ));
        }
        let curve = self.web_crypto_key_string(module, curve, scratch)?;
        if curve.as_str() != Some("P-256") {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Only the P-256 curve is supported")
            );
        }
        Ok(())
    }

    pub(super) fn web_crypto_ecdsa_hash(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<WebCryptoHash, InterpreterError> {
        if !algorithm.is_object_like() {
            return Err(key_type_error("an ECDSA algorithm dictionary with a hash"));
        }
        let hash = self.web_crypto_key_property(module, algorithm, "hash")?;
        if matches!(hash, Value::Undefined) {
            return Err(key_type_error("an ECDSA algorithm dictionary with a hash"));
        }
        let hash = self.web_crypto_algorithm_identifier(module, hash, scratch)?;
        if hash.is_object_like() {
            // Convert the nested Algorithm dictionary before normalizing it,
            // matching the ordinary getter/coercion behavior of HMAC.
            let name = self.web_crypto_key_property(module, &hash, "name")?;
            if matches!(name, Value::Undefined) {
                return Err(key_type_error("a hash algorithm dictionary with a name"));
            }
            self.web_crypto_key_string(module, name, scratch)?;
        }
        self.web_crypto_normalize_hash(module, hash)
    }

    pub(super) fn web_crypto_validate_p256_usages(
        &mut self,
        algorithm: P256KeyAlgorithm,
        key_type: WebCryptoKeyType,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        let allowed = match key_type {
            WebCryptoKeyType::Public => algorithm.public_usages(),
            WebCryptoKeyType::Private => algorithm.private_usages(),
            WebCryptoKeyType::Secret => {
                return Err(self.web_crypto_dom_error(
                    "InvalidAccessError",
                    "P-256 requires a public or private key",
                ));
            }
        };
        if usages & !allowed != 0 {
            return Err(self.web_crypto_dom_error("SyntaxError", "Invalid P-256 key usages"));
        }
        Ok(())
    }

    fn publish_web_crypto_p256_key(
        &mut self,
        algorithm: P256KeyAlgorithm,
        key_type: WebCryptoKeyType,
        material: Zeroizing<Vec<u8>>,
        extractable: bool,
        usages: u8,
    ) -> Result<(Value, Label), InterpreterError> {
        self.web_crypto_validate_p256_usages(algorithm, key_type, usages)?;
        let expected = if key_type == WebCryptoKeyType::Private {
            32
        } else {
            65
        };
        if material.len() != expected {
            return Err(self.web_crypto_dom_error("DataError", "Invalid P-256 key material"));
        }
        if key_type == WebCryptoKeyType::Private && usages == 0 {
            return Err(
                self.web_crypto_dom_error("SyntaxError", "Private keys require at least one usage")
            );
        }
        let label = self.json_parse_context_label()?;
        let key = self.alloc_web_crypto_key(
            algorithm.native(),
            key_type,
            material,
            extractable,
            usages,
            label.clone(),
        )?;
        Ok((key, label))
    }

    pub(super) fn finish_web_crypto_p256_import(
        &mut self,
        algorithm: P256KeyAlgorithm,
        material: Zeroizing<Vec<u8>>,
        format: &str,
        extractable: bool,
        usages: u8,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        self.reserve_web_crypto_key_temporary(scratch, ECDSA_TEMPORARY_BYTES)?;
        self.web_crypto_charge_bytes(material.len().saturating_add(ECDSA_ARITHMETIC_WORK_BYTES))?;
        let (key_type, material) = match format {
            "raw" | "spki" => {
                let public = if format == "raw" {
                    P256PublicKey::from_sec1_bytes(&material).map_err(|_| ())
                } else {
                    P256PublicKey::from_public_key_der(&material).map_err(|_| ())
                }
                .map_err(|_| {
                    self.web_crypto_dom_error("DataError", "Invalid P-256 public key encoding")
                })?;
                // Accept valid SEC1 compressed points too, but store/export
                // the canonical uncompressed point. RustCrypto rejects the
                // identity and coordinates that do not lie on the curve.
                (
                    WebCryptoKeyType::Public,
                    Zeroizing::new(public.to_encoded_point(false).as_bytes().to_vec()),
                )
            }
            "pkcs8" => {
                let private = import_p256_pkcs8(&material).map_err(|_| {
                    self.web_crypto_dom_error("DataError", "Invalid P-256 private key encoding")
                })?;
                let scalar = Zeroizing::new(private.to_bytes());
                (WebCryptoKeyType::Private, Zeroizing::new(scalar.to_vec()))
            }
            _ => {
                return Err(
                    self.web_crypto_dom_error("NotSupportedError", "Unsupported P-256 key format")
                );
            }
        };
        self.json_charge_work()?;
        self.publish_web_crypto_p256_key(algorithm, key_type, material, extractable, usages)
    }

    fn web_crypto_p256_jwk_bytes(
        &mut self,
        encoded: Option<&str>,
    ) -> Result<Zeroizing<[u8; 32]>, InterpreterError> {
        let Some(encoded) = encoded else {
            return Err(self.web_crypto_dom_error("DataError", "Missing P-256 JWK key material"));
        };
        if encoded.len() != 43 {
            return Err(self.web_crypto_dom_error("DataError", "Invalid P-256 JWK key material"));
        }
        self.web_crypto_charge_bytes(encoded.len())?;
        let mut bytes = Zeroizing::new([0; 32]);
        let length = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode_slice(encoded, bytes.as_mut_slice())
            .map_err(|_| {
                self.web_crypto_dom_error("DataError", "Invalid P-256 JWK key material")
            })?;
        if length != 32 {
            return Err(self.web_crypto_dom_error("DataError", "Invalid P-256 JWK key material"));
        }
        Ok(bytes)
    }

    pub(super) fn finish_web_crypto_p256_jwk_import(
        &mut self,
        algorithm: P256KeyAlgorithm,
        jwk: P256Jwk<'_>,
        restrictions: WebCryptoJwkRestrictions,
        extractable: bool,
        usages: u8,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        let key_type = if jwk.is_private {
            WebCryptoKeyType::Private
        } else {
            WebCryptoKeyType::Public
        };
        self.web_crypto_validate_p256_usages(algorithm, key_type, usages)?;
        if jwk.key_type != Some("EC") || jwk.curve != Some("P-256") {
            return Err(self.web_crypto_dom_error("DataError", "Invalid P-256 JWK key type"));
        }
        self.validate_web_crypto_jwk_restrictions(
            algorithm.native(),
            restrictions,
            extractable,
            usages,
        )?;
        self.reserve_web_crypto_key_temporary(scratch, ECDSA_TEMPORARY_BYTES)?;
        let x = self.web_crypto_p256_jwk_bytes(jwk.x)?;
        let y = self.web_crypto_p256_jwk_bytes(jwk.y)?;
        let mut point = Zeroizing::new([0; 65]);
        point[0] = 4;
        point[1..33].copy_from_slice(x.as_slice());
        point[33..].copy_from_slice(y.as_slice());
        self.web_crypto_charge_bytes(ECDSA_ARITHMETIC_WORK_BYTES)?;
        P256PublicKey::from_sec1_bytes(point.as_slice()).map_err(|_| {
            self.web_crypto_dom_error("DataError", "Invalid P-256 JWK public point")
        })?;
        let material = if jwk.is_private {
            let private = self.web_crypto_p256_jwk_bytes(jwk.private)?;
            let secret = P256SecretKey::from_slice(private.as_slice()).map_err(|_| {
                self.web_crypto_dom_error("DataError", "Invalid P-256 JWK private scalar")
            })?;
            let derived = secret.public_key().to_encoded_point(false);
            if !bool::from(derived.as_bytes().ct_eq(point.as_slice())) {
                return Err(self.web_crypto_dom_error(
                    "DataError",
                    "P-256 private and public JWK material do not match",
                ));
            }
            Zeroizing::new(private.to_vec())
        } else {
            Zeroizing::new(point.to_vec())
        };
        self.json_charge_work()?;
        self.publish_web_crypto_p256_key(algorithm, key_type, material, extractable, usages)
    }

    pub(super) fn generate_web_crypto_p256_key_pair(
        &mut self,
        algorithm: P256KeyAlgorithm,
        extractable: bool,
        usages: u8,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if usages & !(algorithm.private_usages() | algorithm.public_usages()) != 0 {
            return Err(self.web_crypto_dom_error("SyntaxError", "Invalid P-256 key usages"));
        }
        if usages & algorithm.private_usages() == 0 {
            return Err(self.web_crypto_dom_error(
                "SyntaxError",
                "Generated private keys require a compatible usage",
            ));
        }
        self.require_random_read_capability()?;
        self.ensure_builtin_prototype("CryptoKey")?;
        let requested_objects = self.heap_object_count_u32().saturating_add(7);
        if requested_objects > self.config.max_heap_objects {
            return Err(self.memory_budget_error(self.estimated_memory_bytes, requested_objects));
        }
        self.json_observe_label(Label::Secret)?;
        let label = self.json_parse_context_label()?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            ECDSA_TEMPORARY_BYTES
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(8)),
        )?;
        self.check_temporary_memory_budget(
            CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES
                .saturating_mul(7)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(24)),
        )?;
        let mut generated = None;
        for _ in 0..ECDSA_ENTROPY_ATTEMPTS {
            self.web_crypto_charge_bytes(ECDSA_ARITHMETIC_WORK_BYTES)?;
            let outcome = self.perform_random_read_effect(32).map(Zeroizing::new);
            self.json_charge_work()?;
            let private = outcome.map_err(|_| {
                self.web_crypto_dom_error(
                    "OperationError",
                    "Cryptographic random source unavailable",
                )
            })?;
            if private.len() != 32 {
                return Err(
                    self.web_crypto_dom_error("OperationError", "Invalid P-256 entropy result")
                );
            }
            // Sampling the scalar, rather than reducing random bytes modulo
            // the order, avoids bias. Every rejected draw remains journaled.
            if let Ok(secret) = P256SecretKey::from_slice(&private) {
                let public = Zeroizing::new(
                    secret
                        .public_key()
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec(),
                );
                self.json_charge_work()?;
                generated = Some((private, public));
                break;
            }
        }
        let Some((private, public)) = generated else {
            return Err(self.web_crypto_dom_error(
                "OperationError",
                "Cryptographic random source did not provide a valid P-256 scalar",
            ));
        };
        let pins = self.gc_pin_network_values(std::iter::empty());
        let result = (|| {
            let public_key = self.alloc_web_crypto_key(
                algorithm.native(),
                WebCryptoKeyType::Public,
                public,
                true,
                usages & algorithm.public_usages(),
                label.clone(),
            )?;
            self.gc_pin_network_values([public_key.clone()]);
            let private_key = self.alloc_web_crypto_key(
                algorithm.native(),
                WebCryptoKeyType::Private,
                private,
                extractable,
                usages & algorithm.private_usages(),
                label.clone(),
            )?;
            self.gc_pin_network_values([private_key.clone()]);
            let pair = self.alloc_object_with_properties(&[
                ("publicKey", public_key),
                ("privateKey", private_key),
            ])?;
            self.join_object_mutation_label(pair, &label)?;
            Ok((Value::Object(pair), label))
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    pub(super) fn web_crypto_ecdsa_authenticate(
        &mut self,
        key: ObjectId,
        hash: WebCryptoHash,
        signature: Option<&[u8]>,
        data: &[u8],
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        let (algorithm, _, _) = self.web_crypto_key_metadata(key)?;
        let key_type = self.web_crypto_key_type(key)?;
        let required_type = if signature.is_some() {
            WebCryptoKeyType::Public
        } else {
            WebCryptoKeyType::Private
        };
        if algorithm != WebCryptoKeyAlgorithm::EcdsaP256 || key_type != required_type {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey type or algorithm does not match the ECDSA operation",
            ));
        }
        let label = self.json_parse_context_label()?;
        self.reserve_web_crypto_key_temporary(scratch, ECDSA_TEMPORARY_BYTES)?;
        self.web_crypto_charge_bytes(ECDSA_ARITHMETIC_WORK_BYTES)?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let digest = Zeroizing::new(match hash {
            WebCryptoHash::Sha1 => self.web_crypto_hash_bytes::<Sha1>(data)?,
            WebCryptoHash::Sha256 => self.web_crypto_hash_bytes::<Sha256>(data)?,
            WebCryptoHash::Sha384 => self.web_crypto_hash_bytes::<Sha384>(data)?,
            WebCryptoHash::Sha512 => self.web_crypto_hash_bytes::<Sha512>(data)?,
        });
        let value = if let Some(signature) = signature {
            let public = P256VerifyingKey::from_sec1_bytes(&material).map_err(|_| {
                self.web_crypto_dom_error("OperationError", "Invalid native P-256 public key")
            })?;
            let verified = P256Signature::from_slice(signature)
                .is_ok_and(|signature| public.verify_prehash(&digest, &signature).is_ok());
            self.json_charge_work()?;
            Value::Bool(verified)
        } else {
            let private = P256SigningKey::from_slice(&material).map_err(|_| {
                self.web_crypto_dom_error("OperationError", "Invalid native P-256 private key")
            })?;
            // PrehashSigner uses RFC 6979 and performs the required digest
            // truncation. Signing consumes no live entropy or second hash.
            let signature: P256Signature = private
                .sign_prehash(&digest)
                .map_err(|_| self.web_crypto_dom_error("OperationError", "P-256 signing failed"))?;
            let bytes = Zeroizing::new(signature.to_bytes());
            self.json_charge_work()?;
            self.web_crypto_output_buffer(bytes.as_slice(), &label)?
        };
        // As with Ed25519, signatures and verification booleans retain all
        // key, input and control labels. Signing does not declassify a key.
        Ok((value, label))
    }

    fn web_crypto_p256_export_metadata(
        &mut self,
        key: ObjectId,
    ) -> Result<(WebCryptoKeyType, bool, u8), InterpreterError> {
        let (algorithm, extractable, usages) = self.web_crypto_key_metadata(key)?;
        let key_type = self.web_crypto_key_type(key)?;
        if !matches!(
            algorithm,
            WebCryptoKeyAlgorithm::EcdsaP256 | WebCryptoKeyAlgorithm::EcdhP256
        ) || !matches!(
            key_type,
            WebCryptoKeyType::Public | WebCryptoKeyType::Private
        ) {
            return Err(self.web_crypto_dom_error("OperationError", "Invalid native P-256 key"));
        }
        if !extractable {
            return Err(
                self.web_crypto_dom_error("InvalidAccessError", "CryptoKey is not extractable")
            );
        }
        Ok((key_type, extractable, usages))
    }

    fn web_crypto_p256_jwk_fields(
        &mut self,
        key: ObjectId,
        scratch: &mut u64,
    ) -> Result<EcdsaExportJwk, InterpreterError> {
        let (key_type, extractable, usages) = self.web_crypto_p256_export_metadata(key)?;
        self.reserve_web_crypto_key_temporary(scratch, ECDSA_TEMPORARY_BYTES)?;
        self.web_crypto_charge_bytes(ECDSA_ARITHMETIC_WORK_BYTES)?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let (point, private) = if key_type == WebCryptoKeyType::Private {
            let secret = P256SecretKey::from_slice(&material).map_err(|_| {
                self.web_crypto_dom_error("OperationError", "Invalid native P-256 private key")
            })?;
            (
                secret.public_key().to_encoded_point(false),
                Some(Zeroizing::new(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(material.as_slice()),
                )),
            )
        } else {
            let public = P256PublicKey::from_sec1_bytes(&material).map_err(|_| {
                self.web_crypto_dom_error("OperationError", "Invalid native P-256 public key")
            })?;
            (public.to_encoded_point(false), None)
        };
        let x = Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&point.as_bytes()[1..33]),
        );
        let y = Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&point.as_bytes()[33..]),
        );
        self.json_charge_work()?;
        Ok(EcdsaExportJwk {
            x,
            y,
            private,
            usages,
            extractable,
        })
    }

    pub(super) fn web_crypto_p256_export_bytes(
        &mut self,
        key: ObjectId,
        format: &str,
        pad_jwk: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let (key_type, _, _) = self.web_crypto_p256_export_metadata(key)?;
        if matches!(format, "raw" | "spki") && key_type != WebCryptoKeyType::Public
            || format == "pkcs8" && key_type != WebCryptoKeyType::Private
        {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey type does not support the requested export format",
            ));
        }
        if format == "jwk" {
            let fields = self.web_crypto_p256_jwk_fields(key, scratch)?;
            // Fixed ASCII schema, three 43-character fields, native usages
            // and at most seven AES-KW alignment spaces fit in this bound.
            const CAPACITY: usize = 448;
            self.reserve_web_crypto_key_temporary(scratch, CAPACITY as u64)?;
            self.web_crypto_charge_bytes(CAPACITY)?;
            let mut bytes = Zeroizing::new(Vec::new());
            bytes
                .try_reserve_exact(CAPACITY)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            bytes.extend_from_slice(b"{\"key_ops\":[");
            for (index, usage) in key_usage_names(fields.usages).iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                bytes.push(b'"');
                bytes.extend_from_slice(usage.as_bytes());
                bytes.push(b'"');
            }
            bytes.extend_from_slice(b"],\"ext\":true,\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"");
            bytes.extend_from_slice(fields.x.as_bytes());
            bytes.extend_from_slice(b"\",\"y\":\"");
            bytes.extend_from_slice(fields.y.as_bytes());
            if let Some(private) = fields.private {
                bytes.extend_from_slice(b"\",\"d\":\"");
                bytes.extend_from_slice(private.as_bytes());
            }
            bytes.extend_from_slice(b"\"}");
            if pad_jwk {
                let padding = (8 - bytes.len() % 8) % 8;
                bytes.extend_from_slice(&b"       "[..padding]);
            }
            return Ok(bytes);
        }
        self.reserve_web_crypto_key_temporary(scratch, ECDSA_TEMPORARY_BYTES)?;
        self.web_crypto_charge_bytes(ECDSA_ARITHMETIC_WORK_BYTES)?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let bytes = match format {
            "raw" => material,
            "spki" => {
                let public = P256PublicKey::from_sec1_bytes(&material).map_err(|_| {
                    self.web_crypto_dom_error("OperationError", "Invalid native P-256 public key")
                })?;
                Zeroizing::new(
                    public
                        .to_public_key_der()
                        .map_err(|_| {
                            self.web_crypto_dom_error(
                                "OperationError",
                                "P-256 public key export failed",
                            )
                        })?
                        .as_bytes()
                        .to_vec(),
                )
            }
            "pkcs8" => {
                let private = P256SecretKey::from_slice(&material).map_err(|_| {
                    self.web_crypto_dom_error("OperationError", "Invalid native P-256 private key")
                })?;
                export_p256_pkcs8(&private).map_err(|_| {
                    self.web_crypto_dom_error("OperationError", "P-256 private key export failed")
                })?
            }
            _ => {
                return Err(
                    self.web_crypto_dom_error("NotSupportedError", "Unsupported P-256 key format")
                );
            }
        };
        self.json_charge_work()?;
        Ok(bytes)
    }

    pub(super) fn export_web_crypto_p256_key(
        &mut self,
        key: ObjectId,
        format: &str,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if format != "jwk" {
            let bytes = self.web_crypto_p256_export_bytes(key, format, false, scratch)?;
            let label = self.json_parse_context_label()?;
            let value = self.web_crypto_output_buffer(&bytes, &label)?;
            return Ok((value, label));
        }
        let fields = self.web_crypto_p256_jwk_fields(key, scratch)?;
        let label = self.json_parse_context_label()?;
        let usage_values: Vec<Value> = key_usage_names(fields.usages)
            .iter()
            .map(|name| Value::str(name.as_str()))
            .collect();
        let operations = self.alloc_array_from_values(&usage_values)?;
        self.gc_pin_network_values([Value::Object(operations)]);
        self.join_object_mutation_label(operations, &label)?;
        let mut properties = vec![
            ("key_ops", Value::Object(operations)),
            ("ext", Value::Bool(fields.extractable)),
            ("kty", Value::str("EC")),
            ("crv", Value::str("P-256")),
            ("x", Value::str(fields.x.as_str())),
            ("y", Value::str(fields.y.as_str())),
        ];
        if let Some(private) = fields.private {
            properties.push(("d", Value::str(private.as_str())));
        }
        let jwk = self.alloc_object_with_properties(&properties)?;
        self.join_object_mutation_label(jwk, &label)?;
        Ok((Value::Object(jwk), label))
    }
}

/// Decode the complete RFC 5915 structure, including the optional inner curve
/// parameters. RustCrypto validates points and scalars; the ASN.1 decoder
/// rejects non-DER lengths, duplicate/out-of-order fields and trailing bytes.
fn import_p256_pkcs8(bytes: &[u8]) -> Result<P256SecretKey, ()> {
    use p256::pkcs8::{
        PrivateKeyInfo,
        der::{
            Decode, Reader, SliceReader, Tag, TagNumber,
            asn1::{BitStringRef, ContextSpecific, ObjectIdentifier, OctetStringRef},
        },
    };
    const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const P256_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

    let info = PrivateKeyInfo::from_der(bytes).map_err(|_| ())?;
    if info.algorithm.oid != EC_PUBLIC_KEY
        || info
            .algorithm
            .parameters
            .ok_or(())?
            .decode_as::<ObjectIdentifier>()
            .map_err(|_| ())?
            != P256_CURVE
    {
        return Err(());
    }
    let mut reader = SliceReader::new(info.private_key).map_err(|_| ())?;
    let (scalar, inner_public) = reader
        .sequence(|reader| {
            if reader.decode::<u8>()? != 1 {
                return Err(Tag::Integer.value_error());
            }
            let scalar = reader.decode::<OctetStringRef<'_>>()?.as_bytes();
            if scalar.len() != 32 {
                return Err(Tag::OctetString.value_error());
            }
            let curve_tag = Tag::ContextSpecific {
                constructed: true,
                number: TagNumber::N0,
            };
            if !reader.is_finished() && reader.peek_tag()? == curve_tag {
                // Decode directly instead of searching for a context tag:
                // searching could skip a duplicate lower-numbered field.
                let parameters = reader.decode::<ContextSpecific<ObjectIdentifier>>()?;
                if parameters.value != P256_CURVE {
                    return Err(Tag::ObjectIdentifier.value_error());
                }
            }
            let public = if reader.is_finished() {
                None
            } else {
                let public = reader.decode::<ContextSpecific<BitStringRef<'_>>>()?;
                if public.tag_number != TagNumber::N1 {
                    return Err(Tag::BitString.value_error());
                }
                Some(
                    public
                        .value
                        .as_bytes()
                        .ok_or_else(|| Tag::BitString.value_error())?,
                )
            };
            Ok((scalar, public))
        })
        .map_err(|_| ())?;
    reader.finish(()).map_err(|_| ())?;
    let secret = P256SecretKey::from_slice(scalar).map_err(|_| ())?;
    let expected = secret.public_key().to_encoded_point(false);
    for encoded in [inner_public, info.public_key].into_iter().flatten() {
        let public = P256PublicKey::from_sec1_bytes(encoded).map_err(|_| ())?;
        if !bool::from(
            expected
                .as_bytes()
                .ct_eq(public.to_encoded_point(false).as_bytes()),
        ) {
            return Err(());
        }
    }
    Ok(secret)
}

/// Export RFC 5915 with both namedCurve and the derived public point, as
/// required by WebCrypto. All buffers containing private DER are zeroizing.
fn export_p256_pkcs8(secret: &P256SecretKey) -> Result<Zeroizing<Vec<u8>>, ()> {
    use p256::pkcs8::{
        AlgorithmIdentifierRef, PrivateKeyInfo,
        der::{
            Encode, SliceWriter, Tag, TagMode, TagNumber,
            asn1::{AnyRef, BitStringRef, ContextSpecific, ObjectIdentifier, OctetStringRef},
        },
    };
    const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const P256_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

    let encode = || -> p256::pkcs8::der::Result<Zeroizing<Vec<u8>>> {
        let scalar = Zeroizing::new(secret.to_bytes());
        let point = secret.public_key().to_encoded_point(false);
        let private = OctetStringRef::new(scalar.as_slice())?;
        let parameters = ContextSpecific {
            tag_number: TagNumber::N0,
            tag_mode: TagMode::Explicit,
            value: P256_CURVE,
        };
        let public = ContextSpecific {
            tag_number: TagNumber::N1,
            tag_mode: TagMode::Explicit,
            value: BitStringRef::from_bytes(point.as_bytes())?,
        };
        let length = (1u8.encoded_len()?
            + private.encoded_len()?
            + parameters.encoded_len()?
            + public.encoded_len()?)?;
        // Fixed P-256 schema: 119 body bytes and the two-byte SEQUENCE header.
        let mut inner = Zeroizing::new([0u8; 121]);
        let mut writer = SliceWriter::new(&mut inner[..]);
        writer.sequence(length, |writer| {
            writer.encode(&1u8)?;
            writer.encode(&private)?;
            writer.encode(&parameters)?;
            writer.encode(&public)
        })?;
        let inner_der = writer.finish()?;
        let algorithm = AlgorithmIdentifierRef {
            oid: EC_PUBLIC_KEY,
            parameters: Some(AnyRef::new(Tag::ObjectIdentifier, P256_CURVE.as_bytes())?),
        };
        let info = PrivateKeyInfo::new(algorithm, inner_der);
        let length = usize::try_from(info.encoded_len()?)?;
        let mut output = Zeroizing::new(vec![0u8; length]);
        info.encode_to_slice(output.as_mut_slice())?;
        Ok(output)
    };
    encode().map_err(|_| ())
}

#[cfg(test)]
mod pkcs8_tests {
    use super::*;
    use p256::pkcs8::{
        PrivateKeyInfo,
        der::{Decode, Encode, Tag, asn1::AnyRef},
    };

    fn scalar_key(value: u8) -> P256SecretKey {
        let mut scalar = [0u8; 32];
        scalar[31] = value;
        P256SecretKey::from_slice(&scalar).expect("valid public test scalar")
    }

    // Independently specified SEC1/PKCS#8 encoding of scalar one and the
    // standard P-256 generator. Both inner namedCurve and publicKey are present.
    fn fixture() -> Vec<u8> {
        hex::decode(concat!(
            "308193020100301306072a8648ce3d020106082a8648ce3d0301070479",
            "30770201010420",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "a00a06082a8648ce3d030107a14403420004",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        ))
        .expect("literal DER fixture")
    }

    fn inner_body() -> Vec<u8> {
        let bytes = fixture();
        let info = PrivateKeyInfo::from_der(&bytes).expect("fixture PKCS#8");
        AnyRef::from_der(info.private_key)
            .expect("fixture SEC1 sequence")
            .value()
            .to_vec()
    }

    fn with_inner_der(inner: &[u8]) -> Vec<u8> {
        let bytes = fixture();
        let info = PrivateKeyInfo::from_der(&bytes).expect("fixture PKCS#8");
        PrivateKeyInfo::new(info.algorithm, inner)
            .to_der()
            .expect("encode outer container")
    }

    fn with_inner_body(body: &[u8]) -> Vec<u8> {
        let inner = AnyRef::new(Tag::Sequence, body)
            .expect("sequence value")
            .to_der()
            .expect("encode sequence");
        with_inner_der(&inner)
    }

    #[test]
    fn p256_pkcs8_export_matches_independent_generator_fixture() {
        let key = scalar_key(1);
        let expected = fixture();
        assert_eq!(expected.len(), 150);
        let exported = export_p256_pkcs8(&key).expect("export P-256 key");
        assert_eq!(exported.as_slice(), expected.as_slice());
        let imported = import_p256_pkcs8(&expected).expect("import external encoding");
        assert_eq!(imported.to_bytes(), key.to_bytes());
    }

    #[test]
    fn p256_pkcs8_accepts_omitted_optional_inner_fields() {
        let body = inner_body();
        // version and scalar occupy 37 bytes, the explicit curve field 12,
        // and the explicit public point 70.
        assert_eq!(body.len(), 119);
        for optional_fields in [Vec::new(), body[37..49].to_vec(), body[49..].to_vec()] {
            let mut candidate = body[..37].to_vec();
            candidate.extend_from_slice(&optional_fields);
            let imported = import_p256_pkcs8(&with_inner_body(&candidate))
                .expect("optional SEC1 fields may be absent");
            assert_eq!(imported.to_bytes(), scalar_key(1).to_bytes());
        }
    }

    #[test]
    fn p256_pkcs8_rejects_wrong_duplicate_and_out_of_order_inner_fields() {
        let body = inner_body();
        let mut wrong_curve = body.clone();
        wrong_curve[48] ^= 1;

        let mut duplicate_curve = body[..49].to_vec();
        duplicate_curve.extend_from_slice(&body[37..]);

        let mut reversed_fields = body[..37].to_vec();
        reversed_fields.extend_from_slice(&body[49..]);
        reversed_fields.extend_from_slice(&body[37..49]);

        let mut duplicate_public = body.clone();
        duplicate_public.extend_from_slice(&body[49..]);

        let mut null_curve = body[..37].to_vec();
        null_curve.extend_from_slice(&[0xa0, 0x02, 0x05, 0x00]);
        null_curve.extend_from_slice(&body[49..]);

        for (name, candidate) in [
            ("wrong curve OID", wrong_curve),
            ("duplicate curve", duplicate_curve),
            ("public before curve", reversed_fields),
            ("duplicate public", duplicate_public),
            ("NULL curve", null_curve),
        ] {
            assert!(
                import_p256_pkcs8(&with_inner_body(&candidate)).is_err(),
                "{name} must be rejected"
            );
        }
    }

    #[test]
    fn p256_pkcs8_rejects_noncanonical_trailing_and_wrong_version_der() {
        let mut outer_trailing = fixture();
        outer_trailing.push(0);
        assert!(import_p256_pkcs8(&outer_trailing).is_err());

        let mut body = inner_body();
        body.push(0);
        assert!(import_p256_pkcs8(&with_inner_body(&body)).is_err());

        let mut body = inner_body();
        body[2] = 2;
        assert!(import_p256_pkcs8(&with_inner_body(&body)).is_err());

        let body = inner_body();
        // DER requires the short length form for this 119-byte sequence.
        let mut overlong_length = vec![0x30, 0x81, 119];
        overlong_length.extend_from_slice(&body);
        assert!(import_p256_pkcs8(&with_inner_der(&overlong_length)).is_err());

        // PKCS#8 version 1 (v2) requires an outer publicKey field.
        let mut v2_without_public = fixture();
        assert_eq!(&v2_without_public[3..6], &[0x02, 0x01, 0x00]);
        v2_without_public[5] = 1;
        assert!(import_p256_pkcs8(&v2_without_public).is_err());
    }

    #[test]
    fn p256_pkcs8_rejects_mismatched_valid_inner_public_key() {
        let mut body = inner_body();
        let other = scalar_key(2).public_key().to_encoded_point(false);
        let start = body.len() - other.as_bytes().len();
        body[start..].copy_from_slice(other.as_bytes());
        assert!(
            import_p256_pkcs8(&with_inner_body(&body)).is_err(),
            "a valid curve point must still match the private scalar"
        );
    }

    #[test]
    fn p256_pkcs8_validates_outer_public_key_and_version_pairing() {
        let bytes = fixture();
        let info = PrivateKeyInfo::from_der(&bytes).expect("fixture PKCS#8");
        let matching = scalar_key(1).public_key().to_encoded_point(false);
        let mismatched = scalar_key(2).public_key().to_encoded_point(false);
        let make_v2 = |public: &[u8]| {
            PrivateKeyInfo {
                algorithm: info.algorithm,
                private_key: info.private_key,
                public_key: Some(public),
            }
            .to_der()
            .expect("encode PKCS#8 v2")
        };
        let mut valid = make_v2(matching.as_bytes());
        assert!(import_p256_pkcs8(&valid).is_ok());
        assert!(import_p256_pkcs8(&make_v2(mismatched.as_bytes())).is_err());

        assert_eq!(&valid[3..6], &[0x02, 0x01, 0x01]);
        valid[5] = 0;
        assert!(
            import_p256_pkcs8(&valid).is_err(),
            "PKCS#8 v1 cannot carry the outer publicKey field"
        );
    }
}
