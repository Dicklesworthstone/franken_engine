//! Native X25519 key agreement and complete opaque-key lifecycle.
//!
//! Entropy is journaled only by generateKey. Imports, agreement, cloning and
//! wrapping preserve native authority and the joined key/peer/control label.
//! Private encodings and shared secrets stay in zeroizing owners throughout.

use super::keys::{WebCryptoJwkRestrictions, key_usage_names, mask_partial_key_byte};
use super::*;
use crate::crypto_x25519::{
    x25519_export_pkcs8, x25519_export_spki, x25519_import_pkcs8, x25519_import_spki,
    x25519_public_key, x25519_shared_secret,
};
use base64::Engine as _;
use subtle::ConstantTimeEq;

const X25519_TEMPORARY_BYTES: u64 = 4096;
const X25519_ARITHMETIC_WORK_BYTES: usize = 8192;

pub(super) struct X25519Jwk<'a> {
    pub(super) key_type: Option<&'a str>,
    pub(super) curve: Option<&'a str>,
    pub(super) public: Option<&'a str>,
    pub(super) private: Option<&'a str>,
    pub(super) is_private: bool,
}

struct X25519ExportJwk {
    public: Zeroizing<String>,
    private: Option<Zeroizing<String>>,
    usages: u8,
    extractable: bool,
}

impl InterpreterCore {
    pub(super) fn web_crypto_validate_x25519_usages(
        &mut self,
        key_type: WebCryptoKeyType,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        match key_type {
            WebCryptoKeyType::Private => self.web_crypto_validate_derivation_usages(usages),
            WebCryptoKeyType::Public if usages == 0 => Ok(()),
            WebCryptoKeyType::Public => Err(self
                .web_crypto_dom_error("SyntaxError", "X25519 public keys must have empty usages")),
            WebCryptoKeyType::Secret => Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "X25519 requires a public or private key",
            )),
        }
    }

    pub(super) fn publish_web_crypto_x25519_key(
        &mut self,
        key_type: WebCryptoKeyType,
        material: Zeroizing<Vec<u8>>,
        extractable: bool,
        usages: u8,
    ) -> Result<(Value, Label), InterpreterError> {
        self.web_crypto_validate_x25519_usages(key_type, usages)?;
        if material.len() != 32 {
            return Err(self.web_crypto_dom_error("DataError", "X25519 keys require 32 bytes"));
        }
        if key_type == WebCryptoKeyType::Private {
            self.web_crypto_require_nonempty_usages(usages)?;
        }
        let label = self.json_parse_context_label()?;
        let key = self.alloc_web_crypto_key(
            WebCryptoKeyAlgorithm::X25519,
            key_type,
            material,
            extractable,
            usages,
            label.clone(),
        )?;
        Ok((key, label))
    }

    pub(super) fn finish_web_crypto_x25519_import(
        &mut self,
        material: Zeroizing<Vec<u8>>,
        format: &str,
        extractable: bool,
        usages: u8,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        self.reserve_web_crypto_key_temporary(scratch, X25519_TEMPORARY_BYTES)?;
        self.web_crypto_charge_bytes(material.len())?;
        let (key_type, material) = match format {
            "raw" => (WebCryptoKeyType::Public, material),
            "spki" => {
                let public = Zeroizing::new(x25519_import_spki(&material).map_err(|_| {
                    self.web_crypto_dom_error("DataError", "Invalid X25519 public key encoding")
                })?);
                (WebCryptoKeyType::Public, Zeroizing::new(public.to_vec()))
            }
            "pkcs8" => {
                self.web_crypto_charge_bytes(X25519_ARITHMETIC_WORK_BYTES)?;
                let private = x25519_import_pkcs8(&material).map_err(|_| {
                    self.web_crypto_dom_error("DataError", "Invalid X25519 private key encoding")
                })?;
                (WebCryptoKeyType::Private, Zeroizing::new(private.to_vec()))
            }
            _ => {
                return Err(
                    self.web_crypto_dom_error("NotSupportedError", "Unsupported X25519 key format")
                );
            }
        };
        self.json_charge_work()?;
        self.publish_web_crypto_x25519_key(key_type, material, extractable, usages)
    }

    fn web_crypto_x25519_jwk_bytes(
        &mut self,
        encoded: Option<&str>,
    ) -> Result<Zeroizing<[u8; 32]>, InterpreterError> {
        let Some(encoded) = encoded.filter(|encoded| encoded.len() == 43) else {
            return Err(self.web_crypto_dom_error("DataError", "Invalid X25519 JWK key material"));
        };
        self.web_crypto_charge_bytes(encoded.len())?;
        // Own the destination before a partial decode can fail.
        let mut bytes = Zeroizing::new([0; 32]);
        let length = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode_slice(encoded, bytes.as_mut_slice())
            .map_err(|_| {
                self.web_crypto_dom_error("DataError", "Invalid X25519 JWK key material")
            })?;
        if length != 32 {
            return Err(self.web_crypto_dom_error("DataError", "Invalid X25519 JWK key material"));
        }
        Ok(bytes)
    }

    pub(super) fn finish_web_crypto_x25519_jwk_import(
        &mut self,
        jwk: X25519Jwk<'_>,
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
        self.web_crypto_validate_x25519_usages(key_type, usages)?;
        if jwk.key_type != Some("OKP") || jwk.curve != Some("X25519") {
            return Err(self.web_crypto_dom_error("DataError", "Invalid X25519 JWK key type"));
        }
        self.validate_web_crypto_jwk_restrictions(
            WebCryptoKeyAlgorithm::X25519,
            restrictions,
            extractable,
            usages,
        )?;
        self.reserve_web_crypto_key_temporary(scratch, X25519_TEMPORARY_BYTES)?;
        let public = self.web_crypto_x25519_jwk_bytes(jwk.public)?;
        let material = if jwk.is_private {
            let private = self.web_crypto_x25519_jwk_bytes(jwk.private)?;
            self.web_crypto_charge_bytes(X25519_ARITHMETIC_WORK_BYTES)?;
            let derived = Zeroizing::new(x25519_public_key(&private));
            if !bool::from(derived.as_slice().ct_eq(public.as_slice())) {
                return Err(self.web_crypto_dom_error(
                    "DataError",
                    "X25519 private and public JWK material do not match",
                ));
            }
            Zeroizing::new(private.to_vec())
        } else {
            Zeroizing::new(public.to_vec())
        };
        self.json_charge_work()?;
        self.publish_web_crypto_x25519_key(key_type, material, extractable, usages)
    }

    pub(super) fn generate_web_crypto_x25519_key_pair(
        &mut self,
        extractable: bool,
        usages: u8,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        self.web_crypto_validate_derivation_usages(usages)?;
        // Reject an unusable private key before consuming journaled entropy.
        self.web_crypto_require_nonempty_usages(usages)?;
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
            X25519_TEMPORARY_BYTES
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(8)),
        )?;
        self.check_temporary_memory_budget(
            CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES
                .saturating_mul(7)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(24)),
        )?;
        self.web_crypto_charge_bytes(X25519_ARITHMETIC_WORK_BYTES)?;
        let private = match self.perform_random_read_effect(32) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(()) => {
                return Err(self.web_crypto_dom_error(
                    "OperationError",
                    "Cryptographic random source unavailable",
                ));
            }
        };
        self.json_charge_work()?;
        let raw: &[u8; 32] = private.as_slice().try_into().map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid X25519 entropy result")
        })?;
        let public = Zeroizing::new(x25519_public_key(raw));
        self.json_charge_work()?;
        let pins = self.gc_pin_network_values(std::iter::empty());
        let result = (|| {
            let public_key = self.alloc_web_crypto_key(
                WebCryptoKeyAlgorithm::X25519,
                WebCryptoKeyType::Public,
                Zeroizing::new(public.to_vec()),
                true,
                0,
                label.clone(),
            )?;
            self.gc_pin_network_values([public_key.clone()]);
            let private_key = self.alloc_web_crypto_key(
                WebCryptoKeyAlgorithm::X25519,
                WebCryptoKeyType::Private,
                private,
                extractable,
                usages,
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

    pub(super) fn web_crypto_x25519_bits(
        &mut self,
        key: ObjectId,
        peer: ObjectId,
        length: Option<u32>,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        if self.web_crypto_key_metadata(key)?.0 != WebCryptoKeyAlgorithm::X25519
            || self.web_crypto_key_type(key)? != WebCryptoKeyType::Private
            || self.web_crypto_key_metadata(peer)?.0 != WebCryptoKeyAlgorithm::X25519
            || self.web_crypto_key_type(peer)? != WebCryptoKeyType::Public
        {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "X25519 requires a private base and an X25519 public peer",
            ));
        }
        let length = length.unwrap_or(256);
        if length > 256 {
            return Err(
                self.web_crypto_dom_error("OperationError", "X25519 output exceeds 256 bits")
            );
        }
        let label = self.json_parse_context_label()?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            X25519_TEMPORARY_BYTES
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
        )?;
        self.check_temporary_memory_budget(
            CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES
                .saturating_mul(2)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(12))
                .saturating_add(32),
        )?;
        self.web_crypto_charge_bytes(X25519_ARITHMETIC_WORK_BYTES)?;
        let private = self.web_crypto_key_material_snapshot(key, scratch)?;
        let public = self.web_crypto_key_material_snapshot(peer, scratch)?;
        let private: &[u8; 32] = private.as_slice().try_into().map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid native X25519 private key")
        })?;
        let public: &[u8; 32] = public.as_slice().try_into().map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid native X25519 public key")
        })?;
        // RFC 7748's constant-time all-zero check precedes truncation even
        // when length is zero. Low-order public keys must never yield a key.
        let shared = x25519_shared_secret(private, public).map_err(|_| {
            self.web_crypto_dom_error(
                "OperationError",
                "X25519 peer yields an all-zero shared secret",
            )
        })?;
        let byte_length = length.div_ceil(8) as usize;
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(byte_length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        output.extend_from_slice(&shared[..byte_length]);
        mask_partial_key_byte(&mut output, length);
        self.json_charge_work()?;
        Ok(output)
    }

    fn web_crypto_x25519_export_metadata(
        &mut self,
        key: ObjectId,
    ) -> Result<(WebCryptoKeyType, bool, u8), InterpreterError> {
        let (algorithm, extractable, usages) = self.web_crypto_key_metadata(key)?;
        let key_type = self.web_crypto_key_type(key)?;
        if algorithm != WebCryptoKeyAlgorithm::X25519
            || !matches!(
                key_type,
                WebCryptoKeyType::Public | WebCryptoKeyType::Private
            )
        {
            return Err(self.web_crypto_dom_error("OperationError", "Invalid native X25519 key"));
        }
        if !extractable {
            return Err(
                self.web_crypto_dom_error("InvalidAccessError", "CryptoKey is not extractable")
            );
        }
        Ok((key_type, extractable, usages))
    }

    fn web_crypto_x25519_jwk_fields(
        &mut self,
        key: ObjectId,
        scratch: &mut u64,
    ) -> Result<X25519ExportJwk, InterpreterError> {
        let (key_type, extractable, usages) = self.web_crypto_x25519_export_metadata(key)?;
        self.reserve_web_crypto_key_temporary(scratch, X25519_TEMPORARY_BYTES)?;
        self.web_crypto_charge_bytes(X25519_ARITHMETIC_WORK_BYTES)?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let material: &[u8; 32] = material.as_slice().try_into().map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid native X25519 key")
        })?;
        let (public, private) = if key_type == WebCryptoKeyType::Private {
            (
                Zeroizing::new(x25519_public_key(material)),
                Some(Zeroizing::new(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(material),
                )),
            )
        } else {
            (Zeroizing::new(*material), None)
        };
        let public = Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.as_slice()),
        );
        self.json_charge_work()?;
        Ok(X25519ExportJwk {
            public,
            private,
            usages,
            extractable,
        })
    }

    pub(super) fn web_crypto_x25519_export_bytes(
        &mut self,
        key: ObjectId,
        format: &str,
        pad_jwk: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let (key_type, _, _) = self.web_crypto_x25519_export_metadata(key)?;
        if matches!(format, "raw" | "spki") && key_type != WebCryptoKeyType::Public
            || format == "pkcs8" && key_type != WebCryptoKeyType::Private
        {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey type does not support the requested export format",
            ));
        }
        if format == "jwk" {
            let fields = self.web_crypto_x25519_jwk_fields(key, scratch)?;
            const CAPACITY: usize = 384;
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
                bytes.push(b'\"');
                bytes.extend_from_slice(usage.as_bytes());
                bytes.push(b'\"');
            }
            bytes.extend_from_slice(b"],\"ext\":true,\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"");
            bytes.extend_from_slice(fields.public.as_bytes());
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
        self.reserve_web_crypto_key_temporary(scratch, X25519_TEMPORARY_BYTES)?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let raw: &[u8; 32] = material.as_slice().try_into().map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid native X25519 key")
        })?;
        self.web_crypto_charge_bytes(64)?;
        let bytes = match format {
            "raw" => material,
            "spki" => Zeroizing::new(x25519_export_spki(raw).map_err(|_| {
                self.web_crypto_dom_error("OperationError", "X25519 public key export failed")
            })?),
            "pkcs8" => x25519_export_pkcs8(raw).map_err(|_| {
                self.web_crypto_dom_error("OperationError", "X25519 private key export failed")
            })?,
            _ => {
                return Err(
                    self.web_crypto_dom_error("NotSupportedError", "Unsupported X25519 key format")
                );
            }
        };
        self.json_charge_work()?;
        Ok(bytes)
    }

    pub(super) fn export_web_crypto_x25519_key(
        &mut self,
        key: ObjectId,
        format: &str,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if format != "jwk" {
            let bytes = self.web_crypto_x25519_export_bytes(key, format, false, scratch)?;
            let label = self.json_parse_context_label()?;
            let value = self.web_crypto_output_buffer(&bytes, &label)?;
            return Ok((value, label));
        }
        let fields = self.web_crypto_x25519_jwk_fields(key, scratch)?;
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
            ("kty", Value::str("OKP")),
            ("crv", Value::str("X25519")),
            ("x", Value::str(fields.public.as_str())),
        ];
        if let Some(private) = fields.private {
            properties.push(("d", Value::str(private.as_str())));
        }
        let jwk = self.alloc_object_with_properties(&properties)?;
        self.join_object_mutation_label(jwk, &label)?;
        Ok((Value::Object(jwk), label))
    }
}
