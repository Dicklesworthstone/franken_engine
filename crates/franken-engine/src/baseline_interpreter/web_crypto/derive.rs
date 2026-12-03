//! Native WebCrypto key derivation with immutable key authority.
//!
//! Parameter conversion and snapshots finish before callback-free derivation.
//! Both raw bits and opaque derived keys preserve the complete input/PC label;
//! deriving a key neither reads entropy nor declassifies its secret material.

use super::ecdsa::P256KeyAlgorithm;
use super::keys::{
    HmacParameters, WEB_CRYPTO_USAGE_DERIVE_BITS, WEB_CRYPTO_USAGE_DERIVE_KEY, WebCryptoKeyKind,
    key_type_error, mask_partial_key_byte,
};
use super::*;
use crate::crypto_kdf_zeroized::{
    KdfError, PrfHash, hkdf_zeroized_with_checkpoint, pbkdf2_zeroized_with_checkpoint,
};

enum DerivationKind {
    Pbkdf2 { iterations: u32 },
    Hkdf { info: Zeroizing<Vec<u8>> },
}

enum DerivationParameters {
    Kdf {
        hash: WebCryptoHash,
        salt: Zeroizing<Vec<u8>>,
        kind: DerivationKind,
    },
    EcdhP256 {
        public: ObjectId,
    },
    X25519 {
        public: ObjectId,
    },
}

impl DerivationParameters {
    fn algorithm(&self) -> WebCryptoKeyAlgorithm {
        match self {
            Self::Kdf { kind, .. } => match kind {
                DerivationKind::Pbkdf2 { .. } => WebCryptoKeyAlgorithm::Pbkdf2,
                DerivationKind::Hkdf { .. } => WebCryptoKeyAlgorithm::Hkdf,
            },
            Self::EcdhP256 { .. } => WebCryptoKeyAlgorithm::EcdhP256,
            Self::X25519 { .. } => WebCryptoKeyAlgorithm::X25519,
        }
    }
}

enum DerivedKeyParameters {
    Hmac(HmacParameters),
    AesGcm { length: Option<u32> },
    AesCbc { length: Option<u32> },
    AesCtr { length: Option<u32> },
    AesKw { length: Option<u32> },
    Ed25519,
    X25519,
    EcdsaP256,
    EcdhP256,
    Pbkdf2,
    Hkdf,
}

fn derivation_hash(hash: WebCryptoHash) -> (PrfHash, usize) {
    match hash {
        WebCryptoHash::Sha1 => (PrfHash::Sha1, 20),
        WebCryptoHash::Sha256 => (PrfHash::Sha256, 32),
        WebCryptoHash::Sha384 => (PrfHash::Sha384, 48),
        WebCryptoHash::Sha512 => (PrfHash::Sha512, 64),
    }
}

impl InterpreterCore {
    fn web_crypto_derivation_integer(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> Result<u32, InterpreterError> {
        self.json_observe_reachable_value(&value)?;
        let number = self.conversion_to_number(Some(module), value, false)?;
        self.observe_scoped_callback_result()?;
        let integer = number.trunc();
        if !number.is_finite() || integer < 0.0 || integer > f64::from(u32::MAX) {
            return Err(key_type_error(
                "an unsigned 32-bit derivation length or iteration count",
            ));
        }
        Ok(integer as u32)
    }

    fn web_crypto_derivation_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<DerivationParameters, InterpreterError> {
        let kind = self.web_crypto_key_algorithm_name(module, algorithm, scratch)?;
        if matches!(kind, WebCryptoKeyKind::Ecdh | WebCryptoKeyKind::X25519) {
            if !algorithm.is_object_like() {
                return Err(key_type_error(
                    "a key agreement algorithm dictionary with a public key",
                ));
            }
            // Dictionary conversion authenticates and roots the peer before
            // any deriveKey target getters run. Its lifecycle label belongs
            // to both successful results and later validation failures.
            let public = self.web_crypto_key_property(module, algorithm, "public")?;
            let public = self.web_crypto_require_key(&public)?;
            return Ok(if kind == WebCryptoKeyKind::X25519 {
                DerivationParameters::X25519 { public }
            } else {
                DerivationParameters::EcdhP256 { public }
            });
        }
        if !matches!(kind, WebCryptoKeyKind::Pbkdf2 | WebCryptoKeyKind::Hkdf) {
            return Err(self.web_crypto_dom_error(
                "NotSupportedError",
                "Algorithm does not support key derivation",
            ));
        }
        if !algorithm.is_object_like() {
            return Err(key_type_error("a key derivation algorithm dictionary"));
        }

        // WebIDL converts inherited name first, then the own dictionary
        // members in lexical order. A nested hash dictionary is converted
        // here and normalized only after every outer member has converted.
        let hash = self.web_crypto_key_property(module, algorithm, "hash")?;
        if matches!(hash, Value::Undefined) {
            return Err(key_type_error("a key derivation dictionary with a hash"));
        }
        let hash = self.web_crypto_algorithm_identifier(module, hash, scratch)?;
        if hash.is_object_like() {
            let name = self.web_crypto_key_property(module, &hash, "name")?;
            if matches!(name, Value::Undefined) {
                return Err(key_type_error("a hash algorithm dictionary with a name"));
            }
            self.web_crypto_key_string(module, name, scratch)?;
        }
        let mut iterations = 0;
        let info = if kind == WebCryptoKeyKind::Hkdf {
            let info = self.web_crypto_key_property(module, algorithm, "info")?;
            self.web_crypto_validate_buffer_source(&info)?;
            Some(info)
        } else {
            let value = self.web_crypto_key_property(module, algorithm, "iterations")?;
            if matches!(value, Value::Undefined) {
                return Err(key_type_error("a PBKDF2 dictionary with iterations"));
            }
            iterations = self.web_crypto_derivation_integer(module, value)?;
            None
        };
        let salt = self.web_crypto_key_property(module, algorithm, "salt")?;
        self.web_crypto_validate_buffer_source(&salt)?;
        let hash = self.web_crypto_normalize_hash(module, hash)?;

        // Source dictionary coercions can mutate either BufferSource. Its
        // final snapshots must precede deriveKey's separate target getters.
        let salt = self.web_crypto_snapshot_buffer_source(&salt, scratch)?;
        let kind = match info {
            Some(info) => DerivationKind::Hkdf {
                info: self.web_crypto_snapshot_buffer_source(&info, scratch)?,
            },
            None => DerivationKind::Pbkdf2 { iterations },
        };
        Ok(DerivationParameters::Kdf { hash, salt, kind })
    }

    fn web_crypto_derived_key_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        for_length: bool,
        scratch: &mut u64,
    ) -> Result<DerivedKeyParameters, InterpreterError> {
        match self.web_crypto_key_algorithm_name(module, algorithm, scratch)? {
            WebCryptoKeyKind::Hmac => self
                .web_crypto_hmac_parameters(module, algorithm.clone(), scratch)
                .map(DerivedKeyParameters::Hmac),
            WebCryptoKeyKind::AesGcm => Ok(DerivedKeyParameters::AesGcm {
                // AES import uses Algorithm; only get-key-length uses
                // AesDerivedKeyParams. Reading length in the first pass is
                // observable and would incorrectly rerun guest getters.
                length: if for_length {
                    Some(self.web_crypto_aes_key_length(module, algorithm)?)
                } else {
                    None
                },
            }),
            WebCryptoKeyKind::AesCbc => Ok(DerivedKeyParameters::AesCbc {
                length: if for_length {
                    Some(self.web_crypto_aes_key_length(module, algorithm)?)
                } else {
                    None
                },
            }),
            WebCryptoKeyKind::AesCtr => Ok(DerivedKeyParameters::AesCtr {
                length: if for_length {
                    Some(self.web_crypto_aes_key_length(module, algorithm)?)
                } else {
                    None
                },
            }),
            WebCryptoKeyKind::AesKw => Ok(DerivedKeyParameters::AesKw {
                length: if for_length {
                    Some(self.web_crypto_aes_key_length(module, algorithm)?)
                } else {
                    None
                },
            }),
            WebCryptoKeyKind::Pbkdf2 => Ok(DerivedKeyParameters::Pbkdf2),
            WebCryptoKeyKind::Hkdf => Ok(DerivedKeyParameters::Hkdf),
            WebCryptoKeyKind::Ecdsa => {
                if for_length {
                    Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "ECDSA does not support derived key lengths",
                    ))
                } else {
                    self.web_crypto_p256_named_curve(module, algorithm, scratch)?;
                    Ok(DerivedKeyParameters::EcdsaP256)
                }
            }
            WebCryptoKeyKind::Ecdh => {
                if for_length {
                    Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "ECDH does not support derived key lengths",
                    ))
                } else {
                    self.web_crypto_p256_named_curve(module, algorithm, scratch)?;
                    Ok(DerivedKeyParameters::EcdhP256)
                }
            }
            WebCryptoKeyKind::Ed25519 => {
                if for_length {
                    Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "Ed25519 does not support derived key lengths",
                    ))
                } else {
                    // importKey normalization succeeds before the independent
                    // get-key-length normalization rereads the algorithm.
                    Ok(DerivedKeyParameters::Ed25519)
                }
            }
            WebCryptoKeyKind::X25519 => {
                if for_length {
                    Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "X25519 does not support derived key lengths",
                    ))
                } else {
                    Ok(DerivedKeyParameters::X25519)
                }
            }
        }
    }

    fn web_crypto_derived_key_length(
        &mut self,
        parameters: &DerivedKeyParameters,
    ) -> Result<Option<u32>, InterpreterError> {
        match parameters {
            DerivedKeyParameters::Hmac(parameters) => {
                let default_length = match parameters.hash {
                    WebCryptoHash::Sha1 | WebCryptoHash::Sha256 => 512,
                    WebCryptoHash::Sha384 | WebCryptoHash::Sha512 => 1024,
                };
                let length = parameters.length.unwrap_or(default_length);
                if length == 0 {
                    return Err(key_type_error("a nonzero derived HMAC key length"));
                }
                Ok(Some(length))
            }
            DerivedKeyParameters::AesGcm {
                length: Some(length),
            }
            | DerivedKeyParameters::AesCbc {
                length: Some(length),
            }
            | DerivedKeyParameters::AesCtr {
                length: Some(length),
            } => {
                if !matches!(length, 128 | 192 | 256) {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "AES key length must be 128, 192 or 256 bits",
                    ));
                }
                Ok(Some(*length))
            }
            DerivedKeyParameters::AesKw {
                length: Some(length),
            } => {
                if !matches!(length, 128 | 192 | 256) {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "AES-KW key length must be 128, 192 or 256 bits",
                    ));
                }
                Ok(Some(*length))
            }
            DerivedKeyParameters::Pbkdf2 | DerivedKeyParameters::Hkdf => Ok(None),
            DerivedKeyParameters::Ed25519
            | DerivedKeyParameters::X25519
            | DerivedKeyParameters::EcdsaP256
            | DerivedKeyParameters::EcdhP256 => Err(self.web_crypto_dom_error(
                "NotSupportedError",
                "Asymmetric keys do not support derived key lengths",
            )),
            DerivedKeyParameters::AesGcm { length: None }
            | DerivedKeyParameters::AesCbc { length: None }
            | DerivedKeyParameters::AesCtr { length: None }
            | DerivedKeyParameters::AesKw { length: None } => {
                Err(InterpreterError::InternalError {
                    details: "missing normalized derived AES key length".to_string(),
                })
            }
        }
    }

    fn web_crypto_derived_key_output(
        &mut self,
        parameters: DerivedKeyParameters,
        mut material: Zeroizing<Vec<u8>>,
        extractable: bool,
        usages: u8,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let algorithm = match parameters {
            DerivedKeyParameters::Hmac(parameters) => {
                if parameters.length == Some(0) {
                    return Err(
                        self.web_crypto_dom_error("DataError", "HMAC key length must not be zero")
                    );
                }
                self.web_crypto_validate_hmac_usages(usages)?;
                let available = u32::try_from(material.len().saturating_mul(8))
                    .map_err(|_| self.web_crypto_dom_error("DataError", "HMAC key is too large"))?;
                if available == 0 {
                    return Err(self
                        .web_crypto_dom_error("DataError", "HMAC key material must not be empty"));
                }
                let length_bits = parameters.length.unwrap_or(available);
                if length_bits > available || available - length_bits >= 8 {
                    return Err(self.web_crypto_dom_error("DataError", "Invalid HMAC key length"));
                }
                mask_partial_key_byte(&mut material, length_bits);
                WebCryptoKeyAlgorithm::Hmac {
                    hash: parameters.hash,
                    length_bits,
                }
            }
            parameters @ (DerivedKeyParameters::AesGcm { .. }
            | DerivedKeyParameters::AesCbc { .. }
            | DerivedKeyParameters::AesCtr { .. }) => {
                self.web_crypto_validate_aes_usages(usages)?;
                if !matches!(material.len(), 16 | 24 | 32) {
                    return Err(self.web_crypto_dom_error(
                        "DataError",
                        "AES key must contain 128, 192 or 256 bits",
                    ));
                }
                let length_bits = (material.len() as u32) * 8;
                match parameters {
                    DerivedKeyParameters::AesCbc { .. } => {
                        WebCryptoKeyAlgorithm::AesCbc { length_bits }
                    }
                    DerivedKeyParameters::AesCtr { .. } => {
                        WebCryptoKeyAlgorithm::AesCtr { length_bits }
                    }
                    _ => WebCryptoKeyAlgorithm::AesGcm { length_bits },
                }
            }
            DerivedKeyParameters::AesKw { .. } => {
                self.web_crypto_validate_aes_kw_usages(usages)?;
                if !matches!(material.len(), 16 | 24 | 32) {
                    return Err(self.web_crypto_dom_error(
                        "DataError",
                        "AES-KW key must contain 128, 192 or 256 bits",
                    ));
                }
                WebCryptoKeyAlgorithm::AesKw {
                    length_bits: (material.len() as u32) * 8,
                }
            }
            DerivedKeyParameters::EcdsaP256 | DerivedKeyParameters::EcdhP256 => {
                let algorithm = if matches!(parameters, DerivedKeyParameters::EcdsaP256) {
                    P256KeyAlgorithm::Ecdsa
                } else {
                    P256KeyAlgorithm::Ecdh
                };
                let mut scratch = 0;
                let result = self.finish_web_crypto_p256_import(
                    algorithm,
                    material,
                    "raw",
                    extractable,
                    usages,
                    &mut scratch,
                );
                self.json_release_temporary(scratch);
                return result.map(|(key, _)| key);
            }
            DerivedKeyParameters::Ed25519 => {
                return self
                    .publish_web_crypto_ed25519_key(
                        WebCryptoKeyType::Public,
                        material,
                        extractable,
                        usages,
                    )
                    .map(|(key, _)| key);
            }
            DerivedKeyParameters::X25519 => {
                return self
                    .publish_web_crypto_x25519_key(
                        WebCryptoKeyType::Public,
                        material,
                        extractable,
                        usages,
                    )
                    .map(|(key, _)| key);
            }
            DerivedKeyParameters::Pbkdf2 | DerivedKeyParameters::Hkdf => {
                self.web_crypto_validate_derivation_usages(usages)?;
                if extractable {
                    return Err(self.web_crypto_dom_error(
                        "SyntaxError",
                        "Derivation base keys must not be extractable",
                    ));
                }
                if matches!(parameters, DerivedKeyParameters::Pbkdf2) {
                    WebCryptoKeyAlgorithm::Pbkdf2
                } else {
                    WebCryptoKeyAlgorithm::Hkdf
                }
            }
        };
        self.web_crypto_require_nonempty_usages(usages)?;
        self.alloc_web_crypto_key(
            algorithm,
            WebCryptoKeyType::Secret,
            material,
            extractable,
            usages,
            label.clone(),
        )
    }

    fn web_crypto_derivation_error(
        &mut self,
        error: KdfError<InterpreterError>,
    ) -> InterpreterError {
        match error {
            KdfError::InvalidIterations => {
                self.web_crypto_dom_error("OperationError", "PBKDF2 iterations must be nonzero")
            }
            KdfError::InvalidLength => {
                self.web_crypto_dom_error("OperationError", "Invalid derivation output length")
            }
            KdfError::Interrupted(error) => error,
        }
    }

    fn preflight_web_crypto_derived_key(
        &mut self,
        parameters: &DerivedKeyParameters,
    ) -> Result<(), InterpreterError> {
        self.ensure_builtin_prototype("CryptoKey")?;
        let publication_objects = if matches!(parameters, DerivedKeyParameters::Hmac(_)) {
            4
        } else {
            3
        };
        let requested_objects = self
            .heap_object_count_u32()
            .saturating_add(publication_objects);
        if requested_objects > self.config.max_heap_objects {
            return Err(self.memory_budget_error(self.estimated_memory_bytes, requested_objects));
        }
        Ok(())
    }

    pub(super) fn prepare_web_crypto_derive(
        &mut self,
        module: &Ir3Module,
        method: &str,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        let derive_key = method == "deriveKey";
        if args.count < if derive_key { 5 } else { 2 } {
            return Err(self.web_crypto_missing_args(if derive_key {
                "Five deriveKey arguments are required"
            } else {
                "Algorithm and base key arguments are required"
            }));
        }
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let key = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([key.clone()]);
        let key = self.web_crypto_require_key(&key)?;
        let (target, extractable, target_usages, mut length) = if derive_key {
            let target = self.web_crypto_algorithm_identifier(
                module,
                self.arg_or_undefined(args, 2)?,
                scratch,
            )?;
            let extractable = self.arg_or_undefined(args, 3)?;
            self.json_observe_reachable_value(&extractable)?;
            let usages =
                self.web_crypto_key_usages(module, self.arg_or_undefined(args, 4)?, scratch)?;
            (Some(target), extractable.is_truthy(), usages, None)
        } else {
            let length = self.arg_or_undefined(args, 2)?;
            self.json_observe_reachable_value(&length)?;
            let length = if matches!(length, Value::Undefined | Value::Null) {
                None
            } else {
                Some(self.web_crypto_derivation_integer(module, length)?)
            };
            (None, false, 0, length)
        };
        let parameters = self.web_crypto_derivation_parameters(module, &algorithm, scratch)?;
        let target = if let Some(target) = target {
            // These are independent normalizations. Guest getters may change
            // the target's name, hash or length between the two passes.
            let import = self.web_crypto_derived_key_parameters(module, &target, false, scratch)?;
            let length = self.web_crypto_derived_key_parameters(module, &target, true, scratch)?;
            Some((import, length))
        } else {
            None
        };

        let (key_algorithm, _, key_usages) = self.web_crypto_key_metadata(key)?;
        let required_usage = if derive_key {
            WEB_CRYPTO_USAGE_DERIVE_KEY
        } else {
            WEB_CRYPTO_USAGE_DERIVE_BITS
        };
        if key_algorithm != parameters.algorithm() || key_usages & required_usage == 0 {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey does not permit this derivation operation",
            ));
        }
        if let Some((_, parameters)) = &target {
            length = self.web_crypto_derived_key_length(parameters)?;
        }
        let (hash, salt, kind) = match parameters {
            parameters @ (DerivationParameters::EcdhP256 { public }
            | DerivationParameters::X25519 { public }) => {
                // Key agreement supports null length and partial bytes. Keep
                // the PBKDF2/HKDF byte-alignment rule local to those KDFs.
                if let Some((import, _)) = &target {
                    self.preflight_web_crypto_derived_key(import)?;
                }
                let output = if matches!(parameters, DerivationParameters::X25519 { .. }) {
                    self.web_crypto_x25519_bits(key, public, length, scratch)?
                } else {
                    self.web_crypto_ecdh_bits(key, public, length, scratch)?
                };
                let label = self.json_parse_context_label()?;
                let value = if let Some((import, _)) = target {
                    self.web_crypto_derived_key_output(
                        import,
                        output,
                        extractable,
                        target_usages,
                        &label,
                    )?
                } else {
                    self.web_crypto_output_buffer(&output, &label)?
                };
                return Ok((value, label));
            }
            DerivationParameters::Kdf { hash, salt, kind } => (hash, salt, kind),
        };
        let Some(length) = length.filter(|length| length % 8 == 0) else {
            return Err(self.web_crypto_dom_error(
                "OperationError",
                "Derivation length must be non-null and a multiple of eight",
            ));
        };
        if matches!(kind, DerivationKind::Pbkdf2 { iterations: 0 }) {
            return Err(
                self.web_crypto_dom_error("OperationError", "PBKDF2 iterations must be nonzero")
            );
        }
        let output_length = usize::try_from(length / 8).map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Derived output is too large")
        })?;
        let (hash, hash_length) = derivation_hash(hash);
        if matches!(kind, DerivationKind::Hkdf { .. }) && output_length > 255 * hash_length {
            return Err(
                self.web_crypto_dom_error("OperationError", "HKDF output exceeds 255 hash blocks")
            );
        }

        // Only authenticated native slots authorize access to material.
        // Zero-length derivations need no key copy, but still retain the key's
        // lifecycle label observed by the initial brand check.
        let material = if output_length == 0 {
            Zeroizing::new(Vec::new())
        } else {
            self.web_crypto_key_material_snapshot(key, scratch)?
        };
        let blocks = output_length.div_ceil(hash_length) as u64;
        let work = if output_length == 0 {
            1
        } else {
            let key_work = Self::crypto_byte_work(material.len());
            let salt_work = Self::crypto_byte_work(salt.len());
            match &kind {
                DerivationKind::Pbkdf2 { iterations } => key_work.saturating_add(
                    blocks.saturating_mul(
                        u64::from(*iterations)
                            .saturating_mul(2)
                            .saturating_add(salt_work)
                            .saturating_add(1),
                    ),
                ),
                DerivationKind::Hkdf { info } => key_work
                    .saturating_add(salt_work)
                    .saturating_add(2)
                    .saturating_add(
                        blocks.saturating_mul(Self::crypto_byte_work(info.len()).saturating_add(2)),
                    ),
            }
        };
        // This O(1) admission prevents adversarial iteration counts from
        // spending unbounded time even checking the work budget. Checkpoints
        // inside the leaf additionally observe cancellation every 128 rounds.
        self.charge_crypto_work(work)?;
        let label = self.json_parse_context_label()?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            (output_length as u64)
                .saturating_add(4096)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
        )?;
        self.check_temporary_memory_budget(
            (output_length as u64)
                .saturating_add(CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES.saturating_mul(2))
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(12)),
        )?;
        if let Some((import, _)) = &target {
            self.preflight_web_crypto_derived_key(import)?;
        }
        self.web_crypto_charge_bytes(output_length)?;
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(output_length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        output.resize(output_length, 0);
        let result = match &kind {
            DerivationKind::Pbkdf2 { iterations } => pbkdf2_zeroized_with_checkpoint(
                hash,
                &material,
                &salt,
                *iterations,
                &mut output,
                || self.json_charge_work(),
            ),
            DerivationKind::Hkdf { info } => {
                hkdf_zeroized_with_checkpoint(hash, &material, &salt, info, &mut output, || {
                    self.json_charge_work()
                })
            }
        };
        result.map_err(|error| self.web_crypto_derivation_error(error))?;
        self.json_charge_work()?;
        let value = if let Some((import, _)) = target {
            self.web_crypto_derived_key_output(import, output, extractable, target_usages, &label)?
        } else {
            self.web_crypto_output_buffer(&output, &label)?
        };
        Ok((value, label))
    }
}
