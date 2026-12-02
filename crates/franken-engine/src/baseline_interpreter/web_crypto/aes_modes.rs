//! Native WebCrypto encryption modes share argument conversion and key authority.
//!
//! The byte primitives cannot invoke guest code. CBC and CTR retain the full
//! key/input/parameter/PC label, including on invalid-padding failures; neither
//! unauthenticated mode is a declassification or authenticity boundary.

use super::aes_gcm::AesGcmParameters;
use super::keys::{
    WEB_CRYPTO_USAGE_DECRYPT, WEB_CRYPTO_USAGE_ENCRYPT, WebCryptoKeyKind, key_type_error,
};
use super::*;
use crate::crypto_aes_modes::{self, AesModeError};

pub(super) enum CipherParameters {
    Gcm(AesGcmParameters),
    Cbc {
        iv: Zeroizing<Vec<u8>>,
    },
    Ctr {
        counter: Zeroizing<Vec<u8>>,
        length: u8,
    },
}

impl CipherParameters {
    pub(super) fn matches_key(&self, algorithm: WebCryptoKeyAlgorithm) -> bool {
        matches!(
            (self, algorithm),
            (Self::Gcm(_), WebCryptoKeyAlgorithm::AesGcm { .. })
                | (Self::Cbc { .. }, WebCryptoKeyAlgorithm::AesCbc { .. })
                | (Self::Ctr { .. }, WebCryptoKeyAlgorithm::AesCtr { .. })
        )
    }
}

impl InterpreterCore {
    pub(super) fn web_crypto_cipher_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<CipherParameters, InterpreterError> {
        // Name is normalized once per operation. In particular, dispatch
        // must not re-read a guest getter to choose a mode after conversion.
        match self.web_crypto_key_algorithm_name(module, algorithm, scratch)? {
            WebCryptoKeyKind::AesGcm => self
                .web_crypto_aes_gcm_parameters(module, algorithm, scratch)
                .map(CipherParameters::Gcm),
            WebCryptoKeyKind::AesCbc => {
                if !algorithm.is_object_like() {
                    return Err(key_type_error("an AES-CBC dictionary with an IV"));
                }
                let iv = self.web_crypto_key_property(module, algorithm, "iv")?;
                self.web_crypto_validate_buffer_source(&iv)?;
                let iv = self.web_crypto_snapshot_buffer_source(&iv, scratch)?;
                Ok(CipherParameters::Cbc { iv })
            }
            WebCryptoKeyKind::AesCtr => {
                if !algorithm.is_object_like() {
                    return Err(key_type_error(
                        "an AES-CTR dictionary with a counter and length",
                    ));
                }
                // WebIDL visits counter before length. Numeric conversion
                // may mutate or detach the counter, so copy only afterwards.
                let counter = self.web_crypto_key_property(module, algorithm, "counter")?;
                self.web_crypto_validate_buffer_source(&counter)?;
                let length = self.web_crypto_key_property(module, algorithm, "length")?;
                if matches!(length, Value::Undefined) {
                    return Err(key_type_error("an AES-CTR dictionary with a length"));
                }
                let number = self.conversion_to_number(Some(module), length, false)?;
                self.observe_scoped_callback_result()?;
                let integer = number.trunc();
                if !number.is_finite() || integer < 0.0 || integer > f64::from(u8::MAX) {
                    return Err(key_type_error("an unsigned 8-bit AES-CTR counter length"));
                }
                let counter = self.web_crypto_snapshot_buffer_source(&counter, scratch)?;
                Ok(CipherParameters::Ctr {
                    counter,
                    length: integer as u8,
                })
            }
            _ => Err(self.web_crypto_dom_error(
                "NotSupportedError",
                "Algorithm does not support encryption or decryption",
            )),
        }
    }

    pub(super) fn prepare_web_crypto_cipher(
        &mut self,
        module: &Ir3Module,
        method: &str,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if args.count < 3 {
            return Err(
                self.web_crypto_missing_args("Algorithm, key and byte arguments are required")
            );
        }
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let key = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([key.clone()]);
        let key = self.web_crypto_require_key(&key)?;
        let data = self.arg_or_undefined(args, 2)?;
        self.gc_pin_network_values([data.clone()]);
        self.web_crypto_validate_buffer_source(&data)?;
        let parameters = self.web_crypto_cipher_parameters(module, &algorithm, scratch)?;
        let data = self.web_crypto_snapshot_buffer_source(&data, scratch)?;
        let (algorithm, _, usages) = self.web_crypto_key_metadata(key)?;
        let decrypt = method == "decrypt";
        let required_usage = if decrypt {
            WEB_CRYPTO_USAGE_DECRYPT
        } else {
            WEB_CRYPTO_USAGE_ENCRYPT
        };
        if !parameters.matches_key(algorithm) || usages & required_usage == 0 {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey does not permit this encryption or decryption operation",
            ));
        }
        let output = self.web_crypto_cipher_bytes(key, &parameters, &data, decrypt, scratch)?;
        let label = self.json_parse_context_label()?;
        let value = self.web_crypto_output_buffer(&output, &label)?;
        Ok((value, label))
    }

    pub(super) fn web_crypto_cipher_bytes(
        &mut self,
        key: ObjectId,
        parameters: &CipherParameters,
        data: &[u8],
        decrypt: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let output_length = match parameters {
            CipherParameters::Gcm(parameters) => {
                return self.web_crypto_aes_gcm_bytes(key, parameters, data, decrypt, scratch);
            }
            CipherParameters::Cbc { iv } => {
                if iv.len() != 16 {
                    return Err(self
                        .web_crypto_dom_error("OperationError", "AES-CBC requires a 16-byte IV"));
                }
                if decrypt {
                    if data.is_empty() || !data.len().is_multiple_of(16) {
                        return Err(self
                            .web_crypto_dom_error("OperationError", "Invalid AES-CBC ciphertext"));
                    }
                    data.len()
                } else {
                    data.len()
                        .checked_add(16 - data.len() % 16)
                        .ok_or_else(|| {
                            self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                        })?
                }
            }
            CipherParameters::Ctr { counter, length } => {
                if counter.len() != 16 || !(1..=128).contains(length) {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "AES-CTR requires a 16-byte counter and a length from 1 to 128",
                    ));
                }
                if *length < 128 && data.len().div_ceil(16) as u128 > (1_u128 << *length) {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "AES-CTR input would repeat a counter block",
                    ));
                }
                data.len()
            }
        };
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let label = self.json_parse_context_label()?;
        // One zeroizing output owner and a bounded AES schedule/block workspace
        // are live in the leaf. Admit guest publication separately. Unwrap uses
        // the same private owner and never publishes an intermediate plaintext.
        self.reserve_web_crypto_key_temporary(
            scratch,
            (output_length as u64).saturating_add(2048),
        )?;
        self.check_temporary_memory_budget(
            (output_length as u64)
                .saturating_add(CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
        )?;
        self.web_crypto_charge_bytes(material.len())?;
        self.web_crypto_charge_bytes(16)?;
        self.web_crypto_charge_bytes(data.len())?;
        self.web_crypto_charge_bytes(output_length)?;
        let result = match parameters {
            CipherParameters::Cbc { iv } if decrypt => {
                crypto_aes_modes::aes_cbc_decrypt(&material, iv, data)
            }
            CipherParameters::Cbc { iv } => crypto_aes_modes::aes_cbc_encrypt(&material, iv, data),
            CipherParameters::Ctr { counter, length } => {
                crypto_aes_modes::aes_ctr_transform(&material, counter, *length, data)
            }
            CipherParameters::Gcm(_) => unreachable!("GCM uses its authenticated byte boundary"),
        };
        self.json_charge_work()?;
        result.map_err(|error| {
            if error == AesModeError::AllocationFailed {
                self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
            } else {
                self.web_crypto_dom_error("OperationError", &error.to_string())
            }
        })
    }
}
