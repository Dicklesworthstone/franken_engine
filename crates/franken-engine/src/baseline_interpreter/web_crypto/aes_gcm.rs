//! WebCrypto AES-GCM conversion, key authority and publication boundaries.
//!
//! The leaf primitive never sees guest objects. Parameters and input are
//! copied after dictionary conversion, and authenticated native key slots
//! determine whether encryption or decryption is permitted.

use super::keys::{
    WEB_CRYPTO_USAGE_DECRYPT, WEB_CRYPTO_USAGE_ENCRYPT, WebCryptoKeyKind, key_type_error,
};
use super::*;
use crate::crypto_aead::{self, AesGcmError};

pub(super) struct AesGcmParameters {
    iv: Zeroizing<Vec<u8>>,
    additional_data: Zeroizing<Vec<u8>>,
    tag_length: u8,
}

impl InterpreterCore {
    pub(super) fn web_crypto_aes_gcm_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<AesGcmParameters, InterpreterError> {
        if self.web_crypto_key_algorithm_name(module, algorithm, scratch)?
            != WebCryptoKeyKind::AesGcm
        {
            return Err(self.web_crypto_dom_error(
                "NotSupportedError",
                "Algorithm does not support encryption or decryption",
            ));
        }
        if !algorithm.is_object_like() {
            return Err(key_type_error("an AES-GCM dictionary with an IV"));
        }

        // WebIDL visits inherited name first, then these members in lexical
        // order. BufferSource conversion checks the brand, but snapshots must
        // wait until tagLength and its numeric coercion have finished.
        let additional_data = self.web_crypto_key_property(module, algorithm, "additionalData")?;
        if !matches!(additional_data, Value::Undefined) {
            self.web_crypto_validate_buffer_source(&additional_data)?;
        }
        let iv = self.web_crypto_key_property(module, algorithm, "iv")?;
        self.web_crypto_validate_buffer_source(&iv)?;
        let tag_length = self.web_crypto_key_property(module, algorithm, "tagLength")?;
        let tag_length = if matches!(tag_length, Value::Undefined) {
            128
        } else {
            let number = self.conversion_to_number(Some(module), tag_length, false)?;
            self.observe_scoped_callback_result()?;
            let integer = number.trunc();
            if !number.is_finite() || integer < 0.0 || integer > f64::from(u8::MAX) {
                return Err(key_type_error("an unsigned 8-bit AES-GCM tag length"));
            }
            integer as u8
        };
        let iv = self.web_crypto_snapshot_buffer_source(&iv, scratch)?;
        let additional_data = if matches!(additional_data, Value::Undefined) {
            Zeroizing::new(Vec::new())
        } else {
            self.web_crypto_snapshot_buffer_source(&additional_data, scratch)?
        };
        Ok(AesGcmParameters {
            iv,
            additional_data,
            tag_length,
        })
    }

    fn web_crypto_aes_gcm_error(&mut self, error: AesGcmError) -> InterpreterError {
        if error == AesGcmError::AllocationFailed {
            self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
        } else {
            self.web_crypto_dom_error("OperationError", &error.to_string())
        }
    }

    pub(super) fn prepare_web_crypto_aes_gcm(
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
        let parameters = self.web_crypto_aes_gcm_parameters(module, &algorithm, scratch)?;
        let data = self.web_crypto_snapshot_buffer_source(&data, scratch)?;
        let (algorithm, _, usages) = self.web_crypto_key_metadata(key)?;
        let decrypt = method == "decrypt";
        let required_usage = if decrypt {
            WEB_CRYPTO_USAGE_DECRYPT
        } else {
            WEB_CRYPTO_USAGE_ENCRYPT
        };
        if !matches!(algorithm, WebCryptoKeyAlgorithm::AesGcm { .. })
            || usages & required_usage == 0
        {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey does not permit this AES-GCM operation",
            ));
        }
        let output =
            self.web_crypto_aes_gcm_bytes(key, &parameters, &data, decrypt, scratch)?;
        let label = self.json_parse_context_label()?;
        let value = self.web_crypto_output_buffer(&output, &label)?;
        Ok((value, label))
    }

    /// Callback-free AES-GCM after the caller has checked the key algorithm
    /// and its operation-specific usage. Keeping this byte boundary shared
    /// lets wrapKey encrypt private key material without publishing an
    /// intermediate plaintext ArrayBuffer or borrowing encrypt authority.
    pub(super) fn web_crypto_aes_gcm_bytes(
        &mut self,
        key: ObjectId,
        parameters: &AesGcmParameters,
        data: &[u8],
        decrypt: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        if !matches!(parameters.tag_length, 32 | 64 | 96 | 104 | 112 | 120 | 128) {
            return Err(self.web_crypto_dom_error(
                "OperationError",
                "Unsupported AES-GCM authentication tag length",
            ));
        }
        let tag_length = usize::from(parameters.tag_length / 8);
        let input_length = if decrypt {
            data.len().checked_sub(tag_length).ok_or_else(|| {
                self.web_crypto_dom_error(
                    "OperationError",
                    "AES-GCM ciphertext is shorter than its tag",
                )
            })?
        } else {
            data.len()
        };
        if parameters.iv.is_empty()
            || u64::try_from(parameters.iv.len())
                .ok()
                .and_then(|length| length.checked_mul(8))
                .is_none()
            || u64::try_from(parameters.additional_data.len())
                .ok()
                .and_then(|length| length.checked_mul(8))
                .is_none()
            || u64::try_from(input_length)
                .ok()
                .is_none_or(|length| length > crypto_aead::AES_GCM_MAX_INPUT_BYTES)
        {
            return Err(self.web_crypto_dom_error("OperationError", "Invalid AES-GCM input length"));
        }

        // Fail forbidden operations before cloning native material. Unlike
        // HMAC's authenticator ingress policy, AES-GCM is private computation:
        // the key, parameters, bytes and PC labels remain on both outputs and
        // authentication failures, without a confidentiality downgrade.
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let label = self.json_parse_context_label()?;
        let output_length = if decrypt {
            input_length
        } else {
            input_length
                .checked_add(tag_length)
                .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?
        };
        // Encryption holds detached and combined output simultaneously.
        // Decryption holds one plaintext carrier only after authentication.
        // Reserve that peak, plus the fixed AES/GHASH stack workspace, before
        // entering the primitive; separately admit the published ArrayBuffer.
        let temporary_output = (output_length as u64)
            .saturating_mul(if decrypt { 1 } else { 2 })
            .saturating_add(2048);
        self.reserve_web_crypto_key_temporary(scratch, temporary_output)?;
        self.check_temporary_memory_budget(
            (output_length as u64)
                .saturating_add(CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
        )?;
        // AES counter mode and GHASH each traverse the message. Every pass
        // is charged before the callback-free leaf begins; snapshots and
        // ArrayBuffer publication have their own copy charges.
        self.web_crypto_charge_bytes(material.len())?;
        self.web_crypto_charge_bytes(parameters.iv.len())?;
        self.web_crypto_charge_bytes(parameters.additional_data.len())?;
        self.web_crypto_charge_bytes(data.len())?;
        self.web_crypto_charge_bytes(input_length)?;
        let output = if decrypt {
            let (ciphertext, tag) = data.split_at(input_length);
            let decrypted = crypto_aead::aes_gcm_decrypt(
                &material,
                &parameters.iv,
                &parameters.additional_data,
                ciphertext,
                tag,
            );
            self.json_charge_work()?;
            decrypted.map_err(|error| self.web_crypto_aes_gcm_error(error))?
        } else {
            let encrypted = crypto_aead::aes_gcm_encrypt(
                &material,
                &parameters.iv,
                &parameters.additional_data,
                data,
                tag_length,
            );
            self.json_charge_work()?;
            let (ciphertext, tag) =
                encrypted.map_err(|error| self.web_crypto_aes_gcm_error(error))?;
            self.web_crypto_charge_bytes(output_length)?;
            let mut combined = Zeroizing::new(Vec::new());
            combined
                .try_reserve_exact(output_length)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            combined.extend_from_slice(&ciphertext);
            combined.extend_from_slice(&tag);
            combined
        };
        self.json_charge_work()?;
        Ok(output)
    }
}
