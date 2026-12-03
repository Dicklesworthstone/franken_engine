//! Native key wrapping keeps exported key material outside the guest heap.
//!
//! Only authenticated key slots authorize wrapping or export. JWK encoding
//! uses the native key metadata and a private UTF-8 buffer, so guest changes
//! to JSON.stringify, toJSON, or CryptoKey metadata cannot expose plaintext
//! or alter the wrapped key's authority.

use super::aes_modes::CipherParameters;
use super::keys::{
    WEB_CRYPTO_USAGE_WRAP_KEY, WebCryptoKeyKind, key_jwk_algorithm, key_usage_names,
};
use super::*;
use base64::Engine as _;

pub(super) enum WrappingParameters {
    Cipher(CipherParameters),
    AesKw,
}

impl WrappingParameters {
    pub(super) fn matches_key(&self, algorithm: WebCryptoKeyAlgorithm) -> bool {
        match self {
            Self::Cipher(parameters) => parameters.matches_key(algorithm),
            Self::AesKw => matches!(algorithm, WebCryptoKeyAlgorithm::AesKw { .. }),
        }
    }
}

impl InterpreterCore {
    /// AES-KW directly supports wrapping, so its single name conversion
    /// completes normalization. Other algorithms fall back to encrypt/decrypt,
    /// including after a guest name getter throws. Resource, cancellation and
    /// capability failures must never be consumed by that fallback.
    pub(super) fn web_crypto_wrapping_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<WrappingParameters, InterpreterError> {
        match self.web_crypto_key_algorithm_name(module, algorithm, scratch) {
            Ok(WebCryptoKeyKind::AesKw) => return Ok(WrappingParameters::AesKw),
            Ok(_) => {}
            Err(error) => {
                let (_, label) = self.catchable_thrown_value(error)?;
                self.json_observe_label(label)?;
            }
        }
        self.web_crypto_cipher_parameters(module, algorithm, scratch)
            .map(WrappingParameters::Cipher)
    }

    pub(super) fn web_crypto_wrapping_bytes(
        &mut self,
        key: ObjectId,
        parameters: &WrappingParameters,
        data: &[u8],
        unwrap: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        match parameters {
            WrappingParameters::Cipher(parameters) => {
                self.web_crypto_cipher_bytes(key, parameters, data, unwrap, scratch)
            }
            WrappingParameters::AesKw => self.web_crypto_aes_kw_bytes(key, data, unwrap, scratch),
        }
    }

    fn web_crypto_wrapped_key_bytes(
        &mut self,
        key: ObjectId,
        format: &JsString,
        pad_jwk: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let (algorithm, extractable, usages) = self.web_crypto_key_metadata(key)?;
        // These checks have the same ordering as exportKey: unsupported
        // export algorithm, extractability, then the algorithm's format.
        if matches!(
            algorithm,
            WebCryptoKeyAlgorithm::Pbkdf2 | WebCryptoKeyAlgorithm::Hkdf
        ) {
            return Err(self.web_crypto_dom_error(
                "NotSupportedError",
                "Derivation base keys cannot be exported",
            ));
        }
        if !extractable {
            return Err(
                self.web_crypto_dom_error("InvalidAccessError", "CryptoKey is not extractable")
            );
        }
        if algorithm == WebCryptoKeyAlgorithm::Ed25519 {
            return self.web_crypto_ed25519_export_bytes(
                key,
                format.as_str().expect("validated KeyFormat"),
                pad_jwk,
                scratch,
            );
        }
        if algorithm == WebCryptoKeyAlgorithm::X25519 {
            return self.web_crypto_x25519_export_bytes(
                key,
                format.as_str().expect("validated KeyFormat"),
                pad_jwk,
                scratch,
            );
        }
        if matches!(
            algorithm,
            WebCryptoKeyAlgorithm::EcdsaP256 | WebCryptoKeyAlgorithm::EcdhP256
        ) {
            return self.web_crypto_p256_export_bytes(
                key,
                format.as_str().expect("validated KeyFormat"),
                pad_jwk,
                scratch,
            );
        }
        if !matches!(format.as_str(), Some("raw" | "jwk")) {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Unsupported secret key format")
            );
        }
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        if format.as_str() == Some("raw") {
            return Ok(material);
        }

        let algorithm = key_jwk_algorithm(algorithm).ok_or_else(|| {
            self.web_crypto_dom_error("OperationError", "Invalid secret key algorithm")
        })?;
        let encoded_capacity = material
            .len()
            .checked_add(2)
            .and_then(|length| length.checked_div(3))
            .and_then(|length| length.checked_mul(4))
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        // Fixed ASCII member names, up to eight known usage strings, the
        // algorithm name and at most seven AES-KW padding spaces fit in 256
        // bytes. Admit the base64url scratch and JSON output before allocation.
        let output_capacity = encoded_capacity
            .checked_add(256)
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            (encoded_capacity as u64)
                .saturating_add(output_capacity as u64)
                .saturating_add(1024),
        )?;
        self.web_crypto_charge_bytes(material.len())?;
        let mut encoded = Zeroizing::new(String::new());
        encoded
            .try_reserve_exact(encoded_capacity)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode_string(material.as_slice(), &mut encoded);

        self.web_crypto_charge_bytes(output_capacity)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(output_capacity)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        bytes.extend_from_slice(b"{\"key_ops\":[");
        for (index, usage) in key_usage_names(usages).iter().enumerate() {
            if index != 0 {
                bytes.push(b',');
            }
            bytes.push(b'\"');
            bytes.extend_from_slice(usage.as_bytes());
            bytes.push(b'\"');
        }
        bytes.extend_from_slice(b"],\"ext\":true,\"kty\":\"oct\",\"k\":\"");
        bytes.extend_from_slice(encoded.as_bytes());
        bytes.extend_from_slice(b"\",\"alg\":\"");
        bytes.extend_from_slice(algorithm.as_bytes());
        bytes.extend_from_slice(b"\"}");
        if pad_jwk {
            let padding = (8 - bytes.len() % 8) % 8;
            // Whitespace preserves the JSON document while meeting RFC 3394's
            // semiblock size. Raw key data is never padded by this serializer.
            bytes.extend_from_slice(&b"       "[..padding]);
        }
        // All inserted strings are native ASCII constants or base64url,
        // never guest-controlled text requiring JSON escaping. WebCrypto
        // permits this private serialization instead of guest JSON.stringify.
        self.json_charge_work()?;
        Ok(bytes)
    }

    pub(super) fn prepare_web_crypto_wrap_key(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if args.count < 4 {
            return Err(self.web_crypto_missing_args("Four wrapKey arguments are required"));
        }
        let format =
            self.web_crypto_key_format(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let key = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([key.clone()]);
        let key = self.web_crypto_require_key(&key)?;
        let wrapping_key = self.arg_or_undefined(args, 2)?;
        self.gc_pin_network_values([wrapping_key.clone()]);
        let wrapping_key = self.web_crypto_require_key(&wrapping_key)?;
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 3)?, scratch)?;
        let parameters = self.web_crypto_wrapping_parameters(module, &algorithm, scratch)?;
        let (algorithm, _, usages) = self.web_crypto_key_metadata(wrapping_key)?;
        if !parameters.matches_key(algorithm) || usages & WEB_CRYPTO_USAGE_WRAP_KEY == 0 {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey does not permit this key wrapping operation",
            ));
        }

        // Export and encryption are private native steps: no guest object
        // containing unencrypted material is allocated, no mutable public
        // method is called, and encrypt permission is neither required nor
        // substituted for wrapKey permission.
        let data = self.web_crypto_wrapped_key_bytes(
            key,
            &format,
            matches!(&parameters, WrappingParameters::AesKw),
            scratch,
        )?;
        let output =
            self.web_crypto_wrapping_bytes(wrapping_key, &parameters, &data, false, scratch)?;
        let label = self.json_parse_context_label()?;
        let value = self.web_crypto_output_buffer(&output, &label)?;
        Ok((value, label))
    }
}
