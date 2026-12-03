//! WebCrypto keys and derivation bases. The key's immutable native
//! state is authoritative; the mutable algorithm/usages views are metadata.

use super::ecdsa::{P256Jwk, P256KeyAlgorithm};
use super::*;
use base64::Engine as _;
use subtle::ConstantTimeEq;

pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_SIGN: u8 = 1;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_VERIFY: u8 = 2;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_ENCRYPT: u8 = 4;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_DECRYPT: u8 = 8;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_DERIVE_KEY: u8 = 16;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_DERIVE_BITS: u8 = 32;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_WRAP_KEY: u8 = 64;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_UNWRAP_KEY: u8 = 128;

/// Immutable authority, independent of writable CryptoKey metadata views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::baseline_interpreter) enum WebCryptoKeyType {
    Secret,
    Public,
    Private,
}

impl WebCryptoKeyType {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::baseline_interpreter) enum WebCryptoKeyAlgorithm {
    Hmac {
        hash: WebCryptoHash,
        length_bits: u32,
    },
    AesGcm {
        length_bits: u32,
    },
    AesCbc {
        length_bits: u32,
    },
    AesCtr {
        length_bits: u32,
    },
    AesKw {
        length_bits: u32,
    },
    Ed25519,
    X25519,
    EcdsaP256,
    EcdhP256,
    Pbkdf2,
    Hkdf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WebCryptoKeyKind {
    Hmac,
    AesGcm,
    AesCbc,
    AesCtr,
    AesKw,
    Ed25519,
    X25519,
    Ecdsa,
    Ecdh,
    Pbkdf2,
    Hkdf,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct HmacParameters {
    pub(super) hash: WebCryptoHash,
    pub(super) length: Option<u32>,
}

/// Fully converted import parameters. Unwrap normalizes these before
/// authentication and reuses them without running guest getters again.
#[derive(Debug, Clone, Copy)]
pub(super) enum WebCryptoImportParameters {
    Hmac(HmacParameters),
    AesGcm,
    AesCbc,
    AesCtr,
    AesKw,
    Ed25519,
    X25519,
    EcdsaP256,
    EcdhP256,
    Pbkdf2,
    Hkdf,
}

/// Only immutable policy facts survive private JWK parsing. In particular,
/// encoded key material and arbitrary decrypted strings are never retained here.
pub(super) struct WebCryptoJwkRestrictions {
    pub(super) algorithm: Option<&'static str>,
    pub(super) intended_use: Option<&'static str>,
    pub(super) operations: Option<u8>,
    pub(super) duplicate_operations: bool,
    pub(super) extractable: Option<bool>,
}

pub(super) fn recognized_jwk_algorithm(name: &str) -> &'static str {
    match name {
        "Ed25519" => "Ed25519",
        "EdDSA" => "EdDSA",
        "ES256" => "ES256",
        "HS1" => "HS1",
        "HS256" => "HS256",
        "HS384" => "HS384",
        "HS512" => "HS512",
        "A128GCM" => "A128GCM",
        "A192GCM" => "A192GCM",
        "A256GCM" => "A256GCM",
        "A128CBC" => "A128CBC",
        "A192CBC" => "A192CBC",
        "A256CBC" => "A256CBC",
        "A128CTR" => "A128CTR",
        "A192CTR" => "A192CTR",
        "A256CTR" => "A256CTR",
        "A128KW" => "A128KW",
        "A192KW" => "A192KW",
        "A256KW" => "A256KW",
        _ => "",
    }
}

pub(super) fn recognized_jwk_use(name: &str) -> &'static str {
    match name {
        "sig" => "sig",
        "enc" => "enc",
        _ => "",
    }
}

#[derive(Default)]
struct JsonWebKeyData {
    algorithm: Option<JsString>,
    material: Option<JsString>,
    curve: Option<JsString>,
    public_material: Option<JsString>,
    public_y: Option<JsString>,
    private_material: Option<JsString>,
    key_type: Option<JsString>,
    intended_use: Option<JsString>,
    operations: Option<BTreeSet<JsString>>,
    duplicate_operations: bool,
    extractable: Option<bool>,
}

pub(super) fn key_type_error(expected: &str) -> InterpreterError {
    InterpreterError::TypeError {
        expected: expected.to_string(),
        got: "invalid Web Crypto argument".to_string(),
    }
}

pub(super) fn usage_bit(name: &str) -> Option<u8> {
    match name {
        "sign" => Some(WEB_CRYPTO_USAGE_SIGN),
        "verify" => Some(WEB_CRYPTO_USAGE_VERIFY),
        "encrypt" => Some(WEB_CRYPTO_USAGE_ENCRYPT),
        "decrypt" => Some(WEB_CRYPTO_USAGE_DECRYPT),
        "deriveKey" => Some(WEB_CRYPTO_USAGE_DERIVE_KEY),
        "deriveBits" => Some(WEB_CRYPTO_USAGE_DERIVE_BITS),
        "wrapKey" => Some(WEB_CRYPTO_USAGE_WRAP_KEY),
        "unwrapKey" => Some(WEB_CRYPTO_USAGE_UNWRAP_KEY),
        _ => None,
    }
}

pub(super) fn key_usage_names(usages: u8) -> Vec<String> {
    let mut names = Vec::with_capacity(usages.count_ones() as usize);
    for name in [
        "encrypt",
        "decrypt",
        "sign",
        "verify",
        "deriveKey",
        "deriveBits",
        "wrapKey",
        "unwrapKey",
    ] {
        if usage_bit(name).is_some_and(|bit| usages & bit != 0) {
            names.push(name.to_string());
        }
    }
    names
}

pub(super) fn key_jwk_algorithm(algorithm: WebCryptoKeyAlgorithm) -> Option<&'static str> {
    match algorithm {
        WebCryptoKeyAlgorithm::Hmac { hash, .. } => Some(match hash {
            WebCryptoHash::Sha1 => "HS1",
            WebCryptoHash::Sha256 => "HS256",
            WebCryptoHash::Sha384 => "HS384",
            WebCryptoHash::Sha512 => "HS512",
        }),
        WebCryptoKeyAlgorithm::AesGcm { length_bits: 128 } => Some("A128GCM"),
        WebCryptoKeyAlgorithm::AesGcm { length_bits: 192 } => Some("A192GCM"),
        WebCryptoKeyAlgorithm::AesGcm { length_bits: 256 } => Some("A256GCM"),
        WebCryptoKeyAlgorithm::AesCbc { length_bits: 128 } => Some("A128CBC"),
        WebCryptoKeyAlgorithm::AesCbc { length_bits: 192 } => Some("A192CBC"),
        WebCryptoKeyAlgorithm::AesCbc { length_bits: 256 } => Some("A256CBC"),
        WebCryptoKeyAlgorithm::AesCtr { length_bits: 128 } => Some("A128CTR"),
        WebCryptoKeyAlgorithm::AesCtr { length_bits: 192 } => Some("A192CTR"),
        WebCryptoKeyAlgorithm::AesCtr { length_bits: 256 } => Some("A256CTR"),
        WebCryptoKeyAlgorithm::AesKw { length_bits: 128 } => Some("A128KW"),
        WebCryptoKeyAlgorithm::AesKw { length_bits: 192 } => Some("A192KW"),
        WebCryptoKeyAlgorithm::AesKw { length_bits: 256 } => Some("A256KW"),
        WebCryptoKeyAlgorithm::Ed25519 => Some("Ed25519"),
        WebCryptoKeyAlgorithm::EcdsaP256 => Some("ES256"),
        WebCryptoKeyAlgorithm::AesGcm { .. }
        | WebCryptoKeyAlgorithm::AesCbc { .. }
        | WebCryptoKeyAlgorithm::AesCtr { .. }
        | WebCryptoKeyAlgorithm::AesKw { .. }
        | WebCryptoKeyAlgorithm::X25519
        | WebCryptoKeyAlgorithm::EcdhP256
        | WebCryptoKeyAlgorithm::Pbkdf2
        | WebCryptoKeyAlgorithm::Hkdf => None,
    }
}

pub(super) fn mask_partial_key_byte(bytes: &mut [u8], length_bits: u32) {
    let remainder = length_bits % 8;
    if remainder != 0
        && let Some(last) = bytes.last_mut()
    {
        *last &= u8::MAX << (8 - remainder);
    }
}

impl InterpreterCore {
    pub(super) fn reserve_web_crypto_key_temporary(
        &mut self,
        scratch: &mut u64,
        bytes: u64,
    ) -> Result<(), InterpreterError> {
        self.json_reserve_temporary(bytes)?;
        *scratch = scratch.saturating_add(bytes);
        Ok(())
    }

    pub(super) fn web_crypto_key_property(
        &mut self,
        module: &Ir3Module,
        object: &Value,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        if matches!(object, Value::Undefined | Value::Null) {
            return Ok(Value::Undefined);
        }
        self.json_observe_reachable_value(object)?;
        let value = self.get_v(
            module,
            object,
            &RuntimePropertyKey::String(JsString::from(name)),
        )?;
        self.observe_scoped_callback_result()?;
        self.gc_pin_network_values([value.clone()]);
        self.json_observe_reachable_value(&value)?;
        Ok(value)
    }

    pub(super) fn web_crypto_key_string(
        &mut self,
        module: &Ir3Module,
        value: Value,
        scratch: &mut u64,
    ) -> Result<JsString, InterpreterError> {
        self.json_observe_reachable_value(&value)?;
        let text = self.conversion_to_string(Some(module), value)?;
        self.observe_scoped_callback_result()?;
        self.reserve_web_crypto_key_temporary(scratch, Self::estimate_js_string_bytes(&text))?;
        self.web_crypto_charge_bytes(text.len())?;
        Ok(text)
    }

    pub(super) fn web_crypto_key_format(
        &mut self,
        module: &Ir3Module,
        value: Value,
        scratch: &mut u64,
    ) -> Result<JsString, InterpreterError> {
        let format = self.web_crypto_key_string(module, value, scratch)?;
        if !matches!(format.as_str(), Some("raw" | "jwk" | "spki" | "pkcs8")) {
            return Err(key_type_error("a valid KeyFormat"));
        }
        Ok(format)
    }

    pub(super) fn web_crypto_algorithm_identifier(
        &mut self,
        module: &Ir3Module,
        value: Value,
        scratch: &mut u64,
    ) -> Result<Value, InterpreterError> {
        self.gc_pin_network_values([value.clone()]);
        if value.is_object_like() {
            self.json_observe_reachable_value(&value)?;
            Ok(value)
        } else {
            self.web_crypto_key_string(module, value, scratch)
                .map(Value::Str)
        }
    }

    fn web_crypto_key_sequence<F>(
        &mut self,
        module: &Ir3Module,
        input: Value,
        mut convert: F,
    ) -> Result<(), InterpreterError>
    where
        F: FnMut(&mut Self, Value) -> Result<(), InterpreterError>,
    {
        if !input.is_object_like() {
            return Err(key_type_error("an iterable object for a sequence"));
        }
        self.json_observe_reachable_value(&input)?;
        let pins = self.gc_pin_network_values([input.clone()]);
        let result = (|| {
            let initial = self
                .prepare_custom_for_of_state(module, &input)?
                .ok_or_else(|| key_type_error("an iterable object for a sequence"))?;
            let iterator = self.init_iterator_from_state(input, initial, IterationKind::ForOf)?;
            self.gc_pin_network_values([iterator.clone()]);
            loop {
                self.json_charge_work()?;
                let next = self.advance_for_of_iterator(Some(module), iterator.clone())?;
                self.observe_scoped_callback_result()?;
                let Some(value) = next else {
                    return Ok(());
                };
                let value_pins = self.gc_pin_network_values([value.clone()]);
                let converted = convert(self, value);
                self.gc_unpin_network_values(value_pins);
                if let Err(error) = converted {
                    return self.array_from_close_after_error(Some(module), iterator, error);
                }
            }
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    pub(super) fn web_crypto_key_usages(
        &mut self,
        module: &Ir3Module,
        value: Value,
        scratch: &mut u64,
    ) -> Result<u8, InterpreterError> {
        let mut usages = 0;
        self.web_crypto_key_sequence(module, value, |core, value| {
            let name = core.web_crypto_key_string(module, value, scratch)?;
            let bit = name
                .as_str()
                .and_then(usage_bit)
                .ok_or_else(|| key_type_error("a recognized KeyUsage value"))?;
            usages |= bit;
            Ok(())
        })?;
        Ok(usages)
    }

    fn web_crypto_jwk_other_primes(
        &mut self,
        module: &Ir3Module,
        value: Value,
        scratch: &mut u64,
    ) -> Result<(), InterpreterError> {
        self.web_crypto_key_sequence(module, value, |core, value| {
            if !value.is_object_like() && !matches!(value, Value::Undefined | Value::Null) {
                return Err(key_type_error("an RSA other-prime dictionary"));
            }
            for name in ["d", "r", "t"] {
                let item = core.web_crypto_key_property(module, &value, name)?;
                if !matches!(item, Value::Undefined) {
                    core.web_crypto_key_string(module, item, scratch)?;
                }
            }
            Ok(())
        })
    }

    fn web_crypto_jwk_dictionary(
        &mut self,
        module: &Ir3Module,
        input: Value,
        scratch: &mut u64,
    ) -> Result<JsonWebKeyData, InterpreterError> {
        if !input.is_object_like() && !matches!(input, Value::Undefined | Value::Null) {
            return Err(key_type_error("a JsonWebKey dictionary"));
        }
        let mut jwk = JsonWebKeyData::default();
        // WebIDL converts the entire dictionary before algorithm callbacks.
        // Even unused fields have observable getters and coercions.
        for name in [
            "alg", "crv", "d", "dp", "dq", "e", "ext", "k", "key_ops", "kty", "n", "oth", "p",
            "priv", "pub", "q", "qi", "use", "x", "y",
        ] {
            let value = self.web_crypto_key_property(module, &input, name)?;
            if matches!(value, Value::Undefined) {
                continue;
            }
            if name == "ext" {
                jwk.extractable = Some(value.is_truthy());
            } else if name == "key_ops" {
                let mut operations = BTreeSet::new();
                self.web_crypto_key_sequence(module, value, |core, value| {
                    let operation = core.web_crypto_key_string(module, value, scratch)?;
                    core.reserve_web_crypto_key_temporary(
                        scratch,
                        MEMORY_ESTIMATE_MAP_ENTRY_BYTES.saturating_mul(2),
                    )?;
                    if !operations.insert(operation) {
                        jwk.duplicate_operations = true;
                    }
                    Ok(())
                })?;
                jwk.operations = Some(operations);
            } else if name == "oth" {
                self.web_crypto_jwk_other_primes(module, value, scratch)?;
            } else {
                let text = self.web_crypto_key_string(module, value, scratch)?;
                match name {
                    "alg" => jwk.algorithm = Some(text),
                    "crv" => jwk.curve = Some(text),
                    "d" => jwk.private_material = Some(text),
                    "x" => jwk.public_material = Some(text),
                    "y" => jwk.public_y = Some(text),
                    "k" => jwk.material = Some(text),
                    "kty" => jwk.key_type = Some(text),
                    "use" => jwk.intended_use = Some(text),
                    _ => {}
                }
            }
        }
        Ok(jwk)
    }

    pub(super) fn web_crypto_key_algorithm_name(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<WebCryptoKeyKind, InterpreterError> {
        let name = if algorithm.is_object_like() {
            let name = self.web_crypto_key_property(module, algorithm, "name")?;
            if matches!(name, Value::Undefined) {
                return Err(key_type_error("an algorithm dictionary with a name"));
            }
            self.web_crypto_key_string(module, name, scratch)?
        } else {
            self.web_crypto_key_string(module, algorithm.clone(), scratch)?
        };
        match name.as_str() {
            Some(name) if name.eq_ignore_ascii_case("HMAC") => Ok(WebCryptoKeyKind::Hmac),
            Some(name) if name.eq_ignore_ascii_case("AES-GCM") => Ok(WebCryptoKeyKind::AesGcm),
            Some(name) if name.eq_ignore_ascii_case("AES-CBC") => Ok(WebCryptoKeyKind::AesCbc),
            Some(name) if name.eq_ignore_ascii_case("AES-CTR") => Ok(WebCryptoKeyKind::AesCtr),
            Some(name) if name.eq_ignore_ascii_case("AES-KW") => Ok(WebCryptoKeyKind::AesKw),
            Some(name) if name.eq_ignore_ascii_case("Ed25519") => Ok(WebCryptoKeyKind::Ed25519),
            Some(name) if name.eq_ignore_ascii_case("X25519") => Ok(WebCryptoKeyKind::X25519),
            Some(name) if name.eq_ignore_ascii_case("ECDSA") => Ok(WebCryptoKeyKind::Ecdsa),
            Some(name) if name.eq_ignore_ascii_case("ECDH") => Ok(WebCryptoKeyKind::Ecdh),
            Some(name) if name.eq_ignore_ascii_case("PBKDF2") => Ok(WebCryptoKeyKind::Pbkdf2),
            Some(name) if name.eq_ignore_ascii_case("HKDF") => Ok(WebCryptoKeyKind::Hkdf),
            _ => Err(self.web_crypto_dom_error("NotSupportedError", "Unrecognized algorithm name")),
        }
    }

    pub(super) fn web_crypto_hmac_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: Value,
        scratch: &mut u64,
    ) -> Result<HmacParameters, InterpreterError> {
        if !algorithm.is_object_like() {
            return Err(key_type_error("an HMAC algorithm dictionary with a hash"));
        }
        let hash = self.web_crypto_key_property(module, &algorithm, "hash")?;
        if matches!(hash, Value::Undefined) {
            return Err(key_type_error("an HMAC algorithm dictionary with a hash"));
        }
        let hash = self.web_crypto_algorithm_identifier(module, hash, scratch)?;
        if hash.is_object_like() {
            // The nested Algorithm dictionary is converted with the parent
            // dictionary, then normalized after all parent members convert.
            let name = self.web_crypto_key_property(module, &hash, "name")?;
            if matches!(name, Value::Undefined) {
                return Err(key_type_error("a hash algorithm dictionary with a name"));
            }
            self.web_crypto_key_string(module, name, scratch)?;
        }
        let length = self.web_crypto_key_property(module, &algorithm, "length")?;
        let length = if matches!(length, Value::Undefined) {
            None
        } else {
            let number = self.conversion_to_number(Some(module), length, false)?;
            self.observe_scoped_callback_result()?;
            let integer = number.trunc();
            if !number.is_finite() || integer < 0.0 || integer > f64::from(u32::MAX) {
                return Err(key_type_error("an unsigned 32-bit HMAC length"));
            }
            Some(integer as u32)
        };
        let hash = self.web_crypto_normalize_hash(module, hash)?;
        Ok(HmacParameters { hash, length })
    }

    pub(super) fn web_crypto_aes_key_length(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
    ) -> Result<u32, InterpreterError> {
        if !algorithm.is_object_like() {
            return Err(key_type_error("an AES algorithm dictionary with a length"));
        }
        let length = self.web_crypto_key_property(module, algorithm, "length")?;
        if matches!(length, Value::Undefined) {
            return Err(key_type_error("an AES algorithm dictionary with a length"));
        }
        let number = self.conversion_to_number(Some(module), length, false)?;
        self.observe_scoped_callback_result()?;
        let integer = number.trunc();
        if !number.is_finite() || integer < 0.0 || integer > f64::from(u16::MAX) {
            return Err(key_type_error("an unsigned 16-bit AES length"));
        }
        Ok(integer as u32)
    }

    pub(super) fn web_crypto_validate_hmac_usages(
        &mut self,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        if usages & !(WEB_CRYPTO_USAGE_SIGN | WEB_CRYPTO_USAGE_VERIFY) != 0 {
            return Err(self.web_crypto_dom_error("SyntaxError", "Unsupported HMAC key usage"));
        }
        Ok(())
    }

    pub(super) fn web_crypto_validate_aes_usages(
        &mut self,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        if usages
            & !(WEB_CRYPTO_USAGE_ENCRYPT
                | WEB_CRYPTO_USAGE_DECRYPT
                | WEB_CRYPTO_USAGE_WRAP_KEY
                | WEB_CRYPTO_USAGE_UNWRAP_KEY)
            != 0
        {
            return Err(self.web_crypto_dom_error("SyntaxError", "Unsupported AES key usage"));
        }
        Ok(())
    }

    pub(super) fn web_crypto_validate_aes_kw_usages(
        &mut self,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        if usages & !(WEB_CRYPTO_USAGE_WRAP_KEY | WEB_CRYPTO_USAGE_UNWRAP_KEY) != 0 {
            return Err(self.web_crypto_dom_error("SyntaxError", "Unsupported AES-KW key usage"));
        }
        Ok(())
    }

    pub(super) fn web_crypto_validate_derivation_usages(
        &mut self,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        if usages & !(WEB_CRYPTO_USAGE_DERIVE_KEY | WEB_CRYPTO_USAGE_DERIVE_BITS) != 0 {
            return Err(
                self.web_crypto_dom_error("SyntaxError", "Unsupported derivation key usage")
            );
        }
        Ok(())
    }

    pub(super) fn web_crypto_require_nonempty_usages(
        &mut self,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        if usages == 0 {
            return Err(
                self.web_crypto_dom_error("SyntaxError", "Secret key usages must not be empty")
            );
        }
        Ok(())
    }

    pub(super) fn web_crypto_require_key(
        &mut self,
        value: &Value,
    ) -> Result<ObjectId, InterpreterError> {
        self.json_observe_reachable_value(value)?;
        let Value::Object(id) = value else {
            return Err(key_type_error("an authenticated CryptoKey"));
        };
        let Some(CryptoObjectState::WebCryptoKey {
            lifecycle_label, ..
        }) = self.crypto_objects.get(id)
        else {
            return Err(key_type_error("an authenticated CryptoKey"));
        };
        self.check_temporary_memory_budget(Self::estimate_label_bytes(lifecycle_label))?;
        let label = lifecycle_label.clone();
        self.json_observe_label(label)?;
        Ok(*id)
    }

    pub(super) fn web_crypto_key_material_snapshot(
        &mut self,
        id: ObjectId,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let Some(CryptoObjectState::WebCryptoKey { material, .. }) = self.crypto_objects.get(&id)
        else {
            return Err(key_type_error("an authenticated CryptoKey"));
        };
        let length = material.len();
        self.reserve_web_crypto_key_temporary(scratch, length as u64)?;
        self.web_crypto_charge_bytes(length)?;
        let Some(CryptoObjectState::WebCryptoKey { material, .. }) = self.crypto_objects.get(&id)
        else {
            return Err(key_type_error("an authenticated CryptoKey"));
        };
        let mut snapshot = Zeroizing::new(Vec::new());
        snapshot
            .try_reserve_exact(length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        snapshot.extend_from_slice(material);
        Ok(snapshot)
    }

    pub(super) fn web_crypto_key_metadata(
        &self,
        id: ObjectId,
    ) -> Result<(WebCryptoKeyAlgorithm, bool, u8), InterpreterError> {
        match self.crypto_objects.get(&id) {
            Some(CryptoObjectState::WebCryptoKey {
                algorithm,
                extractable,
                usages,
                ..
            }) => Ok((*algorithm, *extractable, *usages)),
            _ => Err(key_type_error("an authenticated CryptoKey")),
        }
    }

    pub(super) fn normalize_web_crypto_import_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: Value,
        scratch: &mut u64,
    ) -> Result<WebCryptoImportParameters, InterpreterError> {
        match self.web_crypto_key_algorithm_name(module, &algorithm, scratch)? {
            WebCryptoKeyKind::Hmac => self
                .web_crypto_hmac_parameters(module, algorithm, scratch)
                .map(WebCryptoImportParameters::Hmac),
            // AES import uses Algorithm, not AesKeyGenParams. Its length
            // comes from the material; length/hash getters must not run.
            WebCryptoKeyKind::AesGcm => Ok(WebCryptoImportParameters::AesGcm),
            WebCryptoKeyKind::AesCbc => Ok(WebCryptoImportParameters::AesCbc),
            WebCryptoKeyKind::AesCtr => Ok(WebCryptoImportParameters::AesCtr),
            WebCryptoKeyKind::AesKw => Ok(WebCryptoImportParameters::AesKw),
            WebCryptoKeyKind::Ed25519 => Ok(WebCryptoImportParameters::Ed25519),
            WebCryptoKeyKind::X25519 => Ok(WebCryptoImportParameters::X25519),
            WebCryptoKeyKind::Ecdsa => {
                self.web_crypto_p256_named_curve(module, &algorithm, scratch)?;
                Ok(WebCryptoImportParameters::EcdsaP256)
            }
            WebCryptoKeyKind::Ecdh => {
                self.web_crypto_p256_named_curve(module, &algorithm, scratch)?;
                Ok(WebCryptoImportParameters::EcdhP256)
            }
            WebCryptoKeyKind::Pbkdf2 => Ok(WebCryptoImportParameters::Pbkdf2),
            WebCryptoKeyKind::Hkdf => Ok(WebCryptoImportParameters::Hkdf),
        }
    }

    pub(super) fn validate_web_crypto_import_policy(
        &mut self,
        parameters: WebCryptoImportParameters,
        format: &str,
        extractable: bool,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        match parameters {
            WebCryptoImportParameters::Hmac(parameters) => {
                if parameters.length == Some(0) {
                    return Err(
                        self.web_crypto_dom_error("DataError", "HMAC key length must not be zero")
                    );
                }
                self.web_crypto_validate_hmac_usages(usages)?;
            }
            WebCryptoImportParameters::AesGcm
            | WebCryptoImportParameters::AesCbc
            | WebCryptoImportParameters::AesCtr => self.web_crypto_validate_aes_usages(usages)?,
            WebCryptoImportParameters::AesKw => self.web_crypto_validate_aes_kw_usages(usages)?,
            WebCryptoImportParameters::Ed25519 => {
                return match format {
                    "raw" | "spki" => {
                        self.web_crypto_validate_ed25519_usages(WebCryptoKeyType::Public, usages)
                    }
                    "pkcs8" => {
                        self.web_crypto_validate_ed25519_usages(WebCryptoKeyType::Private, usages)
                    }
                    // The presence of d selects a JWK's type after conversion.
                    "jwk" => Ok(()),
                    _ => Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "Unsupported Ed25519 key format",
                    )),
                };
            }
            WebCryptoImportParameters::X25519 => {
                return match format {
                    "raw" | "spki" => {
                        self.web_crypto_validate_x25519_usages(WebCryptoKeyType::Public, usages)
                    }
                    "pkcs8" => {
                        self.web_crypto_validate_x25519_usages(WebCryptoKeyType::Private, usages)
                    }
                    "jwk" => Ok(()),
                    _ => Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "Unsupported X25519 key format",
                    )),
                };
            }
            WebCryptoImportParameters::EcdsaP256 | WebCryptoImportParameters::EcdhP256 => {
                let algorithm = if matches!(parameters, WebCryptoImportParameters::EcdsaP256) {
                    P256KeyAlgorithm::Ecdsa
                } else {
                    P256KeyAlgorithm::Ecdh
                };
                return match format {
                    "raw" | "spki" => self.web_crypto_validate_p256_usages(
                        algorithm,
                        WebCryptoKeyType::Public,
                        usages,
                    ),
                    "pkcs8" => self.web_crypto_validate_p256_usages(
                        algorithm,
                        WebCryptoKeyType::Private,
                        usages,
                    ),
                    "jwk" => Ok(()),
                    _ => Err(self
                        .web_crypto_dom_error("NotSupportedError", "Unsupported P-256 key format")),
                };
            }
            WebCryptoImportParameters::Pbkdf2 | WebCryptoImportParameters::Hkdf => {
                if format != "raw" {
                    return Err(self.web_crypto_dom_error(
                        "NotSupportedError",
                        "Derivation base keys only support raw import",
                    ));
                }
                self.web_crypto_validate_derivation_usages(usages)?;
                if extractable {
                    return Err(self.web_crypto_dom_error(
                        "SyntaxError",
                        "Derivation base keys must not be extractable",
                    ));
                }
                return Ok(());
            }
        }
        if !matches!(format, "raw" | "jwk") {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Unsupported secret key format")
            );
        }
        Ok(())
    }

    pub(super) fn validate_web_crypto_jwk_restrictions(
        &mut self,
        algorithm: WebCryptoKeyAlgorithm,
        restrictions: WebCryptoJwkRestrictions,
        extractable: bool,
        usages: u8,
    ) -> Result<(), InterpreterError> {
        // Key agreement does not bind the JWK alg member. Conversion still
        // observes/coerces it, while use/key_ops/ext remain enforced below.
        if !matches!(
            algorithm,
            WebCryptoKeyAlgorithm::EcdhP256 | WebCryptoKeyAlgorithm::X25519
        ) && restrictions.algorithm.is_some_and(|name| {
            if algorithm == WebCryptoKeyAlgorithm::Ed25519 {
                !matches!(name, "Ed25519" | "EdDSA")
            } else {
                Some(name) != key_jwk_algorithm(algorithm)
            }
        }) {
            return Err(
                self.web_crypto_dom_error("DataError", "JWK algorithm does not match the key")
            );
        }
        let intended_use = match algorithm {
            WebCryptoKeyAlgorithm::Hmac { .. }
            | WebCryptoKeyAlgorithm::Ed25519
            | WebCryptoKeyAlgorithm::EcdsaP256 => "sig",
            WebCryptoKeyAlgorithm::AesGcm { .. }
            | WebCryptoKeyAlgorithm::AesCbc { .. }
            | WebCryptoKeyAlgorithm::AesCtr { .. }
            | WebCryptoKeyAlgorithm::AesKw { .. }
            | WebCryptoKeyAlgorithm::X25519
            | WebCryptoKeyAlgorithm::EcdhP256 => "enc",
            WebCryptoKeyAlgorithm::Pbkdf2 | WebCryptoKeyAlgorithm::Hkdf => {
                return Err(self.web_crypto_dom_error(
                    "NotSupportedError",
                    "Derivation base keys only support raw import",
                ));
            }
        };
        if usages != 0
            && restrictions
                .intended_use
                .is_some_and(|name| name != intended_use)
        {
            return Err(self.web_crypto_dom_error("DataError", "JWK use does not match the key"));
        }
        if restrictions.duplicate_operations
            || restrictions
                .operations
                .is_some_and(|operations| usages & !operations != 0)
        {
            return Err(self.web_crypto_dom_error(
                "DataError",
                "JWK key_ops do not permit the requested usages",
            ));
        }
        if extractable && restrictions.extractable == Some(false) {
            return Err(self.web_crypto_dom_error("DataError", "JWK is not extractable"));
        }
        Ok(())
    }

    /// Import already-owned native bytes without creating a guest carrier.
    /// Both importKey and unwrapKey share key lengths, JWK restrictions and
    /// publication; only their argument conversion/snapshot boundaries differ.
    pub(super) fn finish_web_crypto_import_key(
        &mut self,
        parameters: WebCryptoImportParameters,
        mut material: Zeroizing<Vec<u8>>,
        format: &str,
        restrictions: Option<WebCryptoJwkRestrictions>,
        extractable: bool,
        usages: u8,
    ) -> Result<(Value, Label), InterpreterError> {
        self.validate_web_crypto_import_policy(parameters, format, extractable, usages)?;
        let algorithm = match parameters {
            WebCryptoImportParameters::Hmac(parameters) => {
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
            parameters @ (WebCryptoImportParameters::AesGcm
            | WebCryptoImportParameters::AesCbc
            | WebCryptoImportParameters::AesCtr) => {
                if !matches!(material.len(), 16 | 24 | 32) {
                    return Err(self.web_crypto_dom_error(
                        "DataError",
                        "AES key must contain 128, 192 or 256 bits",
                    ));
                }
                let length_bits = (material.len() as u32) * 8;
                match parameters {
                    WebCryptoImportParameters::AesCbc => {
                        WebCryptoKeyAlgorithm::AesCbc { length_bits }
                    }
                    WebCryptoImportParameters::AesCtr => {
                        WebCryptoKeyAlgorithm::AesCtr { length_bits }
                    }
                    _ => WebCryptoKeyAlgorithm::AesGcm { length_bits },
                }
            }
            WebCryptoImportParameters::AesKw => {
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
            WebCryptoImportParameters::Ed25519 => {
                let mut scratch = 0;
                let result = self.finish_web_crypto_ed25519_import(
                    material,
                    format,
                    extractable,
                    usages,
                    &mut scratch,
                );
                self.json_release_temporary(scratch);
                return result;
            }
            WebCryptoImportParameters::X25519 => {
                let mut scratch = 0;
                let result = self.finish_web_crypto_x25519_import(
                    material,
                    format,
                    extractable,
                    usages,
                    &mut scratch,
                );
                self.json_release_temporary(scratch);
                return result;
            }
            WebCryptoImportParameters::EcdsaP256 | WebCryptoImportParameters::EcdhP256 => {
                let algorithm = if matches!(parameters, WebCryptoImportParameters::EcdsaP256) {
                    P256KeyAlgorithm::Ecdsa
                } else {
                    P256KeyAlgorithm::Ecdh
                };
                let mut scratch = 0;
                let result = self.finish_web_crypto_p256_import(
                    algorithm,
                    material,
                    format,
                    extractable,
                    usages,
                    &mut scratch,
                );
                self.json_release_temporary(scratch);
                return result;
            }
            // Empty passwords and input key material are valid bases.
            WebCryptoImportParameters::Pbkdf2 => WebCryptoKeyAlgorithm::Pbkdf2,
            WebCryptoImportParameters::Hkdf => WebCryptoKeyAlgorithm::Hkdf,
        };
        if let Some(restrictions) = restrictions {
            self.validate_web_crypto_jwk_restrictions(
                algorithm,
                restrictions,
                extractable,
                usages,
            )?;
        }
        self.web_crypto_require_nonempty_usages(usages)?;
        let label = self.json_parse_context_label()?;
        let key = self.alloc_web_crypto_key(
            algorithm,
            WebCryptoKeyType::Secret,
            material,
            extractable,
            usages,
            label.clone(),
        )?;
        Ok((key, label))
    }

    fn prepare_web_crypto_import_key(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if args.count < 5 {
            return Err(self.web_crypto_missing_args("Five importKey arguments are required"));
        }
        let format =
            self.web_crypto_key_format(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let input = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([input.clone()]);
        let jwk = if format.as_str() == Some("jwk") {
            Some(self.web_crypto_jwk_dictionary(module, input.clone(), scratch)?)
        } else {
            self.web_crypto_validate_buffer_source(&input)?;
            None
        };
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 2)?, scratch)?;
        let extractable = self.arg_or_undefined(args, 3)?;
        self.json_observe_reachable_value(&extractable)?;
        let extractable = extractable.is_truthy();
        let usages =
            self.web_crypto_key_usages(module, self.arg_or_undefined(args, 4)?, scratch)?;
        let parameters = self.normalize_web_crypto_import_parameters(module, algorithm, scratch)?;
        let format = format.as_str().expect("validated KeyFormat");
        let restrictions = jwk.as_ref().map(|jwk| WebCryptoJwkRestrictions {
            algorithm: jwk
                .algorithm
                .as_ref()
                .map(|name| recognized_jwk_algorithm(name.as_str().unwrap_or(""))),
            intended_use: jwk
                .intended_use
                .as_ref()
                .map(|name| recognized_jwk_use(name.as_str().unwrap_or(""))),
            operations: jwk.operations.as_ref().map(|operations| {
                operations
                    .iter()
                    .filter_map(|name| name.as_str().and_then(usage_bit))
                    .fold(0, |mask, bit| mask | bit)
            }),
            duplicate_operations: jwk.duplicate_operations,
            extractable: jwk.extractable,
        });
        if matches!(parameters, WebCryptoImportParameters::Ed25519)
            && let Some(jwk) = &jwk
        {
            return self.finish_web_crypto_ed25519_jwk_import(
                super::ed25519::Ed25519Jwk {
                    key_type: jwk.key_type.as_ref().and_then(JsString::as_str),
                    curve: jwk.curve.as_ref().and_then(JsString::as_str),
                    public: jwk.public_material.as_ref().and_then(JsString::as_str),
                    private: jwk.private_material.as_ref().and_then(JsString::as_str),
                    is_private: jwk.private_material.is_some(),
                },
                restrictions.expect("converted JWK restrictions"),
                extractable,
                usages,
                scratch,
            );
        }
        if matches!(parameters, WebCryptoImportParameters::X25519)
            && let Some(jwk) = &jwk
        {
            return self.finish_web_crypto_x25519_jwk_import(
                super::x25519::X25519Jwk {
                    key_type: jwk.key_type.as_ref().and_then(JsString::as_str),
                    curve: jwk.curve.as_ref().and_then(JsString::as_str),
                    public: jwk.public_material.as_ref().and_then(JsString::as_str),
                    private: jwk.private_material.as_ref().and_then(JsString::as_str),
                    is_private: jwk.private_material.is_some(),
                },
                restrictions.expect("converted JWK restrictions"),
                extractable,
                usages,
                scratch,
            );
        }
        if matches!(
            parameters,
            WebCryptoImportParameters::EcdsaP256 | WebCryptoImportParameters::EcdhP256
        ) && let Some(jwk) = &jwk
        {
            let algorithm = if matches!(parameters, WebCryptoImportParameters::EcdsaP256) {
                P256KeyAlgorithm::Ecdsa
            } else {
                P256KeyAlgorithm::Ecdh
            };
            return self.finish_web_crypto_p256_jwk_import(
                algorithm,
                P256Jwk {
                    key_type: jwk.key_type.as_ref().and_then(JsString::as_str),
                    curve: jwk.curve.as_ref().and_then(JsString::as_str),
                    x: jwk.public_material.as_ref().and_then(JsString::as_str),
                    y: jwk.public_y.as_ref().and_then(JsString::as_str),
                    private: jwk.private_material.as_ref().and_then(JsString::as_str),
                    is_private: jwk.private_material.is_some(),
                },
                restrictions.expect("converted JWK restrictions"),
                extractable,
                usages,
                scratch,
            );
        }
        // Preserve importKey's conversion and error order. Shared native
        // finish steps repeat only callback-free policy and material checks.
        self.validate_web_crypto_import_policy(parameters, format, extractable, usages)?;
        let material = if let Some(jwk) = &jwk {
            if jwk.key_type.as_ref().and_then(JsString::as_str) != Some("oct") {
                return Err(self.web_crypto_dom_error("DataError", "Secret JWK kty must be oct"));
            }
            let Some(encoded) = jwk.material.as_ref().and_then(JsString::as_str) else {
                return Err(
                    self.web_crypto_dom_error("DataError", "Secret JWK requires key material")
                );
            };
            self.reserve_web_crypto_key_temporary(scratch, encoded.len() as u64)?;
            self.web_crypto_charge_bytes(encoded.len())?;
            let mut material = Zeroizing::new(vec![0; encoded.len()]);
            let decoded_length = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode_slice(encoded, material.as_mut_slice())
                .map_err(|_| self.web_crypto_dom_error("DataError", "Invalid JWK base64url key"))?;
            material.truncate(decoded_length);
            material
        } else {
            self.web_crypto_snapshot_buffer_source(&input, scratch)?
        };
        self.finish_web_crypto_import_key(
            parameters,
            material,
            format,
            restrictions,
            extractable,
            usages,
        )
    }

    fn prepare_web_crypto_generate_key(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if args.count < 3 {
            return Err(self.web_crypto_missing_args("Three generateKey arguments are required"));
        }
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let extractable = self.arg_or_undefined(args, 1)?;
        self.json_observe_reachable_value(&extractable)?;
        let extractable = extractable.is_truthy();
        let usages =
            self.web_crypto_key_usages(module, self.arg_or_undefined(args, 2)?, scratch)?;
        let kind = self.web_crypto_key_algorithm_name(module, &algorithm, scratch)?;
        let (algorithm, length_bits, publication_objects) = match kind {
            WebCryptoKeyKind::Hmac => {
                let parameters = self.web_crypto_hmac_parameters(module, algorithm, scratch)?;
                self.web_crypto_validate_hmac_usages(usages)?;
                let default_length = match parameters.hash {
                    WebCryptoHash::Sha1 | WebCryptoHash::Sha256 => 512,
                    WebCryptoHash::Sha384 | WebCryptoHash::Sha512 => 1024,
                };
                let length_bits = parameters.length.unwrap_or(default_length);
                if length_bits == 0 {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "HMAC key length must not be zero",
                    ));
                }
                (
                    WebCryptoKeyAlgorithm::Hmac {
                        hash: parameters.hash,
                        length_bits,
                    },
                    length_bits,
                    4,
                )
            }
            kind @ (WebCryptoKeyKind::AesGcm
            | WebCryptoKeyKind::AesCbc
            | WebCryptoKeyKind::AesCtr) => {
                let length_bits = self.web_crypto_aes_key_length(module, &algorithm)?;
                self.web_crypto_validate_aes_usages(usages)?;
                if !matches!(length_bits, 128 | 192 | 256) {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "AES key length must be 128, 192 or 256 bits",
                    ));
                }
                let algorithm = match kind {
                    WebCryptoKeyKind::AesCbc => WebCryptoKeyAlgorithm::AesCbc { length_bits },
                    WebCryptoKeyKind::AesCtr => WebCryptoKeyAlgorithm::AesCtr { length_bits },
                    _ => WebCryptoKeyAlgorithm::AesGcm { length_bits },
                };
                (algorithm, length_bits, 3)
            }
            WebCryptoKeyKind::AesKw => {
                let length_bits = self.web_crypto_aes_key_length(module, &algorithm)?;
                self.web_crypto_validate_aes_kw_usages(usages)?;
                if !matches!(length_bits, 128 | 192 | 256) {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "AES-KW key length must be 128, 192 or 256 bits",
                    ));
                }
                (WebCryptoKeyAlgorithm::AesKw { length_bits }, length_bits, 3)
            }
            WebCryptoKeyKind::Ed25519 => {
                return self.generate_web_crypto_ed25519_key_pair(extractable, usages, scratch);
            }
            WebCryptoKeyKind::X25519 => {
                return self.generate_web_crypto_x25519_key_pair(extractable, usages, scratch);
            }
            kind @ (WebCryptoKeyKind::Ecdsa | WebCryptoKeyKind::Ecdh) => {
                self.web_crypto_p256_named_curve(module, &algorithm, scratch)?;
                let algorithm = if kind == WebCryptoKeyKind::Ecdsa {
                    P256KeyAlgorithm::Ecdsa
                } else {
                    P256KeyAlgorithm::Ecdh
                };
                return self.generate_web_crypto_p256_key_pair(
                    algorithm,
                    extractable,
                    usages,
                    scratch,
                );
            }
            WebCryptoKeyKind::Pbkdf2 | WebCryptoKeyKind::Hkdf => {
                return Err(self.web_crypto_dom_error(
                    "NotSupportedError",
                    "Derivation base keys cannot be generated",
                ));
            }
        };
        self.web_crypto_require_nonempty_usages(usages)?;
        let byte_length = usize::try_from(u64::from(length_bits).div_ceil(8))
            .map_err(|_| self.web_crypto_dom_error("OperationError", "Secret key is too large"))?;
        self.require_random_read_capability()?;
        // Bootstrap the class and admit its publication objects before
        // reading entropy. Exhaustion must not consume a random effect just
        // to discover that the opaque key cannot be represented.
        self.ensure_builtin_prototype("CryptoKey")?;
        let requested_objects = self
            .heap_object_count_u32()
            .saturating_add(publication_objects);
        if requested_objects > self.config.max_heap_objects {
            return Err(self.memory_budget_error(self.estimated_memory_bytes, requested_objects));
        }
        self.json_observe_label(Label::Secret)?;
        let label = self.json_parse_context_label()?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            (byte_length as u64)
                .saturating_mul(3)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
        )?;
        self.check_temporary_memory_budget(
            CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES
                .saturating_mul(2)
                .saturating_add(byte_length as u64)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(12)),
        )?;
        self.web_crypto_charge_bytes(byte_length)?;
        let mut material = match self.perform_random_read_effect(byte_length) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(()) => {
                return Err(self.web_crypto_dom_error(
                    "OperationError",
                    "Cryptographic random source unavailable",
                ));
            }
        };
        self.json_charge_work()?;
        mask_partial_key_byte(&mut material, length_bits);
        let key = self.alloc_web_crypto_key(
            algorithm,
            WebCryptoKeyType::Secret,
            material,
            extractable,
            usages,
            label.clone(),
        )?;
        Ok((key, label))
    }

    fn web_crypto_hmac_bytes(
        &mut self,
        hash: WebCryptoHash,
        key: &[u8],
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        macro_rules! hmac {
            ($hash:ty) => {{
                self.web_crypto_charge_bytes(key.len())?;
                let mut mac = <Hmac<$hash> as Mac>::new_from_slice(key).map_err(|_| {
                    self.web_crypto_dom_error("OperationError", "HMAC key rejected")
                })?;
                for chunk in data.chunks(4096) {
                    self.web_crypto_charge_bytes(chunk.len())?;
                    mac.update(chunk);
                }
                self.json_charge_work()?;
                Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
            }};
        }
        match hash {
            WebCryptoHash::Sha1 => hmac!(Sha1),
            WebCryptoHash::Sha256 => hmac!(Sha256),
            WebCryptoHash::Sha384 => hmac!(Sha384),
            WebCryptoHash::Sha512 => hmac!(Sha512),
        }
    }

    fn prepare_web_crypto_authenticate(
        &mut self,
        module: &Ir3Module,
        method: &str,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        let verify = method == "verify";
        if args.count < if verify { 4 } else { 3 } {
            return Err(
                self.web_crypto_missing_args("Algorithm, key and byte arguments are required")
            );
        }
        let algorithm =
            self.web_crypto_algorithm_identifier(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let key = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([key.clone()]);
        let key = self.web_crypto_require_key(&key)?;
        let signature = verify.then(|| self.arg_or_undefined(args, 2)).transpose()?;
        if let Some(signature) = &signature {
            self.web_crypto_validate_buffer_source(signature)?;
        }
        let data = self.arg_or_undefined(args, if verify { 3 } else { 2 })?;
        self.web_crypto_validate_buffer_source(&data)?;
        let kind = self.web_crypto_key_algorithm_name(module, &algorithm, scratch)?;
        if !matches!(
            kind,
            WebCryptoKeyKind::Hmac | WebCryptoKeyKind::Ed25519 | WebCryptoKeyKind::Ecdsa
        ) {
            return Err(self.web_crypto_dom_error(
                "NotSupportedError",
                "Algorithm does not support signing or verification",
            ));
        }
        let ecdsa_hash = if kind == WebCryptoKeyKind::Ecdsa {
            Some(self.web_crypto_ecdsa_hash(module, &algorithm, scratch)?)
        } else {
            None
        };
        let signature = signature
            .as_ref()
            .map(|signature| self.web_crypto_snapshot_buffer_source(signature, scratch))
            .transpose()?;
        let data = self.web_crypto_snapshot_buffer_source(&data, scratch)?;
        let (algorithm, _, usages) = self.web_crypto_key_metadata(key)?;
        let required = if verify {
            WEB_CRYPTO_USAGE_VERIFY
        } else {
            WEB_CRYPTO_USAGE_SIGN
        };
        if usages & required == 0 {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey does not permit this operation",
            ));
        }
        if kind == WebCryptoKeyKind::Ed25519 {
            return self.web_crypto_ed25519_authenticate(
                key,
                signature.as_ref().map(|bytes| bytes.as_slice()),
                &data,
                scratch,
            );
        }
        if let Some(hash) = ecdsa_hash {
            return self.web_crypto_ecdsa_authenticate(
                key,
                hash,
                signature.as_ref().map(|bytes| bytes.as_slice()),
                &data,
                scratch,
            );
        }
        let WebCryptoKeyAlgorithm::Hmac { hash, .. } = algorithm else {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "CryptoKey algorithm does not match HMAC",
            ));
        };
        let label = self.json_parse_context_label()?;
        // bd-vw7s1 intentionally forbids deriving authenticators over
        // classified inputs, even when a generic release receipt exists.
        // A generated Secret key stays opaque until an authorized route is
        // defined; this API cannot become a bypass around the Node surface.
        self.enforce_crypto_hmac_ingress_clearance(
            if verify {
                "builtin:SubtleCryptoVerify"
            } else {
                "builtin:SubtleCryptoSign"
            },
            &label,
        )?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let mac = self.web_crypto_hmac_bytes(hash, &material, &data)?;
        let value = if let Some(signature) = signature {
            self.web_crypto_charge_bytes(signature.len())?;
            Value::Bool(bool::from(mac.as_slice().ct_eq(signature.as_slice())))
        } else {
            self.web_crypto_output_buffer(&mac, &label)?
        };
        Ok((value, label))
    }

    fn prepare_web_crypto_export_key(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        scratch: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        if args.count < 2 {
            return Err(self.web_crypto_missing_args("The format and key arguments are required"));
        }
        let format =
            self.web_crypto_key_format(module, self.arg_or_undefined(args, 0)?, scratch)?;
        let key = self.arg_or_undefined(args, 1)?;
        self.gc_pin_network_values([key.clone()]);
        let key = self.web_crypto_require_key(&key)?;
        let (algorithm, extractable, usages) = self.web_crypto_key_metadata(key)?;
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
            return self.export_web_crypto_ed25519_key(
                key,
                format.as_str().expect("validated KeyFormat"),
                scratch,
            );
        }
        if algorithm == WebCryptoKeyAlgorithm::X25519 {
            return self.export_web_crypto_x25519_key(
                key,
                format.as_str().expect("validated KeyFormat"),
                scratch,
            );
        }
        if matches!(
            algorithm,
            WebCryptoKeyAlgorithm::EcdsaP256 | WebCryptoKeyAlgorithm::EcdhP256
        ) {
            return self.export_web_crypto_p256_key(
                key,
                format.as_str().expect("validated KeyFormat"),
                scratch,
            );
        }
        if !matches!(format.as_str(), Some("raw" | "jwk")) {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Unsupported secret key format")
            );
        }
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        let label = self.json_parse_context_label()?;
        let value = match format.as_str() {
            Some("raw") => self.web_crypto_output_buffer(&material, &label)?,
            Some("jwk") => {
                self.reserve_web_crypto_key_temporary(
                    scratch,
                    (material.len() as u64)
                        .saturating_mul(4)
                        .saturating_add(1024),
                )?;
                self.web_crypto_charge_bytes(material.len())?;
                let encoded = Zeroizing::new(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(material.as_slice()),
                );
                let usage_values: Vec<Value> = key_usage_names(usages)
                    .iter()
                    .map(|name| Value::str(name.as_str()))
                    .collect();
                let operations = self.alloc_array_from_values(&usage_values)?;
                self.gc_pin_network_values([Value::Object(operations)]);
                self.join_object_mutation_label(operations, &label)?;
                let algorithm = key_jwk_algorithm(algorithm).ok_or_else(|| {
                    self.web_crypto_dom_error("OperationError", "Invalid secret key algorithm")
                })?;
                let jwk = self.alloc_object_with_properties(&[
                    ("key_ops", Value::Object(operations)),
                    ("ext", Value::Bool(extractable)),
                    ("kty", Value::str("oct")),
                    ("k", Value::str(encoded.as_str())),
                    ("alg", Value::str(algorithm)),
                ])?;
                self.join_object_mutation_label(jwk, &label)?;
                Value::Object(jwk)
            }
            _ => {
                return Err(
                    self.web_crypto_dom_error("NotSupportedError", "Unsupported secret key format")
                );
            }
        };
        Ok((value, label))
    }

    pub(super) fn prepare_web_crypto_key_operation(
        &mut self,
        module: &Ir3Module,
        method: &str,
        args: RegRange,
    ) -> Result<(Value, Label), InterpreterError> {
        let pins = self.gc_pin_network_values(std::iter::empty());
        let mut scratch = 0;
        let result = (|| {
            self.reserve_web_crypto_key_temporary(&mut scratch, 2048)?;
            match method {
                "importKey" => self.prepare_web_crypto_import_key(module, args, &mut scratch),
                "generateKey" => self.prepare_web_crypto_generate_key(module, args, &mut scratch),
                "exportKey" => self.prepare_web_crypto_export_key(module, args, &mut scratch),
                "wrapKey" => self.prepare_web_crypto_wrap_key(module, args, &mut scratch),
                "unwrapKey" => self.prepare_web_crypto_unwrap_key(module, args, &mut scratch),
                "sign" | "verify" => {
                    self.prepare_web_crypto_authenticate(module, method, args, &mut scratch)
                }
                "encrypt" | "decrypt" => {
                    self.prepare_web_crypto_cipher(module, method, args, &mut scratch)
                }
                "deriveBits" | "deriveKey" => {
                    self.prepare_web_crypto_derive(module, method, args, &mut scratch)
                }
                _ => Err(InterpreterError::InternalError {
                    details: "invalid Web Crypto key operation".to_string(),
                }),
            }
        })();
        self.json_release_temporary(scratch);
        self.gc_unpin_network_values(pins);
        result
    }
}
