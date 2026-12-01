//! WebCrypto secret keys and HMAC operations. The key's immutable native
//! state is authoritative; the mutable algorithm/usages views are metadata.

use super::*;
use base64::Engine as _;
use subtle::ConstantTimeEq;

pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_SIGN: u8 = 1;
pub(in crate::baseline_interpreter) const WEB_CRYPTO_USAGE_VERIFY: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::baseline_interpreter) enum WebCryptoKeyAlgorithm {
    Hmac {
        hash: WebCryptoHash,
        length_bits: u32,
    },
}

struct HmacParameters {
    hash: WebCryptoHash,
    length: Option<u32>,
}

#[derive(Default)]
struct JsonWebKeyData {
    algorithm: Option<JsString>,
    material: Option<JsString>,
    key_type: Option<JsString>,
    intended_use: Option<JsString>,
    operations: Option<BTreeSet<JsString>>,
    duplicate_operations: bool,
    extractable: Option<bool>,
}

fn key_type_error(expected: &str) -> InterpreterError {
    InterpreterError::TypeError {
        expected: expected.to_string(),
        got: "invalid Web Crypto argument".to_string(),
    }
}

fn usage_bit(name: &str) -> Option<u8> {
    match name {
        "sign" => Some(WEB_CRYPTO_USAGE_SIGN),
        "verify" => Some(WEB_CRYPTO_USAGE_VERIFY),
        "encrypt" => Some(4),
        "decrypt" => Some(8),
        "deriveKey" => Some(16),
        "deriveBits" => Some(32),
        "wrapKey" => Some(64),
        "unwrapKey" => Some(128),
        _ => None,
    }
}

fn hmac_usage_names(usages: u8) -> Vec<String> {
    let mut names = Vec::with_capacity(2);
    if usages & WEB_CRYPTO_USAGE_SIGN != 0 {
        names.push("sign".to_string());
    }
    if usages & WEB_CRYPTO_USAGE_VERIFY != 0 {
        names.push("verify".to_string());
    }
    names
}

fn hmac_jwk_algorithm(hash: WebCryptoHash) -> &'static str {
    match hash {
        WebCryptoHash::Sha1 => "HS1",
        WebCryptoHash::Sha256 => "HS256",
        WebCryptoHash::Sha384 => "HS384",
        WebCryptoHash::Sha512 => "HS512",
    }
}

fn mask_partial_key_byte(bytes: &mut [u8], length_bits: u32) {
    let remainder = length_bits % 8;
    if remainder != 0
        && let Some(last) = bytes.last_mut()
    {
        *last &= u8::MAX << (8 - remainder);
    }
}

impl InterpreterCore {
    fn reserve_web_crypto_key_temporary(
        &mut self,
        scratch: &mut u64,
        bytes: u64,
    ) -> Result<(), InterpreterError> {
        self.json_reserve_temporary(bytes)?;
        *scratch = scratch.saturating_add(bytes);
        Ok(())
    }

    fn web_crypto_key_property(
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

    fn web_crypto_key_string(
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

    fn web_crypto_key_format(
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

    fn web_crypto_algorithm_identifier(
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

    fn web_crypto_key_usages(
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
        // Even fields irrelevant to HMAC have observable getters/coercions.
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
                    "k" => jwk.material = Some(text),
                    "kty" => jwk.key_type = Some(text),
                    "use" => jwk.intended_use = Some(text),
                    _ => {}
                }
            }
        }
        Ok(jwk)
    }

    fn web_crypto_hmac_name(
        &mut self,
        module: &Ir3Module,
        algorithm: &Value,
        scratch: &mut u64,
    ) -> Result<(), InterpreterError> {
        let name = if algorithm.is_object_like() {
            let name = self.web_crypto_key_property(module, algorithm, "name")?;
            if matches!(name, Value::Undefined) {
                return Err(key_type_error("an algorithm dictionary with a name"));
            }
            self.web_crypto_key_string(module, name, scratch)?
        } else {
            self.web_crypto_key_string(module, algorithm.clone(), scratch)?
        };
        if !name
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case("HMAC"))
        {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Unrecognized algorithm name")
            );
        }
        Ok(())
    }

    fn web_crypto_hmac_parameters(
        &mut self,
        module: &Ir3Module,
        algorithm: Value,
        scratch: &mut u64,
    ) -> Result<HmacParameters, InterpreterError> {
        self.web_crypto_hmac_name(module, &algorithm, scratch)?;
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

    fn web_crypto_validate_hmac_usages(&mut self, usages: u8) -> Result<(), InterpreterError> {
        if usages & !(WEB_CRYPTO_USAGE_SIGN | WEB_CRYPTO_USAGE_VERIFY) != 0 {
            return Err(self.web_crypto_dom_error("SyntaxError", "Unsupported HMAC key usage"));
        }
        Ok(())
    }

    fn web_crypto_require_nonempty_usages(&mut self, usages: u8) -> Result<(), InterpreterError> {
        if usages == 0 {
            return Err(
                self.web_crypto_dom_error("SyntaxError", "Secret key usages must not be empty")
            );
        }
        Ok(())
    }

    fn web_crypto_require_key(&mut self, value: &Value) -> Result<ObjectId, InterpreterError> {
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

    fn web_crypto_key_material_snapshot(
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

    fn web_crypto_key_metadata(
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
        let parameters = self.web_crypto_hmac_parameters(module, algorithm, scratch)?;
        if parameters.length == Some(0) {
            return Err(self.web_crypto_dom_error("DataError", "HMAC key length must not be zero"));
        }
        self.web_crypto_validate_hmac_usages(usages)?;
        let mut material = if format.as_str() == Some("raw") {
            self.web_crypto_snapshot_buffer_source(&input, scratch)?
        } else if let Some(jwk) = jwk {
            if jwk.key_type.as_ref().and_then(JsString::as_str) != Some("oct") {
                return Err(self.web_crypto_dom_error("DataError", "HMAC JWK kty must be oct"));
            }
            let Some(encoded) = jwk.material.as_ref().and_then(JsString::as_str) else {
                return Err(
                    self.web_crypto_dom_error("DataError", "HMAC JWK requires key material")
                );
            };
            self.reserve_web_crypto_key_temporary(scratch, encoded.len() as u64)?;
            self.web_crypto_charge_bytes(encoded.len())?;
            let material = Zeroizing::new(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(encoded)
                    .map_err(|_| {
                        self.web_crypto_dom_error("DataError", "Invalid JWK base64url key")
                    })?,
            );
            if jwk
                .algorithm
                .as_ref()
                .is_some_and(|name| name.as_str() != Some(hmac_jwk_algorithm(parameters.hash)))
            {
                return Err(self
                    .web_crypto_dom_error("DataError", "JWK algorithm does not match HMAC hash"));
            }
            if usages != 0
                && jwk
                    .intended_use
                    .as_ref()
                    .is_some_and(|name| name.as_str() != Some("sig"))
            {
                return Err(self.web_crypto_dom_error("DataError", "JWK use is not sig"));
            }
            if jwk.duplicate_operations
                || jwk.operations.as_ref().is_some_and(|operations| {
                    hmac_usage_names(usages)
                        .iter()
                        .any(|name| !operations.contains(&JsString::from(name.as_str())))
                })
            {
                return Err(self.web_crypto_dom_error(
                    "DataError",
                    "JWK key_ops do not permit the requested usages",
                ));
            }
            if extractable && jwk.extractable == Some(false) {
                return Err(self.web_crypto_dom_error("DataError", "JWK is not extractable"));
            }
            material
        } else {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Unsupported HMAC key format")
            );
        };
        let available = u32::try_from(material.len().saturating_mul(8))
            .map_err(|_| self.web_crypto_dom_error("DataError", "HMAC key is too large"))?;
        if available == 0 {
            return Err(
                self.web_crypto_dom_error("DataError", "HMAC key material must not be empty")
            );
        }
        let length_bits = parameters.length.unwrap_or(available);
        if length_bits > available || available - length_bits >= 8 {
            return Err(self.web_crypto_dom_error("DataError", "Invalid HMAC key length"));
        }
        mask_partial_key_byte(&mut material, length_bits);
        self.web_crypto_require_nonempty_usages(usages)?;
        let label = self.json_parse_context_label()?;
        let key = self.alloc_web_crypto_key(
            WebCryptoKeyAlgorithm::Hmac {
                hash: parameters.hash,
                length_bits,
            },
            material,
            extractable,
            usages,
            &hmac_usage_names(usages),
            label.clone(),
        )?;
        Ok((key, label))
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
        let parameters = self.web_crypto_hmac_parameters(module, algorithm, scratch)?;
        self.web_crypto_validate_hmac_usages(usages)?;
        let default_length = match parameters.hash {
            WebCryptoHash::Sha1 | WebCryptoHash::Sha256 => 512,
            WebCryptoHash::Sha384 | WebCryptoHash::Sha512 => 1024,
        };
        let length_bits = parameters.length.unwrap_or(default_length);
        if length_bits == 0 {
            return Err(
                self.web_crypto_dom_error("OperationError", "HMAC key length must not be zero")
            );
        }
        self.web_crypto_require_nonempty_usages(usages)?;
        let byte_length = usize::try_from(u64::from(length_bits).div_ceil(8))
            .map_err(|_| self.web_crypto_dom_error("OperationError", "HMAC key is too large"))?;
        self.require_random_read_capability()?;
        // Bootstrap the class and admit its four publication objects before
        // reading entropy. Exhaustion must not consume a random effect just
        // to discover that the opaque key cannot be represented.
        self.ensure_builtin_prototype("CryptoKey")?;
        let requested_objects = self.heap_object_count_u32().saturating_add(4);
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
            WebCryptoKeyAlgorithm::Hmac {
                hash: parameters.hash,
                length_bits,
            },
            material,
            extractable,
            usages,
            &hmac_usage_names(usages),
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
        self.web_crypto_hmac_name(module, &algorithm, scratch)?;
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
        let WebCryptoKeyAlgorithm::Hmac { hash, .. } = algorithm;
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
        if !extractable {
            return Err(
                self.web_crypto_dom_error("InvalidAccessError", "CryptoKey is not extractable")
            );
        }
        if !matches!(format.as_str(), Some("raw" | "jwk")) {
            return Err(
                self.web_crypto_dom_error("NotSupportedError", "Unsupported HMAC key format")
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
                let usage_values: Vec<Value> = hmac_usage_names(usages)
                    .iter()
                    .map(|name| Value::str(name.as_str()))
                    .collect();
                let operations = self.alloc_array_from_values(&usage_values)?;
                self.gc_pin_network_values([Value::Object(operations)]);
                self.join_object_mutation_label(operations, &label)?;
                let WebCryptoKeyAlgorithm::Hmac { hash, .. } = algorithm;
                let jwk = self.alloc_object_with_properties(&[
                    ("key_ops", Value::Object(operations)),
                    ("ext", Value::Bool(extractable)),
                    ("kty", Value::str("oct")),
                    ("k", Value::str(encoded.as_str())),
                    ("alg", Value::str(hmac_jwk_algorithm(hash))),
                ])?;
                self.join_object_mutation_label(jwk, &label)?;
                Value::Object(jwk)
            }
            _ => {
                return Err(
                    self.web_crypto_dom_error("NotSupportedError", "Unsupported HMAC key format")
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
                "sign" | "verify" => {
                    self.prepare_web_crypto_authenticate(module, method, args, &mut scratch)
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
