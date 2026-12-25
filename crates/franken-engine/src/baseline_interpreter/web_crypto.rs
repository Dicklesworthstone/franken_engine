//! Native Web Crypto entry points over the engine's entropy, binary storage,
//! provenance and Promise machinery. Crypto and SubtleCrypto are realm
//! singletons; their brands are private cache identities, never guest fields.
//!
//! Opaque keys share the zeroizing native crypto side table. Public metadata
//! never authorizes an operation or exposes key bytes.

use super::*;
use sha2::Sha384;

mod aes_gcm;
mod aes_kw;
mod aes_modes;
mod derive;
mod ecdh;
mod ecdsa;
mod ed25519;
mod keys;
mod unwrapping;
mod wrapping;
mod x25519;
pub(super) use keys::{WebCryptoKeyAlgorithm, WebCryptoKeyType};

const CRYPTO_SINGLETON: &str = "\0franken-engine/web-crypto";
const SUBTLE_SINGLETON: &str = "\0franken-engine/subtle-crypto";
const GENERATED_CRYPTO_SINGLETON: &str = "\0franken-engine/generated-web-crypto";
const GENERATED_SUBTLE_SINGLETON: &str = "\0franken-engine/generated-subtle-crypto";
const MAX_RANDOM_VALUES_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WebCryptoHash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl WebCryptoHash {
    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
}

impl BuiltinFunction {
    pub(super) fn web_crypto_method(name: &'static str) -> Self {
        Self {
            kind: BuiltinFunctionKind::WebCryptoMethod,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: None,
        }
    }

    pub(super) fn web_crypto_getter(name: &'static str) -> Self {
        Self {
            kind: BuiltinFunctionKind::WebCryptoGetter,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: None,
        }
    }
}

impl InterpreterCore {
    pub(super) fn ensure_web_crypto(&mut self) -> Result<ObjectId, InterpreterError> {
        self.ensure_web_crypto_singleton(CRYPTO_SINGLETON, "Crypto")
    }

    pub(super) fn ensure_subtle_crypto(&mut self) -> Result<ObjectId, InterpreterError> {
        self.ensure_web_crypto_singleton(SUBTLE_SINGLETON, "SubtleCrypto")
    }

    pub(super) fn ensure_generated_web_crypto(&mut self) -> Result<ObjectId, InterpreterError> {
        self.ensure_web_crypto_singleton(GENERATED_CRYPTO_SINGLETON, "Crypto")
    }

    fn ensure_generated_subtle_crypto(&mut self) -> Result<ObjectId, InterpreterError> {
        self.ensure_web_crypto_singleton(GENERATED_SUBTLE_SINGLETON, "SubtleCrypto")
    }

    /// The bounded native-import walker must follow these private edges
    /// without invoking a getter or allocating a lazy singleton. A cached
    /// prototype can already have mutable state even before its first instance.
    pub(super) fn web_crypto_getter_targets(
        &self,
        builtin: &BuiltinFunction,
    ) -> Option<[Option<ObjectId>; 2]> {
        if builtin.kind != BuiltinFunctionKind::WebCryptoGetter || builtin.iterator_handle.is_some()
        {
            return None;
        }
        let target = |singleton: &str, prototype: &str| {
            self.builtin_prototypes
                .get(singleton)
                .or_else(|| self.builtin_prototypes.get(prototype))
                .copied()
        };
        match (builtin.module_specifier.0.as_deref(), builtin.bound_object) {
            (Some("crypto"), None) => Some([target(CRYPTO_SINGLETON, "Crypto"), None]),
            (Some("crypto"), Some(id))
                if [CRYPTO_SINGLETON, GENERATED_CRYPTO_SINGLETON]
                    .iter()
                    .any(|key| self.builtin_prototypes.get(*key) == Some(&ObjectId(id))) =>
            {
                Some([Some(ObjectId(id)), None])
            }
            (Some("module-subtle"), None) => Some([target(SUBTLE_SINGLETON, "SubtleCrypto"), None]),
            (Some("subtle"), None) => Some([
                target(SUBTLE_SINGLETON, "SubtleCrypto"),
                target(GENERATED_SUBTLE_SINGLETON, "SubtleCrypto"),
            ]),
            // These canonical getters retain no independent state. The owner
            // walk follows the authenticated key's metadata and lifecycle label.
            (Some("key-type" | "key-extractable" | "key-algorithm" | "key-usages"), None) => {
                Some([None, None])
            }
            _ => None,
        }
    }

    fn ensure_web_crypto_singleton(
        &mut self,
        key: &'static str,
        name: &'static str,
    ) -> Result<ObjectId, InterpreterError> {
        if let Some(id) = self.builtin_prototypes.get(key) {
            return Ok(*id);
        }
        let previous_heap_len = self.heap.len();
        let previous_estimated_bytes = self.estimated_memory_bytes;
        let result = (|| {
            let prototype = self.ensure_builtin_prototype(name)?;
            let id = self.alloc_object_with_prototype(Some(prototype))?;
            self.set_object_brand(id, name)?;
            // This existing private root is included in GC and execution seeds.
            self.mutate_builtin_prototypes(|entries| {
                entries.insert(key.to_string(), id);
            });
            Ok(id)
        })();
        if result.is_err() {
            // No guest callback can publish an intermediate prototype or
            // singleton. A refused allocation must not cache a partial one.
            self.rollback_heap_and_new_prototypes(previous_heap_len, previous_estimated_bytes);
        }
        result
    }

    fn install_web_crypto_accessor(
        &mut self,
        object: ObjectId,
        property: &'static str,
        getter: &'static str,
        configurable: bool,
        bound_object: Option<ObjectId>,
    ) -> Result<(), InterpreterError> {
        let key = RuntimePropertyKey::String(JsString::from(property));
        let mut getter = BuiltinFunction::web_crypto_getter(getter);
        getter.bound_object = bound_object.map(|id| id.0);
        self.define_accessor_property(
            object,
            key.clone(),
            Value::BuiltinFunction(getter),
            AccessorKind::Get,
        )?;
        self.set_own_property_attributes(
            object,
            &key,
            PropertyAttributes {
                writable: false,
                enumerable: true,
                configurable,
            },
        )
    }

    pub(super) fn seed_web_crypto_global(
        &mut self,
        global: ObjectId,
    ) -> Result<(), InterpreterError> {
        self.install_web_crypto_accessor(global, "crypto", "crypto", true, None)
    }

    pub(super) fn seed_generated_web_crypto_global(
        &mut self,
        global: ObjectId,
        crypto: ObjectId,
    ) -> Result<(), InterpreterError> {
        self.install_web_crypto_accessor(global, "crypto", "crypto", true, Some(crypto))
    }

    pub(super) fn install_web_crypto_module_exports(
        &mut self,
        module: ObjectId,
    ) -> Result<(), InterpreterError> {
        let crypto = self.ensure_web_crypto()?;
        self.install_web_crypto_accessor(module, "webcrypto", "crypto", false, None)?;
        self.install_web_crypto_accessor(module, "subtle", "module-subtle", false, None)?;
        // Node's top-level convenience wrapper is callable without a receiver.
        // The method on Crypto.prototype remains receiver checked.
        let mut method = BuiltinFunction::web_crypto_method("getRandomValues");
        method.bound_object = Some(crypto.0);
        let key = RuntimePropertyKey::String(JsString::from("getRandomValues"));
        self.set_object_runtime_property(module, key.clone(), Value::BuiltinFunction(method))?;
        self.set_own_property_attributes(
            module,
            &key,
            PropertyAttributes {
                writable: true,
                enumerable: true,
                configurable: true,
            },
        )
    }

    pub(super) fn install_web_crypto_prototype(
        &mut self,
        name: &str,
        prototype: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let methods: &[&'static str] = match name {
            "Crypto" => &["getRandomValues", "randomUUID"],
            "SubtleCrypto" => &[
                "digest",
                "importKey",
                "generateKey",
                "exportKey",
                "sign",
                "verify",
                "encrypt",
                "decrypt",
                "deriveBits",
                "deriveKey",
                "wrapKey",
                "unwrapKey",
            ],
            "CryptoKey" => &[],
            _ => return Ok(false),
        };
        for &method in methods {
            let key = RuntimePropertyKey::String(JsString::from(method));
            self.set_object_runtime_property(
                prototype,
                key.clone(),
                Value::BuiltinFunction(BuiltinFunction::web_crypto_method(method)),
            )?;
            self.set_own_property_attributes(
                prototype,
                &key,
                PropertyAttributes {
                    writable: true,
                    enumerable: true,
                    configurable: true,
                },
            )?;
        }
        if name == "Crypto" {
            self.install_web_crypto_accessor(prototype, "subtle", "subtle", true, None)?;
        } else if name == "CryptoKey" {
            for (property, getter) in [
                ("type", "key-type"),
                ("extractable", "key-extractable"),
                ("algorithm", "key-algorithm"),
                ("usages", "key-usages"),
            ] {
                self.install_web_crypto_accessor(prototype, property, getter, true, None)?;
            }
        }
        let tag = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        self.set_object_runtime_property(prototype, tag.clone(), Value::str(name))?;
        self.set_own_property_attributes(
            prototype,
            &tag,
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: true,
            },
        )?;
        Ok(true)
    }

    fn require_web_crypto_receiver(
        &mut self,
        receiver: &Value,
        subtle: bool,
    ) -> Result<(), InterpreterError> {
        let keys = if subtle {
            [SUBTLE_SINGLETON, GENERATED_SUBTLE_SINGLETON]
        } else {
            [CRYPTO_SINGLETON, GENERATED_CRYPTO_SINGLETON]
        };
        if matches!(receiver, Value::Object(id)
            if keys.iter().any(|key| self.builtin_prototypes.get(*key) == Some(id)))
        {
            return Ok(());
        }
        let label = self.json_parse_context_label()?;
        Err(self.crypto_throw_node_error(
            "TypeError",
            "ERR_INVALID_THIS",
            if subtle {
                "Value of this must be of type SubtleCrypto"
            } else {
                "Value of this must be of type Crypto"
            }
            .to_string(),
            &label,
        ))
    }

    pub(super) fn dispatch_web_crypto_getter(
        &mut self,
        builtin: &BuiltinFunction,
        receiver: Value,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let receiver_label = match receiver_register {
            Some(register) => Some(self.clone_dominant_label_with_temporary_budget(
                self.get_register_label(register)?,
                &Label::Public,
                0,
            )?),
            None => None,
        };
        if let Some(label) = receiver_label {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        match builtin.module_specifier.0.as_deref() {
            Some("crypto") => match builtin.bound_object {
                Some(id) => {
                    let receiver = Value::Object(ObjectId(id));
                    self.require_web_crypto_receiver(&receiver, false)?;
                    Ok(receiver)
                }
                None => self.ensure_web_crypto().map(Value::Object),
            },
            Some("module-subtle") => self.ensure_subtle_crypto().map(Value::Object),
            Some("subtle") => self.scoped_conversion(|core| {
                core.json_observe_reachable_value(&receiver)?;
                core.require_web_crypto_receiver(&receiver, false)?;
                if matches!(&receiver, Value::Object(id)
                    if core.builtin_prototypes.get(GENERATED_CRYPTO_SINGLETON) == Some(id))
                {
                    core.ensure_generated_subtle_crypto().map(Value::Object)
                } else {
                    core.ensure_subtle_crypto().map(Value::Object)
                }
            }),
            Some(property @ ("key-type" | "key-extractable" | "key-algorithm" | "key-usages")) => {
                self.scoped_conversion(|core| {
                    core.json_observe_reachable_value(&receiver)?;
                    let Value::Object(id) = receiver else {
                        return Err(InterpreterError::TypeError {
                            expected: "a CryptoKey receiver".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    };
                    let Some(CryptoObjectState::WebCryptoKey {
                        key_type,
                        extractable,
                        algorithm_object,
                        usages_object,
                        ..
                    }) = core.crypto_objects.get(&id)
                    else {
                        return Err(InterpreterError::TypeError {
                            expected: "an authenticated CryptoKey receiver".to_string(),
                            got: "incompatible object".to_string(),
                        });
                    };
                    Ok(match property {
                        "key-type" => Value::str(key_type.name()),
                        "key-extractable" => Value::Bool(*extractable),
                        "key-algorithm" => Value::Object(*algorithm_object),
                        "key-usages" => Value::Object(*usages_object),
                        _ => unreachable!("validated CryptoKey getter"),
                    })
                })
            }
            _ => Err(InterpreterError::InternalError {
                details: "invalid native Web Crypto getter".to_string(),
            }),
        }
    }

    pub(super) fn dispatch_web_crypto_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Value,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let method = builtin.module_specifier.0.as_deref().unwrap_or("");
        let mut invocation = self.crypto_invocation_label(args)?;
        if let Some(register) = receiver_register {
            invocation = self.join_owned_label_with_temporary_budget(
                invocation,
                self.get_register_label(register)?,
            )?;
        }
        if method == "digest" {
            return self.web_crypto_digest(module, args, receiver, invocation);
        }
        if matches!(
            method,
            "importKey"
                | "generateKey"
                | "exportKey"
                | "sign"
                | "verify"
                | "encrypt"
                | "decrypt"
                | "deriveBits"
                | "deriveKey"
                | "wrapKey"
                | "unwrapKey"
        ) {
            return self.web_crypto_key_operation(module, method, args, receiver, invocation);
        }
        let receiver = builtin
            .bound_object
            .map(|id| Value::Object(ObjectId(id)))
            .unwrap_or(receiver);
        self.scoped_conversion(|core| {
            core.json_observe_label(invocation)?;
            core.json_observe_reachable_value(&receiver)?;
            core.require_web_crypto_receiver(&receiver, false)?;
            match method {
                "getRandomValues" => core.web_crypto_get_random_values(args),
                "randomUUID" => core.web_crypto_random_uuid(),
                _ => Err(InterpreterError::InternalError {
                    details: "invalid native Web Crypto method".to_string(),
                }),
            }
        })
    }

    fn web_crypto_charge_bytes(&mut self, bytes: usize) -> Result<(), InterpreterError> {
        // Check cancellation even for empty inputs and charge native work
        // before allocating/copying or entering the entropy provider.
        for _ in 0..bytes.div_ceil(64).max(1) {
            self.json_charge_work()?;
        }
        Ok(())
    }

    fn web_crypto_dom_error(&mut self, name: &str, message: &str) -> InterpreterError {
        let result = (|| {
            let label = self.json_parse_context_label()?;
            let id = self.alloc_dom_exception(message, name)?;
            let value = Value::Object(id);
            self.replace_pending_abrupt_slots(Some((value.clone(), label)), None)?;
            Ok::<_, InterpreterError>(InterpreterError::UncaughtException {
                value: self.uncaught_exception_description(&value),
            })
        })();
        result.unwrap_or_else(|error| error)
    }

    fn web_crypto_missing_args(&mut self, message: &str) -> InterpreterError {
        match self.json_parse_context_label() {
            Ok(label) => self.crypto_throw_node_error(
                "TypeError",
                "ERR_MISSING_ARGS",
                message.to_string(),
                &label,
            ),
            Err(error) => error,
        }
    }

    fn web_crypto_get_random_values(&mut self, args: RegRange) -> Result<Value, InterpreterError> {
        self.require_random_read_capability()?;
        if args.count == 0 {
            return Err(self.web_crypto_missing_args("The typedArray argument is required"));
        }
        let target = self.arg_or_undefined(args, 0)?;
        let view = match &target {
            Value::Object(id) => self.typed_array_view_for_object(*id)?,
            _ => None,
        };
        let Some(view) = view.filter(|view| !view.kind.is_float()) else {
            return Err(self.web_crypto_dom_error(
                "TypeMismatchError",
                "The data argument must be an integer-type TypedArray",
            ));
        };
        if view.byte_length > MAX_RANDOM_VALUES_BYTES {
            return Err(self.web_crypto_dom_error(
                "QuotaExceededError",
                "The requested length exceeds 65,536 bytes",
            ));
        }
        // Authentic cached view bounds follow resize/transfer. A detached
        // integer view has length zero, as in Node's getRandomValues.
        let (buffer, offset, length) = self.crypto_binary_view_range(&target, false)?;
        let output_label = self.json_parse_context_label()?;
        let output_label =
            self.join_owned_label_with_temporary_budget(output_label, &self.random_bytes_label())?;
        let scratch = (length as u64)
            .saturating_mul(3)
            .saturating_add(Self::estimate_label_bytes(&output_label).saturating_mul(2));
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.web_crypto_charge_bytes(length)?;
            // These admissions precede the effect and byte mutation. In
            // particular, an older Public alias can never see random bytes
            // whose backing-store label failed to allocate.
            self.join_written_bytes_label(buffer, &output_label)?;
            self.join_into_pending_hostcall_result_label(Some(output_label))?;
            let bytes = if length == 0 {
                Vec::new()
            } else {
                match self.perform_random_read_effect(length) {
                    Ok(bytes) => bytes,
                    Err(()) => {
                        // Retain the shared Node-crypto provider contract:
                        // operational/policy/provider-shape failures are
                        // redacted, with no fallback entropy source.
                        return Err(self.web_crypto_dom_error(
                            "OperationError",
                            "Cryptographic random source unavailable",
                        ));
                    }
                }
            };
            self.json_charge_work()?;
            self.with_array_buffer_bytes_mut(buffer, |storage| {
                storage[offset..offset + length].copy_from_slice(&bytes);
            })?;
            Ok(target)
        })();
        self.json_release_temporary(scratch);
        result
    }

    fn web_crypto_random_uuid(&mut self) -> Result<Value, InterpreterError> {
        self.require_random_read_capability()?;
        let output_label = self.json_parse_context_label()?;
        let output_label =
            self.join_owned_label_with_temporary_budget(output_label, &self.random_bytes_label())?;
        let scratch =
            256_u64.saturating_add(Self::estimate_label_bytes(&output_label).saturating_mul(2));
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.web_crypto_charge_bytes(16)?;
            self.join_into_pending_hostcall_result_label(Some(output_label))?;
            let mut bytes = match self.perform_random_read_effect(16) {
                Ok(bytes) => bytes,
                Err(()) => {
                    return Err(self.web_crypto_dom_error(
                        "OperationError",
                        "Cryptographic random source unavailable",
                    ));
                }
            };
            self.json_charge_work()?;
            bytes[6] = (bytes[6] & 0x0f) | 0x40;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            let uuid = format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                bytes[0],
                bytes[1],
                bytes[2],
                bytes[3],
                bytes[4],
                bytes[5],
                bytes[6],
                bytes[7],
                bytes[8],
                bytes[9],
                bytes[10],
                bytes[11],
                bytes[12],
                bytes[13],
                bytes[14],
                bytes[15],
            );
            Ok(Value::str(uuid))
        })();
        self.json_release_temporary(scratch);
        result
    }

    fn web_crypto_normalize_hash(
        &mut self,
        module: &Ir3Module,
        algorithm: Value,
    ) -> Result<WebCryptoHash, InterpreterError> {
        self.json_observe_reachable_value(&algorithm)?;
        let name = if algorithm.is_object_like() {
            let name = self.get_v(
                module,
                &algorithm,
                &RuntimePropertyKey::String(JsString::from("name")),
            )?;
            self.observe_scoped_callback_result()?;
            if matches!(name, Value::Undefined) {
                return Err(InterpreterError::TypeError {
                    expected: "an algorithm dictionary with a name".to_string(),
                    got: "missing name".to_string(),
                });
            }
            name
        } else {
            algorithm
        };
        self.json_observe_reachable_value(&name)?;
        let text = self.conversion_to_string(Some(module), name)?;
        self.observe_scoped_callback_result()?;
        let scratch = (text.len() as u64)
            .saturating_mul(2)
            .saturating_add(MEMORY_ESTIMATE_STRING_BASE_BYTES);
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.web_crypto_charge_bytes(text.len())?;
            let name = text.as_utf8_projection();
            if name.eq_ignore_ascii_case("SHA-1") {
                Ok(WebCryptoHash::Sha1)
            } else if name.eq_ignore_ascii_case("SHA-256") {
                Ok(WebCryptoHash::Sha256)
            } else if name.eq_ignore_ascii_case("SHA-384") {
                Ok(WebCryptoHash::Sha384)
            } else if name.eq_ignore_ascii_case("SHA-512") {
                Ok(WebCryptoHash::Sha512)
            } else {
                Err(self.web_crypto_dom_error("NotSupportedError", "Unrecognized algorithm name"))
            }
        })();
        self.json_release_temporary(scratch);
        result
    }

    fn web_crypto_validate_buffer_source(&self, source: &Value) -> Result<(), InterpreterError> {
        let invalid = || InterpreterError::TypeError {
            expected: "an ArrayBuffer or view backed by an ArrayBuffer".to_string(),
            got: "an invalid or shared BufferSource".to_string(),
        };
        let Value::Object(id) = source else {
            return Err(invalid());
        };
        let object = self
            .heap
            .get(id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
        let buffer = if let Some(view) = object.typed_array.as_ref() {
            view.buffer
        } else if let Some(view) = object.data_view.as_ref() {
            view.buffer
        } else if object.array_buffer.is_some() {
            *id
        } else {
            return Err(invalid());
        };
        let backing = self
            .heap
            .get(buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })?;
        if Self::is_plain_buffer(backing, true) {
            return Err(invalid());
        }
        Ok(())
    }

    fn web_crypto_digest_range(
        &self,
        source: &Value,
    ) -> Result<(ObjectId, usize, usize), InterpreterError> {
        let (buffer, offset, length) = self.crypto_binary_view_range(source, true)?;
        let backing = self
            .heap
            .get(buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })?;
        if Self::is_plain_buffer(backing, true) {
            return Err(InterpreterError::TypeError {
                expected: "an ArrayBuffer or view backed by an ArrayBuffer".to_string(),
                got: "SharedArrayBuffer".to_string(),
            });
        }
        // Unlike typed-array getters, DataView byteLength throws for a
        // detached or out-of-bounds view.
        if let Value::Object(id) = source
            && self.heap[id.0 as usize]
                .data_view
                .as_ref()
                .is_some_and(|view| view.bounds.is_some_and(|bounds| bounds.out_of_bounds))
        {
            return Err(InterpreterError::TypeError {
                expected: "an in-bounds DataView".to_string(),
                got: "detached or out-of-bounds DataView".to_string(),
            });
        }
        Ok((buffer, offset, length))
    }

    fn web_crypto_hash_bytes<D: Digest + Default>(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<u8>, InterpreterError> {
        let mut hash = D::new();
        self.json_charge_work()?;
        for chunk in bytes.chunks(4096) {
            self.web_crypto_charge_bytes(chunk.len())?;
            hash.update(chunk);
        }
        Ok(hash.finalize().to_vec())
    }

    fn web_crypto_snapshot_buffer_source(
        &mut self,
        source: &Value,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        self.web_crypto_validate_buffer_source(source)?;
        self.json_observe_reachable_value(source)?;
        let (buffer, offset, length) = self.web_crypto_digest_range(source)?;
        self.json_observe_label(self.binary_storage_label(buffer))?;
        self.json_reserve_temporary(length as u64)?;
        *scratch = scratch.saturating_add(length as u64);
        self.web_crypto_charge_bytes(length)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        self.with_array_buffer_bytes(buffer, |storage| {
            bytes.extend_from_slice(&storage[offset..offset + length]);
        })?;
        Ok(bytes)
    }

    fn web_crypto_output_buffer(
        &mut self,
        bytes: &[u8],
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        self.web_crypto_charge_bytes(bytes.len())?;
        let buffer = self.alloc_array_buffer_object(bytes.len())?;
        self.join_binary_storage_label(buffer, label)?;
        self.with_array_buffer_bytes_mut(buffer, |storage| storage.copy_from_slice(bytes))?;
        Ok(Value::Object(buffer))
    }

    fn alloc_web_crypto_key(
        &mut self,
        algorithm: WebCryptoKeyAlgorithm,
        key_type: WebCryptoKeyType,
        material: Zeroizing<Vec<u8>>,
        extractable: bool,
        usages: u8,
        label: Label,
    ) -> Result<Value, InterpreterError> {
        let pins = self.gc_pin_network_values(std::iter::empty());
        let result = (|| {
            let algorithm_object = match algorithm {
                WebCryptoKeyAlgorithm::Hmac { hash, length_bits } => {
                    let hash =
                        self.alloc_object_with_properties(&[("name", Value::str(hash.name()))])?;
                    self.gc_pin_network_values([Value::Object(hash)]);
                    self.join_object_mutation_label(hash, &label)?;
                    self.alloc_object_with_properties(&[
                        ("name", Value::str("HMAC")),
                        ("hash", Value::Object(hash)),
                        ("length", Value::Int(i64::from(length_bits))),
                    ])?
                }
                WebCryptoKeyAlgorithm::AesGcm { length_bits }
                | WebCryptoKeyAlgorithm::AesCbc { length_bits }
                | WebCryptoKeyAlgorithm::AesCtr { length_bits }
                | WebCryptoKeyAlgorithm::AesKw { length_bits } => self
                    .alloc_object_with_properties(&[
                        (
                            "name",
                            Value::str(match algorithm {
                                WebCryptoKeyAlgorithm::AesCbc { .. } => "AES-CBC",
                                WebCryptoKeyAlgorithm::AesCtr { .. } => "AES-CTR",
                                WebCryptoKeyAlgorithm::AesKw { .. } => "AES-KW",
                                _ => "AES-GCM",
                            }),
                        ),
                        ("length", Value::Int(i64::from(length_bits))),
                    ])?,
                WebCryptoKeyAlgorithm::Ed25519 => {
                    self.alloc_object_with_properties(&[("name", Value::str("Ed25519"))])?
                }
                WebCryptoKeyAlgorithm::X25519 => {
                    self.alloc_object_with_properties(&[("name", Value::str("X25519"))])?
                }
                WebCryptoKeyAlgorithm::EcdsaP256 | WebCryptoKeyAlgorithm::EcdhP256 => self
                    .alloc_object_with_properties(&[
                        (
                            "name",
                            Value::str(if algorithm == WebCryptoKeyAlgorithm::EcdsaP256 {
                                "ECDSA"
                            } else {
                                "ECDH"
                            }),
                        ),
                        ("namedCurve", Value::str("P-256")),
                    ])?,
                WebCryptoKeyAlgorithm::Pbkdf2 | WebCryptoKeyAlgorithm::Hkdf => {
                    let name = if algorithm == WebCryptoKeyAlgorithm::Pbkdf2 {
                        "PBKDF2"
                    } else {
                        "HKDF"
                    };
                    self.alloc_object_with_properties(&[("name", Value::str(name))])?
                }
            };
            self.gc_pin_network_values([Value::Object(algorithm_object)]);
            self.join_object_mutation_label(algorithm_object, &label)?;
            let usage_values: Vec<Value> = keys::key_usage_names(usages)
                .iter()
                .map(|name| Value::str(name.as_str()))
                .collect();
            let usages_object = self.alloc_array_from_values(&usage_values)?;
            self.gc_pin_network_values([Value::Object(usages_object)]);
            self.join_object_mutation_label(usages_object, &label)?;
            let prototype = self.ensure_builtin_prototype("CryptoKey")?;
            let key = self.alloc_object_with_prototype(Some(prototype))?;
            self.gc_pin_network_values([Value::Object(key)]);
            self.set_object_brand(key, "CryptoKey")?;
            self.join_object_mutation_label(key, &label)?;
            let state = CryptoObjectState::WebCryptoKey {
                algorithm,
                key_type,
                material,
                extractable,
                usages,
                algorithm_object,
                usages_object,
                lifecycle_label: label.clone(),
            };
            self.apply_memory_component_delta(0, Self::estimate_crypto_object_state_bytes(&state))?;
            self.crypto_objects.insert(key, state);
            self.gc_write_barrier(key);
            self.join_into_pending_hostcall_result_label(Some(label))?;
            Ok(Value::Object(key))
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    pub(super) fn clone_web_crypto_key(
        &mut self,
        source: ObjectId,
        context: &Label,
    ) -> Result<ObjectId, InterpreterError> {
        let state =
            self.crypto_objects
                .get(&source)
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "an authenticated CryptoKey".to_string(),
                    got: "incompatible object".to_string(),
                })?;
        let CryptoObjectState::WebCryptoKey { material, .. } = state else {
            return Err(InterpreterError::TypeError {
                expected: "an authenticated CryptoKey".to_string(),
                got: "incompatible crypto object".to_string(),
            });
        };
        let material_length = material.len();
        let scratch = Self::estimate_crypto_object_state_bytes(state)
            .saturating_add(Self::estimate_label_bytes(context).saturating_mul(2));
        self.json_reserve_temporary(scratch)?;
        let pins = self.gc_pin_network_values([Value::Object(source)]);
        let result = (|| {
            self.web_crypto_charge_bytes(material_length)?;
            let Some(CryptoObjectState::WebCryptoKey {
                algorithm,
                key_type,
                material,
                extractable,
                usages,
                lifecycle_label,
                ..
            }) = self.crypto_objects.get(&source).cloned()
            else {
                return Err(InterpreterError::TypeError {
                    expected: "an authenticated CryptoKey".to_string(),
                    got: "incompatible crypto object".to_string(),
                });
            };
            // Serialize the internal algorithm and policy, not mutable cached
            // metadata or user-added properties. Material remains opaque even
            // for a non-extractable key and is zeroized with the clone's state.
            let label = lifecycle_label.join(context);
            let Value::Object(clone) = self.alloc_web_crypto_key(
                algorithm,
                key_type,
                material,
                extractable,
                usages,
                label,
            )?
            else {
                unreachable!("native CryptoKey allocation")
            };
            Ok(clone)
        })();
        self.gc_unpin_network_values(pins);
        self.json_release_temporary(scratch);
        result
    }

    fn prepare_web_crypto_digest(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        receiver: Value,
    ) -> Result<(ObjectId, Label), InterpreterError> {
        self.require_web_crypto_receiver(&receiver, true)?;
        if args.count < 2 {
            return Err(
                self.web_crypto_missing_args("The algorithm and data arguments are required")
            );
        }
        let algorithm = self.arg_or_undefined(args, 0)?;
        let source = self.arg_or_undefined(args, 1)?;
        // WebIDL conversion rejects invalid/shared BufferSources before
        // reading algorithm.name. It does not capture a range or bytes:
        // normalization may resize or detach an otherwise valid source.
        self.web_crypto_validate_buffer_source(&source)?;
        // Algorithm normalization, including every guest getter/coercion,
        // precedes the BufferSource snapshot. No guest callback runs between
        // this snapshot and hashing, and the bytes are consumed before return.
        let algorithm = self.web_crypto_normalize_hash(module, algorithm)?;
        self.json_charge_work()?;
        self.json_observe_reachable_value(&source)?;
        let (buffer, offset, length) = self.web_crypto_digest_range(&source)?;
        self.json_observe_label(self.binary_storage_label(buffer))?;
        let label = self.json_parse_context_label()?;
        let scratch = (length as u64)
            .saturating_add(1024)
            .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3));
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.web_crypto_charge_bytes(length)?;
            let mut snapshot = Vec::new();
            snapshot
                .try_reserve_exact(length)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            self.with_array_buffer_bytes(buffer, |bytes| {
                snapshot.extend_from_slice(&bytes[offset..offset + length]);
            })?;
            let digest = match algorithm {
                WebCryptoHash::Sha1 => self.web_crypto_hash_bytes::<Sha1>(&snapshot)?,
                WebCryptoHash::Sha256 => self.web_crypto_hash_bytes::<Sha256>(&snapshot)?,
                WebCryptoHash::Sha384 => self.web_crypto_hash_bytes::<Sha384>(&snapshot)?,
                WebCryptoHash::Sha512 => self.web_crypto_hash_bytes::<Sha512>(&snapshot)?,
            };
            let result = self.alloc_array_buffer_object(digest.len())?;
            self.join_binary_storage_label(result, &label)?;
            self.with_array_buffer_bytes_mut(result, |bytes| bytes.copy_from_slice(&digest))?;
            Ok((result, label))
        })();
        self.json_release_temporary(scratch);
        result
    }

    fn discard_pending_web_crypto_promise(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
    ) -> Result<(), InterpreterError> {
        if self
            .promise_store
            .get(promise)
            .is_ok_and(|record| matches!(record.state, crate::promise_model::PromiseState::Pending))
        {
            // Guest algorithm getters can create other Promises, so removing
            // just the most recently allocated slot would be incorrect.
            self.remove_pending_promise_at_execution_boundary(promise)?;
        }
        Ok(())
    }

    fn reject_web_crypto_promise(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
        error: InterpreterError,
    ) -> Result<Value, InterpreterError> {
        // This refuses engine resource/capability/cancellation errors and
        // preserves an arbitrary guest-thrown value by identity.
        let observed = self.json_parse_context_label()?;
        let (reason, label) = self.catchable_thrown_value(error)?;
        let label = observed
            .join(&label)
            .join(&self.json_parse_context_label()?);
        self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        let reason = self.promise_value(&reason)?;
        self.reject_promise(promise, reason, label)?;
        Ok(Value::Promise(promise.0))
    }

    fn web_crypto_digest(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        receiver: Value,
        invocation: Label,
    ) -> Result<Value, InterpreterError> {
        let promise = self.create_promise()?;
        let pins = self.gc_pin_network_values([Value::Promise(promise.0), receiver.clone()]);
        let result = self.scoped_conversion(|core| {
            core.json_observe_label(invocation)?;
            core.json_observe_reachable_value(&receiver)?;
            match core.prepare_web_crypto_digest(module, args, receiver) {
                Ok((buffer, label)) => {
                    core.schedule_web_crypto_result(promise, Value::Object(buffer), label)?;
                    Ok(Value::Promise(promise.0))
                }
                Err(error) => core.reject_web_crypto_promise(promise, error),
            }
        });
        let cleanup = if result.is_err() {
            self.discard_pending_web_crypto_promise(promise)
        } else {
            Ok(())
        };
        self.gc_unpin_network_values(pins);
        cleanup?;
        result
    }

    fn web_crypto_key_operation(
        &mut self,
        module: &Ir3Module,
        method: &str,
        args: RegRange,
        receiver: Value,
        invocation: Label,
    ) -> Result<Value, InterpreterError> {
        let promise = self.create_promise()?;
        let pins = self.gc_pin_network_values([Value::Promise(promise.0), receiver.clone()]);
        let result = self.scoped_conversion(|core| {
            core.json_observe_label(invocation)?;
            core.json_observe_reachable_value(&receiver)?;
            let prepared = core
                .require_web_crypto_receiver(&receiver, true)
                .and_then(|()| core.prepare_web_crypto_key_operation(module, method, args));
            match prepared {
                Ok((value, label)) => {
                    core.schedule_web_crypto_result(promise, value, label)?;
                    Ok(Value::Promise(promise.0))
                }
                Err(error) => core.reject_web_crypto_promise(promise, error),
            }
        });
        let cleanup = if result.is_err() {
            self.discard_pending_web_crypto_promise(promise)
        } else {
            Ok(())
        };
        self.gc_unpin_network_values(pins);
        cleanup?;
        result
    }

    fn schedule_web_crypto_result(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
        value: Value,
        label: Label,
    ) -> Result<(), InterpreterError> {
        // One reusable private callback; queued arguments own the result and
        // the pending Promise until completion. No per-operation closure is
        // retained forever in the reaction-callable registry.
        let pins = self.gc_pin_network_values([value.clone(), Value::Promise(promise.0)]);
        let result = (|| {
            self.web_crypto_charge_bytes(self.promise_reaction_callables.len().saturating_add(1))?;
            let callable = Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::WebCryptoDigestComplete,
            ));
            let existing = self
                .promise_reaction_callables
                .iter()
                .find_map(|(handle, candidate)| (candidate == &callable).then_some(*handle));
            let handle = match existing {
                Some(handle) => handle,
                None => self.register_promise_reaction_callable(callable)?.0,
            };
            self.join_pending_promise_label(promise, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
            self.schedule_io_callback_with_label(
                handle,
                vec![value, Value::Promise(promise.0)],
                label,
            )
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    pub(super) fn complete_web_crypto_digest_task(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let value = self.arg_or_undefined(args, 0)?;
        let Value::Promise(promise) = self.arg_or_undefined(args, 1)? else {
            return Err(InterpreterError::InternalError {
                details: "Web Crypto task lost its Promise".to_string(),
            });
        };
        let promise = crate::promise_model::PromiseHandle(promise);
        let result = self.scoped_conversion(|core| {
            core.json_observe_label(core.join_arg_range_label(args)?)?;
            core.json_observe_reachable_value(&value)?;
            core.json_charge_work()?;
            let label = core.json_parse_context_label()?;
            // Promise resolution observes an inherited then getter exactly as
            // native resolution does. Keys, buffers, JWK objects and verification
            // booleans remain their actual values through the shared task source.
            core.resolve_promise_with_value(Some(module), promise, value, label)?;
            Ok(Value::Undefined)
        });
        if result.is_err() {
            self.discard_pending_web_crypto_promise(promise)?;
        }
        result
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    use frankenengine_extension_host::host_io::{HostIoCapability, HostIoRequest, HostIoResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct CountingEntropy {
        calls: AtomicUsize,
        cancel: Option<CancellationToken>,
    }

    impl HostIoProvider for CountingEntropy {
        fn name(&self) -> &str {
            "web-crypto-resource-test"
        }

        fn perform(&self, request: &HostIoRequest, _granted: &[HostIoCapability]) -> HostIoOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let HostIoRequest::RandomRead { byte_len } = request else {
                panic!("unexpected Web Crypto host effect: {request:?}");
            };
            if let Some(token) = &self.cancel {
                token.cancel();
            }
            Ok(HostIoResponse::RandomRead {
                bytes: vec![0xa5; *byte_len as usize],
            })
        }
    }

    fn runtime() -> (InterpreterCore, Ir3Module) {
        let tree = crate::parser_api_stability::parse_script("0;").unwrap();
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "web-crypto-resource.js"),
            &LoweringContext::new(
                "web-crypto-resource",
                "web-crypto-resource",
                "web-crypto-resource",
            ),
        )
        .unwrap()
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::RandomRead,
        ]
        .into_iter()
        .collect();
        (InterpreterCore::new(config, "web-crypto-resource"), module)
    }

    fn random_target(core: &mut InterpreterCore, length: usize) -> ObjectId {
        let buffer = core.alloc_array_buffer_object(length).unwrap();
        let view = core
            .alloc_typed_array_view_object(TypedArrayKind::Uint8, buffer, 0, length, length)
            .unwrap();
        core.seed_register(0, Value::Object(view)).unwrap();
        buffer
    }

    #[test]
    fn bounded_native_imports_follow_lazy_and_cached_web_crypto_state() {
        for materialize_subtle in [false, true] {
            let (mut core, module) = runtime();
            let Value::Object(namespace) = core.crypto_core_module().unwrap() else {
                panic!("native crypto module must be an object");
            };
            assert_eq!(
                core.native_builtin_state_label(&module, namespace).unwrap(),
                Label::Internal,
                "authenticated Web Crypto getters must not make a fresh module opaque"
            );
            let target = if materialize_subtle {
                core.ensure_subtle_crypto().unwrap()
            } else {
                core.ensure_builtin_prototype("SubtleCrypto").unwrap()
            };
            let key = RuntimePropertyKey::String(JsString::from("privateState"));
            core.set_object_runtime_property(target, key.clone(), Value::str("private"))
                .unwrap();
            core.set_own_runtime_property_label(target, &key, &Label::Secret)
                .unwrap();
            assert_eq!(
                core.native_builtin_state_label(&module, namespace).unwrap(),
                Label::Secret,
                "bounded imports must observe mutable state behind native getters"
            );
            assert_eq!(
                core.builtin_prototypes.contains_key(SUBTLE_SINGLETON),
                materialize_subtle,
                "the import walker must not invoke a lazy getter"
            );
        }
    }

    #[test]
    fn bounded_native_imports_authenticate_key_accessors_and_follow_metadata() {
        let (mut core, module) = runtime();
        let Value::Object(key) = core
            .alloc_web_crypto_key(
                WebCryptoKeyAlgorithm::Hmac {
                    hash: WebCryptoHash::Sha256,
                    length_bits: 256,
                },
                WebCryptoKeyType::Secret,
                Zeroizing::new(vec![0x42; 32]),
                false,
                keys::WEB_CRYPTO_USAGE_SIGN,
                Label::Public,
            )
            .unwrap()
        else {
            panic!("native key allocator must return an object");
        };
        assert_eq!(
            core.native_builtin_state_label(&module, key).unwrap(),
            Label::Internal
        );
        let Some(CryptoObjectState::WebCryptoKey { usages_object, .. }) =
            core.crypto_objects.get(&key)
        else {
            panic!("native key lost its state");
        };
        let usages = *usages_object;
        core.join_direct_object_mutation_label(usages, &Label::Secret)
            .unwrap();
        assert_eq!(
            core.native_builtin_state_label(&module, key).unwrap(),
            Label::Secret
        );
    }

    #[test]
    fn refused_singleton_allocation_does_not_cache_partial_prototypes() {
        let (mut core, _) = runtime();
        core.ensure_builtin_prototype("Object").unwrap();
        let heap_before = core.heap.len();
        let memory_before = core.estimated_memory_bytes;
        let previous_limit = core.config.max_heap_objects;
        // Permit the prototype, then refuse the singleton that would follow.
        core.config.max_heap_objects = core.heap_object_count_u32().saturating_add(1);
        let error = core
            .ensure_web_crypto()
            .expect_err("singleton allocation must fail after prototype admission");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded { .. }
        ));
        assert_eq!(core.heap.len(), heap_before);
        assert_eq!(core.estimated_memory_bytes, memory_before);
        assert!(!core.builtin_prototypes.contains_key(CRYPTO_SINGLETON));
        assert!(!core.builtin_prototypes.contains_key("Crypto"));
        core.config.max_heap_objects = previous_limit;
        let first = core.ensure_web_crypto().unwrap();
        assert_eq!(core.ensure_web_crypto().unwrap(), first);
        assert!(core.builtin_prototypes.contains_key("Crypto"));
    }

    #[test]
    fn floating_views_are_rejected_before_random_bytes_are_requested() {
        for kind in [
            TypedArrayKind::Float16,
            TypedArrayKind::Float32,
            TypedArrayKind::Float64,
        ] {
            let (mut core, _) = runtime();
            core.config.node_builtins = NodeBuiltinTarget::Node24;
            let view = core.alloc_typed_array_with_fresh_buffer(kind, 4).unwrap();
            core.seed_register(0, Value::Object(view)).unwrap();
            let provider = Arc::new(CountingEntropy::default());
            core.host_io = Some(provider.clone());
            let error = core
                .web_crypto_get_random_values(RegRange { start: 0, count: 1 })
                .expect_err("floating-point views are invalid entropy destinations");
            assert!(matches!(error, InterpreterError::UncaughtException { .. }));
            assert!(core.pending_exception.is_some());
            assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
            assert_eq!(core.binary_storage_label(view), Label::Public);
        }
    }

    #[test]
    fn entropy_admission_failure_never_calls_provider_or_mutates_backing() {
        for memory_limit in [false, true] {
            let (mut core, _) = runtime();
            let target = random_target(&mut core, 1024);
            let provider = Arc::new(CountingEntropy::default());
            core.host_io = Some(provider.clone());
            let temporary_before = core.json_parse_temporary_bytes;
            if memory_limit {
                core.config.max_total_memory_bytes =
                    core.estimated_memory_bytes().saturating_add(128);
            } else {
                core.config.instruction_budget = core.instructions_executed;
            }
            let error = core
                .web_crypto_get_random_values(RegRange { start: 0, count: 1 })
                .expect_err("admission must precede the entropy effect");
            assert!(
                matches!(
                    error,
                    InterpreterError::MemoryBudgetExceeded { .. }
                        | InterpreterError::BudgetExhausted { .. }
                ),
                "{error:?}"
            );
            assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
            assert_eq!(core.binary_storage_label(target), Label::Public);
            assert!(
                core.with_array_buffer_bytes(target, |bytes| bytes.iter().all(|byte| *byte == 0))
                    .unwrap()
            );
            assert_eq!(core.json_parse_temporary_bytes, temporary_before);
            assert!(core.pending_exception.is_none());
        }
    }

    #[test]
    fn cancellation_after_entropy_is_fatal_before_random_bytes_are_published() {
        let (mut core, _) = runtime();
        let target = random_target(&mut core, 32);
        let token = CancellationToken::new();
        core.config.cancellation_token = Some(token.clone());
        let provider = Arc::new(CountingEntropy {
            calls: AtomicUsize::new(0),
            cancel: Some(token),
        });
        core.host_io = Some(provider.clone());
        let error = core
            .web_crypto_get_random_values(RegRange { start: 0, count: 1 })
            .expect_err("provider-triggered cancellation stays a host fault");
        assert_eq!(error, InterpreterError::Cancelled);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
        assert_eq!(core.binary_storage_label(target), Label::Secret);
        assert!(
            core.with_array_buffer_bytes(target, |bytes| bytes.iter().all(|byte| *byte == 0))
                .unwrap()
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert!(core.pending_exception.is_none());
    }

    #[test]
    fn fatal_digest_failures_remove_only_the_owned_pending_promise() {
        for cancel in [false, true] {
            let (mut core, module) = runtime();
            let receiver = Value::Object(core.ensure_subtle_crypto().unwrap());
            let buffer = core.alloc_array_buffer_object(8).unwrap();
            core.seed_register(0, Value::str("SHA-256")).unwrap();
            core.seed_register(1, Value::Object(buffer)).unwrap();
            let unrelated = core.create_promise().unwrap();
            let before = core.promise_store.estimated_memory_bytes();
            if cancel {
                let token = CancellationToken::new();
                token.cancel();
                core.config.cancellation_token = Some(token);
            } else {
                core.config.instruction_budget = core.instructions_executed;
            }
            let error = core
                .web_crypto_digest(
                    &module,
                    RegRange { start: 0, count: 2 },
                    receiver,
                    Label::Public,
                )
                .expect_err("a host refusal cannot become a rejected Promise");
            assert!(
                matches!(
                    error,
                    InterpreterError::BudgetExhausted { .. } | InterpreterError::Cancelled
                ),
                "{error:?}"
            );
            assert_eq!(core.promise_store.estimated_memory_bytes(), before);
            assert!(matches!(
                core.promise_store.get(unrelated).unwrap().state,
                crate::promise_model::PromiseState::Pending
            ));
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert!(core.promise_reaction_callables.is_empty());
            assert!(core.pending_exception.is_none());
        }
    }

    #[test]
    fn digest_snapshot_memory_refusal_releases_scratch_and_pending_promise() {
        let (mut core, module) = runtime();
        let receiver = Value::Object(core.ensure_subtle_crypto().unwrap());
        let source = core.alloc_array_buffer_object(8192).unwrap();
        core.seed_register(0, Value::str("SHA-512")).unwrap();
        core.seed_register(1, Value::Object(source)).unwrap();
        let promises_before = core.promise_store.estimated_memory_bytes();
        core.config.max_total_memory_bytes = core.estimated_memory_bytes().saturating_add(4096);
        let error = core
            .web_crypto_digest(
                &module,
                RegRange { start: 0, count: 2 },
                receiver,
                Label::Public,
            )
            .expect_err("the source and its snapshot must fit simultaneously");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded { .. }
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.promise_store.estimated_memory_bytes(), promises_before);
        assert!(core.promise_reaction_callables.is_empty());
        assert!(core.pending_exception.is_none());
    }
}
