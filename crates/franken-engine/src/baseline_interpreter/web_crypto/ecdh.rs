//! ECDH/P-256 derives the fixed-width shared X coordinate with RustCrypto.
//! Peer and base authority comes from immutable native CryptoKey slots.
//! Derivation neither consumes entropy nor declassifies either key.

use super::keys::mask_partial_key_byte;
use super::*;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};

const ECDH_TEMPORARY_BYTES: u64 = 8192;
const ECDH_ARITHMETIC_WORK_BYTES: usize = 16_384;

impl InterpreterCore {
    pub(super) fn web_crypto_ecdh_bits(
        &mut self,
        key: ObjectId,
        peer: ObjectId,
        length: Option<u32>,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let (algorithm, _, _) = self.web_crypto_key_metadata(key)?;
        let (peer_algorithm, _, _) = self.web_crypto_key_metadata(peer)?;
        if algorithm != WebCryptoKeyAlgorithm::EcdhP256
            || self.web_crypto_key_type(key)? != WebCryptoKeyType::Private
            || peer_algorithm != WebCryptoKeyAlgorithm::EcdhP256
            || self.web_crypto_key_type(peer)? != WebCryptoKeyType::Public
        {
            return Err(self.web_crypto_dom_error(
                "InvalidAccessError",
                "ECDH requires a private base key and a public peer on the same curve",
            ));
        }
        // Zero-length output still validates both native keys. Omitted/null
        // length exposes the complete 256-bit field element, including its
        // leading zero bytes; partial bytes retain only their high bits.
        let length = length.unwrap_or(256);
        if length > 256 {
            return Err(self.web_crypto_dom_error(
                "OperationError",
                "ECDH length exceeds the P-256 shared secret",
            ));
        }
        let byte_length = length.div_ceil(8) as usize;
        let label = self.json_parse_context_label()?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            ECDH_TEMPORARY_BYTES
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
        )?;
        self.check_temporary_memory_budget(
            CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES
                .saturating_mul(2)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(12))
                .saturating_add(32),
        )?;
        self.web_crypto_charge_bytes(ECDH_ARITHMETIC_WORK_BYTES)?;
        let private = self.web_crypto_key_material_snapshot(key, scratch)?;
        let public = self.web_crypto_key_material_snapshot(peer, scratch)?;
        let private = P256SecretKey::from_slice(&private).map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid native P-256 private key")
        })?;
        let public = P256PublicKey::from_sec1_bytes(&public).map_err(|_| {
            self.web_crypto_dom_error("OperationError", "Invalid native P-256 public key")
        })?;
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(byte_length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        // Own every scalar/secret copy before a fallible checkpoint. The
        // RustCrypto SharedSecret also wipes its field bytes when dropped.
        let scalar = Zeroizing::new(private.to_nonzero_scalar());
        let shared =
            p256::ecdh::diffie_hellman(std::ops::Deref::deref(&scalar), public.as_affine());
        output.extend_from_slice(&shared.raw_secret_bytes()[..byte_length]);
        mask_partial_key_byte(&mut output, length);
        self.json_charge_work()?;
        Ok(output)
    }
}
