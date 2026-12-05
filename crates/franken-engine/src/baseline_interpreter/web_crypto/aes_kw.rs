//! WebCrypto AES-KW's native byte boundary.
//!
//! The caller authenticates the key and checks its immutable algorithm and
//! wrapKey/unwrapKey usage. Work and memory admission precede RustCrypto;
//! authenticated plaintext is returned only in a zeroizing native owner.

use super::*;
use crate::crypto_key_wrap::{self, AesKwError};

impl InterpreterCore {
    fn web_crypto_aes_kw_error(&mut self, error: AesKwError) -> InterpreterError {
        if error == AesKwError::AllocationFailed {
            self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
        } else {
            self.web_crypto_dom_error("OperationError", &error.to_string())
        }
    }

    pub(super) fn web_crypto_aes_kw_bytes(
        &mut self,
        key: ObjectId,
        data: &[u8],
        unwrap: bool,
        scratch: &mut u64,
    ) -> Result<Zeroizing<Vec<u8>>, InterpreterError> {
        let output_length = crypto_key_wrap::aes_kw_output_length(data.len(), unwrap)
            .map_err(|error| self.web_crypto_aes_kw_error(error))?;
        let material = self.web_crypto_key_material_snapshot(key, scratch)?;
        self.reserve_web_crypto_key_temporary(
            scratch,
            (output_length as u64).saturating_add(2048),
        )?;
        if !unwrap {
            let label = self.json_parse_context_label()?;
            self.check_temporary_memory_budget(
                (output_length as u64)
                    .saturating_add(CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES)
                    .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(3)),
            )?;
        }
        // RFC 3394 performs six passes over the semiblocks. Admit their work
        // in O(1), rather than walking hostile input just to discover a budget
        // refusal. Snapshots and output publication pay their own copy costs.
        self.json_charge_work()?;
        self.charge_crypto_work(
            u64::try_from(data.len())
                .unwrap_or(u64::MAX)
                .div_ceil(64)
                .saturating_mul(6),
        )?;
        self.web_crypto_charge_bytes(material.len())?;
        let output = crypto_key_wrap::aes_kw_transform(&material, data, unwrap);
        self.json_charge_work()?;
        output.map_err(|error| self.web_crypto_aes_kw_error(error))
    }
}
