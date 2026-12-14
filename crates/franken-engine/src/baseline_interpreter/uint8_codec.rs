//! Byte codecs shared by Node Buffer and Uint8Array.
//! Inputs are bounded views. The caller admits the output length first.

use super::*;

/// One lookup and a two-byte store per input byte. The array iterator has
/// an exact length, so even long slices require only one scratch allocation.
/// Flattening reuses that allocation and UTF-8 validation stays in safe Rust.
pub(super) fn lower_hex(bytes: &[u8]) -> Result<JsString, InterpreterError> {
    const PAIRS: [[u8; 2]; 256] = {
        let digits = b"0123456789abcdef";
        let mut table = [[0; 2]; 256];
        let mut i = 0;
        while i < table.len() {
            table[i] = [digits[i >> 4], digits[i & 15]];
            i += 1;
        }
        table
    };
    let pairs: Vec<_> = bytes.iter().map(|&b| PAIRS[usize::from(b)]).collect();
    let digits = pairs.into_flattened();
    let text = std::str::from_utf8(&digits).map_err(|_| InterpreterError::InternalError {
        details: "hex table emitted a non-ASCII digit".to_string(),
    })?;
    Ok(JsString::from_well_formed_ascii(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_hex_uses_only_the_requested_bytes_and_preserves_budget_checks() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "hex-view");
        let bytes: Vec<_> = (0..=u8::MAX).cycle().take(65_537).collect();
        for slice in [&bytes[..0], &bytes[..1], &bytes[3..259], &bytes[1..]] {
            let expected = hex::encode(slice);
            let before = core.estimated_memory_bytes();
            let peak = before + MEMORY_ESTIMATE_STRING_BASE_BYTES + expected.len() as u64;
            core.config.max_total_memory_bytes = peak - 1;
            assert!(matches!(
                core.encode_buffer_bytes(slice, "hex"),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            core.config.max_total_memory_bytes = peak;
            let encoded = core.encode_buffer_bytes(slice, "hex").unwrap();
            assert_eq!(encoded.as_str(), Some(expected.as_str()));
            assert_eq!(core.decode_buffer_string(&encoded, "hex").unwrap(), slice);
            assert_eq!(core.estimated_memory_bytes(), before);
        }
    }
}
