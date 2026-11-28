//! Bounded output storage shared by both one-shot Brotli codecs.
use super::ZlibOperationFailure;
use std::io::{self, Write};

struct Output {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Output {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl Write for Output {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if self.exceeded || chunk.len() > self.limit - self.bytes.len() {
            self.exceeded = true;
            return Err(io::ErrorKind::WriteZero.into());
        }
        let required = self.bytes.len() + chunk.len();
        if required > self.bytes.capacity() {
            // Keep normal geometric growth without reserving beyond the admitted output.
            let capacity = required
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.limit);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn compress(
    input: &[u8],
    quality: u32,
    lgwin: u32,
    limit: usize,
) -> Result<Vec<u8>, ZlibOperationFailure> {
    let params = brotli::enc::backward_references::BrotliEncoderParams {
        quality: quality as i32,
        lgwin: lgwin as i32,
        ..Default::default()
    };
    let mut output = Output::new(limit);
    {
        let mut writer = brotli::CompressorWriter::with_params(&mut output, 4096, &params);
        writer
            .write_all(input)
            .map_err(|_| ZlibOperationFailure::OutputLimit)?;
        writer
            .flush()
            .map_err(|_| ZlibOperationFailure::OutputLimit)?;
    }
    // CompressorWriter emits final bytes from Drop, which cannot return errors.
    if output.exceeded {
        return Err(ZlibOperationFailure::OutputLimit);
    }
    Ok(output.bytes)
}

pub(super) fn decompress(input: &[u8], limit: usize) -> Result<Vec<u8>, ZlibOperationFailure> {
    if input.is_empty() {
        return Err(ZlibOperationFailure::data("unexpected end of brotli input"));
    }
    let mut reader = brotli::Decompressor::new(input, 4096);
    let mut output = Output::new(limit);
    let result = io::copy(&mut reader, &mut output);
    if output.exceeded {
        return Err(ZlibOperationFailure::OutputLimit);
    }
    result.map_err(|error| ZlibOperationFailure::data(error.to_string()))?;
    Ok(output.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_codecs_accept_exact_limits_and_reject_one_byte_less() {
        let input = b"a bounded Brotli round trip".repeat(600);
        let encoded = compress(&input, 4, 16, 4096).ok().expect("compress");
        assert_eq!(
            compress(&input, 4, 16, encoded.len()).ok(),
            Some(encoded.clone())
        );
        assert!(matches!(
            compress(&input, 4, 16, encoded.len() - 1),
            Err(ZlibOperationFailure::OutputLimit)
        ));
        assert!(matches!(
            decompress(&encoded, input.len() - 1),
            Err(ZlibOperationFailure::OutputLimit)
        ));
        assert_eq!(decompress(&encoded, input.len()).ok(), Some(input));
    }

    #[test]
    fn empty_output_and_invalid_input_remain_distinct() {
        let encoded = compress(&[], 4, 16, 64).ok().expect("encode empty");
        assert_eq!(decompress(&encoded, 0).ok(), Some(Vec::new()));
        assert!(matches!(
            decompress(&[], 64),
            Err(ZlibOperationFailure::Data { .. })
        ));
    }
}
