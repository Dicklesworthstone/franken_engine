//! Bounded output storage for Brotli, gzip and HTTP content decoding.
use super::ZlibOperationFailure;
use crate::baseline_interpreter::InterpreterError;
use std::io::{self, Read, Write};

pub(super) struct Output {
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

    fn for_http(limit: usize) -> Result<Self, ZlibOperationFailure> {
        Self::reserved(limit, "failed to allocate admitted HTTP decoded body")
    }

    pub(super) fn reserved(
        limit: usize,
        allocation_error: &'static str,
    ) -> Result<Self, ZlibOperationFailure> {
        let mut output = Self::new(limit);
        // Reserve once after the caller admits the entire output. Growing this
        // Vec alongside the previous stacked layer could retain three buffers.
        output.bytes.try_reserve_exact(limit).map_err(|_| {
            ZlibOperationFailure::Resource(InterpreterError::InternalError {
                details: allocation_error.to_string(),
            })
        })?;
        Ok(output)
    }

    pub(super) fn into_bytes(self) -> Result<Vec<u8>, ZlibOperationFailure> {
        if self.exceeded {
            Err(ZlibOperationFailure::OutputLimit)
        } else {
            Ok(self.bytes)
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
    output.into_bytes()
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

const HTTP_IO_CHUNK_BYTES: usize = 8192;

#[derive(Clone, Copy)]
enum HttpCoding {
    Gzip,
    Deflate,
    Brotli,
}

impl HttpCoding {
    fn parse(coding: &str) -> Option<Self> {
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            Some(Self::Gzip)
        } else if coding.eq_ignore_ascii_case("deflate") || coding.eq_ignore_ascii_case("x-deflate")
        {
            Some(Self::Deflate)
        } else if coding.eq_ignore_ascii_case("br") {
            Some(Self::Brotli)
        } else {
            None
        }
    }
}

pub(in crate::baseline_interpreter) fn supports_http_coding(coding: &str) -> bool {
    HttpCoding::parse(coding).is_some()
}

/// Live codec storage, excluding the caller's encoded input and bounded output.
///
/// The locked brotli-decompressor 6.0.1 standard decoder has at most a 24-bit
/// ring plus 566 bytes, (3 * 256 + 7) * 1080 Huffman entries, three 256-entry
/// u32 index tables, and 256 * (64 + 4 + 1) context bytes. With four-byte Huffman
/// entries this is 20,146,518 bytes; 24 MiB also covers state and fixed chunks.
/// HTTP uses new_strict and never attaches a dictionary or enables large windows.
///
/// flate2 1.1.10 bounds gzip's extra/name/comment fields to 65,535 bytes each.
/// 512 KiB covers those buffers (including growth), the 32 KiB deflate window,
/// decoder state, and fixed I/O chunks. Concatenated members release old headers.
pub(in crate::baseline_interpreter) fn http_workspace_bytes(coding: &str) -> u64 {
    match HttpCoding::parse(coding) {
        Some(HttpCoding::Brotli) => 24 * 1024 * 1024,
        Some(HttpCoding::Gzip | HttpCoding::Deflate) => 512 * 1024,
        None => 0,
    }
}

/// Decode one supported HTTP content coding after the caller admits workspace.
///
/// The caller owns header parsing, reverse ordering of stacked codings, input
/// work, and the output limit. The callback admits each produced chunk before
/// retention and can propagate cancellation or resource failures unchanged.
/// Zero-byte progress calls allow cancellation before allocation and on
/// decoder steps which produce no output. Malformed or unfinished streams never publish output.
pub(in crate::baseline_interpreter) fn decode_http(
    coding: &str,
    input: &[u8],
    limit: usize,
    work: &mut impl FnMut(usize) -> Result<(), ZlibOperationFailure>,
) -> Result<Vec<u8>, ZlibOperationFailure> {
    let coding = HttpCoding::parse(coding)
        .ok_or_else(|| ZlibOperationFailure::data("unsupported HTTP content coding"))?;
    work(0)?;
    if input.is_empty() {
        return Err(ZlibOperationFailure::data("empty compressed HTTP body"));
    }
    match coding {
        HttpCoding::Gzip => {
            // Use the same multi-member and CRC/size validation as native gunzip.
            let reader = HttpInput {
                input,
                work,
                failure: None,
            };
            let mut decoder = flate2::read::MultiGzDecoder::new(reader);
            // The constructor parses the first header and can be cancelled.
            if let Some(error) = decoder.get_mut().failure.take() {
                return Err(error);
            }
            let mut output = Output::for_http(limit)?;
            let mut chunk = [0; HTTP_IO_CHUNK_BYTES];
            loop {
                let result = decoder.read(&mut chunk);
                // Recover the exact host error across the std::io boundary.
                if let Some(error) = decoder.get_mut().failure.take() {
                    return Err(error);
                }
                let count =
                    result.map_err(|error| ZlibOperationFailure::data(error.to_string()))?;
                admit_http_chunk(&output, count, &mut *decoder.get_mut().work)?;
                output
                    .write_all(&chunk[..count])
                    .map_err(|_| ZlibOperationFailure::OutputLimit)?;
                if count == 0 {
                    return Ok(output.bytes);
                }
            }
        }
        HttpCoding::Deflate => decode_http_deflate(input, limit, work),
        HttpCoding::Brotli => decode_http_brotli(input, limit, work),
    }
}

struct HttpInput<'input, 'work, W> {
    input: &'input [u8],
    work: &'work mut W,
    failure: Option<ZlibOperationFailure>,
}

impl<W> Read for HttpInput<'_, '_, W>
where
    W: FnMut(usize) -> Result<(), ZlibOperationFailure>,
{
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.failure.is_some() {
            return Err(io::ErrorKind::Other.into());
        }
        if let Err(error) = (self.work)(0) {
            self.failure = Some(error);
            return Err(io::ErrorKind::Other.into());
        }
        // A gzip read can otherwise consume many empty members or long header
        // fields without yielding output and checking cancellation.
        let count = self.input.len().min(buffer.len()).min(HTTP_IO_CHUNK_BYTES);
        buffer[..count].copy_from_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Ok(count)
    }
}

fn admit_http_chunk(
    output: &Output,
    count: usize,
    work: &mut impl FnMut(usize) -> Result<(), ZlibOperationFailure>,
) -> Result<(), ZlibOperationFailure> {
    if count > output.limit - output.bytes.len() {
        return Err(ZlibOperationFailure::OutputLimit);
    }
    work(count)
}

fn decode_http_deflate(
    input: &[u8],
    limit: usize,
    work: &mut impl FnMut(usize) -> Result<(), ZlibOperationFailure>,
) -> Result<Vec<u8>, ZlibOperationFailure> {
    // HTTP peers historically send both RFC 1950 and bare RFC 1951 for
    // "deflate". Match Node's first-byte sniff; never retry corrupt wrapped
    // input as raw data after a checksum or framing failure.
    let wrapped = input[0] & 0x0f == 8;
    let mut decoder = flate2::Decompress::new(wrapped);
    let mut output = Output::for_http(limit)?;
    let mut chunk = [0; HTTP_IO_CHUNK_BYTES];
    let mut offset = 0usize;
    loop {
        let end = offset.saturating_add(HTTP_IO_CHUNK_BYTES).min(input.len());
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let result = decoder.decompress(
            &input[offset..end],
            &mut chunk,
            flate2::FlushDecompress::None,
        );
        let consumed = usize::try_from(decoder.total_in() - before_in)
            .map_err(|_| ZlibOperationFailure::data("invalid deflate input count"))?;
        let produced = usize::try_from(decoder.total_out() - before_out)
            .map_err(|_| ZlibOperationFailure::OutputLimit)?;
        // Charge real expansion even if the final checksum is corrupt.
        admit_http_chunk(&output, produced, work)?;
        let status = result.map_err(|error| ZlibOperationFailure::data(error.to_string()))?;
        output
            .write_all(&chunk[..produced])
            .map_err(|_| ZlibOperationFailure::OutputLimit)?;
        offset += consumed;
        if status == flate2::Status::StreamEnd {
            return Ok(output.bytes);
        }
        if consumed == 0 && produced == 0 {
            return Err(ZlibOperationFailure::data(
                "truncated or invalid deflate HTTP body",
            ));
        }
    }
}

fn decode_http_brotli(
    input: &[u8],
    limit: usize,
    work: &mut impl FnMut(usize) -> Result<(), ZlibOperationFailure>,
) -> Result<Vec<u8>, ZlibOperationFailure> {
    // Decompressor::new enables a nonstandard large-window extension. HTTP's
    // RFC 7932 coding must reject it before an attacker can request that memory.
    let mut state = brotli::BrotliState::new_strict(
        brotli::HeapAlloc::<u8>::default(),
        brotli::HeapAlloc::<u32>::default(),
        brotli::HeapAlloc::<brotli::HuffmanCode>::default(),
    );
    let mut output = Output::for_http(limit)?;
    let mut chunk = [0; HTTP_IO_CHUNK_BYTES];
    let mut offset = 0usize;
    let mut total_out = 0usize;
    loop {
        let before_in = offset;
        let mut available_in = input.len().saturating_sub(offset).min(HTTP_IO_CHUNK_BYTES);
        let mut available_out = chunk.len();
        let mut produced = 0;
        let result = brotli::BrotliDecompressStream(
            &mut available_in,
            &mut offset,
            input,
            &mut available_out,
            &mut produced,
            &mut chunk,
            &mut total_out,
            &mut state,
        );
        admit_http_chunk(&output, produced, work)?;
        if matches!(result, brotli::BrotliResult::ResultFailure) {
            return Err(ZlibOperationFailure::data("invalid Brotli HTTP body"));
        }
        output
            .write_all(&chunk[..produced])
            .map_err(|_| ZlibOperationFailure::OutputLimit)?;
        match result {
            brotli::BrotliResult::ResultSuccess => return Ok(output.bytes),
            brotli::BrotliResult::NeedsMoreInput if offset == input.len() => {
                return Err(ZlibOperationFailure::data("truncated Brotli HTTP body"));
            }
            _ => {}
        }
        if offset == before_in && produced == 0 {
            return Err(ZlibOperationFailure::data(
                "Brotli HTTP decoder made no forward progress",
            ));
        }
    }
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

    fn encode_http(coding: &str, input: &[u8]) -> Vec<u8> {
        match coding {
            "gzip" => {
                let mut writer =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                writer.write_all(input).expect("gzip fixture");
                writer.finish().expect("finish gzip fixture")
            }
            "deflate" => {
                let mut writer =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                writer.write_all(input).expect("deflate fixture");
                writer.finish().expect("finish deflate fixture")
            }
            "br" => compress(input, 4, 16, input.len() + 4096)
                .ok()
                .expect("Brotli fixture"),
            _ => panic!("unsupported fixture coding"),
        }
    }

    fn decode_http_unmetered(
        coding: &str,
        input: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>, ZlibOperationFailure> {
        decode_http(coding, input, limit, &mut |_| Ok(()))
    }

    #[test]
    fn http_decoders_preserve_binary_bytes_and_enforce_exact_output_limits() {
        let input: Vec<u8> = (0..40_000).map(|index| (index % 251) as u8).collect();
        for (coding, aliases) in [
            ("gzip", &["gzip", "x-gzip", "GZIP"][..]),
            ("deflate", &["deflate", "x-deflate", "DEFLATE"][..]),
            ("br", &["br", "BR"][..]),
        ] {
            let encoded = encode_http(coding, &input);
            for alias in aliases {
                let decoded = decode_http_unmetered(alias, &encoded, input.len())
                    .ok()
                    .expect("decode HTTP fixture");
                assert_eq!(decoded, input, "{alias}");
                assert!(matches!(
                    decode_http_unmetered(alias, &encoded, input.len() - 1),
                    Err(ZlibOperationFailure::OutputLimit)
                ));
            }
        }
    }

    #[test]
    fn http_deflate_sniffs_raw_streams_without_retrying_corrupt_zlib() {
        let input = b"legacy raw deflate response".repeat(1200);
        let mut writer =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        writer.write_all(&input).expect("raw deflate fixture");
        let encoded = writer.finish().expect("finish raw deflate fixture");
        assert_ne!(encoded[0] & 0x0f, 8);
        assert_eq!(
            decode_http_unmetered("deflate", &encoded, input.len()).ok(),
            Some(input.clone())
        );

        let mut wrapped = encode_http("deflate", &input);
        assert_eq!(wrapped[0] & 0x0f, 8);
        *wrapped.last_mut().expect("zlib checksum") ^= 1;
        assert!(matches!(
            decode_http_unmetered("deflate", &wrapped, input.len()),
            Err(ZlibOperationFailure::Data { .. })
        ));
    }

    #[test]
    fn http_gzip_validates_every_member_and_combines_output_limits() {
        let first = b"first member".repeat(700);
        let second = b"second member".repeat(700);
        let mut input = first.clone();
        input.extend_from_slice(&second);
        let mut encoded = encode_http("gzip", &first);
        encoded.extend_from_slice(&encode_http("gzip", &second));
        assert_eq!(
            decode_http_unmetered("gzip", &encoded, input.len()).ok(),
            Some(input.clone())
        );
        assert!(matches!(
            decode_http_unmetered("gzip", &encoded, input.len() - 1),
            Err(ZlibOperationFailure::OutputLimit)
        ));

        for trailer_offset in [8, 4] {
            let mut corrupt = encoded.clone();
            let index = corrupt.len() - trailer_offset;
            corrupt[index] ^= 1;
            assert!(matches!(
                decode_http_unmetered("gzip", &corrupt, input.len()),
                Err(ZlibOperationFailure::Data { .. })
            ));
        }
    }

    #[test]
    fn http_empty_payloads_are_distinct_from_empty_and_truncated_streams() {
        let input = b"must reach the end of the compressed stream".repeat(500);
        for coding in ["gzip", "deflate", "br"] {
            let empty = encode_http(coding, &[]);
            assert_eq!(
                decode_http_unmetered(coding, &empty, 0).ok(),
                Some(Vec::new())
            );
            assert!(matches!(
                decode_http_unmetered(coding, &[], 0),
                Err(ZlibOperationFailure::Data { .. })
            ));
            let encoded = encode_http(coding, &input);
            for end in [encoded.len() / 2, encoded.len() - 1] {
                assert!(matches!(
                    decode_http_unmetered(coding, &encoded[..end], input.len()),
                    Err(ZlibOperationFailure::Data { .. })
                ));
            }
        }
    }

    #[test]
    fn http_decoding_charges_bounded_chunks_and_propagates_host_failures() {
        let input = b"bounded expansion and cooperative cancellation".repeat(1200);
        for coding in ["gzip", "deflate", "br"] {
            let encoded = encode_http(coding, &input);
            let mut charged = 0;
            let mut chunks = 0;
            let decoded = decode_http(coding, &encoded, input.len(), &mut |count| {
                assert!(count <= HTTP_IO_CHUNK_BYTES);
                charged += count;
                chunks += usize::from(count != 0);
                Ok(())
            })
            .ok()
            .expect("metered decode");
            assert_eq!(decoded, input);
            assert_eq!(charged, input.len());
            assert!(chunks > 1);

            let mut produced_callbacks = 0;
            let result = decode_http(coding, &encoded, input.len(), &mut |count| {
                if count == 0 {
                    return Ok(());
                }
                produced_callbacks += 1;
                Err(ZlibOperationFailure::Resource(
                    InterpreterError::BudgetExhausted {
                        executed: 17,
                        budget: 16,
                    },
                ))
            });
            assert!(matches!(
                result,
                Err(ZlibOperationFailure::Resource(
                    InterpreterError::BudgetExhausted {
                        executed: 17,
                        budget: 16,
                    }
                ))
            ));
            assert_eq!(produced_callbacks, 1);
        }
    }

    #[test]
    fn http_output_allocation_and_preallocation_cancellation_are_host_failures() {
        let encoded = encode_http("gzip", b"body");
        assert!(matches!(
            decode_http_unmetered("gzip", &encoded, usize::MAX),
            Err(ZlibOperationFailure::Resource(
                InterpreterError::InternalError { .. }
            ))
        ));
        let result = decode_http("gzip", &encoded, usize::MAX, &mut |_| {
            Err(ZlibOperationFailure::Resource(
                InterpreterError::BudgetExhausted {
                    executed: 1,
                    budget: 0,
                },
            ))
        });
        assert!(matches!(
            result,
            Err(ZlibOperationFailure::Resource(
                InterpreterError::BudgetExhausted {
                    executed: 1,
                    budget: 0,
                }
            ))
        ));

        let mut output = Output::for_http(20_000).ok().expect("reserve HTTP output");
        let capacity = output.bytes.capacity();
        for _ in 0..20 {
            output.write_all(&[7; 1000]).expect("write admitted output");
            assert_eq!(output.bytes.capacity(), capacity);
        }
        assert!(output.write_all(&[0]).is_err());
    }

    #[test]
    fn http_brotli_rejects_large_windows_before_decoding() {
        let input = b"standard HTTP Brotli never enables the large-window extension".repeat(20);
        let params = brotli::enc::backward_references::BrotliEncoderParams {
            quality: 4,
            lgwin: 25,
            large_window: true,
            ..Default::default()
        };
        let mut encoded = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::with_params(&mut encoded, 4096, &params);
            writer
                .write_all(&input)
                .expect("large-window Brotli fixture");
        }
        // The existing node:zlib decoder deliberately keeps its wider format.
        assert_eq!(decompress(&encoded, input.len()).ok(), Some(input.clone()));
        assert!(matches!(
            decode_http_unmetered("br", &encoded, input.len()),
            Err(ZlibOperationFailure::Data { .. })
        ));
    }

    #[test]
    fn http_workspace_admission_covers_locked_standard_brotli_allocations() {
        type State = brotli::BrotliState<
            brotli::HeapAlloc<u8>,
            brotli::HeapAlloc<u32>,
            brotli::HeapAlloc<brotli::HuffmanCode>,
        >;
        let standard_brotli_peak = (1usize << 24)
            + 566
            + (3 * 256 + 7) * 1080 * std::mem::size_of::<brotli::HuffmanCode>()
            + 3 * 256 * std::mem::size_of::<u32>()
            + 256 * (64 + 4 + 1)
            + std::mem::size_of::<State>()
            + 2 * HTTP_IO_CHUNK_BYTES;
        assert!(standard_brotli_peak as u64 <= http_workspace_bytes("br"));
        for coding in ["gzip", "x-gzip", "deflate", "x-deflate"] {
            assert!(supports_http_coding(coding));
            assert_eq!(http_workspace_bytes(coding), 512 * 1024);
        }
        assert!(supports_http_coding("BR"));
        assert_eq!(http_workspace_bytes("BR"), 24 * 1024 * 1024);
        for coding in ["", "identity", "zstd", "gzip, br"] {
            assert!(!supports_http_coding(coding));
            assert_eq!(http_workspace_bytes(coding), 0);
        }
    }

    #[test]
    fn http_gzip_cancellation_survives_header_parsing_and_empty_members() {
        let mut writer = flate2::GzBuilder::new()
            .filename(vec![b'x'; 30_000])
            .write(Vec::new(), flate2::Compression::default());
        writer.write_all(b"body").expect("gzip header fixture");
        let long_header = writer.finish().expect("finish header fixture");
        let empty_members = encode_http("gzip", &[]).repeat(3000);
        for (encoded, limit) in [(&long_header, usize::MAX), (&empty_members, 0)] {
            let mut checkpoints = 0;
            let result = decode_http("gzip", encoded, limit, &mut |count| {
                assert_eq!(count, 0, "cancellation precedes any decoded body");
                checkpoints += 1;
                if checkpoints == 3 {
                    return Err(ZlibOperationFailure::Resource(
                        InterpreterError::BudgetExhausted {
                            executed: 9,
                            budget: 8,
                        },
                    ));
                }
                Ok(())
            });
            assert!(matches!(
                result,
                Err(ZlibOperationFailure::Resource(
                    InterpreterError::BudgetExhausted {
                        executed: 9,
                        budget: 8,
                    }
                ))
            ));
            assert_eq!(checkpoints, 3);
        }
    }
}
