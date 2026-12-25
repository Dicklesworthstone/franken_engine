//! The codecs behind `node:zlib`, driven one output window at a time.
//!
//! A [`Codec`] keeps the state of one stream. The functions that work on a
//! whole input ([`run_to_end`]) and the stream classes use the same one, so
//! both accept the same data and fail with the same errors.

use super::super::InterpreterError;
use brotli::enc::StandardAlloc;
use brotli::enc::encode::{
    BrotliEncoderDestroyInstance, BrotliEncoderOperation, BrotliEncoderParameter,
    BrotliEncoderStateStruct,
};
use brotli::enc::interface::{
    InputPair, InputReferenceMut, PredictionModeContextMap, StaticCommand,
};

/// What `Z_FINISH` and `BROTLI_OPERATION_FINISH` are.
const Z_FINISH: u8 = 4;
const BROTLI_FINISH: u8 = 2;

const KIB: u64 = 1024;
/// zlib-rs holds a 32 KiB window, its hash chains and pending output.
const FLATE_STATE_BYTES: u64 = 512 * KIB;
/// The Huffman tables, context maps and fixed state of a Brotli decoder:
/// (3 * 256 + 7) * 1080 entries of four bytes at most, and small tables.
const BROTLI_DECODER_TABLE_BYTES: u64 = 4 * 1024 * KIB;

/// The kinds of stream, with the numbers that Node gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::baseline_interpreter) enum Mode {
    Deflate = 1,
    Inflate = 2,
    Gzip = 3,
    Gunzip = 4,
    DeflateRaw = 5,
    InflateRaw = 6,
    Unzip = 7,
    BrotliDecode = 8,
    BrotliEncode = 9,
}

impl Mode {
    pub(super) fn from_number(number: i64) -> Option<Self> {
        Some(match number {
            1 => Self::Deflate,
            2 => Self::Inflate,
            3 => Self::Gzip,
            4 => Self::Gunzip,
            5 => Self::DeflateRaw,
            6 => Self::InflateRaw,
            7 => Self::Unzip,
            8 => Self::BrotliDecode,
            9 => Self::BrotliEncode,
            _ => return None,
        })
    }

    pub(super) fn is_brotli(self) -> bool {
        matches!(self, Self::BrotliDecode | Self::BrotliEncode)
    }

    pub(super) fn compresses(self) -> bool {
        matches!(
            self,
            Self::Deflate | Self::Gzip | Self::DeflateRaw | Self::BrotliEncode
        )
    }

    /// The flush operation that ends a stream.
    pub(super) fn finish(self) -> u8 {
        if self.is_brotli() {
            BROTLI_FINISH
        } else {
            Z_FINISH
        }
    }
}

/// The options of a codec, checked and with their defaults filled in.
#[derive(Debug, Clone)]
pub(in crate::baseline_interpreter) struct Settings {
    pub(super) mode: Mode,
    /// 0: a decoder takes the size from the header.
    pub(super) window_bits: u8,
    pub(super) level: i32,
    pub(super) mem_level: i32,
    pub(super) strategy: i32,
    pub(super) dictionary: Option<Vec<u8>>,
    pub(super) brotli: BrotliSettings,
}

/// The parameters of a Brotli encoder that a program has set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct BrotliSettings {
    pub(super) mode: Option<u32>,
    pub(super) quality: Option<u32>,
    pub(super) window: Option<u32>,
    pub(super) block: Option<u32>,
    pub(super) no_literal_contexts: Option<u32>,
    pub(super) size_hint: Option<u32>,
}

impl Settings {
    pub(in crate::baseline_interpreter) fn new(mode: Mode) -> Self {
        Self {
            mode,
            window_bits: 15,
            level: -1,
            mem_level: 8,
            strategy: 0,
            dictionary: None,
            brotli: BrotliSettings::default(),
        }
    }

    pub(super) fn dictionary_len(&self) -> usize {
        self.dictionary.as_ref().map_or(0, Vec::len)
    }

    /// How much more a compressor does for each byte than a decoder.
    pub(super) fn effort(&self) -> i32 {
        if self.mode == Mode::BrotliEncode {
            self.quality() as i32
        } else if self.level == -1 {
            6
        } else {
            self.level
        }
    }

    fn quality(&self) -> u32 {
        self.brotli.quality.unwrap_or(11).min(11)
    }

    /// The memory of a codec that has been given `total` bytes, `head` first.
    pub(super) fn state_bytes(&self, total: u64, head: Option<u8>) -> u64 {
        match self.mode {
            Mode::BrotliDecode => {
                let window = head
                    .and_then(brotli_window_bits)
                    .map_or(0, |bits| 1 << bits);
                BROTLI_DECODER_TABLE_BYTES.saturating_add(window)
            }
            Mode::BrotliEncode => self.brotli_encoder_bytes(total),
            _ => FLATE_STATE_BYTES,
        }
    }

    /// The encoder reserves its tables when it compresses the first block, and
    /// for a short input only what that input needs.
    fn brotli_encoder_bytes(&self, total: u64) -> u64 {
        let quality = self.quality();
        let window_bits = self.brotli.window.unwrap_or(22).clamp(10, 24);
        let block_bits = match (quality, self.brotli.block.unwrap_or(0)) {
            (0 | 1, _) => window_bits,
            (2 | 3, _) => 14,
            (9.., 0) => window_bits.clamp(16, 18),
            (_, 0) => 16,
            (_, bits) => bits.clamp(16, 24),
        };
        let block = 1u64 << block_bits;
        let ring = if total <= block {
            total
        } else {
            (2u64 << window_bits.max(block_bits)) + block
        };
        let (table, per_byte) = match quality {
            // Two links for every byte of the window, and in a block the
            // matches, nodes and costs of the search for the cheapest path.
            10.. => (512 * KIB + 8 * total.min(1 << window_bits), 80),
            5..=9 => (4u64 << (14 + quality), 24),
            4 => (4 * 1024 * KIB, 24),
            _ => (1024 * KIB, 24),
        };
        256 * KIB + ring + table + per_byte * total.min(block)
    }
}

/// The window that the first byte of a Brotli stream asks for (RFC 7932, 9.1).
fn brotli_window_bits(head: u8) -> Option<u32> {
    if head & 1 == 0 {
        return Some(16);
    }
    match (head >> 1) & 7 {
        0 => match (head >> 4) & 7 {
            0 => Some(17),
            // The large windows that RFC 7932 does not have.
            1 => None,
            bits => Some(8 + u32::from(bits)),
        },
        bits => Some(17 + u32::from(bits)),
    }
}

/// An error object as Node makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::baseline_interpreter) struct NodeError {
    pub(super) name: &'static str,
    /// The number of a codec's error; the others have none.
    pub(super) errno: Option<i32>,
    pub(super) code: String,
    pub(super) message: String,
}

impl NodeError {
    pub(in crate::baseline_interpreter) fn new(
        errno: i32,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            name: "Error",
            errno: Some(errno),
            code: code.into(),
            message: message.into(),
        }
    }

    fn data(message: Option<&str>) -> Self {
        Self::new(-3, "Z_DATA_ERROR", message.unwrap_or("Zlib error"))
    }

    fn stream(message: &str) -> Self {
        Self::new(-2, "Z_STREAM_ERROR", message)
    }

    pub(super) fn cut_short() -> Self {
        Self::new(-5, "Z_BUF_ERROR", "unexpected end of file")
    }
}

/// Why an operation on a whole input has no result.
#[derive(Debug)]
pub(in crate::baseline_interpreter) enum Failure {
    Data(NodeError),
    OutputLimit,
    Resource(InterpreterError),
}

impl Failure {
    pub(in crate::baseline_interpreter) fn data(message: impl Into<String>) -> Self {
        Self::Data(NodeError::new(-3, "Z_DATA_ERROR", message))
    }
}

impl From<InterpreterError> for Failure {
    fn from(error: InterpreterError) -> Self {
        Self::Resource(error)
    }
}

impl From<NodeError> for Failure {
    fn from(error: NodeError) -> Self {
        Self::Data(error)
    }
}

/// What one call of a codec did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Step {
    pub(super) consumed: usize,
    pub(super) produced: usize,
    pub(super) then: Then,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Then {
    /// It needs more input or more room.
    Waits,
    /// Another gzip member follows in the same input.
    Continues,
    Ended,
}

pub(super) enum Codec {
    Deflate(zlib_rs::Deflate),
    Inflate(Inflater),
    BrotliEncode(BrotliEncoder),
    BrotliDecode(BrotliDecoder),
}

impl Codec {
    pub(super) fn open(settings: &Settings) -> Result<Self, NodeError> {
        Ok(match settings.mode {
            Mode::Deflate | Mode::Gzip | Mode::DeflateRaw => Self::Deflate(open_deflate(settings)?),
            Mode::Inflate | Mode::Gunzip | Mode::InflateRaw | Mode::Unzip => {
                Self::Inflate(Inflater::open(settings)?)
            }
            Mode::BrotliEncode => Self::BrotliEncode(BrotliEncoder::open(&settings.brotli)),
            Mode::BrotliDecode => Self::BrotliDecode(BrotliDecoder::open()),
        })
    }

    /// Give the codec `input` and `output` once. `flush` is one of Node's
    /// constants for this kind of codec, checked by the caller.
    pub(super) fn step(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        flush: u8,
    ) -> Result<Step, NodeError> {
        match self {
            Self::Deflate(codec) => step_deflate(codec, input, output, flush),
            Self::Inflate(codec) => codec.step(input, output, flush),
            Self::BrotliEncode(codec) => codec.step(input, output, flush),
            Self::BrotliDecode(codec) => codec.step(input, output),
        }
    }

    /// Change the level of a compressor whose input so far has been flushed.
    ///
    /// zlib-rs has no way to change the strategy, which only decides how small
    /// the output gets, so the stream goes on with the one it has.
    pub(super) fn set_level(&mut self, level: i32) {
        if let Self::Deflate(codec) = self {
            let _unchanged = codec.set_level(level);
        }
    }
}

fn open_deflate(settings: &Settings) -> Result<zlib_rs::Deflate, NodeError> {
    let bits = i32::from(settings.window_bits);
    let config = zlib_rs::DeflateConfig {
        level: settings.level,
        window_bits: match settings.mode {
            // A window of 256 bytes exists only with a zlib header.
            Mode::Gzip => 16 + bits.max(9),
            Mode::DeflateRaw => -bits.max(9),
            _ => bits,
        },
        mem_level: settings.mem_level,
        strategy: zlib_rs::Strategy::try_from(settings.strategy).unwrap_or_default(),
        ..Default::default()
    };
    let mut codec = zlib_rs::Deflate::new_with_config(config);
    // As in Node, a gzip stream ignores a dictionary: its header cannot say so.
    if settings.mode != Mode::Gzip
        && let Some(dictionary) = &settings.dictionary
    {
        codec
            .set_dictionary(dictionary)
            .map_err(|_| NodeError::stream("Failed to set dictionary"))?;
    }
    Ok(codec)
}

fn step_deflate(
    codec: &mut zlib_rs::Deflate,
    input: &[u8],
    output: &mut [u8],
    flush: u8,
) -> Result<Step, NodeError> {
    let flush = zlib_rs::DeflateFlush::try_from(i32::from(flush)).unwrap_or_default();
    let before = (codec.total_in(), codec.total_out());
    let status = codec.compress(input, output, flush);
    let (consumed, produced) = progress(before, (codec.total_in(), codec.total_out()));
    match status {
        Ok(status) => Ok(Step {
            consumed,
            produced,
            then: if status == zlib_rs::Status::StreamEnd {
                Then::Ended
            } else {
                Then::Waits
            },
        }),
        Err(_) => Err(NodeError::stream(
            codec.error_message().unwrap_or("Zlib error"),
        )),
    }
}

/// How far a codec that counts from its start has come in one call. The
/// slices of that call bound both differences.
fn progress(before: (u64, u64), after: (u64, u64)) -> (usize, usize) {
    let part = |from: u64, to: u64| usize::try_from(to.saturating_sub(from)).unwrap_or(usize::MAX);
    (part(before.0, after.0), part(before.1, after.1))
}

pub(super) struct Inflater {
    codec: zlib_rs::Inflate,
    mode: Mode,
    window_bits: u8,
    dictionary: Option<Vec<u8>>,
    /// In `Unzip` mode: the first byte was that of gzip, the second is awaited.
    half_recognised: bool,
    ended: bool,
}

impl Inflater {
    fn open(settings: &Settings) -> Result<Self, NodeError> {
        let mut codec = Self::codec(settings.mode, settings.window_bits);
        if settings.mode == Mode::InflateRaw
            && let Some(dictionary) = &settings.dictionary
        {
            codec
                .set_dictionary(dictionary)
                .map_err(|_| NodeError::stream("Failed to set dictionary"))?;
        }
        Ok(Self {
            codec,
            mode: settings.mode,
            window_bits: settings.window_bits,
            dictionary: settings.dictionary.clone(),
            half_recognised: false,
            ended: false,
        })
    }

    fn codec(mode: Mode, window_bits: u8) -> zlib_rs::Inflate {
        match mode {
            Mode::Gunzip => zlib_rs::Inflate::new(true, 16 + window_bits),
            Mode::Unzip => zlib_rs::Inflate::new(true, 32 + window_bits),
            // Without a header, no size other than the largest is safe to assume.
            Mode::InflateRaw if window_bits == 0 => zlib_rs::Inflate::new(false, 15),
            Mode::InflateRaw => zlib_rs::Inflate::new(false, window_bits),
            _ => zlib_rs::Inflate::new(true, window_bits),
        }
    }

    /// The first two bytes tell `Unzip` whether further members can follow.
    fn recognise(&mut self, input: &[u8]) {
        if self.mode != Mode::Unzip {
            return;
        }
        let mut bytes = input.iter().copied();
        if !self.half_recognised {
            match bytes.next() {
                None => return,
                Some(0x1f) => self.half_recognised = true,
                Some(_) => {
                    self.mode = Mode::Inflate;
                    return;
                }
            }
        }
        if let Some(byte) = bytes.next() {
            self.mode = if byte == 0x8b {
                Mode::Gunzip
            } else {
                Mode::Inflate
            };
        }
    }

    /// Whether `rest`, what follows a finished member, starts another one.
    fn is_followed_by(&self, rest: &[u8]) -> bool {
        self.mode == Mode::Gunzip && rest.first().is_some_and(|byte| *byte != 0)
    }

    fn step(&mut self, input: &[u8], output: &mut [u8], flush: u8) -> Result<Step, NodeError> {
        self.recognise(input);
        if self.ended {
            if !self.is_followed_by(input) {
                return Ok(Step {
                    consumed: 0,
                    produced: 0,
                    then: Then::Ended,
                });
            }
            self.codec = Self::codec(Mode::Gunzip, self.window_bits);
            self.ended = false;
        }
        // A decoder does not tell the ways to flush apart.
        let flush = match flush {
            4 => zlib_rs::InflateFlush::Finish,
            5 => zlib_rs::InflateFlush::Block,
            0 | 1 => zlib_rs::InflateFlush::NoFlush,
            _ => zlib_rs::InflateFlush::SyncFlush,
        };
        let before = (self.codec.total_in(), self.codec.total_out());
        let mut outcome = self.codec.decompress(input, output, flush);
        if let Err(zlib_rs::InflateError::NeedDict { .. }) = outcome {
            let Some(dictionary) = &self.dictionary else {
                return Err(NodeError::new(2, "Z_NEED_DICT", "Missing dictionary"));
            };
            if self.codec.set_dictionary(dictionary).is_err() {
                return Err(NodeError::new(2, "Z_NEED_DICT", "Bad dictionary"));
            }
            let read = progress(before, (self.codec.total_in(), 0)).0;
            let rest = input.get(read..).unwrap_or_default();
            outcome = self.codec.decompress(rest, output, flush);
        }
        let (consumed, produced) =
            progress(before, (self.codec.total_in(), self.codec.total_out()));
        let then = match outcome {
            Ok(zlib_rs::Status::StreamEnd) => {
                self.ended = true;
                if self.is_followed_by(input.get(consumed..).unwrap_or_default()) {
                    Then::Continues
                } else {
                    Then::Ended
                }
            }
            Ok(_) => Then::Waits,
            Err(_) => return Err(NodeError::data(self.codec.error_message())),
        };
        Ok(Step {
            consumed,
            produced,
            then,
        })
    }
}

pub(super) struct BrotliEncoder {
    state: Box<BrotliEncoderStateStruct<StandardAlloc>>,
}

impl BrotliEncoder {
    fn open(settings: &BrotliSettings) -> Self {
        use BrotliEncoderParameter as Parameter;
        let mut state = Box::new(BrotliEncoderStateStruct::new(StandardAlloc::default()));
        for (parameter, value) in [
            (
                Parameter::BROTLI_PARAM_MODE,
                settings.mode.map(|mode| mode.min(2)),
            ),
            (
                Parameter::BROTLI_PARAM_QUALITY,
                settings.quality.map(|quality| quality.min(11)),
            ),
            (
                Parameter::BROTLI_PARAM_LGWIN,
                settings.window.map(|bits| bits.clamp(10, 24)),
            ),
            // 0 lets the encoder choose.
            (
                Parameter::BROTLI_PARAM_LGBLOCK,
                settings.block.map(|bits| bits.min(24)),
            ),
            (
                Parameter::BROTLI_PARAM_DISABLE_LITERAL_CONTEXT_MODELING,
                settings.no_literal_contexts.map(|off| off.min(1)),
            ),
            (Parameter::BROTLI_PARAM_SIZE_HINT, settings.size_hint),
        ] {
            if let Some(value) = value {
                state.set_parameter(parameter, value);
            }
        }
        Self { state }
    }

    fn step(&mut self, input: &[u8], output: &mut [u8], flush: u8) -> Result<Step, NodeError> {
        let operation = match flush {
            1 => BrotliEncoderOperation::BROTLI_OPERATION_FLUSH,
            BROTLI_FINISH => BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
            3 => BrotliEncoderOperation::BROTLI_OPERATION_EMIT_METADATA,
            _ => BrotliEncoderOperation::BROTLI_OPERATION_PROCESS,
        };
        let (mut unread, mut room) = (input.len(), output.len());
        let (mut consumed, mut produced) = (0, 0);
        let done = self.state.compress_stream(
            operation,
            &mut unread,
            input,
            &mut consumed,
            &mut room,
            output,
            &mut produced,
            &mut None,
            &mut |_: &mut PredictionModeContextMap<InputReferenceMut>,
                  _: &mut [StaticCommand],
                  _: InputPair,
                  _: &mut StandardAlloc| (),
        );
        if !done {
            return Err(NodeError::new(
                -1,
                "ERR_BROTLI_COMPRESSION_FAILED",
                "Compression failed",
            ));
        }
        Ok(Step {
            consumed,
            produced,
            then: if self.state.is_finished() {
                Then::Ended
            } else {
                Then::Waits
            },
        })
    }
}

impl Drop for BrotliEncoder {
    fn drop(&mut self) {
        BrotliEncoderDestroyInstance(&mut self.state);
    }
}

type BrotliDecoderState = brotli::BrotliState<
    brotli::HeapAlloc<u8>,
    brotli::HeapAlloc<u32>,
    brotli::HeapAlloc<brotli::HuffmanCode>,
>;

pub(super) struct BrotliDecoder {
    state: Box<BrotliDecoderState>,
    total_out: usize,
    ended: bool,
}

impl BrotliDecoder {
    fn open() -> Self {
        Self {
            // Like Node's, without the windows of up to 1 GiB that are not part
            // of the format.
            state: Box::new(brotli::BrotliState::new_strict(
                brotli::HeapAlloc::default(),
                brotli::HeapAlloc::default(),
                brotli::HeapAlloc::default(),
            )),
            total_out: 0,
            ended: false,
        }
    }

    fn step(&mut self, input: &[u8], output: &mut [u8]) -> Result<Step, NodeError> {
        let (mut unread, mut room) = (input.len(), output.len());
        let (mut consumed, mut produced) = (0, 0);
        if !self.ended {
            match brotli::BrotliDecompressStream(
                &mut unread,
                &mut consumed,
                input,
                &mut room,
                &mut produced,
                output,
                &mut self.total_out,
                &mut self.state,
            ) {
                brotli::BrotliResult::ResultSuccess => self.ended = true,
                brotli::BrotliResult::ResultFailure => {
                    // BROTLI_DECODER_ERROR_FORMAT_PADDING_2 and -15, for one.
                    let name = format!("{:?}", self.state.error_code);
                    let name = name.strip_prefix("BROTLI_DECODER").unwrap_or(&name);
                    return Err(NodeError::new(
                        self.state.error_code as i32,
                        format!("ERR_{name}"),
                        "Decompression failed",
                    ));
                }
                brotli::BrotliResult::NeedsMoreInput | brotli::BrotliResult::NeedsMoreOutput => {}
            }
        }
        Ok(Step {
            consumed,
            produced,
            then: if self.ended { Then::Ended } else { Then::Waits },
        })
    }
}

/// Make `output` `length` bytes long, which is at most `limit`. Its room
/// doubles, so that with the old copy it takes less than twice `limit`.
fn enlarge(output: &mut Vec<u8>, length: usize, limit: usize) -> Result<(), Failure> {
    if length > output.capacity() {
        let room = length.max(output.capacity().saturating_mul(2)).min(limit);
        output.try_reserve_exact(room - output.len()).map_err(|_| {
            InterpreterError::InternalError {
                details: "failed to allocate admitted zlib output".to_string(),
            }
        })?;
    }
    output.resize(length, 0);
    Ok(())
}

/// Send the whole of `input` through a new codec. An output of more than
/// `limit` bytes is refused; `flush` other than the finishing one accepts an
/// input that stops short. The answer says how much of the input was used.
/// `charge` is told of every piece of output, and can stop the codec.
pub(super) fn run_to_end(
    settings: &Settings,
    input: &[u8],
    flush: u8,
    limit: usize,
    window: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), InterpreterError>,
) -> Result<(Vec<u8>, usize), Failure> {
    let mut codec = Codec::open(settings)?;
    let mut output = Vec::new();
    if matches!(settings.mode, Mode::Deflate | Mode::Gzip | Mode::DeflateRaw) {
        // The size of the first window can move the borders of stored blocks.
        let bound = zlib_rs::compress_bound(input.len()).saturating_add(32);
        enlarge(&mut output, bound.min(limit), limit)?;
    }
    let (mut used, mut made) = (0, 0);
    loop {
        if made == output.len() {
            enlarge(
                &mut output,
                made.saturating_add(window.max(1)).min(limit),
                limit,
            )?;
        }
        let mut beyond = [0u8; 1];
        let full = made == limit;
        let room = if full {
            &mut beyond[..]
        } else {
            &mut output[made..]
        };
        let size = room.len();
        let step = match codec.step(input.get(used..).unwrap_or_default(), room, flush) {
            Ok(step) => step,
            Err(error) => {
                // How much came before the bad data is not known.
                charge(size)?;
                return Err(error.into());
            }
        };
        charge(step.produced)?;
        if full && step.produced > 0 {
            return Err(Failure::OutputLimit);
        }
        used += step.consumed;
        made += step.produced;
        match step.then {
            Then::Ended => break,
            Then::Continues => {}
            Then::Waits if step.produced == size => {}
            // There was room, so the codec waits for input.
            Then::Waits if flush == settings.mode.finish() => {
                return Err(NodeError::cut_short().into());
            }
            Then::Waits => break,
        }
    }
    output.truncate(made);
    Ok((output, used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    const LIMIT: usize = 8 * 1024 * 1024;
    const WINDOW: usize = 64 * 1024;
    const MODES: [(Mode, Mode); 5] = [
        (Mode::Deflate, Mode::Inflate),
        (Mode::Gzip, Mode::Gunzip),
        (Mode::Gzip, Mode::Unzip),
        (Mode::DeflateRaw, Mode::InflateRaw),
        (Mode::BrotliEncode, Mode::BrotliDecode),
    ];

    fn to_end(
        settings: &Settings,
        input: &[u8],
        flush: u8,
        limit: usize,
    ) -> Result<(Vec<u8>, usize), Failure> {
        run_to_end(settings, input, flush, limit, WINDOW, &mut |_| Ok(()))
    }

    fn whole(settings: &Settings, input: &[u8]) -> Result<Vec<u8>, Failure> {
        to_end(settings, input, settings.mode.finish(), LIMIT).map(|(bytes, _)| bytes)
    }

    fn data_error(outcome: Result<Vec<u8>, Failure>) -> (i32, String, String) {
        match outcome {
            Err(Failure::Data(error)) => (error.errno.unwrap(), error.code, error.message),
            other => panic!("expected an error of the data, got {other:?}"),
        }
    }

    /// Bytes that compress a little, always the same ones.
    fn sample(length: usize) -> Vec<u8> {
        let mut state = 0x92e4_71b3_u32;
        (0..length)
            .map(|index| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                if index % 3 == 0 { state as u8 } else { b'a' }
            })
            .collect()
    }

    /// Drive a codec as a stream does: pieces of the input, a small output.
    fn in_pieces(settings: &Settings, input: &[u8], piece: usize, room: usize) -> Vec<u8> {
        let mut codec = Codec::open(settings).expect("codec");
        let mut output = Vec::new();
        let mut window = vec![0; room];
        let mut chunks: Vec<(&[u8], u8)> = input.chunks(piece).map(|chunk| (chunk, 0)).collect();
        chunks.push((&[], settings.mode.finish()));
        for (mut chunk, flush) in chunks {
            loop {
                let step = codec.step(chunk, &mut window, flush).expect("step");
                output.extend_from_slice(&window[..step.produced]);
                chunk = &chunk[step.consumed..];
                if step.produced < room && step.then != Then::Continues {
                    break;
                }
            }
        }
        output
    }

    #[test]
    fn a_stream_and_a_single_call_agree_in_every_mode() {
        let input = sample(200_000);
        for (compress, decompress) in MODES {
            for (piece, room) in [(1, 7), (1000, 64), (65_536, 16_384), (200_000, 300_000)] {
                // One byte at a time is slow for the best Brotli quality.
                let input = &input[..if piece == 1 { 3_000 } else { input.len() }];
                let mut settings = Settings::new(compress);
                settings.brotli.quality = Some(5);
                let encoded = in_pieces(&settings, input, piece, room);
                let decode = Settings::new(decompress);
                assert_eq!(
                    whole(&decode, &encoded).unwrap(),
                    input,
                    "{compress:?} {piece}"
                );
                assert_eq!(
                    in_pieces(&decode, &encoded, piece, room),
                    input,
                    "{decompress:?} {piece}"
                );
            }
        }
    }

    #[test]
    fn other_decoders_read_what_the_compressors_write() {
        let input = sample(100_000);
        let read = |mut reader: Box<dyn Read>| {
            let mut output = Vec::new();
            reader.read_to_end(&mut output).expect("decode");
            output
        };
        for level in [-1, 0, 1, 6, 9] {
            let encode = |mode| {
                let mut settings = Settings::new(mode);
                settings.level = level;
                std::io::Cursor::new(whole(&settings, &input).unwrap())
            };
            let gzip = encode(Mode::Gzip);
            // Node's header: no name, no time, made under Unix.
            assert_eq!(gzip.get_ref()[..8], [0x1f, 0x8b, 8, 0, 0, 0, 0, 0]);
            assert_eq!(gzip.get_ref()[9], 3);
            assert_eq!(read(Box::new(flate2::read::GzDecoder::new(gzip))), input);
            let zlib = encode(Mode::Deflate);
            assert_eq!(read(Box::new(flate2::read::ZlibDecoder::new(zlib))), input);
            let raw = encode(Mode::DeflateRaw);
            assert_eq!(
                read(Box::new(flate2::read::DeflateDecoder::new(raw))),
                input
            );
        }
        let encoded = whole(&Settings::new(Mode::BrotliEncode), &input).unwrap();
        assert_eq!(
            read(Box::new(brotli::Decompressor::new(
                std::io::Cursor::new(encoded),
                4096
            ))),
            input
        );
    }

    #[test]
    fn whole_outputs_keep_the_bytes_of_one_call_dictionaries_and_capacity() {
        let words = b"known response prefixes and request identifiers".as_slice();
        // Poorly compressible bytes force several output windows at the levels
        // above zero. Level zero also covers stored blocks.
        let mut state = 0x92e4_71b3_u32;
        let bytes: Vec<u8> = (0..WINDOW * 3 + 17)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        for (length, level) in [
            (0, 6),
            (13, 6),
            (WINDOW - 1, 0),
            (WINDOW, 1),
            (WINDOW + 1, 9),
            (bytes.len(), 6),
        ] {
            let input = &bytes[..length];
            for (compress, decompress, header) in [
                (Mode::Deflate, Mode::Inflate, true),
                (Mode::DeflateRaw, Mode::InflateRaw, false),
            ] {
                for dictionary in [None, Some(words.to_vec())] {
                    // The reference writes into one slice of the full capacity.
                    let mut reference = zlib_rs::Deflate::new(level, header, 15);
                    if let Some(words) = &dictionary {
                        reference.set_dictionary(words).unwrap();
                    }
                    let mut expected = vec![0; LIMIT];
                    assert_eq!(
                        reference
                            .compress(input, &mut expected, zlib_rs::DeflateFlush::Finish)
                            .unwrap(),
                        zlib_rs::Status::StreamEnd,
                    );
                    expected.truncate(reference.total_out() as usize);
                    let encode = Settings {
                        level,
                        dictionary,
                        ..Settings::new(compress)
                    };
                    let encoded = whole(&encode, input).unwrap();
                    assert!(encoded.capacity() <= LIMIT);
                    assert_eq!(encoded, expected, "{compress:?} {length}");
                    let decode = Settings {
                        mode: decompress,
                        ..encode
                    };
                    let decoded = whole(&decode, &encoded).unwrap();
                    assert!(decoded.capacity() <= LIMIT);
                    assert_eq!(decoded, input);
                }
            }
        }
    }

    #[test]
    fn gzip_members_share_one_limit_and_need_their_trailers() {
        let member = |bytes: &[u8]| {
            let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap()
        };
        let gunzip = Settings::new(Mode::Gunzip);
        let original = vec![0x61; LIMIT];
        let mut stream = member(&original[..LIMIT - 1]);
        stream.extend(member(b"a"));
        let decoded = whole(&gunzip, &stream).unwrap();
        assert!(decoded.capacity() <= LIMIT);
        assert_eq!(decoded, original);
        assert!(matches!(
            whole(&gunzip, &stream[..stream.len() - 1]),
            Err(Failure::Data(_))
        ));
        stream.extend(member(b"b"));
        assert!(matches!(whole(&gunzip, &stream), Err(Failure::OutputLimit)));
    }

    #[test]
    fn every_setting_makes_a_stream_that_reads_back() {
        let input = sample(20_000);
        for mode in [Mode::Deflate, Mode::Gzip, Mode::DeflateRaw] {
            let decode = Settings::new(match mode {
                Mode::Deflate => Mode::Inflate,
                Mode::Gzip => Mode::Gunzip,
                _ => Mode::InflateRaw,
            });
            for window_bits in 8..=15 {
                for mem_level in [1, 9] {
                    for strategy in 0..=4 {
                        for level in [0, 1, 4, 9] {
                            let settings = Settings {
                                window_bits,
                                mem_level,
                                strategy,
                                level,
                                ..Settings::new(mode)
                            };
                            assert_eq!(
                                whole(&decode, &whole(&settings, &input).unwrap()).unwrap(),
                                input,
                                "{settings:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_decoder_reports_what_node_reports() {
        let gzip = whole(&Settings::new(Mode::Gzip), b"hello").unwrap();
        let zlib = whole(&Settings::new(Mode::Deflate), b"hello").unwrap();
        let raw = whole(&Settings::new(Mode::DeflateRaw), b"hello").unwrap();
        let brotli = whole(&Settings::new(Mode::BrotliEncode), b"hello").unwrap();
        let cut = (
            -5,
            "Z_BUF_ERROR".to_string(),
            "unexpected end of file".to_string(),
        );
        for (mode, bytes) in [
            (Mode::Gunzip, &gzip),
            (Mode::Unzip, &gzip),
            (Mode::Inflate, &zlib),
            (Mode::Unzip, &zlib),
            (Mode::InflateRaw, &raw),
            (Mode::BrotliDecode, &brotli),
        ] {
            let decode = Settings::new(mode);
            assert_eq!(whole(&decode, bytes).unwrap(), b"hello", "{mode:?}");
            for length in [0, 1, bytes.len() - 1] {
                assert_eq!(
                    data_error(whole(&decode, &bytes[..length])),
                    cut,
                    "{mode:?} {length}"
                );
            }
            // Without the finishing operation the part that is there counts.
            assert!(to_end(&decode, &bytes[..bytes.len() - 1], 0, LIMIT).is_ok());
        }
        let bad = |message: &str| (-3, "Z_DATA_ERROR".to_string(), message.to_string());
        for (mode, bytes, message) in [
            (Mode::Gunzip, &b"not gzip"[..], "incorrect header check"),
            (Mode::Inflate, b"not zlib", "incorrect header check"),
            (Mode::Unzip, b"neither", "incorrect header check"),
            (Mode::InflateRaw, b"\xff\xff\xff", "invalid block type"),
        ] {
            assert_eq!(
                data_error(whole(&Settings::new(mode), bytes)),
                bad(message),
                "{mode:?}"
            );
        }
        let mut wrong_sum = gzip.clone();
        let at = wrong_sum.len() - 8;
        wrong_sum[at] ^= 1;
        assert_eq!(
            data_error(whole(&Settings::new(Mode::Gunzip), &wrong_sum)),
            bad("incorrect data check")
        );
        assert_eq!(
            data_error(whole(&Settings::new(Mode::BrotliDecode), &[0xff; 8])),
            (
                -15,
                "ERR__ERROR_FORMAT_PADDING_2".to_string(),
                "Decompression failed".to_string()
            )
        );
    }

    #[test]
    fn gzip_members_follow_each_other_and_zeros_end_the_input() {
        let first = whole(&Settings::new(Mode::Gzip), b"first ").unwrap();
        let mut both = first.clone();
        both.extend(whole(&Settings::new(Mode::Gzip), b"second").unwrap());
        for mode in [Mode::Gunzip, Mode::Unzip] {
            let decode = Settings::new(mode);
            assert_eq!(whole(&decode, &both).unwrap(), b"first second");
            for piece in [1, 3, first.len(), both.len()] {
                assert_eq!(
                    in_pieces(&decode, &both, piece, 4),
                    b"first second",
                    "{piece}"
                );
            }
            let padded = [&both[..], &[0; 9]].concat();
            assert_eq!(whole(&decode, &padded).unwrap(), b"first second");
            let garbage = [&both[..], b"xyz"].concat();
            assert_eq!(
                data_error(whole(&decode, &garbage)).2,
                "incorrect header check"
            );
            let (_, used) = to_end(&decode, &padded, 4, LIMIT).unwrap();
            assert_eq!(used, both.len());
        }
        // The other formats have one end; what follows it does not matter.
        for (compress, decompress) in [
            (Mode::Deflate, Mode::Inflate),
            (Mode::DeflateRaw, Mode::InflateRaw),
            (Mode::BrotliEncode, Mode::BrotliDecode),
        ] {
            let mut bytes = whole(&Settings::new(compress), b"once").unwrap();
            bytes.extend(b"rest");
            assert_eq!(whole(&Settings::new(decompress), &bytes).unwrap(), b"once");
        }
    }

    #[test]
    fn dictionaries_are_needed_where_they_were_used() {
        let with = |mode, dictionary: &[u8]| Settings {
            dictionary: Some(dictionary.to_vec()),
            ..Settings::new(mode)
        };
        let words = b"known words of a response";
        let input = b"a response of known words, known words";
        let zlib = whole(&with(Mode::Deflate, words), input).unwrap();
        assert!(zlib.len() < whole(&Settings::new(Mode::Deflate), input).unwrap().len());
        assert_eq!(whole(&with(Mode::Inflate, words), &zlib).unwrap(), input);
        assert_eq!(in_pieces(&with(Mode::Inflate, words), &zlib, 1, 5), input);
        let need = |message: &str| (2, "Z_NEED_DICT".to_string(), message.to_string());
        assert_eq!(
            data_error(whole(&Settings::new(Mode::Inflate), &zlib)),
            need("Missing dictionary")
        );
        assert_eq!(
            data_error(whole(&with(Mode::Inflate, b"other words"), &zlib)),
            need("Bad dictionary")
        );
        let raw = whole(&with(Mode::DeflateRaw, words), input).unwrap();
        assert_eq!(whole(&with(Mode::InflateRaw, words), &raw).unwrap(), input);
        // gzip has no place for it, so a reader does not need it either.
        let gzip = whole(&with(Mode::Gzip, words), input).unwrap();
        assert_eq!(whole(&Settings::new(Mode::Gunzip), &gzip).unwrap(), input);
    }

    #[test]
    fn a_flush_makes_everything_so_far_readable() {
        for (compress, decompress, flush) in [
            (Mode::DeflateRaw, Mode::InflateRaw, 2),
            (Mode::Gzip, Mode::Gunzip, 3),
            (Mode::BrotliEncode, Mode::BrotliDecode, 1),
        ] {
            let mut encoder = Codec::open(&Settings::new(compress)).unwrap();
            let mut decoder = Codec::open(&Settings::new(decompress)).unwrap();
            let (mut packed, mut plain) = ([0; 256], [0; 256]);
            for part in [&b"one"[..], b"two two two", b"three"] {
                let written = encoder.step(part, &mut packed, flush).unwrap();
                assert_eq!(written.consumed, part.len());
                let read = decoder
                    .step(&packed[..written.produced], &mut plain, 0)
                    .unwrap();
                assert_eq!(&plain[..read.produced], part, "{compress:?}");
            }
        }
    }

    #[test]
    fn changing_the_level_keeps_the_stream_valid() {
        let input = [sample(25_000), vec![b'b'; 25_000]].concat();
        for (from, to) in [(1, 9), (9, 1), (0, 6), (6, 0), (-1, 4)] {
            let mut settings = Settings::new(Mode::Deflate);
            settings.level = from;
            let mut codec = Codec::open(&settings).unwrap();
            let mut output = vec![0; 200_000];
            let mut made = codec
                .step(&input[..25_000], &mut output, 2)
                .unwrap()
                .produced;
            codec.set_level(to);
            let second = codec
                .step(&input[25_000..], &mut output[made..], 4)
                .unwrap()
                .produced;
            assert_eq!(second > 25_000, to == 0, "{from} to {to}: {second} bytes");
            made += second;
            assert_eq!(
                whole(&Settings::new(Mode::Inflate), &output[..made]).unwrap(),
                input,
                "{from} to {to}"
            );
        }
    }

    #[test]
    fn the_limit_counts_every_byte_and_no_more() {
        let input = b"a bounded round trip".repeat(600);
        for (compress, decompress) in MODES {
            let limited = |mode: Mode, input: &[u8], limit| {
                to_end(&Settings::new(mode), input, mode.finish(), limit)
            };
            let encoded = whole(&Settings::new(compress), &input).unwrap();
            assert_eq!(
                limited(compress, &input, encoded.len()).unwrap(),
                (encoded.clone(), input.len())
            );
            assert!(matches!(
                limited(compress, &input, encoded.len() - 1),
                Err(Failure::OutputLimit)
            ));
            assert_eq!(
                limited(decompress, &encoded, input.len()).unwrap(),
                (input.clone(), encoded.len())
            );
            assert!(matches!(
                limited(decompress, &encoded, input.len() - 1),
                Err(Failure::OutputLimit)
            ));
            let empty = whole(&Settings::new(compress), &[]).unwrap();
            assert_eq!(limited(decompress, &empty, 0).unwrap().0, b"");
        }
    }

    #[test]
    fn every_piece_of_output_is_charged_and_the_charge_can_stop_the_codec() {
        let input = vec![b'a'; 10 * WINDOW + 5];
        for (compress, decompress) in MODES {
            let mut encoded = whole(&Settings::new(compress), &input).unwrap();
            let decode = Settings::new(decompress);
            let mut charged: Vec<usize> = Vec::new();
            let mut run = |bytes: &[u8], most: usize| {
                charged.clear();
                let mut charge = |piece: usize| {
                    charged.push(piece);
                    if charged.iter().sum::<usize>() > most {
                        return Err(InterpreterError::Cancelled);
                    }
                    Ok(())
                };
                let result = run_to_end(
                    &decode,
                    bytes,
                    decompress.finish(),
                    LIMIT,
                    WINDOW,
                    &mut charge,
                );
                (result, charged.iter().sum::<usize>())
            };
            let (result, total) = run(&encoded, usize::MAX);
            assert_eq!(result.unwrap().0, input);
            assert_eq!(total, input.len());

            let (result, total) = run(&encoded, 3 * WINDOW);
            assert!(matches!(
                result,
                Err(Failure::Resource(InterpreterError::Cancelled))
            ));
            assert!(total <= 4 * WINDOW, "{compress:?} {total}");

            // The output in front of an end that is missing counts too.
            encoded.truncate(encoded.len() - 1);
            let (result, total) = run(&encoded, usize::MAX);
            assert!(matches!(result, Err(Failure::Data(_))));
            // Brotli may hold back the part whose end it has not read.
            assert!(
                total >= 9 * WINDOW || compress == Mode::BrotliEncode,
                "{compress:?} {total}"
            );
        }
    }

    #[test]
    fn a_brotli_stream_says_how_much_memory_it_needs() {
        for bits in 10..=24 {
            let mut settings = Settings::new(Mode::BrotliEncode);
            settings.brotli.window = Some(bits);
            settings.brotli.quality = Some(2);
            let encoded = whole(&settings, &sample(5000)).unwrap();
            assert_eq!(brotli_window_bits(encoded[0]), Some(bits), "{bits}");
            let decoder = Settings::new(Mode::BrotliDecode);
            assert_eq!(
                decoder.state_bytes(1, Some(encoded[0])),
                BROTLI_DECODER_TABLE_BYTES + (1 << bits)
            );
        }
        let small = Settings::new(Mode::BrotliEncode).state_bytes(1000, None);
        let large = Settings::new(Mode::BrotliEncode).state_bytes(10_000_000, None);
        assert!(small < 1024 * KIB, "{small}");
        assert!(large > 40 * 1024 * KIB, "{large}");
        // A window that is not in the format is refused before it is reserved.
        let params = brotli::enc::backward_references::BrotliEncoderParams {
            quality: 4,
            lgwin: 25,
            large_window: true,
            ..Default::default()
        };
        let mut encoded = Vec::new();
        brotli::CompressorWriter::with_params(&mut encoded, 4096, &params)
            .write_all(&sample(5000))
            .unwrap();
        assert_eq!(brotli_window_bits(encoded[0]), None);
        assert_eq!(
            data_error(whole(&Settings::new(Mode::BrotliDecode), &encoded)).2,
            "Decompression failed"
        );
    }
}
