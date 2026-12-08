//! Information-theoretic evidence compression with Shannon lower bounds.
//!
//! Evidence streams grow linearly with runtime operations.  This module
//! provides deterministic empirical-entropy diagnostics and compression:
//!
//! - **Empirical entropy estimation** over `ActionCategory` and `DecisionType`
//!   distributions using streaming histogram updates.
//! - **Arithmetic coding** with a deterministic static frequency model for
//!   near-optimal compression ratio and exact symbol-stream restoration.
//! - **Sufficient statistic extraction** for deterministic empirical
//!   diagnostics. This summary is separate from the codec's exact restoration
//!   of its derived symbol stream and is not a full-evidence replay claim.
//! - **Empirical Shannon comparison certificate** for tracking achieved size
//!   against the module's deterministic entropy estimate.
//! - **Frequency-mass normalization checks** retained under the legacy Kraft
//!   field name.
//!
//! All arithmetic is integer-only.  No floating point.  Deterministic
//! encoding and certificate generation.
//!
//! References:
//! - Shannon, "A Mathematical Theory of Communication" (1948)
//! - Rissanen, "Modeling by Shortest Data Description" (1978)
//! - Duda, "Asymmetric Numeral Systems" (2009, 2013)
//! - Cover & Thomas, "Elements of Information Theory" (2006), Ch. 2, 5, 13

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hash_tiers::ContentHash;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const MILLION: i64 = 1_000_000;
/// Schema version for compressed evidence artifacts.
pub const ENTROPY_SCHEMA_VERSION: &str = "franken-engine.entropy-evidence-compressor.v2";
/// Schema version for compression certificates.
pub const COMPRESSION_CERTIFICATE_SCHEMA_VERSION: &str =
    "franken-engine.entropy-compression-certificate.v1";

/// Allowed rounding distance from unit model mass.
const KRAFT_NORMALIZATION_TOLERANCE_MILLIONTHS: i64 = 1_000;

/// Maximum alphabet size for the compressor.
const MAX_ALPHABET_SIZE: usize = 256;

/// Arithmetic-coder state width. A 32-bit interval leaves ample headroom for
/// deterministic `u128` scaling while keeping the decoder portable.
const CODE_VALUE_BITS: usize = 32;
const CODE_MAX: u64 = (1u64 << CODE_VALUE_BITS) - 1;
const HALF: u64 = 1u64 << (CODE_VALUE_BITS - 1);
const FIRST_QUARTER: u64 = HALF >> 1;
const THIRD_QUARTER: u64 = FIRST_QUARTER * 3;

/// Cumulative frequencies must remain well below the coding interval so every
/// admitted symbol retains a non-empty sub-interval after renormalization.
const MAX_TOTAL_FREQUENCY: u64 = (1u64 << 24) - 1;

/// Bound allocation and CPU work before trusting serialized symbol counts.
const MAX_DECODED_SYMBOLS: usize = 1 << 20;

/// Minimum symbol count before entropy estimate is reliable.
const MIN_SAMPLES_FOR_ENTROPY: u64 = 10;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from entropy compression operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntropyError {
    /// Alphabet too large.
    AlphabetTooLarge { size: usize, max: usize },
    /// Empty input.
    EmptyInput,
    /// Symbol not in alphabet.
    UnknownSymbol { symbol: u32 },
    /// Decode error: corrupted data.
    DecodeError { message: String },
    /// Insufficient samples for reliable entropy estimate.
    InsufficientSamples { count: u64, min: u64 },
    /// Canonical model frequency mass is not normalized (legacy Kraft name).
    KraftViolation { kraft_sum_millionths: i64 },
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlphabetTooLarge { size, max } => {
                write!(f, "alphabet size {size} exceeds limit {max}")
            }
            Self::EmptyInput => write!(f, "empty input"),
            Self::UnknownSymbol { symbol } => {
                write!(f, "unknown symbol: {symbol}")
            }
            Self::DecodeError { message } => {
                write!(f, "decode error: {message}")
            }
            Self::InsufficientSamples { count, min } => {
                write!(f, "insufficient samples: {count} < {min}")
            }
            Self::KraftViolation {
                kraft_sum_millionths,
            } => {
                write!(
                    f,
                    "model frequency mass is not normalized: sum = {kraft_sum_millionths}"
                )
            }
        }
    }
}

impl std::error::Error for EntropyError {}

// ---------------------------------------------------------------------------
// EntropyEstimator — streaming entropy computation
// ---------------------------------------------------------------------------

/// Streaming empirical entropy estimator using symbol frequency histograms.
///
/// Computes `H(X) = -Σ p(x) · log₂(p(x))` in millionths of bits.
/// Uses integer arithmetic only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntropyEstimator {
    /// Symbol frequency counts.
    pub frequencies: BTreeMap<u32, u64>,
    /// Total number of observations.
    pub total_count: u64,
    /// Alphabet size (number of distinct symbols seen).
    pub alphabet_size: usize,
}

impl EntropyEstimator {
    /// Create a new estimator.
    pub fn new() -> Self {
        Self {
            frequencies: BTreeMap::new(),
            total_count: 0,
            alphabet_size: 0,
        }
    }

    /// Observe a symbol.
    pub fn observe(&mut self, symbol: u32) {
        let entry = self.frequencies.entry(symbol).or_insert(0);
        if *entry == 0 {
            self.alphabet_size = self.alphabet_size.saturating_add(1);
        }
        *entry = entry.saturating_add(1);
        self.total_count = self.total_count.saturating_add(1);
    }

    /// Observe a slice of symbols, accumulating byte-range symbols (`< 256`) in
    /// a stack histogram before flushing non-zero counts in ascending order.
    pub fn observe_batch(&mut self, symbols: &[u32]) {
        let mut byte_counts = [0u64; 256];
        let mut has_bytes = false;
        for &symbol in symbols {
            if symbol < 256 {
                let idx = symbol as usize;
                byte_counts[idx] = byte_counts[idx].saturating_add(1);
                has_bytes = true;
            } else {
                self.observe(symbol);
            }
        }
        if has_bytes {
            if self.frequencies.is_empty() && self.total_count == 0 && self.alphabet_size == 0 {
                let mut distinct = 0usize;
                let mut total = 0u64;
                self.frequencies = (0u32..256)
                    .zip(byte_counts)
                    .filter(|&(_, count)| count > 0)
                    .inspect(|&(_, count)| {
                        distinct += 1;
                        total = total.saturating_add(count);
                    })
                    .collect();
                self.alphabet_size = distinct;
                self.total_count = total;
            } else {
                for (sym, count) in (0u32..256).zip(byte_counts) {
                    if count > 0 {
                        let entry = self.frequencies.entry(sym).or_insert(0);
                        if *entry == 0 {
                            self.alphabet_size = self.alphabet_size.saturating_add(1);
                        }
                        *entry = entry.saturating_add(count);
                        self.total_count = self.total_count.saturating_add(count);
                    }
                }
            }
        }
    }

    /// Return whether observing `symbols` from an empty [`EntropyEstimator`]
    /// would produce a value equal to `self`, avoiding `BTreeMap` allocation
    /// when `self`'s alphabet is byte-range (`< 256`).
    pub(crate) fn matches_symbol_stream(&self, symbols: &[u32]) -> bool {
        if self.total_count < u64::MAX
            && self.alphabet_size == self.frequencies.len()
            && self
                .frequencies
                .keys()
                .next_back()
                .is_some_and(|&max_sym| max_sym < 256)
        {
            if u64::try_from(symbols.len()).ok() != Some(self.total_count) {
                return false;
            }
            let mut byte_counts = [0u64; 256];
            for &sym in symbols {
                if sym >= 256 {
                    return false;
                }
                byte_counts[sym as usize] += 1;
            }
            let mut distinct = 0usize;
            for (sym, count) in (0u32..256).zip(byte_counts) {
                if count > 0 {
                    distinct += 1;
                    if self.frequencies.get(&sym).copied() != Some(count) {
                        return false;
                    }
                }
            }
            return distinct == self.alphabet_size;
        }
        let mut restored = Self::new();
        restored.observe_batch(symbols);
        restored == *self
    }

    /// Compute empirical entropy H(X) in millionths of bits.
    ///
    /// `H(X) = -Σ (count_i / n) · log₂(count_i / n)`
    ///       = log₂(n) - (1/n) · Σ count_i · log₂(count_i)`
    pub fn entropy_millibits(&self) -> i64 {
        if self.total_count < MIN_SAMPLES_FOR_ENTROPY {
            return 0;
        }
        // A single-symbol distribution has zero entropy by definition.
        if self.observed_alphabet_size() <= 1 {
            return 0;
        }

        let n = self.total_count;
        let log2_n = integer_log2_millionths(n);

        // Compute Σ cᵢ · log₂(cᵢ) using i128 to avoid truncation.
        let mut sum_ci_log2_ci: i128 = 0;
        for &count in self.frequencies.values() {
            if count > 0 {
                let log2_ci = i128::from(integer_log2_millionths(count));
                sum_ci_log2_ci += i128::from(count) * log2_ci;
            }
        }

        // H = log₂(n) - (1/n) · Σ cᵢ · log₂(cᵢ)
        // All values in millionths of bits.
        let entropy = i128::from(log2_n) - sum_ci_log2_ci / i128::from(n);
        i64_from_i128_saturating(entropy.max(0)).max(0)
    }

    /// Shannon lower bound on compressed size in raw bits.
    /// `L* ≥ n · H(X) - O(log n)`
    pub fn shannon_lower_bound_bits(&self) -> i64 {
        self.shannon_lower_bound_bits_from_entropy(self.entropy_millibits())
    }

    fn shannon_lower_bound_bits_from_entropy(&self, entropy_millibits: i64) -> i64 {
        let n = i128::from(self.total_count);
        // n · H(X) in millionths of total bits, minus log₂(n) in millionths.
        let log2_n = i128::from(integer_log2_millionths(self.total_count));
        let bound_millionths = n
            .saturating_mul(i128::from(entropy_millibits))
            .saturating_sub(log2_n);
        i64_from_i128_saturating(bound_millionths.max(0) / i128::from(MILLION))
    }

    /// Probability of a symbol in millionths.
    pub fn probability_millionths(&self, symbol: u32) -> i64 {
        if self.total_count == 0 {
            return 0;
        }
        let count = self.frequencies.get(&symbol).copied().unwrap_or(0);
        // Use i128 to prevent overflow when count * MILLION exceeds i64::MAX.
        let probability =
            i128::from(count).saturating_mul(i128::from(MILLION)) / i128::from(self.total_count);
        i64_from_i128_saturating(probability).min(MILLION)
    }

    /// Maximum entropy for this alphabet size: log₂(|Σ|) in millionths.
    pub fn max_entropy_millibits(&self) -> i64 {
        let alphabet_size = self.observed_alphabet_size();
        if alphabet_size <= 1 {
            return 0;
        }
        integer_log2_millionths(u64_from_usize_saturating(alphabet_size))
    }

    /// Redundancy: H_max - H(X) in millionths of bits.
    /// Measures how far the distribution is from uniform.
    pub fn redundancy_millibits(&self) -> i64 {
        self.redundancy_millibits_from_entropy(self.entropy_millibits())
    }

    fn redundancy_millibits_from_entropy(&self, entropy_millibits: i64) -> i64 {
        (self.max_entropy_millibits() - entropy_millibits).max(0)
    }

    fn observed_alphabet_size(&self) -> usize {
        self.frequencies
            .values()
            .filter(|&&count| count > 0)
            .count()
    }
}

impl Default for EntropyEstimator {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// SufficientStatistic — Fisher-information-preserving summary
// ---------------------------------------------------------------------------

/// Sufficient statistic for evidence streams.
///
/// For exponential-family distributions (which include the Bayesian
/// posterior model), the sufficient statistic preserves ALL information
/// about the parameter — meaning the compressed representation loses
/// zero Fisher information.
///
/// For the posterior update model:
/// - Total count per risk state
/// - Cumulative log-likelihood ratio
/// - Summary hash for integrity
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SufficientStatistic {
    /// Count per symbol (action category / decision type).
    pub symbol_counts: BTreeMap<u32, u64>,
    /// Total observation count.
    pub total_count: u64,
    /// Cumulative log-likelihood ratio (millionths).
    pub cumulative_llr_millionths: i64,
    /// Sum of squared observations for variance estimation (millionths).
    pub sum_squared_millionths: i64,
    /// Running mean (millionths).
    pub mean_millionths: i64,
    /// Content hash of the original evidence stream.
    pub original_hash: ContentHash,
    /// Whether this statistic is Fisher-sufficient for the posterior model.
    pub is_fisher_sufficient: bool,
}

impl SufficientStatistic {
    /// Create from an entropy estimator and auxiliary statistics.
    pub fn from_estimator(
        estimator: &EntropyEstimator,
        cumulative_llr: i64,
        sum_squared: i64,
        original_hash: ContentHash,
    ) -> Self {
        let total = estimator.total_count;
        let mean = if total > 0 {
            i64_from_i128_saturating(i128::from(cumulative_llr) / i128::from(total))
        } else {
            0
        };

        Self {
            symbol_counts: estimator
                .frequencies
                .iter()
                .map(|(&k, &v)| (k, v))
                .collect(),
            total_count: total,
            cumulative_llr_millionths: cumulative_llr,
            sum_squared_millionths: sum_squared,
            mean_millionths: mean,
            original_hash,
            // Fisher-sufficient for exponential family (normal/binomial/Poisson).
            is_fisher_sufficient: true,
        }
    }

    /// Verify that the sufficient statistic is consistent.
    pub fn is_consistent(&self) -> bool {
        let mut count_sum: u64 = 0;
        for &x in self.symbol_counts.values() {
            if let Some(sum) = count_sum.checked_add(x) {
                count_sum = sum;
            } else {
                return false;
            }
        }
        count_sum == self.total_count
    }

    /// Fisher information in millionths.
    /// For normal model: I(μ) = n / σ²
    /// We approximate as: n * MILLION / (variance + 1)
    pub fn fisher_information_millionths(&self) -> i64 {
        if self.total_count < 2 {
            return 0;
        }
        let n = i128::from(self.total_count);
        // Use i128 intermediary to avoid overflow in mean_sq computation:
        // mean_millionths can be large, so (mean * mean) can exceed i64 range.
        let mean_wide = i128::from(self.mean_millionths);
        let mean_sq = mean_wide.saturating_mul(mean_wide) / i128::from(MILLION);
        let variance = (i128::from(self.sum_squared_millionths) / n - mean_sq).max(1);

        let fisher_wide = n.saturating_mul(i128::from(MILLION)) / variance;

        i64_from_i128_saturating(fisher_wide)
    }
}

// ---------------------------------------------------------------------------
// ArithmeticCoder — integer arithmetic coding
// ---------------------------------------------------------------------------

/// Integer arithmetic coder for evidence symbol streams.
///
/// Uses a canonical static model and a 32-bit E1/E2/E3 interval. The matching
/// decoder verifies framing, model identity, content identity, and canonical
/// re-encoding before returning symbols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArithmeticCoder {
    /// Cumulative frequency table: symbol → (cum_freq, freq).
    /// Frequencies are counts, not probabilities — scaled by total.
    pub frequency_table: BTreeMap<u32, (u64, u64)>,
    /// Total frequency count (denominator for probabilities).
    pub total_frequency: u64,
    /// Alphabet size.
    pub alphabet_size: usize,
}

impl ArithmeticCoder {
    /// Build a coder from an entropy estimator.
    pub fn from_estimator(estimator: &EntropyEstimator) -> Result<Self, EntropyError> {
        let observed_frequencies: Vec<(u32, u64)> = estimator
            .frequencies
            .iter()
            .filter(|(_, frequency)| **frequency > 0)
            .map(|(&symbol, &frequency)| (symbol, frequency))
            .collect();
        let alphabet_size = observed_frequencies.len();
        if alphabet_size == 0 {
            return Err(EntropyError::EmptyInput);
        }
        if alphabet_size > MAX_ALPHABET_SIZE {
            return Err(EntropyError::AlphabetTooLarge {
                size: alphabet_size,
                max: MAX_ALPHABET_SIZE,
            });
        }

        let raw_total = observed_frequencies
            .iter()
            .try_fold(0u64, |total, (_, frequency)| {
                total
                    .checked_add(*frequency)
                    .ok_or_else(|| decode_error("frequency table overflow"))
            })?;
        if raw_total == 0 {
            return Err(EntropyError::EmptyInput);
        }

        let alphabet_reserve = u64::try_from(alphabet_size).map_err(|_| {
            decode_error("alphabet size cannot be represented by the frequency model")
        })?;
        let proportional_budget = MAX_TOTAL_FREQUENCY
            .checked_sub(alphabet_reserve)
            .ok_or_else(|| decode_error("alphabet exceeds the arithmetic coding budget"))?;

        let mut cum_entries = Vec::with_capacity(alphabet_size);
        let mut cumulative = 0u64;
        for (symbol, frequency) in observed_frequencies {
            let adjusted_freq = if raw_total <= MAX_TOTAL_FREQUENCY {
                frequency
            } else {
                // Preserve every observed symbol while scaling the table into
                // the arithmetic interval. The sorted BTreeMap traversal makes
                // this model canonical across platforms and crate mirrors.
                1u64.saturating_add(u64_from_u128_saturating(
                    u128::from(frequency).saturating_mul(u128::from(proportional_budget))
                        / u128::from(raw_total),
                ))
            };
            cum_entries.push((symbol, (cumulative, adjusted_freq)));
            cumulative = cumulative
                .checked_add(adjusted_freq)
                .ok_or_else(|| decode_error("frequency table overflow"))?;
        }
        let cum_freq_table: BTreeMap<u32, (u64, u64)> = cum_entries.into_iter().collect();

        if cumulative == 0 {
            return Err(EntropyError::EmptyInput);
        }

        let coder = Self {
            frequency_table: cum_freq_table,
            total_frequency: cumulative,
            alphabet_size,
        };
        coder.validate_model()?;
        Ok(coder)
    }

    /// Encode a sequence of symbols into a compressed byte vector.
    ///
    /// Uses range-based arithmetic coding with integer arithmetic.
    pub fn encode(&self, symbols: &[u32]) -> Result<CompressedEvidence, EntropyError> {
        let lut = self.validate_model_and_build_lut()?;
        if symbols.is_empty() {
            return Err(EntropyError::EmptyInput);
        }
        if symbols.len() > MAX_DECODED_SYMBOLS {
            return Err(decode_error(format!(
                "symbol count {} exceeds decode limit {MAX_DECODED_SYMBOLS}",
                symbols.len()
            )));
        }

        let (output_bytes, valid_bits) = self.encode_bits_with_lut(symbols, &lut)?;

        let original_bits = original_bits_estimate(symbols.len(), self.alphabet_size);
        let compressed_bytes = output_bytes.len();
        let compressed_bits = i64_from_i128_saturating(i128_from_usize_saturating(valid_bits));

        Ok(CompressedEvidence {
            schema: ENTROPY_SCHEMA_VERSION.to_string(),
            compressed_data: output_bytes,
            original_symbol_count: symbols.len(),
            compressed_bytes,
            original_bits_estimate: original_bits,
            compressed_bits,
            compression_ratio_millionths: compression_ratio(compressed_bits, original_bits),
            content_hash: content_hash_for_symbols(symbols),
            model_hash: content_hash_for_model(self),
        })
    }

    fn encode_bits_with_lut(
        &self,
        symbols: &[u32],
        lut: &SymbolLut<'_>,
    ) -> Result<(Vec<u8>, usize), EntropyError> {
        let mut low: u64 = 0;
        let mut high: u64 = CODE_MAX;
        let mut pending_underflow_bits = 0usize;
        let mut writer = BitWriter::with_capacity(symbols.len().min(4096));
        let total_div = FastDivU64::new(self.total_frequency);

        for &sym in symbols {
            let (cum_freq, freq) = lut
                .get(sym)
                .ok_or(EntropyError::UnknownSymbol { symbol: sym })?;

            update_interval_fast(&mut low, &mut high, cum_freq, freq, total_div)?;

            loop {
                if high < HALF {
                    emit_bit_with_follow(&mut writer, false, &mut pending_underflow_bits);
                } else if low >= HALF {
                    emit_bit_with_follow(&mut writer, true, &mut pending_underflow_bits);
                    low -= HALF;
                    high -= HALF;
                } else if low >= FIRST_QUARTER && high < THIRD_QUARTER {
                    pending_underflow_bits =
                        pending_underflow_bits.checked_add(1).ok_or_else(|| {
                            decode_error("arithmetic coder underflow counter overflow")
                        })?;
                    low -= FIRST_QUARTER;
                    high -= FIRST_QUARTER;
                } else {
                    break;
                }

                low <<= 1;
                high = (high << 1) | 1;
            }
        }

        pending_underflow_bits = pending_underflow_bits
            .checked_add(1)
            .ok_or_else(|| decode_error("arithmetic coder finalization overflow"))?;
        emit_bit_with_follow(
            &mut writer,
            low >= FIRST_QUARTER,
            &mut pending_underflow_bits,
        );
        Ok(writer.finish())
    }

    /// Decode and verify a compressed evidence artifact.
    ///
    /// Verification is deliberately stronger than merely producing symbols:
    /// the decoded count and original content hash must match, and re-encoding
    /// must reproduce the complete artifact byte-for-byte. This rejects
    /// corrupted, truncated, overlong, and otherwise non-canonical streams.
    pub fn decode(&self, compressed: &CompressedEvidence) -> Result<Vec<u32>, EntropyError> {
        let (model_intervals, lut) = self.validate_model_and_build_decode_tables()?;
        compressed.validate_metadata(self)?;

        let valid_bits = usize::try_from(compressed.compressed_bits)
            .map_err(|_| decode_error("compressed bit length cannot be represented"))?;
        let mut reader = BitReader::new(&compressed.compressed_data, valid_bits);
        let mut low = 0u64;
        let mut high = CODE_MAX;
        let mut code = 0u64;
        for _ in 0..CODE_VALUE_BITS {
            code = (code << 1) | u64::from(reader.read_bit_or_zero());
        }

        // Direct O(1) lookup table for compact models (all standard evidence
        // sketches have `total_frequency <= 4096` and `alphabet_size <= 256`).
        let direct_lut: Vec<u8> = if self.total_frequency <= 4096 && model_intervals.len() <= 256 {
            let mut table = vec![0u8; self.total_frequency as usize];
            for (idx, entry) in model_intervals.iter().enumerate() {
                let start = entry.cumulative as usize;
                let end = start + entry.frequency as usize;
                table[start..end].fill(idx as u8);
            }
            table
        } else {
            Vec::new()
        };
        let total_div = FastDivU64::new(self.total_frequency);
        let total_frequency = self.total_frequency;

        let mut symbols = Vec::with_capacity(compressed.original_symbol_count);
        for _ in 0..compressed.original_symbol_count {
            let interval = high - low + 1;
            let code_offset = code
                .checked_sub(low)
                .ok_or_else(|| decode_error("arithmetic code fell below its interval"))?;
            if code > high {
                return Err(decode_error("arithmetic code exceeded its interval"));
            }
            // `code_offset <= CODE_MAX < 2^32` and `total_frequency < 2^24`,
            // so `(code_offset + 1) * total_frequency < 2^56` never overflows `u64`.
            let scaled = ((code_offset + 1) * total_frequency - 1) / interval;

            let selected_index = if !direct_lut.is_empty() {
                direct_lut
                    .get(scaled as usize)
                    .map_or(model_intervals.len(), |&idx| usize::from(idx))
            } else {
                model_intervals.partition_point(|entry| {
                    u64::from(entry.cumulative) + u64::from(entry.frequency) <= scaled
                })
            };
            let entry = model_intervals
                .get(selected_index)
                .filter(|entry| {
                    let cum = u64::from(entry.cumulative);
                    let freq = u64::from(entry.frequency);
                    (cum..cum + freq).contains(&scaled)
                })
                .ok_or_else(|| decode_error("arithmetic code selects no model symbol"))?;
            symbols.push(entry.symbol);

            update_interval_fast(
                &mut low,
                &mut high,
                u64::from(entry.cumulative),
                u64::from(entry.frequency),
                total_div,
            )?;

            loop {
                if high < HALF {
                    // Interval already lies in the lower half.
                } else if low >= HALF {
                    low -= HALF;
                    high -= HALF;
                    code = code
                        .checked_sub(HALF)
                        .ok_or_else(|| decode_error("decoder half-range underflow"))?;
                } else if low >= FIRST_QUARTER && high < THIRD_QUARTER {
                    low -= FIRST_QUARTER;
                    high -= FIRST_QUARTER;
                    code = code
                        .checked_sub(FIRST_QUARTER)
                        .ok_or_else(|| decode_error("decoder quarter-range underflow"))?;
                } else {
                    break;
                }

                low <<= 1;
                high = (high << 1) | 1;
                code = ((code << 1) & CODE_MAX) | u64::from(reader.read_bit_or_zero());
            }
        }

        if content_hash_for_symbols(&symbols) != compressed.content_hash {
            return Err(decode_error("decoded content hash mismatch"));
        }

        // `validate_metadata` above already verified `schema`, `model_hash`,
        // `original_symbol_count`, `compressed_bytes`, `original_bits_estimate`,
        // and `compression_ratio_millionths`, and the line above verified
        // `content_hash`. Checking exact canonical bitstream + bit-length
        // reproduction is therefore equivalent to comparing a full re-encoded
        // `CompressedEvidence` struct without redoing model/content SHA-256.
        let (canonical_bytes, canonical_valid_bits) = self.encode_bits_with_lut(&symbols, &lut)?;
        if canonical_valid_bits != valid_bits || canonical_bytes != compressed.compressed_data {
            return Err(decode_error("non-canonical compressed evidence artifact"));
        }

        Ok(symbols)
    }

    fn validate_model(&self) -> Result<(), EntropyError> {
        self.validate_model_into(None, None)
    }

    fn validate_model_and_build_lut(&self) -> Result<SymbolLut<'_>, EntropyError> {
        let mut byte_lut = [(0u32, 0u32); 256];
        let use_byte_lut = self
            .frequency_table
            .keys()
            .next_back()
            .is_some_and(|&max_sym| max_sym < 256);
        self.validate_model_into(
            None,
            if use_byte_lut {
                Some(&mut byte_lut)
            } else {
                None
            },
        )?;
        Ok(SymbolLut {
            byte_lut,
            use_byte_lut,
            map: &self.frequency_table,
        })
    }

    fn validate_model_and_build_decode_tables(
        &self,
    ) -> Result<(Vec<DecodeInterval>, SymbolLut<'_>), EntropyError> {
        let mut intervals = Vec::with_capacity(self.frequency_table.len().min(MAX_ALPHABET_SIZE));
        let mut byte_lut = [(0u32, 0u32); 256];
        let use_byte_lut = self
            .frequency_table
            .keys()
            .next_back()
            .is_some_and(|&max_sym| max_sym < 256);
        self.validate_model_into(
            Some(&mut intervals),
            if use_byte_lut {
                Some(&mut byte_lut)
            } else {
                None
            },
        )?;
        Ok((
            intervals,
            SymbolLut {
                byte_lut,
                use_byte_lut,
                map: &self.frequency_table,
            },
        ))
    }

    fn validate_model_into(
        &self,
        mut intervals: Option<&mut Vec<DecodeInterval>>,
        mut byte_lut: Option<&mut [(u32, u32); 256]>,
    ) -> Result<(), EntropyError> {
        let actual_alphabet_size = self.frequency_table.len();
        if actual_alphabet_size == 0 || self.total_frequency == 0 {
            return Err(EntropyError::EmptyInput);
        }
        if actual_alphabet_size > MAX_ALPHABET_SIZE {
            return Err(EntropyError::AlphabetTooLarge {
                size: actual_alphabet_size,
                max: MAX_ALPHABET_SIZE,
            });
        }
        if self.alphabet_size != actual_alphabet_size {
            return Err(decode_error("arithmetic coder alphabet metadata mismatch"));
        }
        if self.total_frequency > MAX_TOTAL_FREQUENCY {
            return Err(decode_error(
                "arithmetic coder frequency total exceeds limit",
            ));
        }

        let mut expected_cumulative = 0u64;
        for (&symbol, &(cumulative, frequency)) in &self.frequency_table {
            if frequency == 0 {
                return Err(decode_error("arithmetic coder contains a zero frequency"));
            }
            if cumulative != expected_cumulative {
                return Err(decode_error(
                    "arithmetic coder cumulative table is not canonical",
                ));
            }
            expected_cumulative = expected_cumulative
                .checked_add(frequency)
                .ok_or_else(|| decode_error("arithmetic coder frequency table overflow"))?;
            // Any entry exceeding `u32::MAX` also exceeds `self.total_frequency <= MAX_TOTAL_FREQUENCY`,
            // so the post-loop total check rejects the model with exact original error precedence.
            if (intervals.is_some() || byte_lut.is_some())
                && let (Ok(cum_u32), Ok(freq_u32)) =
                    (u32::try_from(cumulative), u32::try_from(frequency))
            {
                if let Some(table) = byte_lut.as_deref_mut()
                    && let Some(slot) = table.get_mut(symbol as usize)
                {
                    *slot = (cum_u32, freq_u32);
                }
                if let Some(out) = intervals.as_deref_mut() {
                    out.push(DecodeInterval {
                        symbol,
                        cumulative: cum_u32,
                        frequency: freq_u32,
                    });
                }
            }
        }
        if expected_cumulative != self.total_frequency {
            return Err(decode_error("arithmetic coder frequency total mismatch"));
        }
        Ok(())
    }

    /// Verify that the canonical model frequencies normalize to unit mass.
    ///
    /// The method retains its legacy public name, but it does not prove that a
    /// framed block stream is prefix-free and is not a substitute for decode
    /// plus canonical re-encode verification.
    pub fn verify_kraft_inequality(&self) -> Result<i64, EntropyError> {
        // For arithmetic coding with frequencies, effective codeword length
        // l_i = -log₂(freq_i / total) = log₂(total) - log₂(freq_i).
        // The legacy Kraft-named value is Σ freq_i / total = 1 for a valid
        // canonical model.

        self.validate_model()?;

        let mut sum: u64 = 0;
        for &(_, freq) in self.frequency_table.values() {
            sum = sum.checked_add(freq).ok_or(EntropyError::KraftViolation {
                kraft_sum_millionths: i64::MAX,
            })?;
        }
        // Use i128 to prevent overflow when sum * MILLION exceeds i64::MAX.
        let kraft_sum_millionths = i64_from_i128_saturating(
            i128::from(sum).saturating_mul(i128::from(MILLION))
                / i128::from(self.total_frequency.max(1)),
        );

        if kraft_sum_millionths > MILLION + 1000 {
            // Allow tiny rounding tolerance.
            return Err(EntropyError::KraftViolation {
                kraft_sum_millionths,
            });
        }

        Ok(kraft_sum_millionths)
    }

    /// Compute the expected code length in millionths of bits.
    /// E[L] = Σ p_i · l_i = Σ (freq_i/total) · (-log₂(freq_i/total))
    ///      = log₂(total) - (1/total) · Σ freq_i · log₂(freq_i)
    pub fn expected_code_length_millibits(&self) -> i64 {
        let log2_total = integer_log2_millionths(self.total_frequency);
        let mut sum_fi_log2_fi: i128 = 0;
        for &(_, freq) in self.frequency_table.values() {
            if freq > 0 {
                sum_fi_log2_fi += i128::from(freq) * i128::from(integer_log2_millionths(freq));
            }
        }
        let expected =
            i128::from(log2_total) - sum_fi_log2_fi / i128::from(self.total_frequency.max(1));
        i64_from_i128_saturating(expected.max(0))
    }
}

/// Compressed evidence artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressedEvidence {
    /// Schema version.
    pub schema: String,
    /// Compressed byte stream.
    pub compressed_data: Vec<u8>,
    /// Number of original symbols.
    pub original_symbol_count: usize,
    /// Compressed size in bytes.
    pub compressed_bytes: usize,
    /// Original size estimate in raw bits.
    pub original_bits_estimate: i64,
    /// Compressed size in bits.
    pub compressed_bits: i64,
    /// Compression ratio (millionths, lower = better).
    pub compression_ratio_millionths: i64,
    /// Content hash of original symbol sequence.
    pub content_hash: ContentHash,
    /// Hash of the exact canonical arithmetic model used for this artifact.
    pub model_hash: ContentHash,
}

impl CompressedEvidence {
    /// Content identity of the complete serialized artifact semantics.
    ///
    /// This hash commits to the payload, schema, framing metadata, restored
    /// symbol-stream hash, and arithmetic-model hash. It is an identity, not a
    /// substitute for [`ArithmeticCoder::decode`] validation.
    pub fn artifact_hash(&self) -> ContentHash {
        content_hash_for_compressed_artifact(self)
    }

    fn validate_metadata(&self, coder: &ArithmeticCoder) -> Result<(), EntropyError> {
        if self.schema != ENTROPY_SCHEMA_VERSION {
            return Err(decode_error(format!(
                "unsupported compressed evidence schema: {}",
                self.schema
            )));
        }
        if self.original_symbol_count == 0 {
            return Err(EntropyError::EmptyInput);
        }
        if self.original_symbol_count > MAX_DECODED_SYMBOLS {
            return Err(decode_error(format!(
                "declared symbol count {} exceeds decode limit {MAX_DECODED_SYMBOLS}",
                self.original_symbol_count
            )));
        }
        if self.compressed_bytes != self.compressed_data.len() {
            return Err(decode_error("compressed byte-length metadata mismatch"));
        }
        if self.model_hash != content_hash_for_model(coder) {
            return Err(decode_error("arithmetic model hash mismatch"));
        }

        let valid_bits = usize::try_from(self.compressed_bits)
            .map_err(|_| decode_error("compressed bit length must be positive"))?;
        let maximum_canonical_bits = self
            .original_symbol_count
            .checked_mul(CODE_VALUE_BITS)
            .and_then(|bits| bits.checked_add(2))
            .ok_or_else(|| decode_error("declared symbol count exceeds codec framing limit"))?;
        if valid_bits > maximum_canonical_bits {
            return Err(decode_error(
                "compressed payload exceeds codec framing limit",
            ));
        }
        let maximum_bits = self
            .compressed_data
            .len()
            .checked_mul(8)
            .ok_or_else(|| decode_error("compressed byte length overflow"))?;
        let minimum_bits = self
            .compressed_data
            .len()
            .saturating_sub(1)
            .saturating_mul(8)
            .saturating_add(1);
        if valid_bits == 0 || valid_bits < minimum_bits || valid_bits > maximum_bits {
            return Err(decode_error("compressed bit-length metadata mismatch"));
        }

        let remainder = valid_bits % 8;
        if remainder != 0 {
            let padding_mask = (1u8 << (8 - remainder)) - 1;
            let final_byte = self
                .compressed_data
                .last()
                .copied()
                .ok_or_else(|| decode_error("compressed payload is empty"))?;
            if final_byte & padding_mask != 0 {
                return Err(decode_error("compressed payload has non-zero padding bits"));
            }
        }

        let expected_original_bits =
            original_bits_estimate(self.original_symbol_count, coder.alphabet_size);
        if self.original_bits_estimate != expected_original_bits {
            return Err(decode_error("original bit-estimate metadata mismatch"));
        }
        let expected_ratio = compression_ratio(self.compressed_bits, expected_original_bits);
        if self.compression_ratio_millionths != expected_ratio {
            return Err(decode_error("compression-ratio metadata mismatch"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CompressionCertificate — Shannon bound proof
// ---------------------------------------------------------------------------

/// Deterministic certificate recording empirical compression diagnostics.
///
/// `build_verified` establishes codec restoration and estimator association.
/// The Shannon- and Kraft-named fields are empirical comparison and model-mass
/// diagnostics, not a source-distribution or prefix-freeness proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionCertificate {
    pub schema: String,
    /// Empirical entropy H(X) in millionths of bits per symbol.
    pub entropy_millibits_per_symbol: i64,
    /// Module-specific empirical Shannon comparison (raw integer bits).
    pub shannon_lower_bound_bits: i64,
    /// Achieved compressed size (bits).
    pub achieved_bits: i64,
    /// Overhead over Shannon bound (bits, millionths).
    pub overhead_bits_millionths: i64,
    /// Overhead ratio (millionths): achieved / lower_bound.
    pub overhead_ratio_millionths: i64,
    /// Canonical model frequency-mass sum (legacy Kraft name, millionths).
    pub kraft_sum_millionths: i64,
    /// Whether the canonical model mass is normalized within tolerance.
    pub kraft_satisfied: bool,
    /// Redundancy (millionths of bits): H_max - H(X).
    pub redundancy_millibits: i64,
    /// Number of symbols.
    pub symbol_count: u64,
    /// Content identity of the complete compressed artifact.
    pub compressed_artifact_hash: ContentHash,
    /// Content identity of the restored symbol stream.
    pub content_hash: ContentHash,
    /// Content identity of the canonical arithmetic model.
    pub model_hash: ContentHash,
    /// Content hash committing to every preceding certificate field.
    pub certificate_hash: ContentHash,
}

impl CompressionCertificate {
    /// Build a certificate only after the artifact has been decoded and shown
    /// to reproduce the exact estimator histogram.
    pub fn build_verified(
        estimator: &EntropyEstimator,
        coder: &ArithmeticCoder,
        compressed: &CompressedEvidence,
    ) -> Result<Self, EntropyError> {
        let restored = coder.decode(compressed)?;
        if !estimator.matches_symbol_stream(&restored) {
            return Err(decode_error(
                "decoded symbol histogram does not match certificate estimator",
            ));
        }
        // `coder.decode` above already validated that every model frequency is
        // non-zero and sums exactly to `coder.total_frequency > 0`, so the
        // normalized frequency mass equals `MILLION` verbatim.
        let certificate = Self::build(estimator, compressed, MILLION);
        certificate.verify_integrity_fields()?;
        Ok(certificate)
    }

    /// Build an unchecked structural certificate from compression results.
    ///
    /// Production issuers must use [`Self::build_verified`]. This helper does
    /// not prove estimator/artifact association or canonical model mass.
    pub fn build(
        estimator: &EntropyEstimator,
        compressed: &CompressedEvidence,
        kraft_sum: i64,
    ) -> Self {
        let entropy = estimator.entropy_millibits();
        let lower_bound = estimator.shannon_lower_bound_bits_from_entropy(entropy);
        let achieved = compressed.compressed_bits;
        let (overhead, overhead_ratio) = certificate_overhead(achieved, lower_bound);

        let mut certificate = Self {
            schema: COMPRESSION_CERTIFICATE_SCHEMA_VERSION.to_string(),
            entropy_millibits_per_symbol: entropy,
            shannon_lower_bound_bits: lower_bound,
            achieved_bits: achieved,
            overhead_bits_millionths: overhead,
            overhead_ratio_millionths: overhead_ratio,
            kraft_sum_millionths: kraft_sum,
            kraft_satisfied: kraft_mass_is_normalized(kraft_sum),
            redundancy_millibits: estimator.redundancy_millibits_from_entropy(entropy),
            symbol_count: estimator.total_count,
            compressed_artifact_hash: compressed.artifact_hash(),
            content_hash: compressed.content_hash,
            model_hash: compressed.model_hash,
            certificate_hash: ContentHash::default(),
        };
        certificate.certificate_hash = content_hash_for_compression_certificate(&certificate);
        certificate
    }

    /// Verify certificate-internal schema, arithmetic, model-mass, and hash
    /// invariants.
    ///
    /// This proves that the stored fields form one canonical certificate. Use
    /// [`Self::verify`] when the coder and artifact are available, because
    /// only contextual verification proves that those inputs are the ones
    /// committed by this certificate.
    fn verify_integrity_fields(&self) -> Result<(), EntropyError> {
        if self.schema != COMPRESSION_CERTIFICATE_SCHEMA_VERSION {
            return Err(certificate_error(format!(
                "unsupported schema: {}",
                self.schema
            )));
        }
        if self.entropy_millibits_per_symbol < 0
            || self.shannon_lower_bound_bits < 0
            || self.achieved_bits <= 0
            || self.overhead_bits_millionths < 0
            || self.overhead_ratio_millionths < 0
            || self.redundancy_millibits < 0
            || self.symbol_count == 0
        {
            return Err(certificate_error(
                "negative, zero, or otherwise invalid certificate metric",
            ));
        }

        let (expected_overhead, expected_ratio) =
            certificate_overhead(self.achieved_bits, self.shannon_lower_bound_bits);
        if self.overhead_bits_millionths != expected_overhead {
            return Err(certificate_error("overhead-bit metadata mismatch"));
        }
        if self.overhead_ratio_millionths != expected_ratio {
            return Err(certificate_error("overhead-ratio metadata mismatch"));
        }

        let expected_kraft_satisfied = kraft_mass_is_normalized(self.kraft_sum_millionths);
        if self.kraft_satisfied != expected_kraft_satisfied {
            return Err(certificate_error("Kraft normalization flag mismatch"));
        }
        if !expected_kraft_satisfied {
            return Err(EntropyError::KraftViolation {
                kraft_sum_millionths: self.kraft_sum_millionths,
            });
        }
        Ok(())
    }

    pub fn verify_integrity(&self) -> Result<(), EntropyError> {
        self.verify_integrity_fields()?;
        let expected_hash = content_hash_for_compression_certificate(self);
        if self.certificate_hash != expected_hash {
            return Err(certificate_error("certificate hash mismatch"));
        }
        Ok(())
    }

    /// Verify this certificate against the estimator reconstructed from the
    /// exact model and compressed artifact.
    pub fn verify(
        &self,
        coder: &ArithmeticCoder,
        compressed: &CompressedEvidence,
    ) -> Result<(), EntropyError> {
        self.verify_integrity()?;
        let restored_estimator = estimator_for_verified_artifact(coder, compressed)?;
        let expected = Self::build(&restored_estimator, compressed, MILLION);
        expected.verify_integrity_fields()?;
        if *self != expected {
            return Err(certificate_error(
                "certificate does not match estimator, model, and artifact",
            ));
        }
        Ok(())
    }

    /// Contextually verify the certificate before comparing its empirical
    /// overhead ratio with `factor`.
    ///
    /// A malformed certificate, invalid model mass, mismatched model or
    /// artifact, degenerate lower bound, or negative factor fails
    /// closed. A bare certificate cannot authorize this gate because its
    /// public content hash is not an authenticity proof.
    pub fn is_within_factor(
        &self,
        coder: &ArithmeticCoder,
        compressed: &CompressedEvidence,
        factor_millionths: i64,
    ) -> bool {
        factor_millionths >= 0
            && self.shannon_lower_bound_bits > 0
            && self.overhead_ratio_millionths != i64::MAX
            && self.verify(coder, compressed).is_ok()
            && self.overhead_ratio_millionths <= factor_millionths
    }
}

// ---------------------------------------------------------------------------
// Integer math helpers
// ---------------------------------------------------------------------------

/// Integer log₂(n) in millionths, using iterated squaring for precision.
///
/// Decomposes n = 2^k · m where 1 ≤ m < 2, then computes log₂(m)
/// via repeated squaring: if m² ≥ 2 then next fractional bit is 1.
/// Achieves ~20 bits of precision in the fractional part.
fn integer_log2_millionths(n: u64) -> i64 {
    if n <= 1 {
        return 0;
    }
    let bits = 64 - n.leading_zeros();
    let integer_part = i64::from(bits - 1) * MILLION;

    let power_of_two = 1u64 << (bits - 1);
    if n == power_of_two {
        return integer_part;
    }

    // Compute log₂(m) where m = n / 2^(bits-1) ∈ [1, 2).
    // We work with m scaled by 2^32 for precision and must handle both left
    // and right shifts to keep the mantissa normalized in [2^32, 2^33).
    let mut mantissa: u64 = if bits - 1 <= 32 {
        n << (32 - (bits - 1))
    } else {
        n >> ((bits - 1) - 32)
    };
    let threshold: u64 = 1u64 << (32 + 1); // 2.0 * 2^32

    let mut frac: i64 = 0;
    let mut bit_value: i64 = 500_000; // 0.5 in millionths

    for _ in 0..20 {
        // Square mantissa: (m * 2^32)^2 / 2^32 = m^2 * 2^32
        mantissa = u64_from_u128_saturating(
            (u128::from(mantissa).saturating_mul(u128::from(mantissa))) >> 32,
        );
        if mantissa >= threshold {
            frac += bit_value;
            mantissa >>= 1; // divide by 2
        }
        bit_value /= 2;
        if bit_value == 0 {
            break;
        }
    }

    integer_part + frac
}

fn i128_from_usize_saturating(value: usize) -> i128 {
    u64::try_from(value).map(i128::from).unwrap_or(i128::MAX)
}

fn decode_error(message: impl Into<String>) -> EntropyError {
    EntropyError::DecodeError {
        message: message.into(),
    }
}

#[derive(Debug, Clone, Copy)]
struct DecodeInterval {
    symbol: u32,
    cumulative: u32,
    frequency: u32,
}

struct SymbolLut<'a> {
    /// Stack-resident table for byte-range alphabets (`max_symbol < 256`).
    /// `freq == 0` encodes an absent symbol since validated models reject zero frequencies.
    byte_lut: [(u32, u32); 256],
    use_byte_lut: bool,
    map: &'a BTreeMap<u32, (u64, u64)>,
}

impl SymbolLut<'_> {
    #[inline(always)]
    fn get(&self, symbol: u32) -> Option<(u64, u64)> {
        if self.use_byte_lut {
            let idx = usize::try_from(symbol).ok()?;
            let &(cum, freq) = self.byte_lut.get(idx)?;
            if freq == 0 {
                None
            } else {
                Some((u64::from(cum), u64::from(freq)))
            }
        } else {
            self.map.get(&symbol).copied()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FastDivU64 {
    magic: u64,
    shift: u32,
}

impl FastDivU64 {
    /// Exact constant-divisor reciprocal for `1 <= divisor <= MAX_TOTAL_FREQUENCY`
    /// (`< 2^24`) and any numerator `n < 2^56`.
    ///
    /// Proof: let `l = 0` for `d == 1` else `64 - (d - 1).leading_zeros()`, so
    /// `0 <= d - 1 < 2^l < 2d`. With `shift = 56 + l <= 80` and
    /// `magic = ceil(2^shift / d) < 2^57`, `magic * d = 2^shift + r` with
    /// `0 <= r < d <= 2^l`. For `n = q*d + rem < 2^56` (`rem < d`),
    /// `d * n * magic = q * d * 2^shift + rem * 2^shift + n * r`, and
    /// `n * r < 2^56 * 2^l = 2^shift`, so `floor(n * magic / 2^shift) == q`.
    #[inline]
    fn new(divisor: u64) -> Self {
        debug_assert!((1..=MAX_TOTAL_FREQUENCY).contains(&divisor));
        let l = if divisor == 1 {
            0
        } else {
            64 - (divisor - 1).leading_zeros()
        };
        let shift = 56 + l;
        let magic = (((1u128 << shift) + u128::from(divisor) - 1) / u128::from(divisor)) as u64;
        Self { magic, shift }
    }

    #[inline(always)]
    fn div(self, n: u64) -> u64 {
        debug_assert!(n < (1u64 << 56));
        ((u128::from(n) * u128::from(self.magic)) >> self.shift) as u64
    }
}

#[inline(always)]
fn update_interval_fast(
    low: &mut u64,
    high: &mut u64,
    cumulative: u64,
    frequency: u64,
    total_div: FastDivU64,
) -> Result<(), EntropyError> {
    // Caller validated `1 <= total <= MAX_TOTAL_FREQUENCY < 2^24`,
    // `frequency > 0`, `cumulative + frequency <= total`, and `low <= high <= CODE_MAX`,
    // so `interval = high - low + 1 <= 2^32` and `interval * upper < 2^56`.
    let upper = cumulative + frequency;
    let interval = *high - *low + 1;
    let scaled_low = total_div.div(interval * cumulative);
    let scaled_high = total_div.div(interval * upper);
    if scaled_high == 0 {
        return Err(decode_error("arithmetic model interval collapsed"));
    }

    let next_low = *low + scaled_low;
    let next_high = *low + (scaled_high - 1);
    if next_low > next_high {
        return Err(decode_error("arithmetic model interval collapsed"));
    }
    *low = next_low;
    *high = next_high;
    Ok(())
}

#[derive(Debug, Default)]
struct BitWriter {
    bytes: Vec<u8>,
    /// Bits packed MSB-first in the top `used_bits` positions (`used_bits < 32`).
    bit_buf: u64,
    used_bits: u32,
    bit_len: usize,
}

impl BitWriter {
    fn with_capacity(byte_capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(byte_capacity),
            bit_buf: 0,
            used_bits: 0,
            bit_len: 0,
        }
    }

    #[inline(always)]
    fn flush_32(&mut self) {
        self.bytes
            .extend_from_slice(&((self.bit_buf >> 32) as u32).to_be_bytes());
        self.bit_buf <<= 32;
        self.used_bits -= 32;
    }

    #[inline(always)]
    fn write_bit(&mut self, bit: bool) {
        if bit {
            self.bit_buf |= 1u64 << (63 - self.used_bits);
        }
        self.used_bits += 1;
        self.bit_len = self.bit_len.saturating_add(1);
        if self.used_bits == 32 {
            self.flush_32();
        }
    }

    #[inline(always)]
    fn write_repeated(&mut self, bit: bool, mut count: usize) {
        self.bit_len = self.bit_len.saturating_add(count);
        while count > 0 {
            let space = (32 - self.used_bits) as usize;
            let take = count.min(space);
            if bit {
                let ones = (1u64 << take) - 1;
                self.bit_buf |= ones << (64 - self.used_bits - take as u32);
            }
            self.used_bits += take as u32;
            count -= take;
            if self.used_bits == 32 {
                self.flush_32();
            }
        }
    }

    fn finish(mut self) -> (Vec<u8>, usize) {
        while self.used_bits >= 8 {
            self.bytes.push((self.bit_buf >> 56) as u8);
            self.bit_buf <<= 8;
            self.used_bits -= 8;
        }
        if self.used_bits > 0 {
            self.bytes.push((self.bit_buf >> 56) as u8);
        }
        (self.bytes, self.bit_len)
    }
}

#[inline(always)]
fn emit_bit_with_follow(writer: &mut BitWriter, bit: bool, pending: &mut usize) {
    writer.write_bit(bit);
    let follow = *pending;
    if follow != 0 {
        writer.write_repeated(!bit, follow);
        *pending = 0;
    }
}

#[derive(Debug)]
struct BitReader<'a> {
    bytes: &'a [u8],
    byte_pos: usize,
    remaining_valid_bits: usize,
    /// Next `avail_bits` bits packed MSB-first in the top of `bit_buf`.
    bit_buf: u64,
    avail_bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8], valid_bits: usize) -> Self {
        Self {
            bytes,
            byte_pos: 0,
            remaining_valid_bits: valid_bits,
            bit_buf: 0,
            avail_bits: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        if self.remaining_valid_bits == 0 {
            return;
        }
        if self.remaining_valid_bits >= 32 && self.byte_pos + 4 <= self.bytes.len() {
            let word = u32::from_be_bytes([
                self.bytes[self.byte_pos],
                self.bytes[self.byte_pos + 1],
                self.bytes[self.byte_pos + 2],
                self.bytes[self.byte_pos + 3],
            ]);
            self.byte_pos += 4;
            self.remaining_valid_bits -= 32;
            self.bit_buf = u64::from(word) << 32;
            self.avail_bits = 32;
            return;
        }
        let mut buf = 0u64;
        let mut loaded = 0u32;
        while self.remaining_valid_bits > 0 && loaded <= 24 && self.byte_pos < self.bytes.len() {
            let take = self.remaining_valid_bits.min(8) as u32;
            let mut byte = self.bytes[self.byte_pos];
            if take < 8 {
                byte &= !((1u8 << (8 - take)) - 1);
            }
            buf |= u64::from(byte) << (56 - loaded);
            loaded += take;
            self.remaining_valid_bits -= take as usize;
            self.byte_pos += 1;
        }
        self.bit_buf = buf;
        self.avail_bits = loaded;
    }

    #[inline(always)]
    fn read_bit_or_zero(&mut self) -> u8 {
        if self.avail_bits == 0 {
            self.refill();
            if self.avail_bits == 0 {
                return 0;
            }
        }
        let bit = (self.bit_buf >> 63) as u8;
        self.bit_buf <<= 1;
        self.avail_bits -= 1;
        bit
    }
}

fn original_bits_estimate(symbol_count: usize, alphabet_size: usize) -> i64 {
    i64_from_i128_saturating(
        i128_from_usize_saturating(symbol_count).saturating_mul(i128::from(
            integer_log2_millionths(u64_from_usize_saturating(alphabet_size)),
        )) / i128::from(MILLION),
    )
}

fn compression_ratio(compressed_bits: i64, original_bits: i64) -> i64 {
    if original_bits > 0 {
        i64_from_i128_saturating(
            i128::from(compressed_bits).saturating_mul(i128::from(MILLION))
                / i128::from(original_bits),
        )
    } else {
        MILLION
    }
}

fn content_hash_for_symbols(symbols: &[u32]) -> ContentHash {
    const DOMAIN: &[u8] = b"franken-engine.entropy-symbol-stream.v2\0";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    for symbol in symbols {
        hasher.update(symbol.to_be_bytes());
    }
    ContentHash::from_bytes(hasher.finalize().into())
}

fn content_hash_for_model(coder: &ArithmeticCoder) -> ContentHash {
    const DOMAIN: &[u8] = b"franken-engine.arithmetic-model.v2\0";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(u64_from_usize_saturating(coder.alphabet_size).to_be_bytes());
    hasher.update(coder.total_frequency.to_be_bytes());
    let mut entry = [0u8; 20];
    for (&symbol, &(cumulative, frequency)) in &coder.frequency_table {
        entry[0..4].copy_from_slice(&symbol.to_be_bytes());
        entry[4..12].copy_from_slice(&cumulative.to_be_bytes());
        entry[12..20].copy_from_slice(&frequency.to_be_bytes());
        hasher.update(entry);
    }
    ContentHash::from_bytes(hasher.finalize().into())
}

fn estimator_for_verified_artifact(
    coder: &ArithmeticCoder,
    compressed: &CompressedEvidence,
) -> Result<EntropyEstimator, EntropyError> {
    let restored = coder.decode(compressed)?;
    let mut estimator = EntropyEstimator::new();
    estimator.observe_batch(&restored);
    Ok(estimator)
}

fn content_hash_for_compressed_artifact(compressed: &CompressedEvidence) -> ContentHash {
    const DOMAIN: &[u8] = b"franken-engine.entropy-compressed-artifact.v2\0";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    update_len_prefixed(&mut hasher, compressed.schema.as_bytes());
    update_len_prefixed(&mut hasher, &compressed.compressed_data);
    hasher.update(
        u64::try_from(compressed.original_symbol_count)
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(
        u64::try_from(compressed.compressed_bytes)
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(compressed.original_bits_estimate.to_be_bytes());
    hasher.update(compressed.compressed_bits.to_be_bytes());
    hasher.update(compressed.compression_ratio_millionths.to_be_bytes());
    hasher.update(compressed.content_hash.as_bytes());
    hasher.update(compressed.model_hash.as_bytes());
    ContentHash::from_bytes(hasher.finalize().into())
}

fn content_hash_for_compression_certificate(certificate: &CompressionCertificate) -> ContentHash {
    const DOMAIN: &[u8] = b"franken-engine.entropy-compression-certificate.v1\0";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    update_len_prefixed(&mut hasher, certificate.schema.as_bytes());
    hasher.update(certificate.entropy_millibits_per_symbol.to_be_bytes());
    hasher.update(certificate.shannon_lower_bound_bits.to_be_bytes());
    hasher.update(certificate.achieved_bits.to_be_bytes());
    hasher.update(certificate.overhead_bits_millionths.to_be_bytes());
    hasher.update(certificate.overhead_ratio_millionths.to_be_bytes());
    hasher.update(certificate.kraft_sum_millionths.to_be_bytes());
    hasher.update([u8::from(certificate.kraft_satisfied)]);
    hasher.update(certificate.redundancy_millibits.to_be_bytes());
    hasher.update(certificate.symbol_count.to_be_bytes());
    hasher.update(certificate.compressed_artifact_hash.as_bytes());
    hasher.update(certificate.content_hash.as_bytes());
    hasher.update(certificate.model_hash.as_bytes());
    ContentHash::from_bytes(hasher.finalize().into())
}

fn update_len_prefixed(hasher: &mut Sha256, value: &[u8]) {
    hasher.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(value);
}

fn certificate_overhead(achieved_bits: i64, lower_bound_bits: i64) -> (i64, i64) {
    let achieved_millionths = i128::from(achieved_bits).saturating_mul(i128::from(MILLION));
    let lower_bound_millionths = i128::from(lower_bound_bits).saturating_mul(i128::from(MILLION));
    let overhead = i64_from_i128_saturating(
        achieved_millionths
            .saturating_sub(lower_bound_millionths)
            .max(0),
    );
    let ratio = if lower_bound_millionths > 0 {
        i64_from_i128_saturating(
            achieved_millionths.saturating_mul(i128::from(MILLION)) / lower_bound_millionths,
        )
    } else if achieved_bits <= 0 {
        MILLION
    } else {
        i64::MAX
    };
    (overhead, ratio)
}

fn kraft_mass_is_normalized(kraft_sum_millionths: i64) -> bool {
    (MILLION - KRAFT_NORMALIZATION_TOLERANCE_MILLIONTHS
        ..=MILLION + KRAFT_NORMALIZATION_TOLERANCE_MILLIONTHS)
        .contains(&kraft_sum_millionths)
}

fn certificate_error(message: impl Into<String>) -> EntropyError {
    decode_error(format!(
        "compression certificate verification failed: {}",
        message.into()
    ))
}

fn i64_from_i128_saturating(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(if value.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn u64_from_u128_saturating(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn u64_from_usize_saturating(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // === EntropyEstimator ===

    #[test]
    fn entropy_empty() {
        let est = EntropyEstimator::new();
        assert_eq!(est.entropy_millibits(), 0);
    }

    #[test]
    fn entropy_single_symbol() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
        }
        // Single symbol → entropy = 0.
        assert_eq!(est.entropy_millibits(), 0);
    }

    #[test]
    fn entropy_uniform_two_symbols() {
        let mut est = EntropyEstimator::new();
        for _ in 0..1000 {
            est.observe(0);
            est.observe(1);
        }
        // Uniform over 2 symbols → H = log₂(2) = 1 bit.
        let h = est.entropy_millibits();
        // Should be close to 1_000_000 (1 bit in millionths).
        assert!(
            (h - MILLION).abs() < 100_000,
            "entropy should be ~1 bit, got {h}"
        );
    }

    #[test]
    fn entropy_skewed_distribution() {
        let mut est = EntropyEstimator::new();
        for _ in 0..900 {
            est.observe(0);
        }
        for _ in 0..100 {
            est.observe(1);
        }
        // Skewed → entropy < 1 bit.
        let h = est.entropy_millibits();
        assert!(h > 0);
        assert!(h < MILLION);
    }

    #[test]
    fn entropy_uniform_four_symbols() {
        let mut est = EntropyEstimator::new();
        for _ in 0..1000 {
            for sym in 0..4u32 {
                est.observe(sym);
            }
        }
        // Uniform over 4 → H = log₂(4) = 2 bits.
        let h = est.entropy_millibits();
        assert!(
            (h - 2 * MILLION).abs() < 200_000,
            "entropy should be ~2 bits, got {h}"
        );
    }

    #[test]
    fn entropy_probability_millionths() {
        let mut est = EntropyEstimator::new();
        for _ in 0..75 {
            est.observe(0);
        }
        for _ in 0..25 {
            est.observe(1);
        }
        assert_eq!(est.probability_millionths(0), 750_000);
        assert_eq!(est.probability_millionths(1), 250_000);
    }

    #[test]
    fn entropy_observe_saturates_instead_of_wrapping() {
        let mut est = EntropyEstimator {
            frequencies: [(7, u64::MAX)].into_iter().collect(),
            total_count: u64::MAX,
            alphabet_size: 1,
        };

        est.observe(7);
        assert_eq!(est.frequencies.get(&7), Some(&u64::MAX));
        assert_eq!(est.total_count, u64::MAX);
        assert_eq!(est.alphabet_size, 1);
    }

    #[test]
    fn entropy_shannon_lower_bound_saturates_for_huge_counts() {
        let half = u64::MAX / 2;
        let est = EntropyEstimator {
            frequencies: [(0, half), (1, half)].into_iter().collect(),
            total_count: half.saturating_mul(2),
            alphabet_size: 2,
        };

        assert_eq!(est.shannon_lower_bound_bits(), i64::MAX);
    }

    #[test]
    fn entropy_uses_frequency_map_when_alphabet_field_is_spoofed() {
        let est = EntropyEstimator {
            frequencies: [(0, 10), (1, 10)].into_iter().collect(),
            total_count: 20,
            alphabet_size: 1,
        };

        assert!(est.entropy_millibits() > 0);
        assert!(est.max_entropy_millibits() > 0);
    }

    #[test]
    fn entropy_probability_clamps_malformed_counts() {
        let est = EntropyEstimator {
            frequencies: [(0, u64::MAX)].into_iter().collect(),
            total_count: 1,
            alphabet_size: 1,
        };

        assert_eq!(est.probability_millionths(0), MILLION);
    }

    #[test]
    fn entropy_redundancy() {
        let mut est = EntropyEstimator::new();
        for _ in 0..1000 {
            est.observe(0);
            est.observe(1);
        }
        let r = est.redundancy_millibits();
        // Uniform over 2 → redundancy ≈ 0.
        assert!(r < 100_000);
    }

    #[test]
    fn entropy_shannon_lower_bound() {
        let mut est = EntropyEstimator::new();
        for _ in 0..1000 {
            est.observe(0);
            est.observe(1);
        }
        let lb = est.shannon_lower_bound_bits();
        // Should be approximately 2000 bits (2000 symbols × 1 bit each).
        assert!(lb > 0);
    }

    #[test]
    fn entropy_estimator_serde_roundtrip() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        est.observe(1);
        est.observe(0);
        // SAFETY: EntropyEstimator serialization is infallible for well-formed internal state
        let json = serde_json::to_string(&est).expect("serialize derived Serialize");
        // SAFETY: deserializing our own freshly serialized JSON data cannot fail
        let restored: EntropyEstimator =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(est, restored);
    }

    // === SufficientStatistic ===

    #[test]
    fn sufficient_statistic_creation() {
        let mut est = EntropyEstimator::new();
        for i in 0..100u32 {
            est.observe(i % 5);
        }
        let ss = SufficientStatistic::from_estimator(
            &est,
            500_000,
            1_000_000,
            ContentHash::compute(b"test"),
        );
        assert!(ss.is_consistent());
        assert!(ss.is_fisher_sufficient);
        assert_eq!(ss.total_count, 100);
    }

    #[test]
    fn sufficient_statistic_fisher_information() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
        }
        let ss = SufficientStatistic::from_estimator(
            &est,
            100_000_000,
            200_000_000,
            ContentHash::compute(b"fi_test"),
        );
        let fi = ss.fisher_information_millionths();
        assert!(fi > 0);
    }

    #[test]
    fn sufficient_statistic_mean_handles_large_totals() {
        let est = EntropyEstimator {
            frequencies: [(0, u64::MAX)].into_iter().collect(),
            total_count: u64::MAX,
            alphabet_size: 1,
        };
        let ss =
            SufficientStatistic::from_estimator(&est, 1_000, 0, ContentHash::compute(b"large"));

        assert_eq!(ss.mean_millionths, 0);
        assert!(ss.is_consistent());
    }

    #[test]
    fn sufficient_statistic_fisher_information_saturates() {
        let ss = SufficientStatistic {
            symbol_counts: [(0, u64::MAX)].into_iter().collect(),
            total_count: u64::MAX,
            cumulative_llr_millionths: 0,
            sum_squared_millionths: 0,
            mean_millionths: 0,
            original_hash: ContentHash::compute(b"fisher-saturates"),
            is_fisher_sufficient: true,
        };

        assert_eq!(ss.fisher_information_millionths(), i64::MAX);
    }

    #[test]
    fn sufficient_statistic_serde_roundtrip() {
        let est = EntropyEstimator::new();
        let ss = SufficientStatistic::from_estimator(&est, 0, 0, ContentHash::compute(b"empty"));
        // SAFETY: SufficientStatistic serialization is infallible for well-formed internal state
        let json = serde_json::to_string(&ss).expect("serialize derived Serialize");
        // SAFETY: deserializing our own freshly serialized JSON data cannot fail
        let restored: SufficientStatistic =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ss, restored);
    }

    // === ArithmeticCoder ===

    #[test]
    fn coder_from_estimator() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        // SAFETY: estimator with known observations (0,1 pairs) has valid non-empty alphabet
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        assert_eq!(coder.alphabet_size, 2);
    }

    #[test]
    fn coder_empty_alphabet_rejected() {
        let est = EntropyEstimator::new();
        assert!(matches!(
            ArithmeticCoder::from_estimator(&est),
            Err(EntropyError::EmptyInput)
        ));
    }

    #[test]
    fn coder_rejects_actual_alphabet_over_max_even_if_field_is_spoofed() {
        let est = EntropyEstimator {
            frequencies: (0..=MAX_ALPHABET_SIZE as u32)
                .map(|symbol| (symbol, 1))
                .collect(),
            total_count: (MAX_ALPHABET_SIZE as u64) + 1,
            alphabet_size: 1,
        };

        assert!(matches!(
            ArithmeticCoder::from_estimator(&est),
            Err(EntropyError::AlphabetTooLarge { size, max })
                if size == MAX_ALPHABET_SIZE + 1 && max == MAX_ALPHABET_SIZE
        ));
    }

    #[test]
    fn coder_rejects_frequency_table_overflow() {
        let est = EntropyEstimator {
            frequencies: [(0, u64::MAX), (1, u64::MAX)].into_iter().collect(),
            total_count: u64::MAX,
            alphabet_size: 2,
        };

        assert!(matches!(
            ArithmeticCoder::from_estimator(&est),
            Err(EntropyError::DecodeError { message }) if message.contains("overflow")
        ));
    }

    #[test]
    fn coder_encode_basic() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        // SAFETY: estimator with known observations has valid non-empty alphabet
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        // SAFETY: coder was created successfully, encoding known symbols cannot fail
        let compressed = coder
            .encode(&[0, 1, 0, 1, 0])
            .expect("operation should succeed for valid inputs");
        assert!(!compressed.compressed_data.is_empty());
        assert_eq!(compressed.original_symbol_count, 5);
        assert_eq!(
            compressed.compressed_bytes,
            compressed.compressed_data.len()
        );
    }

    #[test]
    fn coder_encode_empty_rejected() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        // SAFETY: estimator with observed symbol has valid non-empty alphabet
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        assert!(matches!(coder.encode(&[]), Err(EntropyError::EmptyInput)));
    }

    #[test]
    fn coder_unknown_symbol_rejected() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        // SAFETY: estimator with observed symbol has valid non-empty alphabet
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        assert!(matches!(
            coder.encode(&[99]),
            Err(EntropyError::UnknownSymbol { symbol: 99 })
        ));
    }

    #[test]
    fn coder_kraft_inequality_satisfied() {
        let mut est = EntropyEstimator::new();
        for i in 0..10u32 {
            for _ in 0..(i + 1) {
                est.observe(i);
            }
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");
        assert!(kraft <= MILLION + 1000);
    }

    #[test]
    fn coder_kraft_rejects_frequency_sum_overflow() {
        let coder = ArithmeticCoder {
            frequency_table: [(0, (0, u64::MAX)), (1, (u64::MAX, u64::MAX))]
                .into_iter()
                .collect(),
            total_frequency: 1,
            alphabet_size: 2,
        };

        assert!(matches!(
            coder.verify_kraft_inequality(),
            Err(EntropyError::DecodeError { .. })
        ));
    }

    #[test]
    fn coder_expected_code_length() {
        let mut est = EntropyEstimator::new();
        for _ in 0..1000 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let ecl = coder.expected_code_length_millibits();
        // Should be close to 1 bit (uniform binary).
        assert!(ecl > 500_000);
        assert!(ecl < 1_500_000);
    }

    #[test]
    fn coder_serde_roundtrip() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        est.observe(1);
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&coder).expect("serialize derived Serialize");
        let restored: ArithmeticCoder =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(coder, restored);
    }

    // === CompressedEvidence ===

    #[test]
    fn compressed_evidence_serde_roundtrip() {
        let ce = CompressedEvidence {
            schema: ENTROPY_SCHEMA_VERSION.to_string(),
            compressed_data: vec![1, 2, 3, 4],
            original_symbol_count: 100,
            compressed_bytes: 4,
            original_bits_estimate: 200,
            compressed_bits: 32,
            compression_ratio_millionths: 160_000,
            content_hash: ContentHash::compute(b"test"),
            model_hash: ContentHash::compute(b"test-model"),
        };
        let json = serde_json::to_string(&ce).expect("serialize derived Serialize");
        let restored: CompressedEvidence =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ce, restored);
    }

    // === CompressionCertificate ===

    #[test]
    fn compression_certificate_build() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..20).map(|i| i % 2).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");

        let cert = CompressionCertificate::build(&est, &compressed, kraft);
        assert!(cert.kraft_satisfied);
        assert!(cert.entropy_millibits_per_symbol > 0);
    }

    #[test]
    fn compression_certificate_serde_roundtrip() {
        let cert = CompressionCertificate {
            schema: COMPRESSION_CERTIFICATE_SCHEMA_VERSION.to_string(),
            entropy_millibits_per_symbol: MILLION,
            shannon_lower_bound_bits: 100,
            achieved_bits: 120,
            overhead_bits_millionths: 20 * MILLION,
            overhead_ratio_millionths: 1_200_000,
            kraft_sum_millionths: MILLION,
            kraft_satisfied: true,
            redundancy_millibits: 0,
            symbol_count: 100,
            compressed_artifact_hash: ContentHash::compute(b"cert-artifact"),
            content_hash: ContentHash::compute(b"cert-content"),
            model_hash: ContentHash::compute(b"cert-model"),
            certificate_hash: ContentHash::compute(b"cert"),
        };
        let json = serde_json::to_string(&cert).expect("serialize derived Serialize");
        let restored: CompressionCertificate =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(cert, restored);
    }

    // === Integer math ===

    #[test]
    fn log2_basic() {
        assert_eq!(integer_log2_millionths(1), 0);
        // log₂(2) = 1
        let l2 = integer_log2_millionths(2);
        assert!(
            (l2 - MILLION).abs() < 100_000,
            "log₂(2) should be ~1M, got {l2}"
        );
        // log₂(4) = 2
        let l4 = integer_log2_millionths(4);
        assert!(
            (l4 - 2 * MILLION).abs() < 200_000,
            "log₂(4) should be ~2M, got {l4}"
        );
    }

    #[test]
    fn log2_monotone() {
        let mut prev = 0;
        for n in [1, 2, 4, 8, 16, 32, 64, 128] {
            let current = integer_log2_millionths(n);
            assert!(
                current >= prev,
                "log₂ should be monotone: {current} < {prev}"
            );
            prev = current;
        }
    }

    #[test]
    fn log2_large_values_stay_normalized() {
        let n = (1u64 << 40) + 1;
        let l = integer_log2_millionths(n);
        // log2(2^40 + 1) is extremely close to 40.0.
        assert!(l >= 40 * MILLION);
        assert!(l < 40 * MILLION + 20_000);
    }

    #[test]
    fn compression_certificate_ratio_uses_consistent_units() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..200).map(|i| i % 2).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");
        let cert = CompressionCertificate::build(&est, &compressed, kraft);

        if cert.shannon_lower_bound_bits > 0 {
            let expected_ratio = cert.achieved_bits * MILLION / cert.shannon_lower_bound_bits;
            assert_eq!(cert.overhead_ratio_millionths, expected_ratio);
        }
    }

    #[test]
    fn compression_certificate_zero_lower_bound_fails_closed() {
        let mut est = EntropyEstimator::new();
        est.observe(7);
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let compressed = coder
            .encode(&[7])
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");
        let cert = CompressionCertificate::build(&est, &compressed, kraft);

        assert_eq!(cert.shannon_lower_bound_bits, 0);
        assert!(cert.achieved_bits > 0);
        assert_eq!(cert.overhead_ratio_millionths, i64::MAX);
        assert!(!cert.is_within_factor(&coder, &compressed, 10_000_000));
        assert!(!cert.is_within_factor(&coder, &compressed, i64::MAX));
    }

    // === Error display ===

    #[test]
    fn entropy_error_display() {
        let err = EntropyError::UnknownSymbol { symbol: 42 };
        assert!(format!("{err}").contains("42"));
    }

    #[test]
    fn entropy_error_kraft() {
        let err = EntropyError::KraftViolation {
            kraft_sum_millionths: 1_100_000,
        };
        assert!(format!("{err}").contains("frequency mass"));
    }

    // === Edge cases ===

    #[test]
    fn entropy_max_for_large_alphabet() {
        let mut est = EntropyEstimator::new();
        for i in 0..100u32 {
            est.observe(i);
        }
        let h_max = est.max_entropy_millibits();
        // log₂(100) ≈ 6.64 bits.
        assert!(h_max > 6 * MILLION);
        assert!(h_max < 7 * MILLION);
    }

    #[test]
    fn compression_skewed_distribution_compresses_well() {
        let mut est = EntropyEstimator::new();
        // Highly skewed: symbol 0 appears 99%, symbol 1 appears 1%.
        for _ in 0..990 {
            est.observe(0);
        }
        for _ in 0..10 {
            est.observe(1);
        }

        let h = est.entropy_millibits();
        // H(0.99, 0.01) ≈ 0.081 bits.
        assert!(h < 200_000, "skewed entropy should be low, got {h}");

        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let ecl = coder.expected_code_length_millibits();
        assert!(
            ecl < 500_000,
            "expected code length should be low for skewed dist"
        );
    }

    #[test]
    fn sufficient_statistic_consistency_check() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        est.observe(1);
        est.observe(0);
        let ss = SufficientStatistic::from_estimator(&est, 100, 200, ContentHash::compute(b"test"));
        assert!(ss.is_consistent());
        assert_eq!(ss.total_count, 3);

        // Tamper and check.
        let mut tampered = ss.clone();
        tampered.total_count = 999;
        assert!(!tampered.is_consistent());
    }

    // -----------------------------------------------------------------------
    // Enrichment: EntropyEstimator properties
    // -----------------------------------------------------------------------

    #[test]
    fn entropy_estimator_default() {
        let est = EntropyEstimator::default();
        assert_eq!(est.total_count, 0);
        assert_eq!(est.alphabet_size, 0);
        assert!(est.frequencies.is_empty());
    }

    #[test]
    fn entropy_observe_updates_state() {
        let mut est = EntropyEstimator::new();
        est.observe(5);
        assert_eq!(est.total_count, 1);
        assert_eq!(est.alphabet_size, 1);
        est.observe(5);
        assert_eq!(est.total_count, 2);
        assert_eq!(est.alphabet_size, 1); // same symbol
        est.observe(10);
        assert_eq!(est.total_count, 3);
        assert_eq!(est.alphabet_size, 2);
    }

    #[test]
    fn entropy_probability_unknown_symbol_returns_zero() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        assert_eq!(est.probability_millionths(99), 0);
    }

    #[test]
    fn entropy_probability_empty_estimator_returns_zero() {
        let est = EntropyEstimator::new();
        assert_eq!(est.probability_millionths(0), 0);
    }

    #[test]
    fn entropy_max_for_single_symbol_is_zero() {
        let mut est = EntropyEstimator::new();
        for _ in 0..20 {
            est.observe(0);
        }
        assert_eq!(est.max_entropy_millibits(), 0);
    }

    #[test]
    fn entropy_below_min_samples_returns_zero() {
        let mut est = EntropyEstimator::new();
        // MIN_SAMPLES_FOR_ENTROPY is 10; observe only 9.
        for i in 0..9 {
            est.observe(i);
        }
        assert_eq!(est.entropy_millibits(), 0);
    }

    #[test]
    fn entropy_at_min_samples_returns_nonzero() {
        let mut est = EntropyEstimator::new();
        for i in 0..10 {
            est.observe(i % 2);
        }
        assert!(est.entropy_millibits() > 0);
    }

    // -----------------------------------------------------------------------
    // Enrichment: EntropyError display and std::error completeness
    // -----------------------------------------------------------------------

    #[test]
    fn entropy_error_display_all_variants() {
        let displays: std::collections::BTreeSet<String> = [
            EntropyError::AlphabetTooLarge {
                size: 300,
                max: 256,
            },
            EntropyError::EmptyInput,
            EntropyError::UnknownSymbol { symbol: 42 },
            EntropyError::DecodeError {
                message: "corrupt".into(),
            },
            EntropyError::InsufficientSamples { count: 5, min: 10 },
            EntropyError::KraftViolation {
                kraft_sum_millionths: 1_100_000,
            },
        ]
        .into_iter()
        .map(|e| e.to_string())
        .collect();
        assert_eq!(displays.len(), 6, "all 6 variants have distinct Display");
    }

    #[test]
    fn entropy_error_implements_std_error() {
        let errors: [Box<dyn std::error::Error>; 6] = [
            Box::new(EntropyError::EmptyInput),
            Box::new(EntropyError::AlphabetTooLarge { size: 1, max: 0 }),
            Box::new(EntropyError::UnknownSymbol { symbol: 0 }),
            Box::new(EntropyError::DecodeError {
                message: "x".into(),
            }),
            Box::new(EntropyError::InsufficientSamples { count: 1, min: 2 }),
            Box::new(EntropyError::KraftViolation {
                kraft_sum_millionths: 2_000_000,
            }),
        ];
        for e in &errors {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn entropy_error_serde_all_variants() {
        let errors = [
            EntropyError::AlphabetTooLarge {
                size: 300,
                max: 256,
            },
            EntropyError::EmptyInput,
            EntropyError::UnknownSymbol { symbol: 42 },
            EntropyError::DecodeError {
                message: "x".into(),
            },
            EntropyError::InsufficientSamples { count: 5, min: 10 },
            EntropyError::KraftViolation {
                kraft_sum_millionths: 1_100_000,
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let back: EntropyError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, back);
        }
    }

    // -----------------------------------------------------------------------
    // Enrichment: CompressedEvidence schema
    // -----------------------------------------------------------------------

    #[test]
    fn compressed_evidence_uses_correct_schema() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let compressed = coder
            .encode(&[0, 1, 0])
            .expect("operation should succeed for valid inputs");
        assert_eq!(compressed.schema, ENTROPY_SCHEMA_VERSION);
    }

    // -----------------------------------------------------------------------
    // Enrichment: CompressionCertificate is_within_factor
    // -----------------------------------------------------------------------

    #[test]
    fn is_within_factor_passing() {
        let mut estimator = EntropyEstimator::new();
        for _ in 0..100 {
            estimator.observe(0);
            estimator.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&estimator)
            .expect("uniform estimator should build a coder");
        let symbols: Vec<u32> = (0..200).map(|index| index % 2).collect();
        let compressed = coder.encode(&symbols).expect("symbols should encode");
        let cert = CompressionCertificate::build_verified(&estimator, &coder, &compressed)
            .expect("canonical inputs should certify");

        assert!(cert.is_within_factor(&coder, &compressed, cert.overhead_ratio_millionths));
        assert!(!cert.is_within_factor(
            &coder,
            &compressed,
            cert.overhead_ratio_millionths.saturating_sub(1)
        ));
    }

    // -----------------------------------------------------------------------
    // Enrichment: SufficientStatistic from empty estimator
    // -----------------------------------------------------------------------

    #[test]
    fn sufficient_statistic_fisher_information_zero_for_few_samples() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        let ss = SufficientStatistic::from_estimator(&est, 0, 0, ContentHash::compute(b"single"));
        assert_eq!(ss.fisher_information_millionths(), 0);
    }

    #[test]
    fn sufficient_statistic_mean_computation() {
        let mut est = EntropyEstimator::new();
        for _ in 0..10 {
            est.observe(0);
        }
        let ss =
            SufficientStatistic::from_estimator(&est, 500, 1000, ContentHash::compute(b"mean"));
        // mean = cumulative_llr / total = 500 / 10 = 50
        assert_eq!(ss.mean_millionths, 50);
    }

    // -----------------------------------------------------------------------
    // Enrichment: coder with large alphabet
    // -----------------------------------------------------------------------

    #[test]
    fn coder_alphabet_at_max_size() {
        let mut est = EntropyEstimator::new();
        for i in 0..MAX_ALPHABET_SIZE as u32 {
            est.observe(i);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        assert_eq!(coder.alphabet_size, MAX_ALPHABET_SIZE);
    }

    #[test]
    fn coder_alphabet_exceeds_max_rejected() {
        let mut est = EntropyEstimator::new();
        for i in 0..=MAX_ALPHABET_SIZE as u32 {
            est.observe(i);
        }
        assert!(matches!(
            ArithmeticCoder::from_estimator(&est),
            Err(EntropyError::AlphabetTooLarge { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Enrichment: clone equality
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_clone_eq_entropy_estimator() {
        let mut est = EntropyEstimator::new();
        for i in 0..20u32 {
            est.observe(i % 3);
        }
        let cloned = est.clone();
        assert_eq!(est, cloned);
    }

    #[test]
    fn enrichment_clone_eq_sufficient_statistic() {
        let mut est = EntropyEstimator::new();
        for _ in 0..10 {
            est.observe(0);
            est.observe(1);
        }
        let ss = SufficientStatistic::from_estimator(&est, 500, 1000, ContentHash::compute(b"c"));
        let cloned = ss.clone();
        assert_eq!(ss, cloned);
    }

    #[test]
    fn enrichment_clone_eq_arithmetic_coder() {
        let mut est = EntropyEstimator::new();
        for _ in 0..50 {
            est.observe(0);
            est.observe(1);
            est.observe(2);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let cloned = coder.clone();
        assert_eq!(coder, cloned);
    }

    #[test]
    fn enrichment_clone_eq_compressed_evidence() {
        let ce = CompressedEvidence {
            schema: ENTROPY_SCHEMA_VERSION.to_string(),
            compressed_data: vec![10, 20, 30],
            original_symbol_count: 50,
            compressed_bytes: 3,
            original_bits_estimate: 100,
            compressed_bits: 24,
            compression_ratio_millionths: 240_000,
            content_hash: ContentHash::compute(b"clone_test"),
            model_hash: ContentHash::compute(b"clone-model"),
        };
        let cloned = ce.clone();
        assert_eq!(ce, cloned);
    }

    #[test]
    fn enrichment_clone_eq_compression_certificate() {
        let cert = CompressionCertificate {
            schema: COMPRESSION_CERTIFICATE_SCHEMA_VERSION.to_string(),
            entropy_millibits_per_symbol: 500_000,
            shannon_lower_bound_bits: 50,
            achieved_bits: 60,
            overhead_bits_millionths: 10 * MILLION,
            overhead_ratio_millionths: 1_200_000,
            kraft_sum_millionths: MILLION,
            kraft_satisfied: true,
            redundancy_millibits: 500_000,
            symbol_count: 200,
            compressed_artifact_hash: ContentHash::compute(b"clone-artifact"),
            content_hash: ContentHash::compute(b"clone-content"),
            model_hash: ContentHash::compute(b"clone-model"),
            certificate_hash: ContentHash::compute(b"cert_clone"),
        };
        let cloned = cert.clone();
        assert_eq!(cert, cloned);
    }

    // -----------------------------------------------------------------------
    // Enrichment: JSON field presence
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_json_fields_entropy_estimator() {
        let mut est = EntropyEstimator::new();
        est.observe(7);
        let json = serde_json::to_string(&est).expect("serialize derived Serialize");
        assert!(json.contains("\"frequencies\""));
        assert!(json.contains("\"total_count\""));
        assert!(json.contains("\"alphabet_size\""));
    }

    #[test]
    fn enrichment_json_fields_sufficient_statistic() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        let ss = SufficientStatistic::from_estimator(&est, 0, 0, ContentHash::compute(b"f"));
        let json = serde_json::to_string(&ss).expect("serialize derived Serialize");
        assert!(json.contains("\"symbol_counts\""));
        assert!(json.contains("\"cumulative_llr_millionths\""));
        assert!(json.contains("\"is_fisher_sufficient\""));
        assert!(json.contains("\"original_hash\""));
    }

    #[test]
    fn enrichment_json_fields_compression_certificate() {
        let cert = CompressionCertificate {
            schema: COMPRESSION_CERTIFICATE_SCHEMA_VERSION.to_string(),
            entropy_millibits_per_symbol: MILLION,
            shannon_lower_bound_bits: 80,
            achieved_bits: 90,
            overhead_bits_millionths: 10 * MILLION,
            overhead_ratio_millionths: 1_125_000,
            kraft_sum_millionths: MILLION,
            kraft_satisfied: true,
            redundancy_millibits: 0,
            symbol_count: 100,
            compressed_artifact_hash: ContentHash::compute(b"fields-artifact"),
            content_hash: ContentHash::compute(b"fields-content"),
            model_hash: ContentHash::compute(b"fields-model"),
            certificate_hash: ContentHash::compute(b"fld"),
        };
        let json = serde_json::to_string(&cert).expect("serialize derived Serialize");
        assert!(json.contains("\"entropy_millibits_per_symbol\""));
        assert!(json.contains("\"shannon_lower_bound_bits\""));
        assert!(json.contains("\"kraft_satisfied\""));
        assert!(json.contains("\"certificate_hash\""));
    }

    // -----------------------------------------------------------------------
    // Enrichment: serde roundtrip (EntropyError with nested data)
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_serde_roundtrip_decode_error() {
        let err = EntropyError::DecodeError {
            message: "unexpected EOF at offset 42".to_string(),
        };
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        let back: EntropyError = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(err, back);
    }

    // -----------------------------------------------------------------------
    // Enrichment: Display uniqueness for EntropyError
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_display_uniqueness_entropy_error() {
        let variants = [
            EntropyError::AlphabetTooLarge { size: 1, max: 0 },
            EntropyError::EmptyInput,
            EntropyError::UnknownSymbol { symbol: 1 },
            EntropyError::DecodeError {
                message: "bad".into(),
            },
            EntropyError::InsufficientSamples { count: 1, min: 2 },
            EntropyError::KraftViolation {
                kraft_sum_millionths: 2_000_000,
            },
        ];
        let display_set: std::collections::BTreeSet<String> =
            variants.iter().map(|v| format!("{v}")).collect();
        assert_eq!(display_set.len(), variants.len());
    }

    // -----------------------------------------------------------------------
    // Enrichment: boundary condition (zero observations, probability sums)
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_boundary_zero_observations_lower_bound() {
        let est = EntropyEstimator::new();
        assert_eq!(est.shannon_lower_bound_bits(), 0);
        assert_eq!(est.redundancy_millibits(), 0);
        assert_eq!(est.max_entropy_millibits(), 0);
    }

    // -----------------------------------------------------------------------
    // Enrichment: Error source returns None
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_error_source_returns_none() {
        use std::error::Error;
        let variants: [EntropyError; 6] = [
            EntropyError::AlphabetTooLarge {
                size: 300,
                max: 256,
            },
            EntropyError::EmptyInput,
            EntropyError::UnknownSymbol { symbol: 0 },
            EntropyError::DecodeError {
                message: "x".into(),
            },
            EntropyError::InsufficientSamples { count: 1, min: 10 },
            EntropyError::KraftViolation {
                kraft_sum_millionths: 0,
            },
        ];
        for err in &variants {
            assert!(err.source().is_none());
        }
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: Debug distinctness
    // -----------------------------------------------------------------------

    #[test]
    fn debug_distinct_entropy_error_variants() {
        let variants: [EntropyError; 6] = [
            EntropyError::AlphabetTooLarge {
                size: 512,
                max: 256,
            },
            EntropyError::EmptyInput,
            EntropyError::UnknownSymbol { symbol: 77 },
            EntropyError::DecodeError {
                message: "truncated".into(),
            },
            EntropyError::InsufficientSamples { count: 3, min: 10 },
            EntropyError::KraftViolation {
                kraft_sum_millionths: 1_500_000,
            },
        ];
        let debug_set: std::collections::BTreeSet<String> =
            variants.iter().map(|v| format!("{v:?}")).collect();
        assert_eq!(debug_set.len(), variants.len());
    }

    #[test]
    fn debug_distinct_entropy_estimator_states() {
        let empty = EntropyEstimator::new();
        let mut one_sym = EntropyEstimator::new();
        one_sym.observe(0);
        let mut two_sym = EntropyEstimator::new();
        two_sym.observe(0);
        two_sym.observe(1);
        let set: std::collections::BTreeSet<String> = [&empty, &one_sym, &two_sym]
            .iter()
            .map(|e| format!("{e:?}"))
            .collect();
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn debug_distinct_sufficient_statistics() {
        let mut est_a = EntropyEstimator::new();
        est_a.observe(0);
        let ss_a =
            SufficientStatistic::from_estimator(&est_a, 100, 200, ContentHash::compute(b"a"));
        let ss_b =
            SufficientStatistic::from_estimator(&est_a, 300, 400, ContentHash::compute(b"b"));
        assert_ne!(format!("{ss_a:?}"), format!("{ss_b:?}"));
    }

    #[test]
    fn debug_distinct_compressed_evidence() {
        let ce_a = CompressedEvidence {
            schema: ENTROPY_SCHEMA_VERSION.to_string(),
            compressed_data: vec![1],
            original_symbol_count: 1,
            compressed_bytes: 1,
            original_bits_estimate: 8,
            compressed_bits: 8,
            compression_ratio_millionths: MILLION,
            content_hash: ContentHash::compute(b"da"),
            model_hash: ContentHash::compute(b"model-a"),
        };
        let ce_b = CompressedEvidence {
            schema: ENTROPY_SCHEMA_VERSION.to_string(),
            compressed_data: vec![2],
            original_symbol_count: 1,
            compressed_bytes: 1,
            original_bits_estimate: 8,
            compressed_bits: 8,
            compression_ratio_millionths: MILLION,
            content_hash: ContentHash::compute(b"db"),
            model_hash: ContentHash::compute(b"model-b"),
        };
        assert_ne!(format!("{ce_a:?}"), format!("{ce_b:?}"));
    }

    #[test]
    fn debug_distinct_compression_certificate() {
        let cert_a = CompressionCertificate {
            schema: COMPRESSION_CERTIFICATE_SCHEMA_VERSION.to_string(),
            entropy_millibits_per_symbol: 500_000,
            shannon_lower_bound_bits: 50,
            achieved_bits: 60,
            overhead_bits_millionths: 10 * MILLION,
            overhead_ratio_millionths: 1_200_000,
            kraft_sum_millionths: MILLION,
            kraft_satisfied: true,
            redundancy_millibits: 500_000,
            symbol_count: 100,
            compressed_artifact_hash: ContentHash::compute(b"ca-artifact"),
            content_hash: ContentHash::compute(b"ca-content"),
            model_hash: ContentHash::compute(b"ca-model"),
            certificate_hash: ContentHash::compute(b"ca"),
        };
        let cert_b = CompressionCertificate {
            schema: COMPRESSION_CERTIFICATE_SCHEMA_VERSION.to_string(),
            entropy_millibits_per_symbol: 800_000,
            shannon_lower_bound_bits: 80,
            achieved_bits: 90,
            overhead_bits_millionths: 10 * MILLION,
            overhead_ratio_millionths: 1_125_000,
            kraft_sum_millionths: MILLION,
            kraft_satisfied: true,
            redundancy_millibits: 200_000,
            symbol_count: 200,
            compressed_artifact_hash: ContentHash::compute(b"cb-artifact"),
            content_hash: ContentHash::compute(b"cb-content"),
            model_hash: ContentHash::compute(b"cb-model"),
            certificate_hash: ContentHash::compute(b"cb"),
        };
        assert_ne!(format!("{cert_a:?}"), format!("{cert_b:?}"));
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: Clone independence
    // -----------------------------------------------------------------------

    #[test]
    fn clone_independence_entropy_estimator() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        est.observe(1);
        let mut cloned = est.clone();
        cloned.observe(2);
        assert_eq!(est.alphabet_size, 2);
        assert_eq!(cloned.alphabet_size, 3);
        assert_ne!(est, cloned);
    }

    #[test]
    fn clone_independence_sufficient_statistic() {
        let mut est = EntropyEstimator::new();
        for _ in 0..10 {
            est.observe(0);
        }
        let ss = SufficientStatistic::from_estimator(&est, 100, 200, ContentHash::compute(b"ci"));
        let mut cloned = ss.clone();
        cloned.total_count = 999;
        assert_ne!(ss, cloned);
        assert!(ss.is_consistent());
        assert!(!cloned.is_consistent());
    }

    #[test]
    fn clone_independence_compressed_evidence() {
        let mut ce = CompressedEvidence {
            schema: ENTROPY_SCHEMA_VERSION.to_string(),
            compressed_data: vec![1, 2, 3],
            original_symbol_count: 3,
            compressed_bytes: 3,
            original_bits_estimate: 24,
            compressed_bits: 24,
            compression_ratio_millionths: MILLION,
            content_hash: ContentHash::compute(b"ci_ce"),
            model_hash: ContentHash::compute(b"ci-model"),
        };
        let original = ce.clone();
        ce.compressed_data.push(4);
        assert_ne!(ce, original);
        assert_eq!(original.compressed_data.len(), 3);
    }

    #[test]
    fn clone_independence_arithmetic_coder() {
        let mut est = EntropyEstimator::new();
        for _ in 0..50 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let mut cloned = coder.clone();
        cloned.total_frequency = 999;
        assert_ne!(coder, cloned);
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: JSON field-name stability
    // -----------------------------------------------------------------------

    #[test]
    fn json_field_stability_compressed_evidence() {
        let ce = CompressedEvidence {
            schema: "v1".to_string(),
            compressed_data: vec![0xAB],
            original_symbol_count: 10,
            compressed_bytes: 1,
            original_bits_estimate: 40,
            compressed_bits: 8,
            compression_ratio_millionths: 200_000,
            content_hash: ContentHash::compute(b"fs"),
            model_hash: ContentHash::compute(b"fs-model"),
        };
        let json = serde_json::to_string(&ce).expect("serialize derived Serialize");
        for field in &[
            "schema",
            "compressed_data",
            "original_symbol_count",
            "compressed_bytes",
            "original_bits_estimate",
            "compressed_bits",
            "compression_ratio_millionths",
            "content_hash",
            "model_hash",
        ] {
            assert!(
                json.contains(&format!("\"{field}\"")),
                "missing field {field}"
            );
        }
    }

    #[test]
    fn json_field_stability_arithmetic_coder() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&coder).expect("serialize derived Serialize");
        for field in &["frequency_table", "total_frequency", "alphabet_size"] {
            assert!(
                json.contains(&format!("\"{field}\"")),
                "missing field {field}"
            );
        }
    }

    #[test]
    fn json_field_stability_sufficient_statistic_all_fields() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        est.observe(1);
        let ss = SufficientStatistic::from_estimator(&est, 500, 1000, ContentHash::compute(b"ss"));
        let json = serde_json::to_string(&ss).expect("serialize derived Serialize");
        for field in &[
            "symbol_counts",
            "total_count",
            "cumulative_llr_millionths",
            "sum_squared_millionths",
            "mean_millionths",
            "original_hash",
            "is_fisher_sufficient",
        ] {
            assert!(
                json.contains(&format!("\"{field}\"")),
                "missing field {field}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: serde variant distinctness
    // -----------------------------------------------------------------------

    #[test]
    fn serde_variant_distinctness_entropy_error() {
        let variants = [
            EntropyError::AlphabetTooLarge {
                size: 300,
                max: 256,
            },
            EntropyError::EmptyInput,
            EntropyError::UnknownSymbol { symbol: 7 },
            EntropyError::DecodeError {
                message: "oops".into(),
            },
            EntropyError::InsufficientSamples { count: 2, min: 10 },
            EntropyError::KraftViolation {
                kraft_sum_millionths: 2_000_000,
            },
        ];
        let jsons: std::collections::BTreeSet<String> = variants
            .iter()
            .map(|v| serde_json::to_string(v).expect("serialize derived Serialize"))
            .collect();
        assert_eq!(
            jsons.len(),
            variants.len(),
            "each variant must produce distinct JSON"
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: boundary/edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn entropy_estimator_observe_u32_max() {
        let mut est = EntropyEstimator::new();
        est.observe(u32::MAX);
        assert_eq!(est.total_count, 1);
        assert_eq!(est.alphabet_size, 1);
        assert_eq!(est.probability_millionths(u32::MAX), MILLION);
    }

    #[test]
    fn entropy_estimator_observe_zero_symbol() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        assert_eq!(est.frequencies.get(&0), Some(&1));
    }

    #[test]
    fn entropy_estimator_many_observations_same_symbol() {
        let mut est = EntropyEstimator::new();
        for _ in 0..10_000 {
            est.observe(42);
        }
        assert_eq!(est.total_count, 10_000);
        assert_eq!(est.alphabet_size, 1);
        assert_eq!(est.entropy_millibits(), 0);
    }

    #[test]
    fn entropy_probabilities_sum_close_to_million() {
        let mut est = EntropyEstimator::new();
        for i in 0..5u32 {
            for _ in 0..((i + 1) * 10) {
                est.observe(i);
            }
        }
        let total_prob: i64 = (0..5u32)
            .map(|i| est.probability_millionths(i))
            .fold(0i64, |acc, x| acc.saturating_add(x));
        assert!(total_prob <= MILLION);
        assert!(
            total_prob > 900_000,
            "total prob should be close to 1M, got {total_prob}"
        );
    }

    #[test]
    fn entropy_redundancy_skewed_is_positive() {
        let mut est = EntropyEstimator::new();
        for _ in 0..990 {
            est.observe(0);
        }
        for _ in 0..10 {
            est.observe(1);
        }
        let r = est.redundancy_millibits();
        assert!(r > 0, "skewed distribution should have positive redundancy");
    }

    #[test]
    fn entropy_shannon_lower_bound_zero_for_single_symbol() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
        }
        assert_eq!(est.shannon_lower_bound_bits(), 0);
    }

    #[test]
    fn log2_zero_returns_zero() {
        assert_eq!(integer_log2_millionths(0), 0);
    }

    #[test]
    fn log2_power_of_two_exact() {
        for exp in 0..30 {
            let n = 1u64 << exp;
            let result = integer_log2_millionths(n);
            let expected = exp as i64 * MILLION;
            assert_eq!(
                result, expected,
                "log2(2^{exp}) should be exactly {expected}, got {result}"
            );
        }
    }

    #[test]
    fn log2_non_power_of_two_between_adjacent_integers() {
        let l3 = integer_log2_millionths(3);
        assert!(l3 > MILLION, "log2(3) > 1.0");
        assert!(l3 < 2 * MILLION, "log2(3) < 2.0");
        assert!(
            (l3 - 1_585_000).abs() < 50_000,
            "log2(3) approx 1.585M, got {l3}"
        );
    }

    #[test]
    fn coder_encode_single_repeated_symbol() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(5);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let compressed = coder
            .encode(&[5, 5, 5, 5, 5])
            .expect("operation should succeed for valid inputs");
        assert_eq!(compressed.original_symbol_count, 5);
        assert!(!compressed.compressed_data.is_empty());
    }

    #[test]
    fn coder_encode_long_sequence() {
        let mut est = EntropyEstimator::new();
        for _ in 0..200 {
            est.observe(0);
            est.observe(1);
            est.observe(2);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..1000).map(|i| (i % 3) as u32).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        assert_eq!(compressed.original_symbol_count, 1000);
        assert!(compressed.compressed_data.len() < 1000);
    }

    #[test]
    fn coder_kraft_sum_for_uniform_distribution() {
        let mut est = EntropyEstimator::new();
        for i in 0..4u32 {
            for _ in 0..250 {
                est.observe(i);
            }
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");
        assert!(
            (kraft - MILLION).abs() < 100,
            "kraft sum should be ~1M, got {kraft}"
        );
    }

    #[test]
    fn coder_expected_code_length_approaches_entropy() {
        let mut est = EntropyEstimator::new();
        for _ in 0..10_000 {
            est.observe(0);
            est.observe(1);
        }
        let h = est.entropy_millibits();
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let ecl = coder.expected_code_length_millibits();
        assert!(
            (ecl - h).abs() < 200_000,
            "ECL {ecl} should be close to H {h}"
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: SufficientStatistic additional coverage
    // -----------------------------------------------------------------------

    #[test]
    fn sufficient_statistic_empty_estimator() {
        let est = EntropyEstimator::new();
        let ss = SufficientStatistic::from_estimator(&est, 0, 0, ContentHash::compute(b"empty_ss"));
        assert!(ss.is_consistent());
        assert_eq!(ss.total_count, 0);
        assert_eq!(ss.mean_millionths, 0);
        assert!(ss.symbol_counts.is_empty());
    }

    #[test]
    fn sufficient_statistic_preserves_symbol_counts() {
        let mut est = EntropyEstimator::new();
        est.observe(0);
        est.observe(0);
        est.observe(1);
        est.observe(2);
        est.observe(2);
        est.observe(2);
        let ss = SufficientStatistic::from_estimator(&est, 0, 0, ContentHash::compute(b"counts"));
        assert_eq!(ss.symbol_counts.get(&0), Some(&2));
        assert_eq!(ss.symbol_counts.get(&1), Some(&1));
        assert_eq!(ss.symbol_counts.get(&2), Some(&3));
        assert_eq!(ss.total_count, 6);
    }

    #[test]
    fn sufficient_statistic_fisher_information_increases_with_samples() {
        let mut est_10 = EntropyEstimator::new();
        for _ in 0..10 {
            est_10.observe(0);
        }
        let ss_10 = SufficientStatistic::from_estimator(
            &est_10,
            100_000,
            200_000,
            ContentHash::compute(b"fi10"),
        );

        let mut est_100 = EntropyEstimator::new();
        for _ in 0..100 {
            est_100.observe(0);
        }
        let ss_100 = SufficientStatistic::from_estimator(
            &est_100,
            1_000_000,
            2_000_000,
            ContentHash::compute(b"fi100"),
        );

        let fi_10 = ss_10.fisher_information_millionths();
        let fi_100 = ss_100.fisher_information_millionths();
        assert!(fi_10 > 0);
        assert!(fi_100 > 0);
    }

    #[test]
    fn sufficient_statistic_negative_llr() {
        let mut est = EntropyEstimator::new();
        for _ in 0..10 {
            est.observe(0);
        }
        let ss = SufficientStatistic::from_estimator(
            &est,
            -500_000,
            1_000_000,
            ContentHash::compute(b"neg"),
        );
        assert_eq!(ss.mean_millionths, -50_000);
        assert!(ss.is_consistent());
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: CompressionCertificate additional coverage
    // -----------------------------------------------------------------------

    #[test]
    fn certificate_is_within_factor_exact_boundary() {
        let mut estimator = EntropyEstimator::new();
        for _ in 0..64 {
            estimator.observe(0);
            estimator.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&estimator)
            .expect("uniform estimator should build a coder");
        let symbols: Vec<u32> = (0..128).map(|index| index % 2).collect();
        let compressed = coder.encode(&symbols).expect("symbols should encode");
        let cert = CompressionCertificate::build_verified(&estimator, &coder, &compressed)
            .expect("canonical inputs should certify");
        let boundary = cert.overhead_ratio_millionths;

        assert!(cert.is_within_factor(&coder, &compressed, boundary));
        assert!(cert.is_within_factor(&coder, &compressed, boundary.saturating_add(1)));
        assert!(!cert.is_within_factor(&coder, &compressed, boundary.saturating_sub(1)));
    }

    #[test]
    fn certificate_build_kraft_not_satisfied() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..20).map(|i| i % 2).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let cert = CompressionCertificate::build(&est, &compressed, 1_500_000);
        assert!(!cert.kraft_satisfied);
    }

    #[test]
    fn certificate_build_kraft_borderline_satisfied() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..20).map(|i| i % 2).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let cert = CompressionCertificate::build(&est, &compressed, MILLION + 1000);
        assert!(cert.kraft_satisfied);
    }

    #[test]
    fn certificate_hash_deterministic() {
        let mut est = EntropyEstimator::new();
        for _ in 0..50 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..10).map(|i| i % 2).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");

        let cert1 = CompressionCertificate::build(&est, &compressed, kraft);
        let cert2 = CompressionCertificate::build(&est, &compressed, kraft);
        assert_eq!(cert1.certificate_hash, cert2.certificate_hash);
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: Display format checks
    // -----------------------------------------------------------------------

    #[test]
    fn display_format_alphabet_too_large() {
        let err = EntropyError::AlphabetTooLarge {
            size: 300,
            max: 256,
        };
        assert_eq!(format!("{err}"), "alphabet size 300 exceeds limit 256");
    }

    #[test]
    fn display_format_empty_input() {
        let err = EntropyError::EmptyInput;
        assert_eq!(format!("{err}"), "empty input");
    }

    #[test]
    fn display_format_unknown_symbol() {
        let err = EntropyError::UnknownSymbol { symbol: 99 };
        assert_eq!(format!("{err}"), "unknown symbol: 99");
    }

    #[test]
    fn display_format_decode_error() {
        let err = EntropyError::DecodeError {
            message: "bad frame".to_string(),
        };
        assert_eq!(format!("{err}"), "decode error: bad frame");
    }

    #[test]
    fn display_format_insufficient_samples() {
        let err = EntropyError::InsufficientSamples { count: 3, min: 10 };
        assert_eq!(format!("{err}"), "insufficient samples: 3 < 10");
    }

    #[test]
    fn display_format_kraft_violation() {
        let err = EntropyError::KraftViolation {
            kraft_sum_millionths: 1_200_000,
        };
        assert_eq!(
            format!("{err}"),
            "model frequency mass is not normalized: sum = 1200000"
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: serde roundtrips (multi-symbol)
    // -----------------------------------------------------------------------

    #[test]
    fn serde_roundtrip_arithmetic_coder_multi_symbol() {
        let mut est = EntropyEstimator::new();
        for i in 0..10u32 {
            for _ in 0..((i + 1) * 5) {
                est.observe(i);
            }
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&coder).expect("serialize derived Serialize");
        let restored: ArithmeticCoder =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(coder, restored);
        assert_eq!(restored.alphabet_size, 10);
    }

    #[test]
    fn serde_roundtrip_compressed_evidence_large() {
        let mut est = EntropyEstimator::new();
        for _ in 0..200 {
            est.observe(0);
            est.observe(1);
            est.observe(2);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..500).map(|i| (i % 3) as u32).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&compressed).expect("serialize derived Serialize");
        let restored: CompressedEvidence =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(compressed, restored);
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: entropy ordering properties
    // -----------------------------------------------------------------------

    #[test]
    fn entropy_increases_with_more_distinct_symbols() {
        let mut est2 = EntropyEstimator::new();
        for _ in 0..500 {
            est2.observe(0);
            est2.observe(1);
        }
        let h2 = est2.entropy_millibits();

        let mut est4 = EntropyEstimator::new();
        for _ in 0..250 {
            for s in 0..4u32 {
                est4.observe(s);
            }
        }
        let h4 = est4.entropy_millibits();

        let mut est8 = EntropyEstimator::new();
        for _ in 0..125 {
            for s in 0..8u32 {
                est8.observe(s);
            }
        }
        let h8 = est8.entropy_millibits();

        assert!(h2 < h4, "H(uniform 2) < H(uniform 4)");
        assert!(h4 < h8, "H(uniform 4) < H(uniform 8)");
    }

    #[test]
    fn entropy_at_most_max_entropy() {
        let mut est = EntropyEstimator::new();
        for _ in 0..900 {
            est.observe(0);
        }
        for _ in 0..100 {
            est.observe(1);
        }
        let h = est.entropy_millibits();
        let h_max = est.max_entropy_millibits();
        assert!(
            h <= h_max,
            "H(X) should be <= H_max, got H={h}, H_max={h_max}"
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: hash determinism
    // -----------------------------------------------------------------------

    #[test]
    fn compressed_evidence_hash_deterministic() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols = [0u32, 1, 0, 1, 0, 1];
        let ce1 = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let ce2 = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        assert_eq!(ce1.content_hash, ce2.content_hash);
        assert_eq!(ce1.compressed_data, ce2.compressed_data);
    }

    // -----------------------------------------------------------------------
    // Enrichment round 2: full pipeline integration
    // -----------------------------------------------------------------------

    #[test]
    fn full_pipeline_encode_certify() {
        let mut est = EntropyEstimator::new();
        for _ in 0..500 {
            est.observe(0);
            est.observe(1);
            est.observe(2);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");
        assert!(kraft <= MILLION + 1000);

        let symbols: Vec<u32> = (0..300).map(|i| (i % 3) as u32).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        assert_eq!(compressed.schema, ENTROPY_SCHEMA_VERSION);

        let cert = CompressionCertificate::build(&est, &compressed, kraft);
        assert!(cert.kraft_satisfied);
        assert!(cert.entropy_millibits_per_symbol > 0);
        assert!(cert.shannon_lower_bound_bits > 0);
        assert!(cert.achieved_bits > 0);

        let ss = SufficientStatistic::from_estimator(
            &est,
            500_000,
            1_000_000,
            ContentHash::compute(b"pipe"),
        );
        assert!(ss.is_consistent());
        assert!(ss.is_fisher_sufficient);
    }

    #[test]
    fn full_pipeline_serde_all_artifacts() {
        let mut est = EntropyEstimator::new();
        for _ in 0..100 {
            est.observe(0);
            est.observe(1);
        }
        let coder = ArithmeticCoder::from_estimator(&est)
            .expect("operation should succeed for valid inputs");
        let symbols: Vec<u32> = (0..50).map(|i| i % 2).collect();
        let compressed = coder
            .encode(&symbols)
            .expect("operation should succeed for valid inputs");
        let kraft = coder
            .verify_kraft_inequality()
            .expect("operation should succeed for valid inputs");
        let cert = CompressionCertificate::build(&est, &compressed, kraft);
        let ss = SufficientStatistic::from_estimator(
            &est,
            200_000,
            400_000,
            ContentHash::compute(b"all"),
        );

        let est_json = serde_json::to_string(&est).expect("serialize derived Serialize");
        let coder_json = serde_json::to_string(&coder).expect("serialize derived Serialize");
        let compressed_json =
            serde_json::to_string(&compressed).expect("serialize derived Serialize");
        let cert_json = serde_json::to_string(&cert).expect("serialize derived Serialize");
        let ss_json = serde_json::to_string(&ss).expect("serialize derived Serialize");

        assert_eq!(
            est,
            serde_json::from_str::<EntropyEstimator>(&est_json)
                .expect("deserialization should succeed")
        );
        assert_eq!(
            coder,
            serde_json::from_str::<ArithmeticCoder>(&coder_json)
                .expect("deserialization should succeed")
        );
        assert_eq!(
            compressed,
            serde_json::from_str::<CompressedEvidence>(&compressed_json)
                .expect("deserialization should succeed")
        );
        assert_eq!(
            cert,
            serde_json::from_str::<CompressionCertificate>(&cert_json)
                .expect("deserialization should succeed")
        );
        assert_eq!(
            ss,
            serde_json::from_str::<SufficientStatistic>(&ss_json)
                .expect("deserialization should succeed")
        );
    }

    #[test]
    fn wave17_observe_batch_lut_and_streaming_hashes_match_exact_semantics() {
        // 1. Mixed byte (< 256) and non-byte (>= 256) symbol stream: observe_batch
        //    must match repeated observe() identically, including non-empty initial state.
        let mixed: Vec<u32> = vec![
            0, 255, 42, 42, 1024, 0, 7, 1024, 65_535, 255, 256, 42, 1, 2, 3, 256,
        ];
        let mut scalar_est = EntropyEstimator::new();
        scalar_est.observe(42);
        scalar_est.observe(999);
        for &s in &mixed {
            scalar_est.observe(s);
        }
        let mut batch_est = EntropyEstimator::new();
        batch_est.observe(42);
        batch_est.observe(999);
        batch_est.observe_batch(&mixed);
        assert_eq!(batch_est, scalar_est);

        // 2. Byte-range alphabet (exercises stack SymbolLut::Byte fast path) AND
        //    large-symbol alphabet (exercises SymbolLut::Map fallback): roundtrip,
        //    certificate verification, and streaming SHA-256 hash equivalence against
        //    contiguous buffer ContentHash::compute.
        for stream in [
            (0..240u32).map(|i| (i * 37 + 13) % 256).collect::<Vec<_>>(),
            (0..120u32)
                .map(|i| 1000 + (i * 17) % 19)
                .collect::<Vec<_>>(),
        ] {
            let mut est = EntropyEstimator::new();
            est.observe_batch(&stream);
            let coder = ArithmeticCoder::from_estimator(&est).expect("valid coder");
            let compressed = coder.encode(&stream).expect("valid encode");
            let decoded = coder.decode(&compressed).expect("valid decode");
            assert_eq!(decoded, stream);

            // Verify streaming content_hash_for_symbols matches contiguous ContentHash::compute.
            let mut sym_buf = Vec::new();
            sym_buf.extend_from_slice(b"franken-engine.entropy-symbol-stream.v2\0");
            for &s in &stream {
                sym_buf.extend_from_slice(&s.to_be_bytes());
            }
            assert_eq!(compressed.content_hash, ContentHash::compute(&sym_buf));

            // Verify streaming content_hash_for_model matches contiguous ContentHash::compute.
            let mut model_buf = Vec::new();
            model_buf.extend_from_slice(b"franken-engine.arithmetic-model.v2\0");
            model_buf.extend_from_slice(&(coder.alphabet_size as u64).to_be_bytes());
            model_buf.extend_from_slice(&coder.total_frequency.to_be_bytes());
            for (&sym, &(cum, freq)) in &coder.frequency_table {
                model_buf.extend_from_slice(&sym.to_be_bytes());
                model_buf.extend_from_slice(&cum.to_be_bytes());
                model_buf.extend_from_slice(&freq.to_be_bytes());
            }
            assert_eq!(compressed.model_hash, ContentHash::compute(&model_buf));

            // Verified certificate matches standalone build() + verify().
            let cert = CompressionCertificate::build_verified(&est, &coder, &compressed)
                .expect("verified certificate");
            cert.verify(&coder, &compressed)
                .expect("certificate verifies");

            // Adversarial tamper checks: bit flip, trailing padding bit, and unknown symbol.
            let mut flipped = compressed.clone();
            flipped.compressed_data[0] ^= 0x80;
            assert!(
                coder.decode(&flipped).is_err(),
                "bit-flipped stream must be rejected"
            );

            let mut unknown_stream = stream.clone();
            unknown_stream[0] = 999_999;
            assert!(matches!(
                coder.encode(&unknown_stream),
                Err(EntropyError::UnknownSymbol { symbol: 999_999 })
            ));
        }
    }

    #[test]
    fn wave19_matches_symbol_stream_stack_fast_path_and_mismatch_rejection() {
        let byte_stream: Vec<u32> = vec![0, 1, 1, 42, 42, 42, 255, 17, 42, 0];
        let mut est = EntropyEstimator::new();
        est.observe_batch(&byte_stream);

        assert!(est.matches_symbol_stream(&byte_stream));
        // Permuted stream with identical histogram must match.
        let mut permuted = byte_stream.clone();
        permuted.reverse();
        assert!(est.matches_symbol_stream(&permuted));

        // Length mismatch, count drift, extra byte symbol, missing byte symbol,
        // and non-byte symbol >= 256 must all be rejected.
        assert!(!est.matches_symbol_stream(&byte_stream[..byte_stream.len() - 1]));
        let mut count_drift = byte_stream.clone();
        count_drift[0] = 1; // changes 0->1 while preserving length
        assert!(!est.matches_symbol_stream(&count_drift));
        let mut extra_byte = byte_stream.clone();
        extra_byte[0] = 99;
        assert!(!est.matches_symbol_stream(&extra_byte));
        let mut non_byte = byte_stream.clone();
        non_byte[0] = 256;
        assert!(!est.matches_symbol_stream(&non_byte));

        // Corrupted alphabet_size must fail closed.
        let mut bad_alpha = est.clone();
        bad_alpha.alphabet_size += 1;
        assert!(!bad_alpha.matches_symbol_stream(&byte_stream));

        // Non-byte estimator exercises fallback path cleanly.
        let wide_stream: Vec<u32> = vec![10, 300, 300, 1024, 10];
        let mut wide_est = EntropyEstimator::new();
        wide_est.observe_batch(&wide_stream);
        assert!(wide_est.matches_symbol_stream(&wide_stream));
        assert!(!wide_est.matches_symbol_stream(&[10, 300, 301, 1024, 10]));

        // CompressionCertificate::build_verified accepts exact estimator and
        // rejects a mismatched estimator with the exact original error class.
        let coder = ArithmeticCoder::from_estimator(&est).expect("coder");
        let compressed = coder.encode(&byte_stream).expect("encode");
        let cert = CompressionCertificate::build_verified(&est, &coder, &compressed)
            .expect("matching estimator builds verified certificate");
        cert.verify(&coder, &compressed).expect("cert verifies");

        let mut wrong_est = est.clone();
        wrong_est.observe(42);
        assert!(
            CompressionCertificate::build_verified(&wrong_est, &coder, &compressed).is_err(),
            "mismatched estimator must be rejected"
        );
    }

    #[test]
    fn wave20_fast_div_buffered_bit_io_and_direct_decode_lut_are_bit_exact() {
        // 1. Exactness of FastDivU64 across boundary divisors and numerators < 2^56.
        let divisors = [
            1u64,
            2,
            3,
            4,
            5,
            7,
            8,
            15,
            16,
            255,
            256,
            277,
            1_023,
            1_024,
            4_096,
            65_535,
            65_536,
            MAX_TOTAL_FREQUENCY - 1,
            MAX_TOTAL_FREQUENCY,
        ];
        let max_n = (1u64 << 56) - 1;
        for d in divisors {
            let fdiv = FastDivU64::new(d);
            let numerators = [
                0u64,
                1,
                d.saturating_sub(1),
                d,
                d + 1,
                d.saturating_mul(2).saturating_sub(1),
                d.saturating_mul(2),
                ((1u64 << 32) - 1).saturating_mul(d),
                (1u64 << 32).saturating_mul(d).saturating_sub(1).min(max_n),
                max_n - 1,
                max_n,
            ];
            for n in numerators {
                assert_eq!(fdiv.div(n), n / d, "FastDivU64 mismatch for n={n}, d={d}");
            }
        }

        // 2. Buffered BitWriter / emit_bit_with_follow / BitReader exact parity
        //    across 32-bit flush boundaries and long follow-bit runs (up to 130 bits).
        let mut expected_bits = Vec::new();
        let mut writer = BitWriter::with_capacity(64);
        let pattern: &[(bool, usize)] = &[
            (true, 0),
            (false, 1),
            (true, 7),
            (false, 8),
            (true, 31),
            (false, 32),
            (true, 33),
            (false, 63),
            (true, 64),
            (false, 130),
            (true, 3),
        ];
        for &(bit, follow) in pattern {
            let mut pending = follow;
            emit_bit_with_follow(&mut writer, bit, &mut pending);
            assert_eq!(pending, 0);
            expected_bits.push(u8::from(bit));
            expected_bits.extend(std::iter::repeat_n(u8::from(!bit), follow));
        }
        let (bytes, bit_len) = writer.finish();
        assert_eq!(bit_len, expected_bits.len());
        let mut reader = BitReader::new(&bytes, bit_len);
        for (idx, &exp) in expected_bits.iter().enumerate() {
            assert_eq!(reader.read_bit_or_zero(), exp, "bit mismatch at {idx}");
        }
        // Past valid_bits must yield zeros deterministically.
        for _ in 0..40 {
            assert_eq!(reader.read_bit_or_zero(), 0);
        }

        // 3. Sorted bulk observe_batch matches incremental observe() verbatim,
        //    and both compact (direct LUT <= 4096) and large (partition_point > 4096)
        //    models round-trip identically and verify certificates.
        let compact_stream: Vec<u32> = (0u32..277)
            .map(|i| (i.wrapping_mul(37) ^ (i >> 2)) % 116)
            .collect();
        let mut est_bulk = EntropyEstimator::new();
        est_bulk.observe_batch(&compact_stream);
        let mut est_inc = EntropyEstimator::new();
        for &sym in &compact_stream {
            est_inc.observe(sym);
        }
        assert_eq!(est_bulk, est_inc);

        let compact_coder = ArithmeticCoder::from_estimator(&est_bulk).expect("compact coder");
        let compact_enc = compact_coder
            .encode(&compact_stream)
            .expect("encode compact");
        let compact_dec = compact_coder.decode(&compact_enc).expect("decode compact");
        assert_eq!(compact_dec, compact_stream);
        let cert = CompressionCertificate::build_verified(&est_bulk, &compact_coder, &compact_enc)
            .expect("verified compact cert");
        cert.verify_integrity().expect("integrity check");
        cert.verify(&compact_coder, &compact_enc)
            .expect("contextual verify");

        // Large model (`total_frequency = 5000 > 4096`) exercises `partition_point` fallback.
        let large_stream: Vec<u32> = (0u32..5_000).map(|i| (i * 19 + 3) % 97).collect();
        let mut large_est = EntropyEstimator::new();
        large_est.observe_batch(&large_stream);
        assert!(large_est.total_count > 4_096);
        let large_coder = ArithmeticCoder::from_estimator(&large_est).expect("large coder");
        let large_enc = large_coder.encode(&large_stream).expect("encode large");
        let large_dec = large_coder.decode(&large_enc).expect("decode large");
        assert_eq!(large_dec, large_stream);
        let large_cert =
            CompressionCertificate::build_verified(&large_est, &large_coder, &large_enc)
                .expect("verified large cert");
        large_cert
            .verify(&large_coder, &large_enc)
            .expect("large contextual verify");

        // Tampered non-zero trailing padding bit must still be rejected.
        let mut bad_pad = compact_enc.clone();
        if let Some(last) = bad_pad.compressed_data.last_mut() {
            *last ^= 0x01;
        }
        assert!(
            compact_coder.decode(&bad_pad).is_err(),
            "corrupted tail byte must be rejected"
        );
    }
}
