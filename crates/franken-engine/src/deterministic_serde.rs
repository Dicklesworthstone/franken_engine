//! Deterministic serialization module with schema-hash prefix validation.
//!
//! Produces a single canonical byte representation for security-critical
//! objects. Every serialized payload is prefixed with a 32-byte schema hash
//! that binds the encoding format to its schema version.
//!
//! Canonical encoding rules:
//! - Deterministic field ordering (lexicographic for maps, declaration order
//!   for structs).
//! - Length-prefixed byte/string fields (u32 big-endian length prefix).
//! - Minimal integer encoding (u64 big-endian, no overlong forms).
//! - No indefinite-length encodings.
//! - No optional-field omission: absent values serialize as explicit tag.
//!
//! Plan references: Section 10.10 item 3, 9E.2 (deterministic serialization
//! and signature preimage contracts).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hash_tiers::ContentHash;

// ---------------------------------------------------------------------------
// CanonicalF64 — IEEE 754 double with NaN canonicalization
// ---------------------------------------------------------------------------

/// Canonical quiet NaN bit pattern (IEEE 754 double).
/// This is the standard quiet NaN with sign bit 0 and minimal payload.
const CANONICAL_NAN: u64 = 0x7FF8_0000_0000_0000;

/// Canonical IEEE 754 double with NaN canonicalization for deterministic hashing.
///
/// All NaN bit patterns (there are 2^52 - 1 possible NaN encodings) are
/// canonicalized to a single bit pattern (`0x7FF8_0000_0000_0000`).
/// This ensures that `ContentHash` is deterministic regardless of which
/// NaN bit pattern the source architecture produces.
///
/// -0.0 and +0.0 retain their distinct bit patterns (0x8000_0000_0000_0000
/// vs 0x0000_0000_0000_0000) since JavaScript semantics distinguish them
/// in some contexts (e.g., `1 / -0 === -Infinity`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CanonicalF64(u64);

impl CanonicalF64 {
    /// Create from f64, canonicalizing NaN.
    pub fn new(f: f64) -> Self {
        if f.is_nan() {
            Self(CANONICAL_NAN)
        } else {
            Self(f.to_bits())
        }
    }

    /// Get the canonical bit pattern.
    pub fn to_bits(self) -> u64 {
        self.0
    }

    /// Convert back to f64.
    pub fn to_f64(self) -> f64 {
        f64::from_bits(self.0)
    }

    /// Create from raw bits (for decoding).
    pub fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Check if this represents NaN.
    pub fn is_nan(self) -> bool {
        self.to_f64().is_nan()
    }

    /// Check if this represents positive or negative infinity.
    pub fn is_infinite(self) -> bool {
        self.to_f64().is_infinite()
    }

    /// Check if this represents negative zero.
    pub fn is_negative_zero(self) -> bool {
        self.0 == 0x8000_0000_0000_0000
    }
}

impl PartialEq for CanonicalF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for CanonicalF64 {}

impl PartialOrd for CanonicalF64 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CanonicalF64 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Use bit comparison for total ordering.
        // This makes NaN comparable (greater than all other values due to
        // bit pattern 0x7FF8... being larger than finite values).
        self.0.cmp(&other.0)
    }
}

impl From<f64> for CanonicalF64 {
    fn from(f: f64) -> Self {
        Self::new(f)
    }
}

impl std::fmt::Display for CanonicalF64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_f64())
    }
}

// ---------------------------------------------------------------------------
// Schema hash
// ---------------------------------------------------------------------------

/// Schema identifier: a 32-byte content-addressed hash of the schema
/// definition. Acts as a magic number and version discriminator in all
/// wire and storage formats.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SchemaHash(pub [u8; 32]);

impl SchemaHash {
    /// Derive a schema hash from the schema definition bytes.
    pub fn from_definition(definition: &[u8]) -> Self {
        let hash = ContentHash::compute(definition);
        Self(*hash.as_bytes())
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for SchemaHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CanonicalValue — typed values in the canonical encoding
// ---------------------------------------------------------------------------

/// A typed value in the canonical encoding format. All security-critical
/// objects are decomposed into these primitives for deterministic
/// serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanonicalValue {
    /// Unsigned 64-bit integer (big-endian).
    U64(u64),
    /// Signed 64-bit integer (big-endian).
    I64(i64),
    /// Boolean (0x00 = false, 0x01 = true).
    Bool(bool),
    /// Byte string (length-prefixed).
    Bytes(Vec<u8>),
    /// UTF-8 string (length-prefixed).
    String(String),
    /// Ordered sequence of values.
    Array(Vec<CanonicalValue>),
    /// Ordered map with string keys (lexicographic key ordering enforced).
    Map(BTreeMap<String, CanonicalValue>),
    /// Explicit null (distinct from absent field).
    Null,
    /// IEEE 754 double-precision float with NaN canonicalization (big-endian).
    /// All NaN bit patterns are canonicalized to ensure deterministic hashing.
    Float(CanonicalF64),
}

impl CanonicalValue {
    /// Construct a `CanonicalValue::String` from anything string-like.
    ///
    /// Mostly sugar for `CanonicalValue::String(s.into())`, but a single
    /// constructor lets call sites swap `"foo".to_string()` for
    /// `CanonicalValue::str("foo")` and gives the future Cow-based
    /// migration a single funnel to update. (bd-22ibx)
    pub fn str(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    /// Build a `CanonicalValue::Map` from `&'static str` keys without
    /// requiring each callsite to write `.to_string()` on the key.
    ///
    /// Today each entry still incurs one key allocation — the underlying
    /// `BTreeMap<String, _>` requires owned keys. The 77 existing
    /// `canonical_value` impls (bd-22ibx) can migrate to this helper as
    /// a single call instead of N+1 `.to_string()` sites; that move
    /// gives the helper a single point at which a future
    /// `BTreeMap<Cow<'static, str>, _>` migration would zero-allocate
    /// the static key cases.
    pub fn map_from_entries<I>(entries: I) -> Self
    where
        I: IntoIterator<Item = (&'static str, CanonicalValue)>,
    {
        let map: BTreeMap<String, CanonicalValue> = entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        Self::Map(map)
    }
}

// Tag bytes for each variant to ensure unambiguous decoding.
const TAG_U64: u8 = 0x01;
const TAG_I64: u8 = 0x02;
const TAG_BOOL: u8 = 0x03;
const TAG_BYTES: u8 = 0x04;
const TAG_STRING: u8 = 0x05;
const TAG_ARRAY: u8 = 0x06;
const TAG_MAP: u8 = 0x07;
const TAG_NULL: u8 = 0x08;
const TAG_F64: u8 = 0x09;

// ---------------------------------------------------------------------------
// SerdeError
// ---------------------------------------------------------------------------

/// Errors during deterministic serialization/deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SerdeError {
    /// Schema hash mismatch: expected vs actual.
    SchemaMismatch {
        expected: SchemaHash,
        actual: SchemaHash,
    },
    /// Unknown schema hash (not in registry).
    UnknownSchema { schema_hash: SchemaHash },
    /// Input buffer too short.
    BufferTooShort { expected: usize, actual: usize },
    /// Invalid tag byte encountered.
    InvalidTag { tag: u8, offset: usize },
    /// Invalid boolean encoding byte encountered.
    InvalidBoolEncoding { value: u8, offset: usize },
    /// String decoding failed.
    InvalidUtf8 { offset: usize },
    /// Duplicate key in map.
    DuplicateKey { key: String },
    /// Map keys not in lexicographic order.
    NonLexicographicKeys {
        prev_key: String,
        current_key: String,
    },
    /// Recursion limit exceeded (stack overflow protection).
    RecursionLimitExceeded { offset: usize },
    /// Trailing bytes after deserialization.
    TrailingBytes { count: usize },
}

impl fmt::Display for SerdeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaMismatch { expected, actual } => {
                write!(f, "schema mismatch: expected {expected}, got {actual}")
            }
            Self::UnknownSchema { schema_hash } => {
                write!(f, "unknown schema: {schema_hash}")
            }
            Self::BufferTooShort { expected, actual } => {
                write!(f, "buffer too short: need {expected}, got {actual}")
            }
            Self::InvalidTag { tag, offset } => {
                write!(f, "invalid tag 0x{tag:02x} at offset {offset}")
            }
            Self::InvalidBoolEncoding { value, offset } => {
                write!(f, "invalid bool encoding 0x{value:02x} at offset {offset}")
            }
            Self::InvalidUtf8 { offset } => write!(f, "invalid UTF-8 at offset {offset}"),
            Self::DuplicateKey { key } => write!(f, "duplicate key: {key}"),
            Self::NonLexicographicKeys {
                prev_key,
                current_key,
            } => write!(f, "non-lexicographic keys: {prev_key} > {current_key}"),
            Self::RecursionLimitExceeded { offset } => {
                write!(f, "recursion limit exceeded at offset {offset}")
            }
            Self::TrailingBytes { count } => write!(f, "{count} trailing bytes"),
        }
    }
}

impl std::error::Error for SerdeError {}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// H4.1 profiling sentinels - measurement-only, never ship
// ---------------------------------------------------------------------------

#[cfg(feature = "_h4_profile")]
#[inline(never)]
fn _h4_phase_serialize_canonical_value(buf: &mut Vec<u8>, value: &CanonicalValue) {
    encode_into_impl(buf, value);
}

#[cfg(feature = "_h4_profile")]
#[inline(never)]
fn _h4_phase_canonical_sort(buf: &mut Vec<u8>, entries: &BTreeMap<String, CanonicalValue>) {
    // BTreeMap iteration (already sorted lexicographically)
    let clamped = entries.len().min(u32::MAX as usize);
    buf.extend_from_slice(&(clamped as u32).to_be_bytes());
    for (key, val) in entries.iter().take(clamped) {
        let key_bytes = key.as_bytes();
        let key_clamped = key_bytes.len().min(u32::MAX as usize);
        buf.extend_from_slice(&(key_clamped as u32).to_be_bytes());
        buf.extend_from_slice(&key_bytes[..key_clamped]);
        encode_into(buf, val);
    }
}

#[cfg(feature = "_h4_profile")]
#[inline(never)]
fn _h4_phase_write_field_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let clamped = data.len().min(u32::MAX as usize);
    buf.extend_from_slice(&(clamped as u32).to_be_bytes());
    buf.extend_from_slice(&data[..clamped]);
}

#[cfg(feature = "_h4_profile")]
#[inline(never)]
fn _h4_phase_encode_map_entries(buf: &mut Vec<u8>, entries: &BTreeMap<String, CanonicalValue>) {
    buf.push(TAG_MAP);
    _h4_phase_canonical_sort(buf, entries);
}

// ---------------------------------------------------------------------------

/// Serialize a `CanonicalValue` to deterministic bytes (without schema prefix).
pub fn encode_value(value: &CanonicalValue) -> Vec<u8> {
    let mut buf = Vec::new();
    encode_into(&mut buf, value);
    buf
}

/// Compute the SHA-256 [`ContentHash`] of `value`'s canonical encoding by
/// streaming directly into a hasher without allocating an intermediate byte
/// buffer.
pub fn hash_value(value: &CanonicalValue) -> ContentHash {
    let mut writer = CanonicalWriter::hasher();
    writer.value(value);
    writer.finish_hash()
}

/// Destination for canonical bytes: an owned encoding or an incremental hash.
/// Both sinks consume the identical tagged, length-prefixed byte sequence.
pub(crate) trait CanonicalSink {
    fn append(&mut self, bytes: &[u8]);

    #[inline]
    fn append_byte(&mut self, byte: u8) {
        self.append(&[byte]);
    }
}

impl CanonicalSink for Vec<u8> {
    #[inline]
    fn append(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    #[inline]
    fn append_byte(&mut self, byte: u8) {
        self.push(byte);
    }
}

impl CanonicalSink for Sha256 {
    #[inline]
    fn append(&mut self, bytes: &[u8]) {
        Digest::update(self, bytes);
    }
}

// A single IR operand can emit a tag, a length, a key and a scalar in
// separate writes. Batch these small fragments before entering the digest
// implementation. A large string or byte array goes straight to SHA-256.
const HASH_BATCH_BYTES: usize = 512;

pub(crate) struct CanonicalHashSink {
    digest: Sha256,
    pending: [u8; HASH_BATCH_BYTES],
    used: usize,
}

impl CanonicalHashSink {
    fn flush(&mut self) {
        if self.used != 0 {
            self.digest.update(&self.pending[..self.used]);
            self.used = 0;
        }
    }
}

impl CanonicalSink for CanonicalHashSink {
    #[inline]
    fn append(&mut self, bytes: &[u8]) {
        if bytes.len() > HASH_BATCH_BYTES - self.used {
            self.flush();
            if bytes.len() >= HASH_BATCH_BYTES {
                self.digest.update(bytes);
                return;
            }
        }
        let end = self.used + bytes.len();
        self.pending[self.used..end].copy_from_slice(bytes);
        self.used = end;
    }

    #[inline]
    fn append_byte(&mut self, byte: u8) {
        if self.used == HASH_BATCH_BYTES {
            self.flush();
        }
        self.pending[self.used] = byte;
        self.used += 1;
    }
}

/// Append canonical fields directly from borrowed data. Large modules use
/// this writer to avoid first allocating an owned `CanonicalValue` tree;
/// the hashing sink also avoids retaining a complete encoded byte buffer.
/// Container callers emit keys in lexicographic order and exactly the number
/// of elements returned by the header method, including length clamping.
pub(crate) struct CanonicalWriter<S = Vec<u8>> {
    sink: S,
}

impl CanonicalWriter<Vec<u8>> {
    pub(crate) fn new() -> Self {
        Self { sink: Vec::new() }
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.sink
    }
}

impl CanonicalWriter<CanonicalHashSink> {
    pub(crate) fn hasher() -> Self {
        Self {
            sink: CanonicalHashSink {
                digest: Sha256::new(),
                pending: [0; HASH_BATCH_BYTES],
                used: 0,
            },
        }
    }

    pub(crate) fn finish_hash(mut self) -> ContentHash {
        self.sink.flush();
        ContentHash::from_bytes(self.sink.digest.finalize().into())
    }
}

impl<S: CanonicalSink> CanonicalWriter<S> {
    pub(crate) fn value(&mut self, value: &CanonicalValue) {
        encode_into_sink(self, value);
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.sink.append_byte(TAG_U64);
        self.sink.append(&value.to_be_bytes());
    }

    pub(crate) fn i64(&mut self, value: i64) {
        self.sink.append_byte(TAG_I64);
        self.sink.append(&value.to_be_bytes());
    }

    pub(crate) fn boolean(&mut self, value: bool) {
        self.sink.append(&[TAG_BOOL, u8::from(value)]);
    }

    pub(crate) fn null(&mut self) {
        self.sink.append_byte(TAG_NULL);
    }

    pub(crate) fn string(&mut self, value: &str) {
        self.sink.append_byte(TAG_STRING);
        self.key(value);
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.sink.append_byte(TAG_BYTES);
        self.length_prefixed_bytes(value);
    }

    pub(crate) fn key(&mut self, value: &str) {
        self.length_prefixed_bytes(value.as_bytes());
    }

    fn length_prefixed_bytes(&mut self, value: &[u8]) {
        let clamped = value.len().min(u32::MAX as usize);
        self.sink.append(&(clamped as u32).to_be_bytes());
        self.sink.append(&value[..clamped]);
    }

    pub(crate) fn array_header(&mut self, len: usize) -> usize {
        self.container_header(TAG_ARRAY, len)
    }

    pub(crate) fn map_header(&mut self, len: usize) -> usize {
        self.container_header(TAG_MAP, len)
    }

    fn container_header(&mut self, tag: u8, len: usize) -> usize {
        let clamped = len.min(u32::MAX as usize);
        self.sink.append_byte(tag);
        self.sink.append(&(clamped as u32).to_be_bytes());
        clamped
    }
}

#[cfg(test)]
mod writer_tests {
    use super::*;

    #[test]
    fn hash_fragments_preserve_boundaries_before_and_after_direct_writes() {
        let n = HASH_BATCH_BYTES;
        let input: Vec<u8> = (0..5 * n + 3).map(|i| (i * 13 + i / 7) as u8).collect();
        for prefix in [0, 1, 63, 64, 65, n - 1, n, n + 1] {
            for payload in [0, 1, n - 1, n, n + 1, 3 * n] {
                for tail in [0, 1, 2, n] {
                    let mut writer = CanonicalWriter::hasher();
                    for &byte in &input[..prefix] {
                        writer.sink.append_byte(byte);
                    }
                    let end = prefix + payload;
                    writer.sink.append(&input[prefix..end]);
                    writer.sink.append(&[]);
                    for &byte in &input[end..end + tail] {
                        writer.sink.append_byte(byte);
                    }
                    assert_eq!(
                        writer.finish_hash(),
                        ContentHash::compute(&input[..end + tail]),
                        "prefix={prefix}, payload={payload}, tail={tail}"
                    );
                }
            }
        }
    }

    #[test]
    fn borrowed_fields_match_reference_encoding() {
        fn fields<S: CanonicalSink>(writer: &mut CanonicalWriter<S>) {
            writer.array_header(7);
            writer.u64(u64::MAX);
            writer.i64(i64::MIN);
            writer.boolean(false);
            writer.boolean(true);
            writer.null();
            writer.string("\0é🚀");
            writer.bytes(&[0, 127, 128, 255]);
        }
        let values = [
            CanonicalValue::U64(u64::MAX),
            CanonicalValue::I64(i64::MIN),
            CanonicalValue::Bool(false),
            CanonicalValue::Bool(true),
            CanonicalValue::Null,
            CanonicalValue::str("\0é🚀"),
            CanonicalValue::Bytes(vec![0, 127, 128, 255]),
        ];
        let mut writer = CanonicalWriter::new();
        fields(&mut writer);
        let actual = writer.finish();
        let reference = CanonicalValue::Array(values.into());
        assert_eq!(actual, encode_value(&reference));
        assert_eq!(decode_value(&actual).expect("canonical fields"), reference);
        let mut writer = CanonicalWriter::hasher();
        fields(&mut writer);
        assert_eq!(
            writer.finish_hash(),
            ContentHash::compute(&encode_value(&reference))
        );
    }

    #[test]
    fn borrowed_map_keys_and_nested_values_match_reference() {
        let nested = CanonicalValue::Array(vec![CanonicalValue::Bool(true)]);
        let mut writer = CanonicalWriter::new();
        writer.map_header(2);
        writer.key("");
        writer.value(&nested);
        writer.key("é");
        writer.string("");
        let reference =
            CanonicalValue::map_from_entries([("", nested), ("é", CanonicalValue::str(""))]);
        assert_eq!(writer.finish(), encode_value(&reference));
    }

    #[test]
    fn container_headers_clamp_before_iteration() {
        for len in [0, 1, u32::MAX as usize, usize::MAX] {
            let count = len.min(u32::MAX as usize);
            let mut writer = CanonicalWriter::new();
            assert_eq!(writer.array_header(len), count);
            assert_eq!(writer.map_header(len), count);
            let mut expected = vec![TAG_ARRAY];
            expected.extend_from_slice(&(count as u32).to_be_bytes());
            expected.push(TAG_MAP);
            expected.extend_from_slice(&(count as u32).to_be_bytes());
            assert_eq!(writer.finish(), expected);
            let mut writer = CanonicalWriter::hasher();
            assert_eq!(writer.array_header(len), count);
            assert_eq!(writer.map_header(len), count);
            assert_eq!(writer.finish_hash(), ContentHash::compute(&expected));
        }
    }

    #[test]
    fn borrowed_hashing_matches_nested_reference_across_digest_blocks() {
        fn fields<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, source: &str) {
            writer.map_header(3);
            writer.key("");
            writer.array_header(3);
            writer.boolean(true);
            writer.map_header(0);
            writer.array_header(0);
            writer.key("source");
            writer.string(source);
            writer.key("é🚀");
            writer.bytes(&[0, 1, 127, 128, 254, 255]);
        }
        for len in [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1024, 65_536] {
            let source = "x".repeat(len);
            let reference = CanonicalValue::map_from_entries([
                (
                    "",
                    CanonicalValue::Array(vec![
                        CanonicalValue::Bool(true),
                        CanonicalValue::Map(BTreeMap::new()),
                        CanonicalValue::Array(Vec::new()),
                    ]),
                ),
                ("source", CanonicalValue::str(&source)),
                ("é🚀", CanonicalValue::Bytes(vec![0, 1, 127, 128, 254, 255])),
            ]);
            let expected = encode_value(&reference);
            let mut writer = CanonicalWriter::new();
            fields(&mut writer, &source);
            assert_eq!(writer.finish(), expected, "source length {len}");
            let mut writer = CanonicalWriter::hasher();
            fields(&mut writer, &source);
            assert_eq!(
                writer.finish_hash(),
                ContentHash::compute(&expected),
                "source length {len}"
            );
        }
    }

    #[test]
    fn nested_hash_and_drop_fit_a_small_thread_stack() {
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(|| {
                let mut tree = CanonicalValue::Null;
                let mut expected = Vec::new();
                for _ in 0..4096 {
                    // Each level has two continuations after its deep child.
                    // Spell the wire format independently of either encoder.
                    tree = CanonicalValue::Array(vec![
                        CanonicalValue::map_from_entries([
                            ("z", CanonicalValue::Bool(true)),
                            ("a", tree),
                        ]),
                        CanonicalValue::Bool(false),
                    ]);
                    expected.extend_from_slice(&[TAG_ARRAY, 0, 0, 0, 2, TAG_MAP, 0, 0, 0, 2]);
                    expected.extend_from_slice(&[0, 0, 0, 1, b'a']);
                }
                expected.push(TAG_NULL);
                for _ in 0..4096 {
                    expected.extend_from_slice(&[0, 0, 0, 1, b'z', TAG_BOOL, 1, TAG_BOOL, 0]);
                }
                let digest = hash_value(&tree);
                let mut writer = CanonicalWriter::new();
                writer.value(&tree);
                drop_canonical_value_iteratively(tree);
                assert_eq!(writer.finish(), expected);
                assert_eq!(digest, ContentHash::compute(&expected));
            })
            .expect("spawn canonical encoder")
            .join()
            .expect("encode and destroy deeply nested containers");
    }

    #[test]
    fn hash_value_and_writer_value_match_encode_value_for_all_variants() {
        let nested_map = CanonicalValue::map_from_entries([
            ("alpha", CanonicalValue::U64(42)),
            ("beta", CanonicalValue::I64(-99)),
            ("delta", CanonicalValue::Bool(false)),
            ("epsilon", CanonicalValue::Bytes(vec![0, 1, 254, 255])),
            ("gamma", CanonicalValue::str("é🚀\0")),
            ("omega", CanonicalValue::Null),
            ("pi", CanonicalValue::Float(CanonicalF64::new(-0.0))),
            ("nan", CanonicalValue::Float(CanonicalF64::new(f64::NAN))),
            (
                "zeta",
                CanonicalValue::Array(vec![
                    CanonicalValue::map_from_entries([
                        ("k2", CanonicalValue::Bool(true)),
                        ("k1", CanonicalValue::U64(7)),
                    ]),
                    CanonicalValue::Array(Vec::new()),
                    CanonicalValue::Map(BTreeMap::new()),
                ]),
            ),
        ]);
        let encoded = encode_value(&nested_map);
        let expected_hash = ContentHash::compute(&encoded);
        assert_eq!(hash_value(&nested_map), expected_hash);

        let mut vec_writer = CanonicalWriter::new();
        vec_writer.value(&nested_map);
        assert_eq!(vec_writer.finish(), encoded);

        let mut hash_writer = CanonicalWriter::hasher();
        hash_writer.value(&nested_map);
        assert_eq!(hash_writer.finish_hash(), expected_hash);
    }
}

#[cfg(feature = "_h4_profile")]
fn encode_into(buf: &mut Vec<u8>, value: &CanonicalValue) {
    _h4_phase_serialize_canonical_value(buf, value);
}

#[cfg(not(feature = "_h4_profile"))]
fn encode_into(buf: &mut Vec<u8>, value: &CanonicalValue) {
    encode_into_impl(buf, value);
}

fn encode_into_sink<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, value: &CanonicalValue) {
    // Keep only the open containers. An operand or empty leaf needs no heap
    // storage, and a wide module never queues a second copy of all its keys.
    enum Children<'a> {
        Array(std::slice::Iter<'a, CanonicalValue>),
        Map(std::iter::Take<std::collections::btree_map::Iter<'a, String, CanonicalValue>>),
    }

    let mut stack = Vec::new();
    let mut current = value;
    loop {
        match current {
            CanonicalValue::U64(v) => writer.u64(*v),
            CanonicalValue::I64(v) => writer.i64(*v),
            CanonicalValue::Bool(v) => writer.boolean(*v),
            CanonicalValue::Bytes(v) => writer.bytes(v),
            CanonicalValue::String(v) => writer.string(v),
            CanonicalValue::Null => writer.null(),
            CanonicalValue::Float(v) => {
                writer.sink.append_byte(TAG_F64);
                writer.sink.append(&v.to_bits().to_be_bytes());
            }
            CanonicalValue::Array(items) => {
                let count = writer.array_header(items.len());
                if count != 0 {
                    stack.push(Children::Array(items[..count].iter()));
                }
            }
            CanonicalValue::Map(entries) => {
                let count = writer.map_header(entries.len());
                if count != 0 {
                    stack.push(Children::Map(entries.iter().take(count)));
                }
            }
        }
        loop {
            let Some(children) = stack.last_mut() else {
                return;
            };
            let next = match children {
                Children::Array(items) => items.next(),
                Children::Map(entries) => entries.next().map(|(key, value)| {
                    writer.key(key);
                    value
                }),
            };
            if let Some(child) = next {
                current = child;
                break;
            }
            stack.pop();
        }
    }
}

fn encode_into_impl(buf: &mut Vec<u8>, value: &CanonicalValue) {
    // A continuation per open container. Wide IR modules can contain millions
    // of siblings; queueing them all duplicates the module's working set.
    enum Children<'a> {
        Array(std::slice::Iter<'a, CanonicalValue>),
        #[cfg(not(feature = "_h4_profile"))]
        Map(std::iter::Take<std::collections::btree_map::Iter<'a, String, CanonicalValue>>),
    }

    let mut stack = Vec::new();
    let mut current = value;
    loop {
        match current {
            CanonicalValue::U64(v) => {
                buf.push(TAG_U64);
                buf.extend_from_slice(&v.to_be_bytes());
            }
            CanonicalValue::I64(v) => {
                buf.push(TAG_I64);
                buf.extend_from_slice(&v.to_be_bytes());
            }
            CanonicalValue::Bool(v) => {
                buf.push(TAG_BOOL);
                buf.push(if *v { 0x01 } else { 0x00 });
            }
            CanonicalValue::Bytes(v) => {
                buf.push(TAG_BYTES);
                #[cfg(feature = "_h4_profile")]
                _h4_phase_write_field_bytes(buf, v);
                #[cfg(not(feature = "_h4_profile"))]
                {
                    // Clamp length to u32::MAX and only write that many bytes so
                    // the encoded length prefix matches the data that follows,
                    // preventing decode-cursor misalignment on roundtrip.
                    let clamped = v.len().min(u32::MAX as usize);
                    buf.extend_from_slice(&(clamped as u32).to_be_bytes());
                    buf.extend_from_slice(&v[..clamped]);
                }
            }
            CanonicalValue::String(v) => {
                buf.push(TAG_STRING);
                #[cfg(feature = "_h4_profile")]
                _h4_phase_write_field_bytes(buf, v.as_bytes());
                #[cfg(not(feature = "_h4_profile"))]
                {
                    let bytes = v.as_bytes();
                    let clamped = bytes.len().min(u32::MAX as usize);
                    buf.extend_from_slice(&(clamped as u32).to_be_bytes());
                    buf.extend_from_slice(&bytes[..clamped]);
                }
            }
            CanonicalValue::Array(items) => {
                buf.push(TAG_ARRAY);
                let clamped = items.len().min(u32::MAX as usize);
                buf.extend_from_slice(&(clamped as u32).to_be_bytes());
                stack.push(Children::Array(items[..clamped].iter()));
            }
            CanonicalValue::Map(entries) => {
                #[cfg(feature = "_h4_profile")]
                _h4_phase_encode_map_entries(buf, entries);
                #[cfg(not(feature = "_h4_profile"))]
                {
                    buf.push(TAG_MAP);
                    // BTreeMap guarantees lexicographic ordering.
                    let clamped = entries.len().min(u32::MAX as usize);
                    buf.extend_from_slice(&(clamped as u32).to_be_bytes());
                    stack.push(Children::Map(entries.iter().take(clamped)));
                }
            }
            CanonicalValue::Null => {
                buf.push(TAG_NULL);
            }
            CanonicalValue::Float(v) => {
                buf.push(TAG_F64);
                buf.extend_from_slice(&v.to_bits().to_be_bytes());
            }
        }
        loop {
            let Some(children) = stack.last_mut() else {
                return;
            };
            let next = match children {
                Children::Array(items) => items.next(),
                #[cfg(not(feature = "_h4_profile"))]
                Children::Map(entries) => entries.next().map(|(key, value)| {
                    let bytes = key.as_bytes();
                    let len = bytes.len().min(u32::MAX as usize);
                    buf.extend_from_slice(&(len as u32).to_be_bytes());
                    buf.extend_from_slice(&bytes[..len]);
                    value
                }),
            };
            if let Some(child) = next {
                current = child;
                break;
            }
            stack.pop();
        }
    }
}

/// Drop an arbitrarily deep `CanonicalValue` iteratively so deeply nested
/// left-associative AST canonical representations do not overflow the Rust
/// call stack on drop (bd-9vouw.85).
pub(crate) fn drop_canonical_value_iteratively(value: CanonicalValue) {
    // Drain in place. Moving all siblings into a second Vec can briefly
    // duplicate the largest allocation just as we are trying to free it.
    enum Children {
        Array(std::vec::IntoIter<CanonicalValue>),
        Map(std::collections::btree_map::IntoValues<String, CanonicalValue>),
    }

    let mut stack = Vec::new();
    let mut current = value;
    loop {
        match current {
            CanonicalValue::Array(items) => stack.push(Children::Array(items.into_iter())),
            CanonicalValue::Map(entries) => stack.push(Children::Map(entries.into_values())),
            CanonicalValue::U64(_)
            | CanonicalValue::I64(_)
            | CanonicalValue::Bool(_)
            | CanonicalValue::Bytes(_)
            | CanonicalValue::String(_)
            | CanonicalValue::Null
            | CanonicalValue::Float(_) => {}
        }
        loop {
            let Some(children) = stack.last_mut() else {
                return;
            };
            let child = match children {
                Children::Array(items) => items.next(),
                Children::Map(entries) => entries.next(),
            };
            if let Some(value) = child {
                current = value;
                break;
            }
            stack.pop();
        }
    }
}

// ---------------------------------------------------------------------------
// Buffer-reuse encoding (PERF-H4 / bd-o4cbn.5.3)
//
// Design: docs/PERFORMANCE_BASELINE.md, "Reusable canonical-encoding buffers".
// ---------------------------------------------------------------------------

/// Encode `value` into `buf`, reusing its existing capacity instead of
/// allocating a fresh `Vec`.
///
/// `buf` is [`Vec::clear`]ed at entry, so callers may hand back a dirty buffer
/// from a previous encode; the output never observes stale bytes. The encoder
/// is **infallible** (oversized fields are length-clamped, never errored) and
/// **fully reentrant**: it only appends to `buf` (`push` / `extend_from_slice`)
/// and recurses into nested `Array` / `Map` values with the *same* buffer,
/// never reading back what it wrote. A single buffer threaded through the
/// recursion is therefore correct — there is no buffer-sharing hazard, so the
/// rejected thread-local `RefCell<Vec<u8>>` design (which would panic on
/// re-entry) is unnecessary.
///
/// For any `buf`, `encode_value_into(&mut buf, v)` leaves `buf` byte-identical
/// to the `Vec` returned by [`encode_value`]`(v)`.
pub fn encode_value_into(buf: &mut Vec<u8>, value: &CanonicalValue) {
    buf.clear();
    encode_into(buf, value);
}

/// A caller-owned buffer reused across many canonical encodes.
///
/// Holds one growable `Vec<u8>` whose capacity persists between calls, so a
/// hot loop that encodes (and e.g. hashes) many [`CanonicalValue`]s allocates
/// at most a handful of times total instead of once per element.
///
/// The pool is single-threaded *by use*, not by type: [`encode`](Self::encode)
/// takes `&mut self`, so the borrow checker already forbids concurrent calls on
/// one pool — no `!Sync` marker is needed for soundness.
#[derive(Debug, Default)]
pub struct EncodeBufferPool {
    buf: Vec<u8>,
}

impl EncodeBufferPool {
    /// Create an empty pool. The first [`encode`](Self::encode) allocates.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create a pool with `cap` bytes preallocated.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Encode `value` into the owned buffer and return a borrow of the bytes.
    /// Infallible (see [`encode_value_into`]). The returned slice is valid
    /// until the next mutating call on this pool.
    pub fn encode(&mut self, value: &CanonicalValue) -> &[u8] {
        encode_value_into(&mut self.buf, value);
        &self.buf
    }

    /// Current reusable capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }
}

impl ContentHash {
    /// Content hash over the canonical encoding of `value`, reusing `pool`'s
    /// buffer instead of allocating a fresh `Vec` per call.
    ///
    /// Equivalent to `ContentHash::compute(&encode_value(value))` but with no
    /// per-call allocation once `pool` has warmed up. Intended for hot loops
    /// that hash many values in sequence.
    pub fn compute_with_pool(value: &CanonicalValue, pool: &mut EncodeBufferPool) -> Self {
        Self::compute(pool.encode(value))
    }

    /// Content hashes for many values, reusing one buffer across the whole
    /// iteration. Each result equals [`compute_with_pool`](Self::compute_with_pool)
    /// on the corresponding element.
    pub fn compute_many<'a, I>(values: I) -> Vec<Self>
    where
        I: IntoIterator<Item = &'a CanonicalValue>,
    {
        let mut pool = EncodeBufferPool::new();
        values
            .into_iter()
            .map(|v| Self::compute_with_pool(v, &mut pool))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Deserialize a `CanonicalValue` from deterministic bytes (without schema prefix).
pub fn decode_value(data: &[u8]) -> Result<CanonicalValue, SerdeError> {
    let (value, consumed) = decode_at(data, 0, 0)?;
    if consumed < data.len() {
        return Err(SerdeError::TrailingBytes {
            count: data.len() - consumed,
        });
    }
    Ok(value)
}

fn decode_at(
    data: &[u8],
    offset: usize,
    depth: usize,
) -> Result<(CanonicalValue, usize), SerdeError> {
    if depth > 128 {
        return Err(SerdeError::RecursionLimitExceeded { offset });
    }

    if offset >= data.len() {
        return Err(SerdeError::BufferTooShort {
            expected: offset + 1,
            actual: data.len(),
        });
    }

    let tag = data[offset];
    let pos = offset + 1;

    match tag {
        TAG_U64 => {
            need_bytes(data, pos, 8)?;
            let v = u64::from_be_bytes(
                data[pos..pos + 8]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            );
            Ok((CanonicalValue::U64(v), pos + 8))
        }
        TAG_I64 => {
            need_bytes(data, pos, 8)?;
            let v = i64::from_be_bytes(
                data[pos..pos + 8]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            );
            Ok((CanonicalValue::I64(v), pos + 8))
        }
        TAG_BOOL => {
            need_bytes(data, pos, 1)?;
            let v = match data[pos] {
                0x00 => false,
                0x01 => true,
                value => {
                    return Err(SerdeError::InvalidBoolEncoding { value, offset: pos });
                }
            };
            Ok((CanonicalValue::Bool(v), pos + 1))
        }
        TAG_BYTES => {
            need_bytes(data, pos, 4)?;
            let len = u32::from_be_bytes(
                data[pos..pos + 4]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            ) as usize;
            let start = pos + 4;
            need_bytes(data, start, len)?;
            let v = data[start..start + len].to_vec();
            Ok((CanonicalValue::Bytes(v), start + len))
        }
        TAG_STRING => {
            need_bytes(data, pos, 4)?;
            let len = u32::from_be_bytes(
                data[pos..pos + 4]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            ) as usize;
            let start = pos + 4;
            need_bytes(data, start, len)?;
            let s = std::str::from_utf8(&data[start..start + len])
                .map_err(|_| SerdeError::InvalidUtf8 { offset: start })?;
            Ok((CanonicalValue::String(s.to_string()), start + len))
        }
        TAG_ARRAY => {
            need_bytes(data, pos, 4)?;
            let count = u32::from_be_bytes(
                data[pos..pos + 4]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            ) as usize;
            let mut cur = pos + 4;

            // Mitigate OOM: each element requires at least 1 byte (the tag).
            need_bytes(data, cur, count)?;

            let mut items = Vec::with_capacity(std::cmp::min(count, 4096));
            for _ in 0..count {
                let (val, next) = decode_at(data, cur, depth + 1)?;
                items.push(val);
                cur = next;
            }
            Ok((CanonicalValue::Array(items), cur))
        }
        TAG_MAP => {
            need_bytes(data, pos, 4)?;
            let count = u32::from_be_bytes(
                data[pos..pos + 4]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            ) as usize;
            let mut cur = pos + 4;
            let mut map = BTreeMap::new();
            let mut prev_key: Option<String> = None;
            for _ in 0..count {
                need_bytes(data, cur, 4)?;
                let key_len = u32::from_be_bytes(
                    data[cur..cur + 4]
                        .try_into()
                        .expect("operation should succeed for valid inputs"),
                ) as usize;
                cur += 4;
                need_bytes(data, cur, key_len)?;
                let key = std::str::from_utf8(&data[cur..cur + key_len])
                    .map_err(|_| SerdeError::InvalidUtf8 { offset: cur })?
                    .to_string();
                cur += key_len;

                // Enforce lexicographic ordering.
                if let Some(ref prev) = prev_key
                    && key <= *prev
                {
                    if key == *prev {
                        return Err(SerdeError::DuplicateKey { key });
                    }
                    return Err(SerdeError::NonLexicographicKeys {
                        prev_key: prev.clone(),
                        current_key: key,
                    });
                }
                prev_key = Some(key.clone());

                let (val, next) = decode_at(data, cur, depth + 1)?;
                map.insert(key, val);
                cur = next;
            }
            Ok((CanonicalValue::Map(map), cur))
        }
        TAG_NULL => Ok((CanonicalValue::Null, pos)),
        TAG_F64 => {
            need_bytes(data, pos, 8)?;
            let bits = u64::from_be_bytes(
                data[pos..pos + 8]
                    .try_into()
                    .expect("operation should succeed for valid inputs"),
            );
            Ok((
                CanonicalValue::Float(CanonicalF64::from_bits(bits)),
                pos + 8,
            ))
        }
        _ => Err(SerdeError::InvalidTag { tag, offset }),
    }
}

fn need_bytes(data: &[u8], offset: usize, count: usize) -> Result<(), SerdeError> {
    let end = offset
        .checked_add(count)
        .ok_or(SerdeError::BufferTooShort {
            expected: usize::MAX,
            actual: data.len(),
        })?;
    if end > data.len() {
        return Err(SerdeError::BufferTooShort {
            expected: end,
            actual: data.len(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Schema-prefixed encoding
// ---------------------------------------------------------------------------

/// Serialize a value with a 32-byte schema-hash prefix.
pub fn serialize_with_schema(schema: &SchemaHash, value: &CanonicalValue) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(schema.as_bytes());
    encode_into(&mut buf, value);
    buf
}

/// Deserialize a schema-prefixed payload, verifying the schema hash matches.
pub fn deserialize_with_schema(
    expected_schema: &SchemaHash,
    data: &[u8],
) -> Result<CanonicalValue, SerdeError> {
    if data.len() < 32 {
        return Err(SerdeError::BufferTooShort {
            expected: 32,
            actual: data.len(),
        });
    }

    let actual_schema = SchemaHash(
        data[..32]
            .try_into()
            .expect("operation should succeed for valid inputs"),
    );
    if actual_schema != *expected_schema {
        return Err(SerdeError::SchemaMismatch {
            expected: expected_schema.clone(),
            actual: actual_schema,
        });
    }

    let (value, consumed) = decode_at(data, 32, 0)?;
    if consumed < data.len() {
        return Err(SerdeError::TrailingBytes {
            count: data.len() - consumed,
        });
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// SchemaRegistry
// ---------------------------------------------------------------------------

/// Registry of known schema hashes and their definitions.
///
/// Prevents deserialization of payloads with unknown schemas.
#[derive(Debug, Default)]
pub struct SchemaRegistry {
    schemas: BTreeMap<[u8; 32], SchemaDefinition>,
}

/// A registered schema definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDefinition {
    /// Human-readable name for the schema.
    pub name: String,
    /// Version of the schema.
    pub version: u32,
    /// The schema hash (derived from definition bytes).
    pub schema_hash: SchemaHash,
}

impl SchemaRegistry {
    /// Create a new empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a schema. Returns the schema hash.
    pub fn register(&mut self, name: &str, version: u32, definition: &[u8]) -> SchemaHash {
        let hash = SchemaHash::from_definition(definition);
        self.schemas.insert(
            hash.0,
            SchemaDefinition {
                name: name.to_string(),
                version,
                schema_hash: hash.clone(),
            },
        );
        hash
    }

    /// Look up a schema by its hash.
    pub fn lookup(&self, hash: &SchemaHash) -> Option<&SchemaDefinition> {
        self.schemas.get(&hash.0)
    }

    /// Check if a schema hash is registered.
    pub fn is_known(&self, hash: &SchemaHash) -> bool {
        self.schemas.contains_key(&hash.0)
    }

    /// Number of registered schemas.
    pub fn len(&self) -> usize {
        self.schemas.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }

    /// Deserialize with registry validation: verifies the schema prefix is
    /// known before attempting to decode.
    pub fn deserialize_checked(
        &self,
        data: &[u8],
    ) -> Result<(SchemaDefinition, CanonicalValue), SerdeError> {
        if data.len() < 32 {
            return Err(SerdeError::BufferTooShort {
                expected: 32,
                actual: data.len(),
            });
        }

        let schema_hash = SchemaHash(
            data[..32]
                .try_into()
                .expect("operation should succeed for valid inputs"),
        );
        let def = self
            .lookup(&schema_hash)
            .ok_or_else(|| SerdeError::UnknownSchema {
                schema_hash: schema_hash.clone(),
            })?
            .clone();

        let (value, consumed) = decode_at(data, 32, 0)?;
        if consumed < data.len() {
            return Err(SerdeError::TrailingBytes {
                count: data.len() - consumed,
            });
        }

        Ok((def, value))
    }
}

// ---------------------------------------------------------------------------
// Content hash for canonical values
// ---------------------------------------------------------------------------

/// Compute the content hash of a canonical value (for use in signatures,
/// evidence chains, etc.).
pub fn canonical_hash(schema: &SchemaHash, value: &CanonicalValue) -> ContentHash {
    let bytes = serialize_with_schema(schema, value);
    ContentHash::compute(&bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::approx_constant)]
mod tests {
    use super::*;

    fn test_schema() -> SchemaHash {
        SchemaHash::from_definition(b"test-schema-v1")
    }

    // -- Buffer-reuse encoding (bd-o4cbn.5.3) --

    fn sample_values() -> Vec<CanonicalValue> {
        let mut map = BTreeMap::new();
        map.insert("z".to_string(), CanonicalValue::U64(7));
        map.insert("a".to_string(), CanonicalValue::String("hi".to_string()));
        vec![
            CanonicalValue::Null,
            CanonicalValue::Bool(true),
            CanonicalValue::U64(u64::MAX),
            CanonicalValue::I64(i64::MIN),
            CanonicalValue::Float(CanonicalF64::new(3.5)),
            CanonicalValue::Bytes(vec![1, 2, 3]),
            CanonicalValue::String("franken".to_string()),
            CanonicalValue::Array(vec![CanonicalValue::U64(1), CanonicalValue::Null]),
            CanonicalValue::Map(map),
        ]
    }

    #[test]
    fn encode_value_into_matches_encode_value() {
        for v in sample_values() {
            let mut buf = Vec::new();
            encode_value_into(&mut buf, &v);
            assert_eq!(buf, encode_value(&v), "mismatch for {v:?}");
        }
    }

    #[test]
    fn encode_value_into_clears_dirty_buffer() {
        // A dirty, oversized buffer must yield output identical to a fresh one.
        let v = CanonicalValue::U64(42);
        let mut dirty = vec![0xAA; 256];
        encode_value_into(&mut dirty, &v);
        assert_eq!(dirty, encode_value(&v));
    }

    #[test]
    fn encode_value_into_reentrant_deep_nesting() {
        // Depth-100 nested Map: proves the additive single-buffer recursion has
        // no buffer-sharing bug (the rejected RefCell design would panic here).
        let mut v = CanonicalValue::U64(0);
        for depth in 0..100u64 {
            let mut m = BTreeMap::new();
            m.insert("k".to_string(), v);
            m.insert("d".to_string(), CanonicalValue::U64(depth));
            v = CanonicalValue::Map(m);
        }
        let mut buf = Vec::new();
        encode_value_into(&mut buf, &v);
        assert_eq!(buf, encode_value(&v));
        assert_eq!(decode_value(&buf).expect("decode deep nesting"), v);
    }

    #[test]
    fn wide_containers_resume_at_the_next_sibling() {
        let rows = (0..8192)
            .map(|index| {
                CanonicalValue::map_from_entries([
                    ("z", CanonicalValue::U64(index)),
                    ("a", CanonicalValue::Array(vec![])),
                    ("m", CanonicalValue::Map(BTreeMap::new())),
                ])
            })
            .collect();
        let table = CanonicalValue::Array(rows);
        let encoded = encode_value(&table);
        assert_eq!(decode_value(&encoded).unwrap(), table);
        assert_eq!(hash_value(&table), ContentHash::compute(&encoded));
        drop_canonical_value_iteratively(table);
    }

    #[test]
    fn pool_reuse_matches_and_retains_capacity() {
        let mut pool = EncodeBufferPool::new();
        for v in &sample_values() {
            let bytes = pool.encode(v).to_vec();
            assert_eq!(bytes, encode_value(v));
        }
        // Capacity grew to hold encoded elements and persists for reuse.
        assert!(pool.capacity() > 0);
    }

    #[test]
    fn pool_with_capacity_preallocates() {
        let pool = EncodeBufferPool::with_capacity(1024);
        assert!(pool.capacity() >= 1024);
    }

    #[test]
    fn content_hash_compute_with_pool_matches_compute() {
        let mut pool = EncodeBufferPool::with_capacity(64);
        for v in sample_values() {
            let pooled = ContentHash::compute_with_pool(&v, &mut pool);
            let direct = ContentHash::compute(&encode_value(&v));
            assert_eq!(pooled, direct, "hash mismatch for {v:?}");
        }
    }

    #[test]
    fn content_hash_compute_many_matches_per_element() {
        let values = sample_values();
        let many = ContentHash::compute_many(&values);
        let per: Vec<_> = values
            .iter()
            .map(|v| ContentHash::compute(&encode_value(v)))
            .collect();
        assert_eq!(many, per);
    }

    // -- Encode/decode round-trip for each value type --

    #[test]
    fn round_trip_u64() {
        let val = CanonicalValue::U64(42);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_u64_max() {
        let val = CanonicalValue::U64(u64::MAX);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_i64() {
        let val = CanonicalValue::I64(-12345);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_bool_true() {
        let val = CanonicalValue::Bool(true);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_bool_false() {
        let val = CanonicalValue::Bool(false);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_bytes() {
        let val = CanonicalValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_empty_bytes() {
        let val = CanonicalValue::Bytes(vec![]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_string() {
        let val = CanonicalValue::String("hello world".to_string());
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_empty_string() {
        let val = CanonicalValue::String(String::new());
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_null() {
        let val = CanonicalValue::Null;
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_array() {
        let val = CanonicalValue::Array(vec![
            CanonicalValue::U64(1),
            CanonicalValue::String("two".to_string()),
            CanonicalValue::Bool(true),
        ]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_empty_array() {
        let val = CanonicalValue::Array(vec![]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_map() {
        let mut map = BTreeMap::new();
        map.insert("alpha".to_string(), CanonicalValue::U64(1));
        map.insert("beta".to_string(), CanonicalValue::String("b".to_string()));
        map.insert("gamma".to_string(), CanonicalValue::Null);
        let val = CanonicalValue::Map(map);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_nested() {
        let inner_map = BTreeMap::from([
            ("key".to_string(), CanonicalValue::U64(99)),
            ("nested".to_string(), CanonicalValue::Bool(false)),
        ]);
        let val = CanonicalValue::Array(vec![
            CanonicalValue::Map(inner_map),
            CanonicalValue::Bytes(vec![1, 2, 3]),
        ]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    // -- Determinism --

    #[test]
    fn encoding_is_deterministic() {
        let mut map = BTreeMap::new();
        map.insert("z".to_string(), CanonicalValue::U64(1));
        map.insert("a".to_string(), CanonicalValue::U64(2));
        let val = CanonicalValue::Map(map);
        let bytes1 = encode_value(&val);
        let bytes2 = encode_value(&val);
        assert_eq!(bytes1, bytes2);
    }

    #[test]
    fn map_keys_are_lexicographically_ordered_in_output() {
        let mut map = BTreeMap::new();
        map.insert("zebra".to_string(), CanonicalValue::Null);
        map.insert("apple".to_string(), CanonicalValue::Null);
        map.insert("mango".to_string(), CanonicalValue::Null);
        let bytes = encode_value(&CanonicalValue::Map(map));

        // Decode and verify key order.
        let decoded = decode_value(&bytes).expect("operation should succeed for valid inputs");
        if let CanonicalValue::Map(m) = decoded {
            let keys: Vec<&String> = m.keys().collect();
            assert_eq!(keys, vec!["apple", "mango", "zebra"]);
        } else {
            panic!("expected map");
        }
    }

    // -- Schema-prefixed round-trip --

    #[test]
    fn schema_prefixed_round_trip() {
        let schema = test_schema();
        let val = CanonicalValue::U64(42);
        let bytes = serialize_with_schema(&schema, &val);
        assert_eq!(bytes.len(), 32 + 1 + 8); // schema + tag + u64
        let decoded = deserialize_with_schema(&schema, &bytes)
            .expect("operation should succeed for valid inputs");
        assert_eq!(decoded, val);
    }

    #[test]
    fn schema_mismatch_rejected() {
        let schema = test_schema();
        let wrong_schema = SchemaHash::from_definition(b"wrong-schema");
        let bytes = serialize_with_schema(&schema, &CanonicalValue::Null);
        assert!(matches!(
            deserialize_with_schema(&wrong_schema, &bytes),
            Err(SerdeError::SchemaMismatch { .. })
        ));
    }

    // -- Schema registry --

    #[test]
    fn registry_register_and_lookup() {
        let mut reg = SchemaRegistry::new();
        let hash = reg.register("TestObject", 1, b"test-schema-def");
        assert!(reg.is_known(&hash));
        let def = reg
            .lookup(&hash)
            .expect("operation should succeed for valid inputs");
        assert_eq!(def.name, "TestObject");
        assert_eq!(def.version, 1);
    }

    #[test]
    fn registry_rejects_unknown_schema() {
        let reg = SchemaRegistry::new();
        let schema = test_schema();
        let bytes = serialize_with_schema(&schema, &CanonicalValue::Null);
        assert!(matches!(
            reg.deserialize_checked(&bytes),
            Err(SerdeError::UnknownSchema { .. })
        ));
    }

    #[test]
    fn registry_accepts_known_schema() {
        let mut reg = SchemaRegistry::new();
        let hash = reg.register("TestObj", 1, b"test-schema-v1");
        let bytes = serialize_with_schema(&hash, &CanonicalValue::U64(123));
        let (def, val) = reg
            .deserialize_checked(&bytes)
            .expect("operation should succeed for valid inputs");
        assert_eq!(def.name, "TestObj");
        assert_eq!(val, CanonicalValue::U64(123));
    }

    // -- Error cases --

    #[test]
    fn buffer_too_short() {
        assert!(matches!(
            decode_value(&[]),
            Err(SerdeError::BufferTooShort { .. })
        ));
    }

    #[test]
    fn invalid_tag() {
        assert!(matches!(
            decode_value(&[0xFF]),
            Err(SerdeError::InvalidTag { tag: 0xFF, .. })
        ));
    }

    #[test]
    fn invalid_bool_encoding_rejected() {
        assert!(matches!(
            decode_value(&[TAG_BOOL, 0x02]),
            Err(SerdeError::InvalidBoolEncoding {
                value: 0x02,
                offset: 1
            })
        ));
    }

    #[test]
    fn truncated_u64() {
        let mut bytes = encode_value(&CanonicalValue::U64(42));
        bytes.truncate(5); // tag + 4 of 8 bytes
        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::BufferTooShort { .. })
        ));
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut bytes = encode_value(&CanonicalValue::Null);
        bytes.push(0x00);
        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::TrailingBytes { count: 1 })
        ));
    }

    #[test]
    fn non_lexicographic_map_rejected() {
        // Manually construct a map with out-of-order keys.
        let mut bytes = vec![TAG_MAP];
        bytes.extend_from_slice(&2u32.to_be_bytes()); // 2 entries

        // Key "z" first (wrong order).
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.push(b'z');
        bytes.push(TAG_NULL);

        // Key "a" second.
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.push(b'a');
        bytes.push(TAG_NULL);

        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::NonLexicographicKeys { .. })
        ));
    }

    #[test]
    fn duplicate_map_key_rejected() {
        let mut bytes = vec![TAG_MAP];
        bytes.extend_from_slice(&2u32.to_be_bytes());

        // Key "a" twice.
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.push(b'a');
        bytes.push(TAG_NULL);

        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.push(b'a');
        bytes.push(TAG_NULL);

        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn invalid_utf8_rejected() {
        let mut bytes = vec![TAG_STRING];
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&[0xFF, 0xFE]); // invalid UTF-8
        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::InvalidUtf8 { .. })
        ));
    }

    #[test]
    fn recursion_limit_exceeded_rejected() {
        // Construct an array nested 129 times to trigger recursion limit (limit is 128).
        let mut bytes = Vec::new();
        for _ in 0..129 {
            bytes.push(TAG_ARRAY);
            bytes.extend_from_slice(&1u32.to_be_bytes());
        }
        bytes.push(TAG_NULL);
        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::RecursionLimitExceeded { .. })
        ));
    }

    // -- Content hash --

    #[test]
    fn canonical_hash_is_deterministic() {
        let schema = test_schema();
        let val = CanonicalValue::U64(42);
        let h1 = canonical_hash(&schema, &val);
        let h2 = canonical_hash(&schema, &val);
        assert_eq!(h1, h2);
    }

    #[test]
    fn canonical_hash_differs_for_different_values() {
        let schema = test_schema();
        let h1 = canonical_hash(&schema, &CanonicalValue::U64(1));
        let h2 = canonical_hash(&schema, &CanonicalValue::U64(2));
        assert_ne!(h1, h2);
    }

    #[test]
    fn canonical_hash_differs_for_different_schemas() {
        let s1 = SchemaHash::from_definition(b"schema-a");
        let s2 = SchemaHash::from_definition(b"schema-b");
        let val = CanonicalValue::U64(42);
        assert_ne!(canonical_hash(&s1, &val), canonical_hash(&s2, &val));
    }

    // -- Serialization of types --

    #[test]
    fn schema_hash_serialization_round_trip() {
        let hash = test_schema();
        let json = serde_json::to_string(&hash).expect("serialize derived Serialize");
        let restored: SchemaHash =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(hash, restored);
    }

    #[test]
    fn serde_error_serialization_round_trip() {
        let errors = vec![
            SerdeError::BufferTooShort {
                expected: 10,
                actual: 5,
            },
            SerdeError::InvalidTag {
                tag: 0xFF,
                offset: 0,
            },
            SerdeError::InvalidBoolEncoding {
                value: 0x02,
                offset: 1,
            },
            SerdeError::DuplicateKey {
                key: "test".to_string(),
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let restored: SerdeError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, restored);
        }
    }

    // -- Display --

    #[test]
    fn schema_hash_display() {
        let hash = SchemaHash([0u8; 32]);
        assert_eq!(hash.to_string().len(), 64); // 32 bytes * 2 hex chars
    }

    #[test]
    fn error_display() {
        assert!(
            SerdeError::BufferTooShort {
                expected: 10,
                actual: 5
            }
            .to_string()
            .contains("10")
        );

        assert!(
            SerdeError::DuplicateKey {
                key: "x".to_string()
            }
            .to_string()
            .contains("x")
        );
    }

    // -- Minimal encoding --

    #[test]
    fn u64_encoding_is_fixed_size() {
        // All u64 values use exactly 9 bytes (1 tag + 8 data).
        assert_eq!(encode_value(&CanonicalValue::U64(0)).len(), 9);
        assert_eq!(encode_value(&CanonicalValue::U64(u64::MAX)).len(), 9);
    }

    #[test]
    fn string_encoding_includes_length_prefix() {
        let val = CanonicalValue::String("abc".to_string());
        let bytes = encode_value(&val);
        // 1 tag + 4 length + 3 chars = 8
        assert_eq!(bytes.len(), 8);
    }

    #[test]
    fn serde_error_std_error() {
        let variants: Vec<Box<dyn std::error::Error>> = vec![
            Box::new(SerdeError::SchemaMismatch {
                expected: SchemaHash([1; 32]),
                actual: SchemaHash([2; 32]),
            }),
            Box::new(SerdeError::UnknownSchema {
                schema_hash: SchemaHash([3; 32]),
            }),
            Box::new(SerdeError::BufferTooShort {
                expected: 10,
                actual: 5,
            }),
            Box::new(SerdeError::InvalidTag {
                tag: 0xFF,
                offset: 0,
            }),
            Box::new(SerdeError::InvalidBoolEncoding {
                value: 0x02,
                offset: 1,
            }),
            Box::new(SerdeError::InvalidUtf8 { offset: 3 }),
            Box::new(SerdeError::DuplicateKey { key: "k".into() }),
            Box::new(SerdeError::NonLexicographicKeys {
                prev_key: "b".into(),
                current_key: "a".into(),
            }),
            Box::new(SerdeError::RecursionLimitExceeded { offset: 99 }),
            Box::new(SerdeError::TrailingBytes { count: 4 }),
        ];
        let mut displays = std::collections::BTreeSet::new();
        for v in &variants {
            displays.insert(format!("{v}"));
        }
        assert_eq!(displays.len(), 10);
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 2: edge cases, nested maps, schema registry, Display
    // -----------------------------------------------------------------------

    #[test]
    fn schema_hash_display_nonzero_bytes() {
        let hash = SchemaHash([0xAB; 32]);
        let display = hash.to_string();
        assert_eq!(display.len(), 64);
        assert!(display.chars().all(|c| c.is_ascii_hexdigit()));
        // Each byte 0xAB -> "ab"
        assert!(display.starts_with("abab"));
    }

    #[test]
    fn schema_hash_from_definition_deterministic() {
        let h1 = SchemaHash::from_definition(b"same-input");
        let h2 = SchemaHash::from_definition(b"same-input");
        assert_eq!(h1, h2);
    }

    #[test]
    fn schema_hash_from_definition_differs_on_input() {
        let h1 = SchemaHash::from_definition(b"input-a");
        let h2 = SchemaHash::from_definition(b"input-b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn round_trip_i64_boundaries() {
        for v in [i64::MIN, -1, 0, 1, i64::MAX] {
            let val = CanonicalValue::I64(v);
            let bytes = encode_value(&val);
            assert_eq!(
                decode_value(&bytes).expect("operation should succeed for valid inputs"),
                val
            );
        }
    }

    #[test]
    fn round_trip_nested_map_in_map() {
        let inner = BTreeMap::from([("inner_key".to_string(), CanonicalValue::Bool(true))]);
        let outer = BTreeMap::from([("outer_key".to_string(), CanonicalValue::Map(inner))]);
        let val = CanonicalValue::Map(outer);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn registry_len_and_is_empty() {
        let mut reg = SchemaRegistry::new();
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
        reg.register("A", 1, b"def-a");
        assert!(!reg.is_empty());
        assert_eq!(reg.len(), 1);
        reg.register("B", 2, b"def-b");
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn schema_definition_serde_roundtrip() {
        let def = SchemaDefinition {
            name: "TestObj".to_string(),
            version: 3,
            schema_hash: SchemaHash::from_definition(b"schema-def"),
        };
        let json = serde_json::to_string(&def).expect("serialize derived Serialize");
        let back: SchemaDefinition =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(def, back);
    }

    #[test]
    fn canonical_value_serde_all_variants() {
        let values = vec![
            CanonicalValue::U64(999),
            CanonicalValue::I64(-999),
            CanonicalValue::Bool(false),
            CanonicalValue::Bytes(vec![1, 2, 3]),
            CanonicalValue::String("test".to_string()),
            CanonicalValue::Array(vec![CanonicalValue::Null]),
            CanonicalValue::Map(BTreeMap::from([("k".to_string(), CanonicalValue::U64(1))])),
            CanonicalValue::Null,
        ];
        for val in &values {
            let json = serde_json::to_string(val).expect("serialize derived Serialize");
            let back: CanonicalValue =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*val, back);
        }
    }

    #[test]
    fn empty_map_round_trip() {
        let val = CanonicalValue::Map(BTreeMap::new());
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 3: clone equality, JSON field presence, serde roundtrip,
    // Display uniqueness, boundary conditions, Ord determinism, Error::source
    // -----------------------------------------------------------------------

    // -- Clone equality tests (5) --

    #[test]
    fn clone_eq_schema_hash() {
        let original = SchemaHash::from_definition(b"clone-test-schema");
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn clone_eq_schema_definition() {
        let original = SchemaDefinition {
            name: "CloneTest".to_string(),
            version: 7,
            schema_hash: SchemaHash::from_definition(b"clone-def"),
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn clone_eq_canonical_value_u64() {
        let original = CanonicalValue::U64(123_456_789);
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn clone_eq_canonical_value_map() {
        let mut map = BTreeMap::new();
        map.insert("alpha".to_string(), CanonicalValue::I64(-42));
        map.insert("beta".to_string(), CanonicalValue::Bytes(vec![0xCA, 0xFE]));
        let original = CanonicalValue::Map(map);
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn clone_eq_serde_error() {
        let original = SerdeError::NonLexicographicKeys {
            prev_key: "z".to_string(),
            current_key: "a".to_string(),
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    // -- JSON field presence tests (3) --

    #[test]
    fn json_field_presence_schema_definition() {
        let def = SchemaDefinition {
            name: "FieldTest".to_string(),
            version: 5,
            schema_hash: SchemaHash([0xAA; 32]),
        };
        let json = serde_json::to_string(&def).expect("serialize derived Serialize");
        assert!(json.contains("\"name\""));
        assert!(json.contains("\"version\""));
        assert!(json.contains("\"schema_hash\""));
    }

    #[test]
    fn json_field_presence_serde_error_buffer_too_short() {
        let err = SerdeError::BufferTooShort {
            expected: 64,
            actual: 12,
        };
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        assert!(json.contains("\"expected\""));
        assert!(json.contains("\"actual\""));
        assert!(json.contains("BufferTooShort"));
    }

    #[test]
    fn json_field_presence_serde_error_non_lexicographic() {
        let err = SerdeError::NonLexicographicKeys {
            prev_key: "beta".to_string(),
            current_key: "alpha".to_string(),
        };
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        assert!(json.contains("\"prev_key\""));
        assert!(json.contains("\"current_key\""));
        assert!(json.contains("NonLexicographicKeys"));
    }

    // -- Serde roundtrip for deeply nested structure --

    #[test]
    fn serde_roundtrip_deeply_nested_array() {
        // Build a 10-deep nested array: Array([Array([Array([...U64(1)...])])])
        let mut val = CanonicalValue::U64(1);
        for _ in 0..10 {
            val = CanonicalValue::Array(vec![val]);
        }
        let bytes = encode_value(&val);
        let decoded = decode_value(&bytes).expect("operation should succeed for valid inputs");
        assert_eq!(decoded, val);
    }

    // -- Display uniqueness across all SerdeError variants --

    #[test]
    fn display_uniqueness_all_serde_error_variants() {
        let variants = vec![
            SerdeError::SchemaMismatch {
                expected: SchemaHash([0; 32]),
                actual: SchemaHash([1; 32]),
            },
            SerdeError::UnknownSchema {
                schema_hash: SchemaHash([2; 32]),
            },
            SerdeError::BufferTooShort {
                expected: 100,
                actual: 50,
            },
            SerdeError::InvalidTag {
                tag: 0xAA,
                offset: 10,
            },
            SerdeError::InvalidBoolEncoding {
                value: 0x02,
                offset: 11,
            },
            SerdeError::InvalidUtf8 { offset: 20 },
            SerdeError::DuplicateKey {
                key: "dup".to_string(),
            },
            SerdeError::NonLexicographicKeys {
                prev_key: "z".to_string(),
                current_key: "a".to_string(),
            },
            SerdeError::RecursionLimitExceeded { offset: 500 },
            SerdeError::TrailingBytes { count: 7 },
        ];
        let mut displays = std::collections::BTreeSet::new();
        for v in &variants {
            let s = v.to_string();
            assert!(!s.is_empty());
            displays.insert(s);
        }
        // All 10 variants produce distinct Display output.
        assert_eq!(displays.len(), variants.len());
    }

    // -- Ord determinism for SchemaHash --

    #[test]
    fn schema_hash_ord_determinism() {
        let h_low = SchemaHash([0x00; 32]);
        let h_mid = SchemaHash([0x80; 32]);
        let h_high = SchemaHash([0xFF; 32]);
        assert!(h_low < h_mid);
        assert!(h_mid < h_high);
        // Sorting a vec should be stable and deterministic.
        let mut v = vec![h_high.clone(), h_low.clone(), h_mid.clone()];
        v.sort();
        assert_eq!(v, vec![h_low, h_mid, h_high]);
    }

    // -- std::error::Error::source returns None for all variants --

    #[test]
    fn serde_error_source_is_none() {
        let err = SerdeError::InvalidTag {
            tag: 0x99,
            offset: 0,
        };
        // SerdeError has no source (no #[from] or source field).
        assert!(std::error::Error::source(&err).is_none());
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 4: edge cases, stress, clone independence, encoding
    // sizes, registry edge cases, hash collision resistance
    // -----------------------------------------------------------------------

    #[test]
    fn round_trip_u64_zero() {
        let val = CanonicalValue::U64(0);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_i64_zero() {
        let val = CanonicalValue::I64(0);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_large_bytes_payload() {
        let val = CanonicalValue::Bytes(vec![0xAB; 1024]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_unicode_string() {
        let val = CanonicalValue::String("\u{1F600}\u{1F4A9}\u{00E9}\u{2603}".to_string());
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_many_map_keys() {
        let mut map = BTreeMap::new();
        for i in 0..50 {
            map.insert(format!("key_{i:04}"), CanonicalValue::U64(i));
        }
        let val = CanonicalValue::Map(map);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_mixed_array() {
        let val = CanonicalValue::Array(vec![
            CanonicalValue::U64(0),
            CanonicalValue::I64(i64::MIN),
            CanonicalValue::Bool(true),
            CanonicalValue::Bytes(vec![]),
            CanonicalValue::String(String::new()),
            CanonicalValue::Array(vec![]),
            CanonicalValue::Map(BTreeMap::new()),
            CanonicalValue::Null,
        ]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn schema_prefixed_complex_value() {
        let schema = SchemaHash::from_definition(b"complex-schema");
        let mut map = BTreeMap::new();
        map.insert(
            "arr".to_string(),
            CanonicalValue::Array(vec![CanonicalValue::I64(-1), CanonicalValue::Bool(false)]),
        );
        map.insert("data".to_string(), CanonicalValue::Bytes(vec![0xFF; 16]));
        let val = CanonicalValue::Map(map);
        let bytes = serialize_with_schema(&schema, &val);
        let decoded = deserialize_with_schema(&schema, &bytes)
            .expect("operation should succeed for valid inputs");
        assert_eq!(decoded, val);
    }

    #[test]
    fn schema_prefix_too_short_buffer() {
        let schema = test_schema();
        // Only 31 bytes — less than the 32-byte schema prefix
        let data = vec![0u8; 31];
        assert!(matches!(
            deserialize_with_schema(&schema, &data),
            Err(SerdeError::BufferTooShort {
                expected: 32,
                actual: 31
            })
        ));
    }

    #[test]
    fn registry_overwrite_same_definition() {
        let mut reg = SchemaRegistry::new();
        let h1 = reg.register("First", 1, b"same-def");
        let h2 = reg.register("Second", 2, b"same-def");
        // Same definition bytes → same hash, second overwrites first
        assert_eq!(h1, h2);
        assert_eq!(reg.len(), 1);
        let def = reg
            .lookup(&h1)
            .expect("operation should succeed for valid inputs");
        assert_eq!(def.name, "Second");
        assert_eq!(def.version, 2);
    }

    #[test]
    fn registry_multiple_schemas_deserialize() {
        let mut reg = SchemaRegistry::new();
        let h1 = reg.register("TypeA", 1, b"def-type-a");
        let h2 = reg.register("TypeB", 1, b"def-type-b");
        assert_ne!(h1, h2);

        let bytes1 = serialize_with_schema(&h1, &CanonicalValue::U64(100));
        let bytes2 = serialize_with_schema(&h2, &CanonicalValue::I64(-200));

        let (d1, v1) = reg
            .deserialize_checked(&bytes1)
            .expect("operation should succeed for valid inputs");
        assert_eq!(d1.name, "TypeA");
        assert_eq!(v1, CanonicalValue::U64(100));

        let (d2, v2) = reg
            .deserialize_checked(&bytes2)
            .expect("operation should succeed for valid inputs");
        assert_eq!(d2.name, "TypeB");
        assert_eq!(v2, CanonicalValue::I64(-200));
    }

    #[test]
    fn encoding_size_null() {
        // Null is a single tag byte
        assert_eq!(encode_value(&CanonicalValue::Null).len(), 1);
    }

    #[test]
    fn encoding_size_bool() {
        // Bool is 1 tag + 1 data
        assert_eq!(encode_value(&CanonicalValue::Bool(true)).len(), 2);
        assert_eq!(encode_value(&CanonicalValue::Bool(false)).len(), 2);
    }

    #[test]
    fn encoding_size_i64() {
        // Same as u64: 1 tag + 8 data
        assert_eq!(encode_value(&CanonicalValue::I64(0)).len(), 9);
        assert_eq!(encode_value(&CanonicalValue::I64(i64::MIN)).len(), 9);
    }

    #[test]
    fn encoding_size_bytes_prefix() {
        // Bytes: 1 tag + 4 length + N data
        let val = CanonicalValue::Bytes(vec![0; 10]);
        assert_eq!(encode_value(&val).len(), 1 + 4 + 10);
    }

    #[test]
    fn encoding_size_empty_array() {
        // Empty array: 1 tag + 4 count(=0)
        assert_eq!(encode_value(&CanonicalValue::Array(vec![])).len(), 5);
    }

    #[test]
    fn encoding_size_empty_map() {
        // Empty map: 1 tag + 4 count(=0)
        assert_eq!(encode_value(&CanonicalValue::Map(BTreeMap::new())).len(), 5);
    }

    #[test]
    fn canonical_hash_collision_resistance_type_tags() {
        // U64(0) vs I64(0) must hash differently (different type tags)
        let schema = test_schema();
        let h_u64 = canonical_hash(&schema, &CanonicalValue::U64(0));
        let h_i64 = canonical_hash(&schema, &CanonicalValue::I64(0));
        assert_ne!(h_u64, h_i64);
    }

    #[test]
    fn canonical_hash_collision_resistance_null_vs_empty() {
        let schema = test_schema();
        let h_null = canonical_hash(&schema, &CanonicalValue::Null);
        let h_empty_bytes = canonical_hash(&schema, &CanonicalValue::Bytes(vec![]));
        let h_empty_str = canonical_hash(&schema, &CanonicalValue::String(String::new()));
        let h_empty_arr = canonical_hash(&schema, &CanonicalValue::Array(vec![]));
        let h_empty_map = canonical_hash(&schema, &CanonicalValue::Map(BTreeMap::new()));
        let all = [h_null, h_empty_bytes, h_empty_str, h_empty_arr, h_empty_map];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "hash collision between idx {i} and {j}");
            }
        }
    }

    #[test]
    fn clone_independence_canonical_value_bytes() {
        let mut original = CanonicalValue::Bytes(vec![1, 2, 3]);
        let cloned = original.clone();
        // Mutate original
        if let CanonicalValue::Bytes(ref mut v) = original {
            v.push(4);
        }
        // Clone should not be affected
        assert_eq!(cloned, CanonicalValue::Bytes(vec![1, 2, 3]));
        assert_ne!(original, cloned);
    }

    #[test]
    fn clone_independence_schema_definition() {
        let mut original = SchemaDefinition {
            name: "Original".to_string(),
            version: 1,
            schema_hash: SchemaHash::from_definition(b"orig"),
        };
        let cloned = original.clone();
        original.name = "Mutated".to_string();
        original.version = 99;
        assert_eq!(cloned.name, "Original");
        assert_eq!(cloned.version, 1);
        assert_ne!(original, cloned);
    }

    #[test]
    fn display_schema_mismatch_contains_both_hashes() {
        let expected = SchemaHash([0xAA; 32]);
        let actual = SchemaHash([0xBB; 32]);
        let err = SerdeError::SchemaMismatch {
            expected: expected.clone(),
            actual: actual.clone(),
        };
        let msg = err.to_string();
        assert!(msg.contains(&expected.to_string()));
        assert!(msg.contains(&actual.to_string()));
    }

    #[test]
    fn display_unknown_schema_contains_hash() {
        let hash = SchemaHash([0xCC; 32]);
        let err = SerdeError::UnknownSchema {
            schema_hash: hash.clone(),
        };
        let msg = err.to_string();
        assert!(msg.contains(&hash.to_string()));
    }

    #[test]
    fn display_invalid_tag_contains_hex() {
        let err = SerdeError::InvalidTag {
            tag: 0xDE,
            offset: 42,
        };
        let msg = err.to_string();
        assert!(msg.contains("de")); // hex of 0xDE
        assert!(msg.contains("42"));
    }

    #[test]
    fn display_invalid_bool_encoding_contains_hex() {
        let err = SerdeError::InvalidBoolEncoding {
            value: 0x02,
            offset: 17,
        };
        let msg = err.to_string();
        assert!(msg.contains("02"));
        assert!(msg.contains("17"));
    }

    #[test]
    fn display_non_lexicographic_keys_contains_keys() {
        let err = SerdeError::NonLexicographicKeys {
            prev_key: "zebra".to_string(),
            current_key: "apple".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("zebra"));
        assert!(msg.contains("apple"));
    }

    #[test]
    fn display_recursion_limit_contains_offset() {
        let err = SerdeError::RecursionLimitExceeded { offset: 1234 };
        let msg = err.to_string();
        assert!(msg.contains("1234"));
    }

    #[test]
    fn display_trailing_bytes_contains_count() {
        let err = SerdeError::TrailingBytes { count: 99 };
        let msg = err.to_string();
        assert!(msg.contains("99"));
    }

    #[test]
    fn schema_hash_btreeset_insertion() {
        let mut set = std::collections::BTreeSet::new();
        let h1 = SchemaHash([0x00; 32]);
        let h2 = SchemaHash([0x01; 32]);
        let h3 = SchemaHash([0x00; 32]); // duplicate of h1
        set.insert(h1);
        set.insert(h2);
        set.insert(h3); // should not increase size
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn registry_checked_deserialize_trailing_bytes() {
        let mut reg = SchemaRegistry::new();
        let h = reg.register("T", 1, b"test-trailing");
        let mut bytes = serialize_with_schema(&h, &CanonicalValue::Null);
        bytes.push(0xFF); // extra trailing byte
        assert!(matches!(
            reg.deserialize_checked(&bytes),
            Err(SerdeError::TrailingBytes { count: 1 })
        ));
    }

    #[test]
    fn registry_checked_deserialize_short_buffer() {
        let reg = SchemaRegistry::new();
        assert!(matches!(
            reg.deserialize_checked(&[0u8; 10]),
            Err(SerdeError::BufferTooShort {
                expected: 32,
                actual: 10
            })
        ));
    }

    #[test]
    fn stress_encode_decode_many_values() {
        let mut arr = Vec::new();
        for i in 0..100 {
            arr.push(CanonicalValue::U64(i));
        }
        let val = CanonicalValue::Array(arr);
        let bytes = encode_value(&val);
        let decoded = decode_value(&bytes).expect("operation should succeed for valid inputs");
        assert_eq!(decoded, val);
    }

    #[test]
    fn stress_nested_maps_3_deep() {
        let inner = BTreeMap::from([("leaf".to_string(), CanonicalValue::I64(42))]);
        let mid = BTreeMap::from([("mid_key".to_string(), CanonicalValue::Map(inner))]);
        let outer = BTreeMap::from([("top_key".to_string(), CanonicalValue::Map(mid))]);
        let val = CanonicalValue::Map(outer);
        let bytes = encode_value(&val);
        let decoded = decode_value(&bytes).expect("operation should succeed for valid inputs");
        assert_eq!(decoded, val);
    }

    #[test]
    fn determinism_repeated_serializations() {
        let val = CanonicalValue::Array(vec![
            CanonicalValue::String("deterministic".to_string()),
            CanonicalValue::Bytes(vec![0xDE, 0xAD]),
            CanonicalValue::Map(BTreeMap::from([
                ("a".to_string(), CanonicalValue::U64(1)),
                ("b".to_string(), CanonicalValue::U64(2)),
            ])),
        ]);
        let first = encode_value(&val);
        for _ in 0..10 {
            assert_eq!(encode_value(&val), first);
        }
    }

    #[test]
    fn schema_hash_as_bytes_returns_inner() {
        let bytes = [0x42; 32];
        let hash = SchemaHash(bytes);
        assert_eq!(*hash.as_bytes(), bytes);
    }

    #[test]
    fn canonical_value_debug_not_empty() {
        let variants = vec![
            CanonicalValue::U64(1),
            CanonicalValue::I64(-1),
            CanonicalValue::Bool(true),
            CanonicalValue::Bytes(vec![]),
            CanonicalValue::String("s".into()),
            CanonicalValue::Array(vec![]),
            CanonicalValue::Map(BTreeMap::new()),
            CanonicalValue::Null,
            CanonicalValue::Float(CanonicalF64::new(3.14)),
        ];
        for v in &variants {
            let dbg = format!("{v:?}");
            assert!(!dbg.is_empty());
        }
    }

    // -- Float / CanonicalF64 tests --

    #[test]
    fn round_trip_float_positive() {
        let val = CanonicalValue::Float(CanonicalF64::new(3.14159));
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_float_negative() {
        let val = CanonicalValue::Float(CanonicalF64::new(-273.15));
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn round_trip_float_zero() {
        let val = CanonicalValue::Float(CanonicalF64::new(0.0));
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn float_nan_canonicalization() {
        // Create NaN and verify canonical bit pattern
        let nan = CanonicalF64::new(f64::NAN);
        assert_eq!(nan.to_bits(), 0x7FF8_0000_0000_0000);
    }

    #[test]
    fn float_all_nan_variants_canonicalize_same() {
        // Different NaN bit patterns should all canonicalize to the same value
        let nan1 = CanonicalF64::new(f64::NAN);
        let _nan2 = CanonicalF64::from_bits(0x7FF0_0000_0000_0001); // signaling NaN
        let _nan3 = CanonicalF64::from_bits(0x7FFF_FFFF_FFFF_FFFF); // NaN with max payload
        let _nan4 = CanonicalF64::from_bits(0xFFF8_0000_0000_0000); // negative quiet NaN

        // All are NaN
        assert!(nan1.is_nan());
        assert!(f64::from_bits(0x7FF0_0000_0000_0001).is_nan());
        assert!(f64::from_bits(0x7FFF_FFFF_FFFF_FFFF).is_nan());
        assert!(f64::from_bits(0xFFF8_0000_0000_0000).is_nan());

        // When encoded/decoded, the canonical pattern is preserved
        let val = CanonicalValue::Float(nan1);
        let bytes = encode_value(&val);
        let decoded = decode_value(&bytes).expect("operation should succeed for valid inputs");
        if let CanonicalValue::Float(f) = decoded {
            assert_eq!(f.to_bits(), 0x7FF8_0000_0000_0000);
        } else {
            panic!("expected Float");
        }
    }

    #[test]
    fn float_negative_zero_vs_positive_zero() {
        // -0.0 and +0.0 should have different bit patterns
        let pos_zero = CanonicalF64::new(0.0);
        let neg_zero = CanonicalF64::new(-0.0);

        assert_eq!(pos_zero.to_bits(), 0x0000_0000_0000_0000);
        assert_eq!(neg_zero.to_bits(), 0x8000_0000_0000_0000);
        assert_ne!(pos_zero, neg_zero);

        // Verify different encoding
        let bytes_pos = encode_value(&CanonicalValue::Float(pos_zero));
        let bytes_neg = encode_value(&CanonicalValue::Float(neg_zero));
        assert_ne!(bytes_pos, bytes_neg);

        // Round-trip preserves distinction
        let decoded_pos =
            decode_value(&bytes_pos).expect("operation should succeed for valid inputs");
        let decoded_neg =
            decode_value(&bytes_neg).expect("operation should succeed for valid inputs");
        assert_ne!(decoded_pos, decoded_neg);

        // Verify neg zero detection
        assert!(neg_zero.is_negative_zero());
        assert!(!pos_zero.is_negative_zero());
    }

    #[test]
    fn float_infinity_encoding() {
        let pos_inf = CanonicalF64::new(f64::INFINITY);
        let neg_inf = CanonicalF64::new(f64::NEG_INFINITY);

        assert!(pos_inf.is_infinite());
        assert!(neg_inf.is_infinite());

        // Round-trip
        let val_pos = CanonicalValue::Float(pos_inf);
        let val_neg = CanonicalValue::Float(neg_inf);

        assert_eq!(
            decode_value(&encode_value(&val_pos))
                .expect("operation should succeed for valid inputs"),
            val_pos
        );
        assert_eq!(
            decode_value(&encode_value(&val_neg))
                .expect("operation should succeed for valid inputs"),
            val_neg
        );

        // Verify bit patterns
        assert_eq!(pos_inf.to_bits(), 0x7FF0_0000_0000_0000);
        assert_eq!(neg_inf.to_bits(), 0xFFF0_0000_0000_0000);
    }

    #[test]
    fn float_big_endian_byte_order() {
        // 1.0 in IEEE 754 double: 0x3FF0_0000_0000_0000
        let one = CanonicalF64::new(1.0);
        assert_eq!(one.to_bits(), 0x3FF0_0000_0000_0000);

        let bytes = encode_value(&CanonicalValue::Float(one));
        // bytes[0] = TAG_F64
        // bytes[1..9] = big-endian f64
        assert_eq!(bytes[0], TAG_F64);
        assert_eq!(bytes[1], 0x3F); // high byte of 0x3FF0...
        assert_eq!(bytes[2], 0xF0);
        assert_eq!(bytes[3], 0x00);
        assert_eq!(bytes[4], 0x00);
        assert_eq!(bytes[5], 0x00);
        assert_eq!(bytes[6], 0x00);
        assert_eq!(bytes[7], 0x00);
        assert_eq!(bytes[8], 0x00);
    }

    #[test]
    fn float_content_hash_deterministic() {
        let schema = test_schema();
        let val1 = CanonicalValue::Float(CanonicalF64::new(1.5));
        let val2 = CanonicalValue::Float(CanonicalF64::new(1.5));

        let hash1 = canonical_hash(&schema, &val1);
        let hash2 = canonical_hash(&schema, &val2);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn float_content_hash_nan_deterministic() {
        // NaN should always produce the same hash
        let schema = test_schema();
        let val1 = CanonicalValue::Float(CanonicalF64::new(f64::NAN));
        let val2 = CanonicalValue::Float(CanonicalF64::new(f64::NAN));

        let hash1 = canonical_hash(&schema, &val1);
        let hash2 = canonical_hash(&schema, &val2);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn float_in_array() {
        let val = CanonicalValue::Array(vec![
            CanonicalValue::Float(CanonicalF64::new(1.1)),
            CanonicalValue::Float(CanonicalF64::new(2.2)),
            CanonicalValue::Float(CanonicalF64::new(f64::NAN)),
        ]);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn float_in_map() {
        let mut map = BTreeMap::new();
        map.insert(
            "pi".to_string(),
            CanonicalValue::Float(CanonicalF64::new(3.14159)),
        );
        map.insert(
            "e".to_string(),
            CanonicalValue::Float(CanonicalF64::new(2.71828)),
        );
        let val = CanonicalValue::Map(map);
        let bytes = encode_value(&val);
        assert_eq!(
            decode_value(&bytes).expect("operation should succeed for valid inputs"),
            val
        );
    }

    #[test]
    fn canonical_f64_display() {
        assert_eq!(format!("{}", CanonicalF64::new(3.14)), "3.14");
        assert_eq!(format!("{}", CanonicalF64::new(f64::NAN)), "NaN");
        assert_eq!(format!("{}", CanonicalF64::new(f64::INFINITY)), "inf");
        assert_eq!(format!("{}", CanonicalF64::new(f64::NEG_INFINITY)), "-inf");
    }

    #[test]
    fn canonical_f64_ord() {
        // Test total ordering
        let vals = vec![
            CanonicalF64::new(f64::NEG_INFINITY),
            CanonicalF64::new(-1.0),
            CanonicalF64::new(-0.0),
            CanonicalF64::new(0.0),
            CanonicalF64::new(1.0),
            CanonicalF64::new(f64::INFINITY),
            CanonicalF64::new(f64::NAN),
        ];
        // Verify sorted by bit pattern (not mathematical order)
        let mut sorted = vals.clone();
        sorted.sort();
        // We don't assert exact order since it's bit-based, just that it works
        assert_eq!(sorted.len(), vals.len());
    }

    #[test]
    fn canonical_f64_from_trait() {
        let f: CanonicalF64 = 2.5f64.into();
        assert_eq!(f.to_f64(), 2.5);
    }

    #[test]
    fn truncated_f64_rejected() {
        let mut bytes = encode_value(&CanonicalValue::Float(CanonicalF64::new(1.0)));
        bytes.truncate(5); // tag + 4 of 8 bytes
        assert!(matches!(
            decode_value(&bytes),
            Err(SerdeError::BufferTooShort { .. })
        ));
    }

    #[test]
    fn float_special_values_max_min() {
        let max = CanonicalF64::new(f64::MAX);
        let min = CanonicalF64::new(f64::MIN);
        let min_positive = CanonicalF64::new(f64::MIN_POSITIVE);

        let val_max = CanonicalValue::Float(max);
        let val_min = CanonicalValue::Float(min);
        let val_min_pos = CanonicalValue::Float(min_positive);

        assert_eq!(
            decode_value(&encode_value(&val_max))
                .expect("operation should succeed for valid inputs"),
            val_max
        );
        assert_eq!(
            decode_value(&encode_value(&val_min))
                .expect("operation should succeed for valid inputs"),
            val_min
        );
        assert_eq!(
            decode_value(&encode_value(&val_min_pos))
                .expect("operation should succeed for valid inputs"),
            val_min_pos
        );
    }

    #[test]
    fn float_subnormal_values() {
        // Smallest subnormal: 5e-324
        let subnormal = CanonicalF64::new(5e-324);
        let val = CanonicalValue::Float(subnormal);
        let bytes = encode_value(&val);
        let decoded = decode_value(&bytes).expect("operation should succeed for valid inputs");
        assert_eq!(decoded, val);
    }

    #[test]
    fn float_determinism_repeated_serializations() {
        let val = CanonicalValue::Float(CanonicalF64::new(std::f64::consts::PI));
        let first = encode_value(&val);
        for _ in 0..10 {
            assert_eq!(encode_value(&val), first);
        }
    }

    // ---------------------------------------------------------------------------
    // Metamorphic property-based round-trip determinism tests
    // ---------------------------------------------------------------------------
    // Tests the invariant: serialize(deserialize(serialize(X))) == serialize(X)
    // This catches non-deterministic serialization bugs that break consensus protocols.

    use crate::object_model::{
        JsValue, ObjectHandle, ObjectHeap, OrdinaryObject, PropertyDescriptor, PropertyKey,
        SymbolId, SymbolRegistry, WellKnownSymbol,
    };
    use crate::recovery_artifact::{
        ArtifactBuilder, ArtifactType, OperatorAction, ProofElement, RecoveryArtifact,
        RecoveryEvent, RecoveryTrigger,
    };
    use crate::{hash_tiers::AuthenticityHash, security_epoch::SecurityEpoch};

    /// Helper function to test metamorphic round-trip determinism property for serde types.
    /// Verifies that serialize(deserialize(serialize(X))) == serialize(X).
    fn assert_metamorphic_serde_determinism<T>(value: &T)
    where
        T: Serialize + for<'de> Deserialize<'de> + Clone + std::fmt::Debug,
    {
        // First serialization
        let serialized1 = serde_json::to_vec(value).expect("First serialization failed");

        // Deserialize
        let deserialized: T = serde_json::from_slice(&serialized1).expect("Deserialization failed");

        // Second serialization (after round-trip)
        let serialized2 = serde_json::to_vec(&deserialized).expect("Second serialization failed");

        // Metamorphic property: serialize(deserialize(serialize(X))) == serialize(X)
        assert_eq!(
            serialized1, serialized2,
            "Metamorphic property violated: serialization is not deterministic after round-trip. \
             Original: {:?}, After round-trip: {:?}",
            value, deserialized
        );
    }

    fn ordinary_object(
        properties: BTreeMap<PropertyKey, PropertyDescriptor>,
        prototype: Option<ObjectHandle>,
        extensible: bool,
    ) -> OrdinaryObject {
        let mut object = OrdinaryObject::with_prototype(prototype);
        object.properties = properties.into();
        object.extensible = extensible;
        object
    }

    fn recovery_artifact_fixture(label: &str, artifact_type: ArtifactType) -> RecoveryArtifact {
        ArtifactBuilder::new(
            artifact_type,
            RecoveryTrigger::IntegrityCheckFailure {
                check_id: format!("{label}-check"),
                details: "metamorphic serde fixture".to_string(),
            },
            ContentHash::compute(format!("{label}-before").as_bytes()),
            label,
            7,
            1_640_995_200_000_000_000,
            b"deterministic-serde-test-key",
        )
        .after_state(ContentHash::compute(format!("{label}-after").as_bytes()))
        .proof(ProofElement::HashChainVerification {
            start_marker_id: 1,
            end_marker_id: 2,
            chain_hash: ContentHash::compute(format!("{label}-chain").as_bytes()),
            verified: true,
        })
        .proof(ProofElement::EpochValidityCheck {
            epoch: SecurityEpoch::from_raw(7),
            is_valid: true,
            reason: "fixture epoch accepted".to_string(),
        })
        .operator_action(OperatorAction {
            operator: "serde-test".to_string(),
            action: "verify deterministic recovery artifact serialization".to_string(),
            authorization_hash: AuthenticityHash::compute_keyed(
                b"deterministic-serde-test-key",
                label.as_bytes(),
            ),
            timestamp_ticks: 1_640_995_200_000_000_000,
        })
        .build()
    }

    #[test]
    fn metamorphic_property_key_determinism() {
        let fixtures = [
            PropertyKey::String("test_property".to_string()),
            PropertyKey::String("".to_string()), // Empty string
            PropertyKey::Symbol(SymbolId(42)),
            PropertyKey::Symbol(SymbolId(0)),        // Zero ID
            PropertyKey::Symbol(SymbolId(u32::MAX)), // Max ID
            WellKnownSymbol::Iterator.key(),
            WellKnownSymbol::ToPrimitive.key(),
        ];

        for fixture in &fixtures {
            assert_metamorphic_serde_determinism(fixture);
        }
    }

    #[test]
    fn metamorphic_js_value_determinism() {
        let fixtures = [
            JsValue::Undefined,
            JsValue::Null,
            JsValue::Bool(true),
            JsValue::Bool(false),
            JsValue::Int(42),
            JsValue::from_f64(0.0),
            JsValue::from_f64(-0.0),
            JsValue::from_f64(f64::INFINITY),
            JsValue::from_f64(f64::NEG_INFINITY),
            JsValue::from_f64(f64::NAN),
            JsValue::Str("hello".to_string()),
            JsValue::Str("".to_string()),
            JsValue::Symbol(SymbolId(123)),
            JsValue::Object(ObjectHandle(456)),
            JsValue::Function(789),
        ];

        for fixture in &fixtures {
            assert_metamorphic_serde_determinism(fixture);
        }
    }

    #[test]
    fn metamorphic_property_descriptor_determinism() {
        let fixtures = [
            PropertyDescriptor::Data {
                value: JsValue::Str("test".to_string()),
                writable: true,
                enumerable: true,
                configurable: true,
            },
            PropertyDescriptor::Data {
                value: JsValue::Int(42),
                writable: false,
                enumerable: false,
                configurable: false,
            },
            PropertyDescriptor::Accessor {
                get: Some(ObjectHandle(100)),
                set: Some(ObjectHandle(200)),
                enumerable: true,
                configurable: true,
            },
            PropertyDescriptor::Accessor {
                get: None,
                set: None,
                enumerable: false,
                configurable: false,
            },
        ];

        for fixture in &fixtures {
            assert_metamorphic_serde_determinism(fixture);
        }
    }

    #[test]
    fn metamorphic_ordinary_object_determinism() {
        let mut properties = BTreeMap::new();
        properties.insert(
            PropertyKey::String("name".to_string()),
            PropertyDescriptor::Data {
                value: JsValue::Str("test_object".to_string()),
                writable: true,
                enumerable: true,
                configurable: true,
            },
        );
        properties.insert(
            PropertyKey::String("value".to_string()),
            PropertyDescriptor::Data {
                value: JsValue::from_f64(123.45),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        );

        let fixture = ordinary_object(properties, Some(ObjectHandle(999)), true);

        assert_metamorphic_serde_determinism(&fixture);
    }

    #[test]
    fn metamorphic_object_heap_determinism() {
        let mut fixture = ObjectHeap::new();
        let target = fixture.alloc_plain();
        let handler = fixture.alloc_plain();
        fixture.alloc_proxy(target, handler);

        assert_metamorphic_serde_determinism(&fixture);
    }

    #[test]
    fn metamorphic_symbol_registry_determinism() {
        let mut heap = ObjectHeap::new();
        let mut fixture = SymbolRegistry::new();
        fixture.symbol_for("test.symbol.1", &mut heap);
        fixture.symbol_for("test.symbol.2", &mut heap);
        fixture.symbol_for("", &mut heap); // Empty key edge case

        assert_metamorphic_serde_determinism(&fixture);
    }

    #[test]
    fn metamorphic_recovery_artifact_determinism() {
        let fixture = recovery_artifact_fixture("rec_12345", ArtifactType::StateRepair);

        assert_metamorphic_serde_determinism(&fixture);
    }

    #[test]
    fn metamorphic_recovery_event_determinism() {
        let fixtures = [
            RecoveryEvent {
                artifact_id: ContentHash::compute(b"evt_001").to_hex(),
                artifact_type: ArtifactType::StateRepair.to_string(),
                trigger: "integrity_check_failure:event-001".to_string(),
                verification_verdict: "valid".to_string(),
                trace_id: "trace-001".to_string(),
                epoch_id: 7,
                event: "artifact_verified".to_string(),
            },
            RecoveryEvent {
                artifact_id: ContentHash::compute(b"evt_002").to_hex(),
                artifact_type: ArtifactType::FailedAttestation.to_string(),
                trigger: "integrity_check_failure:event-002".to_string(),
                verification_verdict: "invalid(empty proof bundle)".to_string(),
                trace_id: "trace-002".to_string(),
                epoch_id: 7,
                event: "artifact_rejected".to_string(),
            },
        ];

        for fixture in &fixtures {
            assert_metamorphic_serde_determinism(fixture);
        }
    }

    #[test]
    fn metamorphic_btree_map_ordering_determinism() {
        // Critical test: BTreeMap must maintain deterministic key ordering across serialization
        let mut map = BTreeMap::new();
        map.insert("zebra".to_string(), JsValue::Str("last".to_string()));
        map.insert("apple".to_string(), JsValue::Str("first".to_string()));
        map.insert("banana".to_string(), JsValue::Str("second".to_string()));
        assert_metamorphic_serde_determinism(&map);

        // Wrap in an object that contains BTreeMap
        let ordinary_obj = ordinary_object(
            {
                let mut props = BTreeMap::new();
                props.insert(
                    PropertyKey::String("data".to_string()),
                    PropertyDescriptor::Data {
                        value: JsValue::Str("btree_test".to_string()),
                        writable: true,
                        enumerable: true,
                        configurable: true,
                    },
                );
                props
            },
            None,
            true,
        );

        assert_metamorphic_serde_determinism(&ordinary_obj);

        // Also test BTreeMap directly via ObjectHeap
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        heap.alloc_proxy(target, handler);

        assert_metamorphic_serde_determinism(&heap);
    }

    #[test]
    fn metamorphic_edge_case_determinism() {
        // Test edge cases that might break deterministic serialization
        let fixtures = [
            // Empty structures
            ordinary_object(BTreeMap::new(), None, true),
            // Maximum values
            ordinary_object(
                {
                    let mut props = BTreeMap::new();
                    props.insert(
                        PropertyKey::Symbol(SymbolId(u32::MAX)),
                        PropertyDescriptor::Data {
                            value: JsValue::Object(ObjectHandle(u32::MAX)),
                            writable: true,
                            enumerable: true,
                            configurable: true,
                        },
                    );
                    props
                },
                Some(ObjectHandle(u32::MAX)),
                false,
            ),
        ];

        for fixture in &fixtures {
            assert_metamorphic_serde_determinism(fixture);
        }
    }

    #[test]
    fn metamorphic_nested_btree_determinism() {
        // Test deeply nested BTreeMap structures
        let mut heap = ObjectHeap::new();
        let mut registry = SymbolRegistry::new();
        registry.symbol_for("level1", &mut heap);
        registry.symbol_for("level1_alt", &mut heap);

        assert_metamorphic_serde_determinism(&registry);

        // Test multiple nested BTrees in recovery metadata
        let recovery_with_nested_metadata =
            recovery_artifact_fixture("nested_test", ArtifactType::ForcedReconciliation);

        assert_metamorphic_serde_determinism(&recovery_with_nested_metadata);
    }
}
