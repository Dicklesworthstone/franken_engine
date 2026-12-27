//! Deterministic hidden-class `ShapeTable`, precomputed property-resolution
//! witness words, and per-IP inline caches for Compact Tier-I / hoisted loop
//! execution (`bd-perf-v8-qjs-gap-closure-e3bf8.3` & `.4`).
//!
//! All state here is derived, non-observable acceleration metadata:
//! - `HeapSlot::shape_id` is reset to `SHAPE_ID_UNVERIFIED` (0) on every
//!   structural/generic `Heap::get_mut` borrow, so no stale shape can survive
//!   property addition, deletion, attribute change, freeze, prototype change,
//!   or accessor installation.
//! - `DeterministicEventWitness` folding uses the exact byte layout and
//!   multiply-xorshift bijection of `deterministic_replay::DeterministicEventWitness`,
//!   keeping replay digests bit-for-bit identical to canonical Tier-R.
//! - `#![forbid(unsafe_code)]`, deterministic `BTreeMap` layout, zero `#[allow]`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Weak;
use std::sync::Arc;

use crate::deterministic_replay::{DeterministicEventWitness, NondeterminismSource, WitnessMode};
use crate::hash_tiers::ContentHash;
use crate::ir_contract::Ir3Module;
use crate::js_string::JsString;

use super::dense_elems::{
    ObjectProperties, SHAPE_FLAG_DEFAULT_DATA, SHAPE_FLAG_WRITABLE, ShapeDescriptor,
    ShapeDescriptorFlags,
};
use super::{HeapObject, InterpreterCore, ObjectId, RuntimePropertyKey, ScopeBindingState, Value};

/// Sentinel `HeapSlot::shape_id` indicating an unverified or structurally mutated slot.
pub(super) const SHAPE_ID_UNVERIFIED: u32 = 0;

/// Exact constant multiplier of `DeterministicEventWitness::mix`.
const WITNESS_MULTIPLIER: u64 = DeterministicEventWitness::MULTIPLIER;

/// Pre-encoded words for `NondeterminismSource::PropertyResolution` (`"property_resolution"`,
/// 19 bytes -> 1 big-endian length word + 3 little-endian padded payload words).
const PROP_RES_SOURCE_WORDS: [u64; 4] = precompute_source_words();

const fn precompute_source_words() -> [u64; 4] {
    // "property_resolution" = 19 bytes:
    // len word: (19u64).to_be_bytes() interpreted as u64::from_le_bytes
    let len_be = 19u64.to_be_bytes();
    let w0 = u64::from_le_bytes(len_be);
    let w1 = u64::from_le_bytes(*b"property");
    let w2 = u64::from_le_bytes(*b"_resolut");
    let w3 = u64::from_le_bytes(*b"ion\0\0\0\0\0");
    [w0, w1, w2, w3]
}

#[inline(always)]
const fn witness_mix(digest: u64, word: u64) -> u64 {
    DeterministicEventWitness::mix(digest, word)
}

#[inline(always)]
fn fold_property_resolution_bytes_into(witness: &mut DeterministicEventWitness, payload: &[u8]) {
    let mut digest = witness.digest;
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[0]);
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[1]);
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[2]);
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[3]);

    let len_word = u64::from_le_bytes((payload.len() as u64).to_be_bytes());
    digest = witness_mix(digest, len_word);

    let (words, tail) = payload.as_chunks::<8>();
    for word in words {
        digest = witness_mix(digest, u64::from_le_bytes(*word));
    }
    if !tail.is_empty() {
        let mut buf = [0u8; 8];
        buf[..tail.len()].copy_from_slice(tail);
        digest = witness_mix(digest, u64::from_le_bytes(buf));
    }
    witness.digest = digest;
    witness.event_count = witness.event_count.saturating_add(1);
}

pub(super) const COMPACT_TAG_STRING_FOUND: u16 = 1;
// Tag 2 reserved: numeric index lookups unify with `COMPACT_TAG_STRING_FOUND`
// using `fast_index_key_word(index)` so Tier-I numeric fast paths and Tier-R
// string-keyed `[[Get]]` produce identical `CompactDiagnosticTuple` digests.
pub(super) const COMPACT_TAG_CHAIN_LIMIT: u16 = 3;
pub(super) const COMPACT_TAG_NOT_FOUND: u16 = 4;
pub(super) const COMPACT_TAG_DESCRIPTOR_CHAIN_LIMIT: u16 = 5;
pub(super) const COMPACT_TAG_DESCRIPTOR_FOUND: u16 = 6;
pub(super) const COMPACT_TAG_DESCRIPTOR_NOT_FOUND: u16 = 7;
pub(super) const COMPACT_TAG_ARRAY_CACHE_HIT: u16 = 8;
pub(super) const COMPACT_TAG_ARRAY_CACHE_MISS: u16 = 9;

/// Domain-separated, zero-allocation compact key word for any runtime property
/// key (well-formed UTF-8 string, lone-surrogate WTF-16 string, or Symbol).
#[inline]
pub(super) fn compact_runtime_property_key_word(key: &RuntimePropertyKey) -> u64 {
    match key {
        RuntimePropertyKey::String(js) => match js.as_str() {
            Some(s) => DeterministicEventWitness::fast_key_word(s.as_bytes()),
            None => DeterministicEventWitness::fast_utf16_key_word(js.encode_utf16()),
        },
        RuntimePropertyKey::Symbol(sym) => DeterministicEventWitness::fast_symbol_key_word(sym.0),
    }
}

/// Mode-aware wrapper around [`fold_string_property_found_at_depth`].
#[inline(always)]
pub(super) fn fold_string_property_found_at_depth_mode(
    mode: WitnessMode,
    witness: &mut DeterministicEventWitness,
    key: &str,
    object_id: ObjectId,
    depth: u32,
) {
    match mode {
        WitnessMode::BoundaryOnly => {}
        WitnessMode::CompactDiagnosticTuple => {
            witness.fold_compact_tuple(
                COMPACT_TAG_STRING_FOUND,
                object_id.0,
                DeterministicEventWitness::fast_key_word(key.as_bytes()),
                depth.min(u16::MAX as u32) as u16,
            );
        }
        WitnessMode::CanonicalPropertyResolution => {
            fold_string_property_found_at_depth(witness, key, object_id, depth);
        }
        WitnessMode::ComposableV1 => witness.fold_composable(|event| {
            fold_string_property_found_at_depth(event, key, object_id, depth);
        }),
    }
}

/// Mode-aware wrapper around [`fold_own_string_property_found`].
#[inline(always)]
pub(super) fn fold_own_string_property_found_mode(
    mode: WitnessMode,
    witness: &mut DeterministicEventWitness,
    key: &str,
    object_id: ObjectId,
) {
    match mode {
        WitnessMode::BoundaryOnly => {}
        WitnessMode::CompactDiagnosticTuple => {
            witness.fold_compact_tuple(
                COMPACT_TAG_STRING_FOUND,
                object_id.0,
                DeterministicEventWitness::fast_key_word(key.as_bytes()),
                0,
            );
        }
        WitnessMode::CanonicalPropertyResolution => {
            fold_own_string_property_found(witness, key, object_id);
        }
        WitnessMode::ComposableV1 => {
            witness.append_composable(composable_own_string_digest(key, object_id));
        }
    }
}

/// The event of a named read that no object on the chain answered, after
/// `depth` of them.
pub(super) fn fold_string_property_absent_mode(
    mode: WitnessMode,
    witness: &mut DeterministicEventWitness,
    key: &str,
    receiver: ObjectId,
    depth: u32,
) {
    PropertyWitnessWords::for_absent_string_mode(mode, key, receiver, depth)
        .fold_into_mode(mode, witness);
}

/// Zero-allocation `DeterministicEventWitness::fast_key_word` for the decimal
/// ASCII representation of a canonical `u32` array index.
#[inline]
pub(super) fn fast_index_key_word(index: u32) -> u64 {
    let mut digits = [0u8; 10];
    let len = write_u32_decimal(&mut digits, 0, index);
    DeterministicEventWitness::fast_key_word(&digits[..len])
}

/// Mode-aware wrapper around [`fold_own_index_property_found`].
#[inline(always)]
pub(super) fn fold_own_index_property_found_mode(
    mode: WitnessMode,
    witness: &mut DeterministicEventWitness,
    index: u32,
    object_id: ObjectId,
) {
    match mode {
        WitnessMode::BoundaryOnly => {}
        WitnessMode::CompactDiagnosticTuple => {
            witness.fold_compact_tuple(
                COMPACT_TAG_STRING_FOUND,
                object_id.0,
                fast_index_key_word(index),
                0,
            );
        }
        WitnessMode::CanonicalPropertyResolution => {
            fold_own_index_property_found(witness, index, object_id);
        }
        WitnessMode::ComposableV1 => {
            witness.append_composable(own_index_digest(index, object_id, composable_own_prefix));
        }
    }
}

/// The two decimal fields can each take ten bytes.
const STACK_KEY_LIMIT: usize = 128 - b"property_found:key=,object_id=,depth=".len() - 20;

/// Compact property reads hold the raw JS string. In a full witness a
/// literal "~pk~..." must be escaped so it cannot impersonate a symbol or
/// lone surrogate. The diagnostic has a six-byte tag and two hexadecimal
/// digits per input byte. Keep the scalar writer for oversized diagnostics.
#[cold]
fn with_reserved_property_payload<T>(
    key: &str,
    object_id: ObjectId,
    depth: u32,
    consume: impl FnOnce(&[u8]) -> T,
) -> T {
    if key.len() <= (STACK_KEY_LIMIT - b"~pk~u:".len()) / 2 {
        let mut buf = [0; 128];
        let prefix = b"property_found:key=~pk~u:";
        buf[..prefix.len()].copy_from_slice(prefix);
        let end = prefix.len() + 2 * key.len();
        let (pairs, _) = buf[prefix.len()..end].as_chunks_mut::<2>();
        for (pair, &byte) in pairs.iter_mut().zip(key.as_bytes()) {
            *pair = [
                super::UPPER_HEX[usize::from(byte >> 4)],
                super::UPPER_HEX[usize::from(byte & 0x0F)],
            ];
        }
        let mid = b",object_id=";
        buf[end..end + mid.len()].copy_from_slice(mid);
        let pos = write_u32_decimal(&mut buf, end + mid.len(), object_id.0);
        let depth_prefix = b",depth=";
        buf[pos..pos + depth_prefix.len()].copy_from_slice(depth_prefix);
        let len = write_u32_decimal(&mut buf, pos + depth_prefix.len(), depth);
        return consume(&buf[..len]);
    }
    let key = RuntimePropertyKey::String(JsString::from(key));
    let mut payload = Vec::new();
    super::write_property_resolution_found_payload(&mut payload, &key, object_id, depth);
    consume(&payload)
}

/// Fold a found string property resolution at arbitrary `depth` using a stack
/// buffer when it fits (99.9% of JS keys), with zero heap allocations.
#[inline]
pub(super) fn fold_string_property_found_at_depth(
    witness: &mut DeterministicEventWitness,
    key: &str,
    object_id: ObjectId,
    depth: u32,
) {
    if key.starts_with("~pk~") {
        return with_reserved_property_payload(key, object_id, depth, |payload| {
            fold_property_resolution_bytes_into(witness, payload);
        });
    }
    // "property_found:key=" (19) + key + ",object_id=" (11) + <=10 digits + ",depth=" (7) + <=10 digits = 57 + key.len()
    let needed = 57 + key.len();
    if needed <= 128 {
        let mut buf = [0u8; 128];
        let mut pos = 0usize;
        let prefix = b"property_found:key=";
        buf[pos..pos + prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        buf[pos..pos + key.len()].copy_from_slice(key.as_bytes());
        pos += key.len();
        let mid = b",object_id=";
        buf[pos..pos + mid.len()].copy_from_slice(mid);
        pos += mid.len();
        pos = write_u32_decimal(&mut buf, pos, object_id.0);
        let depth_prefix = b",depth=";
        buf[pos..pos + depth_prefix.len()].copy_from_slice(depth_prefix);
        pos += depth_prefix.len();
        pos = write_u32_decimal(&mut buf, pos, depth);
        fold_property_resolution_bytes_into(witness, &buf[..pos]);
    } else {
        let mut payload = Vec::with_capacity(needed);
        payload.extend_from_slice(b"property_found:key=");
        payload.extend_from_slice(key.as_bytes());
        payload.extend_from_slice(b",object_id=");
        let mut digits = [0u8; 10];
        let dlen = write_u32_decimal(&mut digits, 0, object_id.0);
        payload.extend_from_slice(&digits[..dlen]);
        payload.extend_from_slice(b",depth=");
        let ddlen = write_u32_decimal(&mut digits, 0, depth);
        payload.extend_from_slice(&digits[..ddlen]);
        witness.fold(NondeterminismSource::PropertyResolution, &payload);
    }
}

/// The first 16 bytes of every found-property event.
const PROP_FOUND_PREFIX_WORD0: u64 = u64::from_le_bytes(*b"property");
const PROP_FOUND_PREFIX_WORD1: u64 = u64::from_le_bytes(*b"_found:k");

#[inline(always)]
const fn own_prefix(mut digest: u64, tail_len: usize) -> u64 {
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[0]);
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[1]);
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[2]);
    digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[3]);
    digest = witness_mix(
        digest,
        u64::from_le_bytes(((16 + tail_len) as u64).to_be_bytes()),
    );
    digest = witness_mix(digest, PROP_FOUND_PREFIX_WORD0);
    witness_mix(digest, PROP_FOUND_PREFIX_WORD1)
}

// The tail is "ey=<key>,object_id=<u32>,depth=0". Indices fit the same
// bound as short UTF-8 keys. Count bytes here, including an empty key.
const SHORT_KEY_BYTES: usize = 12;
const MIN_OWN_TAIL: usize = b"ey=,object_id=0,depth=0".len();
const MAX_OWN_TAIL: usize = MIN_OWN_TAIL + SHORT_KEY_BYTES + 9;

// A composable event starts at the same seed every time. Only its length
// affects these seven words. Canonical mode instead starts at the running
// digest, so it always evaluates own_prefix against the actual prior event.
#[inline(always)]
fn composable_own_prefix(len: usize) -> u64 {
    const PREFIXES: [u64; MAX_OWN_TAIL - MIN_OWN_TAIL + 1] = {
        let mut table = [0; MAX_OWN_TAIL - MIN_OWN_TAIL + 1];
        let mut i = 0;
        while i < table.len() {
            table[i] = own_prefix(DeterministicEventWitness::SEED, MIN_OWN_TAIL + i);
            i += 1;
        }
        table
    };
    PREFIXES[len - MIN_OWN_TAIL]
}

/// Exactly the same tail words for canonical and independently seeded events.
/// The key writer and prefix selection specialize at the call site.
#[inline(always)]
fn short_own_digest(
    object_id: ObjectId,
    write_key: impl FnOnce(&mut [u8]) -> usize,
    prefix: impl FnOnce(usize) -> u64,
) -> u64 {
    let mut tail = [0u8; 48];
    tail[..3].copy_from_slice(b"ey=");
    let mut pos = 3 + write_key(&mut tail[3..3 + SHORT_KEY_BYTES]);
    let mid = b",object_id=";
    tail[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    pos = write_u32_decimal(&mut tail, pos, object_id.0);
    let suffix = b",depth=0";
    tail[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();

    let mut digest = prefix(pos);
    let (words, _) = tail.as_chunks::<8>();
    digest = witness_mix(digest, u64::from_le_bytes(words[0]));
    digest = witness_mix(digest, u64::from_le_bytes(words[1]));
    digest = witness_mix(digest, u64::from_le_bytes(words[2]));
    if pos > 24 {
        digest = witness_mix(digest, u64::from_le_bytes(words[3]));
        if pos > 32 {
            digest = witness_mix(digest, u64::from_le_bytes(words[4]));
            if pos > 40 {
                digest = witness_mix(digest, u64::from_le_bytes(words[5]));
            }
        }
    }
    digest
}

#[inline]
fn short_string_digest(key: &str, object_id: ObjectId, prefix: impl FnOnce(usize) -> u64) -> u64 {
    short_own_digest(
        object_id,
        |dst| {
            dst[..key.len()].copy_from_slice(key.as_bytes());
            key.len()
        },
        prefix,
    )
}

#[inline]
fn composable_own_string_digest(key: &str, object_id: ObjectId) -> u64 {
    if key.len() <= SHORT_KEY_BYTES && !key.starts_with("~pk~") {
        return short_string_digest(key, object_id, composable_own_prefix);
    }
    let mut event = DeterministicEventWitness::default();
    fold_string_property_found_at_depth(&mut event, key, object_id, 0);
    event.digest
}

#[inline]
pub(super) fn fold_own_string_property_found(
    witness: &mut DeterministicEventWitness,
    key: &str,
    object_id: ObjectId,
) {
    if key.len() <= SHORT_KEY_BYTES && !key.starts_with("~pk~") {
        witness.digest = short_string_digest(key, object_id, |len| own_prefix(witness.digest, len));
        witness.event_count = witness.event_count.saturating_add(1);
    } else {
        fold_string_property_found_at_depth(witness, key, object_id, 0);
    }
}

#[inline]
fn own_index_digest(index: u32, object_id: ObjectId, prefix: impl FnOnce(usize) -> u64) -> u64 {
    short_own_digest(object_id, |dst| write_u32_decimal(dst, 0, index), prefix)
}

#[inline]
pub(super) fn fold_own_index_property_found(
    witness: &mut DeterministicEventWitness,
    index: u32,
    object_id: ObjectId,
) {
    witness.digest = own_index_digest(index, object_id, |len| own_prefix(witness.digest, len));
    witness.event_count = witness.event_count.saturating_add(1);
}

#[inline]
fn write_u32_decimal(buf: &mut [u8], pos: usize, mut value: u32) -> usize {
    if value < 10 {
        buf[pos] = b'0' + value as u8;
        return pos + 1;
    }
    if value < 100 {
        buf[pos..pos + 2].copy_from_slice(&super::decimal_pair(value));
        return pos + 2;
    }
    // Write directly into the witness payload. Working from the end
    // preserves leading zeroes inside pairs without a variable-size copy.
    let len = value.ilog10() as usize + 1;
    let (leading, pairs) = buf[pos..pos + len].as_rchunks_mut::<2>();
    for digits in pairs.iter_mut().rev() {
        *digits = super::decimal_pair(value % 100);
        value /= 100;
    }
    if let [digit] = leading {
        *digit = b'0' + value as u8;
    }
    pos + len
}

#[cold]
#[inline(never)]
fn fold_overflow_witness_words_cold(mut digest: u64, words: &[u64]) -> u64 {
    for &word in words {
        digest = witness_mix(digest, word);
    }
    digest
}

/// Pre-encoded fixed `u64` words for a constant `(key, object_id, depth)`
/// property-resolution witness event (used by global `LoadName` and monomorphic
/// `GetProperty` / `IndexRead` ICs).
///
/// Minimum payload `"property_found:key=,object_id=0,depth=0"` is 39 bytes
/// (5 payload words + 1 length word = 6 words). Because all property-found
/// payloads begin with the constant 16-byte prefix `"property_found:k"`
/// (`PROP_FOUND_PREFIX_WORD0` / `PROP_FOUND_PREFIX_WORD1`), the inline
/// variants elide those 2 prefix words and store only `[len_word, tail0..]`
/// (`Inline6([u64; 4])`, `Inline7([u64; 5])`, `Inline8([u64; 6])`), keeping
/// `PropertyWitnessWords` at 56 bytes (down from 72 bytes) and letting
/// `fold_into` execute a single shared straight-line multiply-xorshift chain
/// without offset-register phis.
#[derive(Debug, Clone)]
pub(super) enum PropertyWitnessWords {
    Inline6([u64; 4]),
    Inline7([u64; 5]),
    Inline8([u64; 6]),
    Overflow(Box<[u64]>),
    /// Zero-string-formatting compact diagnostic tuple `(header, key_word)`
    /// (also used as a no-op placeholder `(0, 0)` under `WitnessMode::BoundaryOnly`).
    CompactTuple(u64, u64),
    /// Full canonical event digest computed once for the guarded owner and key.
    Composable(u64),
}

impl PropertyWitnessWords {
    #[cfg(test)]
    pub(super) fn for_own_string(key: &str, object_id: ObjectId) -> Self {
        Self::for_string_at_depth(key, object_id, 0)
    }

    pub(super) fn for_own_string_mode(mode: WitnessMode, key: &str, object_id: ObjectId) -> Self {
        Self::for_string_at_depth_mode(mode, key, object_id, 0)
    }

    pub(super) fn for_string_at_depth_mode(
        mode: WitnessMode,
        key: &str,
        object_id: ObjectId,
        depth: u32,
    ) -> Self {
        match mode {
            WitnessMode::BoundaryOnly => Self::CompactTuple(0, 0),
            WitnessMode::CompactDiagnosticTuple => Self::CompactTuple(
                DeterministicEventWitness::compact_tuple_header(
                    COMPACT_TAG_STRING_FOUND,
                    object_id.0,
                    depth.min(u16::MAX as u32) as u16,
                ),
                DeterministicEventWitness::fast_key_word(key.as_bytes()),
            ),
            WitnessMode::CanonicalPropertyResolution => {
                Self::for_string_at_depth(key, object_id, depth)
            }
            WitnessMode::ComposableV1 if depth == 0 => {
                Self::Composable(composable_own_string_digest(key, object_id))
            }
            WitnessMode::ComposableV1 => {
                Self::for_string_at_depth(key, object_id, depth).into_composable()
            }
        }
    }

    /// Only the compact tuple names the receiver.
    pub(super) fn for_absent_string_mode(
        mode: WitnessMode,
        key: &str,
        receiver: ObjectId,
        depth: u32,
    ) -> Self {
        let full = || {
            let key = RuntimePropertyKey::String(JsString::from(key));
            Self::from_payload_bytes(
                format!(
                    "property_not_found:key={},final_depth={depth}",
                    key.diagnostic()
                )
                .as_bytes(),
            )
        };
        match mode {
            WitnessMode::BoundaryOnly => Self::CompactTuple(0, 0),
            WitnessMode::CompactDiagnosticTuple => Self::CompactTuple(
                DeterministicEventWitness::compact_tuple_header(
                    COMPACT_TAG_NOT_FOUND,
                    receiver.0,
                    depth.min(u16::MAX as u32) as u16,
                ),
                DeterministicEventWitness::fast_key_word(key.as_bytes()),
            ),
            WitnessMode::CanonicalPropertyResolution => full(),
            WitnessMode::ComposableV1 => full().into_composable(),
        }
    }

    pub(super) fn for_own_index_mode(mode: WitnessMode, index: u32, object_id: ObjectId) -> Self {
        match mode {
            WitnessMode::BoundaryOnly => Self::CompactTuple(0, 0),
            WitnessMode::CompactDiagnosticTuple => Self::CompactTuple(
                DeterministicEventWitness::compact_tuple_header(
                    COMPACT_TAG_STRING_FOUND,
                    object_id.0,
                    0,
                ),
                fast_index_key_word(index),
            ),
            WitnessMode::CanonicalPropertyResolution => Self::for_own_index(index, object_id),
            WitnessMode::ComposableV1 => {
                Self::Composable(own_index_digest(index, object_id, composable_own_prefix))
            }
        }
    }

    fn into_composable(self) -> Self {
        let mut single = DeterministicEventWitness::default();
        self.fold_into(&mut single);
        Self::Composable(single.digest)
    }

    #[inline]
    fn from_payload_bytes(bytes: &[u8]) -> Self {
        let (chunks, tail) = bytes.as_chunks::<8>();
        let total_words = 1 + chunks.len() + usize::from(!tail.is_empty());
        let len_word = u64::from_le_bytes((bytes.len() as u64).to_be_bytes());
        if total_words <= 8 && chunks.len() >= 2 && bytes.starts_with(b"property_found:k") {
            let mut tails = [0u64; 6];
            tails[0] = len_word;
            let mut idx = 1usize;
            for chunk in &chunks[2..] {
                tails[idx] = u64::from_le_bytes(*chunk);
                idx += 1;
            }
            if !tail.is_empty() {
                let mut tail_buf = [0u8; 8];
                tail_buf[..tail.len()].copy_from_slice(tail);
                tails[idx] = u64::from_le_bytes(tail_buf);
                idx += 1;
            }
            match idx {
                4 => Self::Inline6([tails[0], tails[1], tails[2], tails[3]]),
                5 => Self::Inline7([tails[0], tails[1], tails[2], tails[3], tails[4]]),
                6 => Self::Inline8(tails),
                _ => {
                    let mut full = Vec::with_capacity(idx + 2);
                    full.push(len_word);
                    full.push(PROP_FOUND_PREFIX_WORD0);
                    full.push(PROP_FOUND_PREFIX_WORD1);
                    full.extend_from_slice(&tails[1..idx]);
                    Self::Overflow(full.into_boxed_slice())
                }
            }
        } else {
            let mut words = Vec::with_capacity(total_words);
            words.push(len_word);
            for chunk in chunks {
                words.push(u64::from_le_bytes(*chunk));
            }
            if !tail.is_empty() {
                let mut buf = [0u8; 8];
                buf[..tail.len()].copy_from_slice(tail);
                words.push(u64::from_le_bytes(buf));
            }
            Self::Overflow(words.into_boxed_slice())
        }
    }

    /// Zero-allocation (for normal ids/indices) pre-encoded witness words for a
    /// constant own canonical array index `(index, object_id, depth=0)`.
    pub(super) fn for_own_index(index: u32, object_id: ObjectId) -> Self {
        let mut payload = [0u8; 64];
        let mut pos = 0usize;
        let prefix = b"property_found:key=";
        payload[pos..pos + prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        pos = write_u32_decimal(&mut payload, pos, index);
        let mid = b",object_id=";
        payload[pos..pos + mid.len()].copy_from_slice(mid);
        pos += mid.len();
        pos = write_u32_decimal(&mut payload, pos, object_id.0);
        let suffix = b",depth=0";
        payload[pos..pos + suffix.len()].copy_from_slice(suffix);
        pos += suffix.len();
        Self::from_payload_bytes(&payload[..pos])
    }

    pub(super) fn for_string_at_depth(key: &str, object_id: ObjectId, depth: u32) -> Self {
        if key.starts_with("~pk~") {
            return with_reserved_property_payload(key, object_id, depth, Self::from_payload_bytes);
        }
        let needed = 57 + key.len();
        if needed <= 128 {
            let mut payload = [0u8; 128];
            let mut pos = 0usize;
            let prefix = b"property_found:key=";
            payload[pos..pos + prefix.len()].copy_from_slice(prefix);
            pos += prefix.len();
            payload[pos..pos + key.len()].copy_from_slice(key.as_bytes());
            pos += key.len();
            let mid = b",object_id=";
            payload[pos..pos + mid.len()].copy_from_slice(mid);
            pos += mid.len();
            pos = write_u32_decimal(&mut payload, pos, object_id.0);
            let depth_prefix = b",depth=";
            payload[pos..pos + depth_prefix.len()].copy_from_slice(depth_prefix);
            pos += depth_prefix.len();
            pos = write_u32_decimal(&mut payload, pos, depth);
            Self::from_payload_bytes(&payload[..pos])
        } else {
            let mut payload = Vec::with_capacity(needed);
            payload.extend_from_slice(b"property_found:key=");
            payload.extend_from_slice(key.as_bytes());
            payload.extend_from_slice(b",object_id=");
            let mut digits = [0u8; 10];
            let dlen = write_u32_decimal(&mut digits, 0, object_id.0);
            payload.extend_from_slice(&digits[..dlen]);
            payload.extend_from_slice(b",depth=");
            let ddlen = write_u32_decimal(&mut digits, 0, depth);
            payload.extend_from_slice(&digits[..ddlen]);
            Self::from_payload_bytes(&payload)
        }
    }

    #[inline(always)]
    pub(super) fn fold_into_mode(
        &self,
        mode: WitnessMode,
        witness: &mut DeterministicEventWitness,
    ) {
        if mode == WitnessMode::BoundaryOnly {
            return;
        }
        self.fold_into(witness);
    }

    #[inline(always)]
    pub(super) fn fold_into(&self, witness: &mut DeterministicEventWitness) {
        if let Self::Composable(digest) = *self {
            witness.append_composable(digest);
            return;
        }
        if let Self::CompactTuple(header, key_word) = *self {
            witness.fold_compact_tuple_words(header, key_word);
            return;
        }
        let mut digest = witness.digest;
        digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[0]);
        digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[1]);
        digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[2]);
        digest = witness_mix(digest, PROP_RES_SOURCE_WORDS[3]);
        let (len_word, t0, t1, t2, t3, t4) = match self {
            Self::Inline6(w) => (w[0], w[1], w[2], w[3], None, None),
            Self::Inline7(w) => (w[0], w[1], w[2], w[3], Some(w[4]), None),
            Self::Inline8(w) => (w[0], w[1], w[2], w[3], Some(w[4]), Some(w[5])),
            Self::Overflow(words) => {
                witness.digest = fold_overflow_witness_words_cold(digest, words);
                witness.event_count = witness.event_count.saturating_add(1);
                return;
            }
            Self::CompactTuple(_, _) | Self::Composable(_) => unreachable!(),
        };
        digest = witness_mix(digest, len_word);
        digest = witness_mix(digest, PROP_FOUND_PREFIX_WORD0);
        digest = witness_mix(digest, PROP_FOUND_PREFIX_WORD1);
        digest = witness_mix(digest, t0);
        digest = witness_mix(digest, t1);
        digest = witness_mix(digest, t2);
        if let Some(word3) = t3 {
            digest = witness_mix(digest, word3);
            if let Some(word4) = t4 {
                digest = witness_mix(digest, word4);
            }
        }
        witness.digest = digest;
        witness.event_count = witness.event_count.saturating_add(1);
    }

    /// Append the encoded words or independent event digests that
    /// `fold_into_mode` consumes, preserving bit-identical digest output for
    /// batched shaped-loop execution without heap allocation. Returns `false`
    /// if this witness payload is incompatible with `mode` or does not fit.
    pub(super) fn append_mix_words_into(
        &self,
        mode: WitnessMode,
        out: &mut [u64],
        len: &mut usize,
    ) -> bool {
        let mut push = |slice: &[u64]| -> bool {
            let end = (*len).saturating_add(slice.len());
            if end > out.len() {
                return false;
            }
            out[*len..end].copy_from_slice(slice);
            *len = end;
            true
        };
        match mode {
            WitnessMode::BoundaryOnly => true,
            WitnessMode::ComposableV1 => match *self {
                Self::Composable(digest) => push(&[digest]),
                _ => false,
            },
            WitnessMode::CompactDiagnosticTuple => match *self {
                // `BoundaryOnly` stores `(0, 0)` as a sentinel placeholder; valid
                // compact tuples always carry a non-zero tag in the upper bits.
                Self::CompactTuple(header, key_word) if header != 0 => push(&[header, key_word]),
                _ => false,
            },
            WitnessMode::CanonicalPropertyResolution => match self {
                Self::Inline6(w) => {
                    push(&PROP_RES_SOURCE_WORDS)
                        && push(&[
                            w[0],
                            PROP_FOUND_PREFIX_WORD0,
                            PROP_FOUND_PREFIX_WORD1,
                            w[1],
                            w[2],
                            w[3],
                        ])
                }
                Self::Inline7(w) => {
                    push(&PROP_RES_SOURCE_WORDS)
                        && push(&[
                            w[0],
                            PROP_FOUND_PREFIX_WORD0,
                            PROP_FOUND_PREFIX_WORD1,
                            w[1],
                            w[2],
                            w[3],
                            w[4],
                        ])
                }
                Self::Inline8(w) => {
                    push(&PROP_RES_SOURCE_WORDS)
                        && push(&[
                            w[0],
                            PROP_FOUND_PREFIX_WORD0,
                            PROP_FOUND_PREFIX_WORD1,
                            w[1],
                            w[2],
                            w[3],
                            w[4],
                            w[5],
                        ])
                }
                Self::Overflow(words) => push(&PROP_RES_SOURCE_WORDS) && push(words),
                Self::CompactTuple(_, _) | Self::Composable(_) => false,
            },
        }
    }
}

/// Consecutive loop batches can share a boundary. Calls and staged edits
/// can have intervening events, so retain their exact inputs too.
enum WitnessBoundaries {
    Consecutive { trips: u64, digests: Vec<u64> },
    Interrupted(SegmentKind, Vec<WitnessSegment>),
}

// Keep the discriminator once per run so both kinds retain the same
// number of 24-byte entries under the shared capacity limit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SegmentKind {
    Repeated,
    FreshRecords,
}

#[derive(Clone, Copy)]
pub(super) struct SegmentKey<'a> {
    kind: SegmentKind,
    words: &'a [u64],
    seed: u64,
    extent: u64,
}

impl<'a> SegmentKey<'a> {
    fn repeated(mode: WitnessMode, words: &'a [u64], trips: u64, seed: u64) -> Option<Self> {
        WitnessFolds::cacheable(mode, words, trips).then_some(Self {
            kind: SegmentKind::Repeated,
            words,
            seed,
            extent: trips,
        })
    }

    pub(super) fn records(
        mode: WitnessMode,
        words: &'a [u64],
        first: u32,
        trips: u64,
        seed: u64,
    ) -> Option<Self> {
        if !WitnessFolds::cacheable(mode, words, trips) {
            return None;
        }
        let count = u32::try_from(trips).ok()?;
        first.checked_add(count.checked_sub(1)?)?;
        Some(Self {
            kind: SegmentKind::FreshRecords,
            words,
            seed,
            extent: (u64::from(first) << 32) | trips,
        })
    }
}

struct WitnessSegment {
    seed: u64,
    extent: u64,
    digest: u64,
}

/// Retain the exact words once. A cursor is only a hint, never proof that
/// this is the same execution.
struct WitnessRun {
    words: Box<[u64]>,
    boundaries: WitnessBoundaries,
    cursor: usize,
    eviction_skips: u8,
    #[cfg(test)]
    hits: usize,
}

impl WitnessRun {
    fn held_words(&self) -> usize {
        self.words.len()
            + match &self.boundaries {
                WitnessBoundaries::Consecutive { digests, .. } => digests.capacity(),
                WitnessBoundaries::Interrupted(_, entries) => {
                    entries.capacity() * size_of::<WitnessSegment>() / size_of::<u64>()
                }
            }
    }

    #[cfg(test)]
    fn chain(&self) -> &Vec<u64> {
        let WitnessBoundaries::Consecutive { digests, .. } = &self.boundaries else {
            panic!("expected consecutive replay boundaries");
        };
        digests
    }
}

/// Repeated evaluations of a compact program can share canonical digest
/// work even when their guest values differ. Admission, reads, arithmetic,
/// writes, accounting and cancellation are independent of this cache.
/// A busy cache simply falls back to the original fold.
#[derive(Clone, Default)]
pub(super) struct WitnessFolds(Arc<std::sync::Mutex<Vec<WitnessRun>>>);

impl std::fmt::Debug for WitnessFolds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WitnessFolds")
    }
}

impl WitnessFolds {
    // A promotion can split a sequence of full quanta into short runs at
    // either end and on both sides of the promotion. Share the existing
    // storage budget across them instead of reserving a full run per key.
    const RUNS: usize = 8;
    const WORDS: usize = 512;
    const BOUNDARIES: usize = 4096;
    const SEGMENTS: usize = 1024;
    const RETAINED_WORDS: usize = 144 * 1024 / size_of::<u64>();

    fn trim(runs: &mut Vec<WitnessRun>) {
        let mut left = Self::RETAINED_WORDS;
        for (i, run) in runs.iter().enumerate() {
            let Some(remaining) = left.checked_sub(run.held_words()) else {
                runs.truncate(i);
                break;
            };
            left = remaining;
        }
    }

    #[cfg(test)]
    pub(super) fn hits(&self) -> usize {
        self.0.lock().unwrap().iter().map(|run| run.hits).sum()
    }

    fn cacheable(mode: WitnessMode, words: &[u64], trips: u64) -> bool {
        mode == WitnessMode::CanonicalPropertyResolution
            && words.len() <= Self::WORDS
            && trips.saturating_mul(words.len() as u64) >= 1024
    }

    pub(super) fn fold(
        &self,
        mode: WitnessMode,
        witness: &mut DeterministicEventWitness,
        words: &[u64],
        events_per_trip: u64,
        trips: u64,
    ) -> bool {
        if !Self::cacheable(mode, words, trips) {
            fold_witness_words_repeated(mode, witness, words, events_per_trip, trips);
            return false;
        }
        let Ok(mut runs) = self.0.try_lock() else {
            fold_witness_words_repeated(mode, witness, words, events_per_trip, trips);
            return false;
        };
        let seed = witness.digest;
        for i in 0..runs.len() {
            let run = &mut runs[i];
            let WitnessBoundaries::Consecutive {
                trips: count,
                digests,
            } = &mut run.boundaries
            else {
                continue;
            };
            if *count != trips || run.words.as_ref() != words {
                continue;
            }
            let next = if digests[run.cursor] == seed {
                run.cursor + 1
            } else if digests[0] == seed {
                1
            } else {
                continue;
            };
            let old_capacity = digests.capacity();
            let hit = if let Some(&digest) = digests.get(next) {
                #[cfg(test)]
                {
                    run.hits += 1;
                }
                witness.digest = digest;
                // Event count is not an input to the canonical digest.
                witness.event_count = witness
                    .event_count
                    .saturating_add(trips.saturating_mul(events_per_trip));
                true
            } else if next < Self::BOUNDARIES {
                fold_witness_words_repeated(mode, witness, words, events_per_trip, trips);
                digests.push(witness.digest);
                false
            } else {
                continue;
            };
            run.cursor = next;
            // A branch change can bracket a long run of identical batches
            // with a short prefix and suffix. Once we have traversed more
            // than two batches, let this run survive one cache turnover of
            // fragments. Only actual use refreshes that protection.
            if next > 2 {
                run.eviction_skips = Self::RUNS as u8;
            }
            let grew = digests.capacity() != old_capacity;
            runs[..=i].rotate_right(1);
            if grew {
                Self::trim(&mut runs);
            }
            return hit;
        }
        fold_witness_words_repeated(mode, witness, words, events_per_trip, trips);
        Self::insert(
            &mut runs,
            words,
            WitnessBoundaries::Consecutive {
                trips,
                digests: vec![seed, witness.digest],
            },
        );
        false
    }

    fn insert(runs: &mut Vec<WitnessRun>, words: &[u64], boundaries: WitnessBoundaries) {
        if runs.len() == Self::RUNS {
            let mut victim = runs.len() - 1;
            for (i, run) in runs.iter_mut().enumerate().rev() {
                if run.eviction_skips == 0 {
                    victim = i;
                    break;
                }
                run.eviction_skips -= 1;
            }
            runs.remove(victim);
        }
        runs.insert(
            0,
            WitnessRun {
                words: words.into(),
                boundaries,
                cursor: 1,
                eviction_skips: 0,
                #[cfg(test)]
                hits: 0,
            },
        );
        Self::trim(runs);
    }

    /// Scalar dispatch between staged batches can change the next seed.
    /// Cache only the digest. The current path determines the event charge.
    pub(super) fn fold_interrupted(
        &self,
        mode: WitnessMode,
        witness: &mut DeterministicEventWitness,
        words: &[u64],
        events_per_trip: u64,
        trips: u64,
    ) {
        let seed = witness.digest;
        if let Some(digest) = self.segment(mode, words, trips, seed) {
            witness.digest = digest;
            witness.event_count = witness
                .event_count
                .saturating_add(trips.saturating_mul(events_per_trip));
        } else {
            fold_witness_words_repeated(mode, witness, words, events_per_trip, trips);
            self.remember_segment(mode, words, trips, seed, witness.digest);
        }
    }

    /// Only the canonical result of the repeated words is shared.
    /// Neither the guest's return value nor its admission decision is cached.
    pub(super) fn segment(
        &self,
        mode: WitnessMode,
        words: &[u64],
        repetitions: u64,
        seed: u64,
    ) -> Option<u64> {
        self.lookup(SegmentKey::repeated(mode, words, repetitions, seed)?)
    }

    pub(super) fn lookup(&self, key: SegmentKey<'_>) -> Option<u64> {
        let mut runs = self.0.try_lock().ok()?;
        for i in 0..runs.len() {
            let run = &mut runs[i];
            let WitnessBoundaries::Interrupted(kind, entries) = &run.boundaries else {
                continue;
            };
            if *kind != key.kind || run.words.as_ref() != key.words {
                continue;
            }
            let Ok(index) =
                entries.binary_search_by_key(&(key.seed, key.extent), |e| (e.seed, e.extent))
            else {
                continue;
            };
            let digest = entries[index].digest;
            #[cfg(test)]
            {
                run.hits += 1;
            }
            runs[..=i].rotate_right(1);
            return Some(digest);
        }
        None
    }

    /// Publish only a complete fold. Never hold a cache lock while
    /// evaluating a subtree or checking for cancellation.
    pub(super) fn remember_segment(
        &self,
        mode: WitnessMode,
        words: &[u64],
        repetitions: u64,
        seed: u64,
        digest: u64,
    ) {
        if let Some(key) = SegmentKey::repeated(mode, words, repetitions, seed) {
            self.remember(key, digest);
        }
    }

    pub(super) fn remember(&self, key: SegmentKey<'_>, digest: u64) {
        let Ok(mut runs) = self.0.try_lock() else {
            return;
        };
        let segment = WitnessSegment {
            seed: key.seed,
            extent: key.extent,
            digest,
        };
        let mut available = None;
        for (i, run) in runs.iter().enumerate() {
            let WitnessBoundaries::Interrupted(kind, entries) = &run.boundaries else {
                continue;
            };
            if *kind != key.kind || run.words.as_ref() != key.words {
                continue;
            }
            // Another evaluator may have filled the same entry in the meantime.
            let Err(index) =
                entries.binary_search_by_key(&(key.seed, key.extent), |e| (e.seed, e.extent))
            else {
                return;
            };
            if entries.len() < Self::SEGMENTS {
                available = Some((i, index));
            }
        }
        if let Some((i, index)) = available
            && let WitnessBoundaries::Interrupted(_, entries) = &mut runs[i].boundaries
        {
            entries.insert(index, segment);
            runs[..=i].rotate_right(1);
            Self::trim(&mut runs);
            return;
        }
        // A full block remains useful on the next evaluation. Charge another
        // block to the same eviction budget instead of discarding the prefix.
        Self::insert(
            &mut runs,
            key.words,
            WitnessBoundaries::Interrupted(key.kind, vec![segment]),
        );
    }
}

/// Fold a flat sequence of pre-encoded witness words `trips` times into
/// `witness`, keeping the running digest in a CPU register and updating
/// `event_count` once.
#[inline]
pub(super) fn fold_witness_words_repeated(
    mode: WitnessMode,
    witness: &mut DeterministicEventWitness,
    words: &[u64],
    events_per_trip: u64,
    trips: u64,
) {
    if words.is_empty() || trips == 0 {
        return;
    }
    if mode == WitnessMode::ComposableV1 {
        debug_assert_eq!(events_per_trip, words.len() as u64);
        witness.repeat_composable(words, trips);
        return;
    }
    // Keep the unshifted product across iterations. The final xor-shift
    // is its own inverse, so it can also recover the product at entry.
    // This lets the next word xor and the shift use the same input.
    #[inline(always)]
    fn step(product: u64, word: u64) -> u64 {
        ((product ^ word) ^ (product >> 32)).wrapping_mul(WITNESS_MULTIPLIER)
    }
    let (chunks, rem) = words.as_chunks::<8>();
    let mut product = witness.digest ^ (witness.digest >> 32);
    for _ in 0..trips {
        for chunk in chunks {
            for &word in chunk {
                product = step(product, word);
            }
        }
        for &word in rem {
            product = step(product, word);
        }
    }
    witness.digest = product ^ (product >> 32);
    witness.event_count = witness
        .event_count
        .saturating_add(trips.saturating_mul(events_per_trip));
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ShapeSlot {
    name: Arc<String>,
    index: u32,
    writable: bool,
    accessor: bool,
}

/// The canonical interning key and IC lookup table share one sorted slice.
/// The byte total bounds each extension and cheaply distinguishes prefixes
/// before a tree comparison has to examine individual names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ShapeMeta {
    name_bytes: usize,
    pub(super) is_array: bool,
    pub(super) is_frozen: bool,
    pub(super) is_builtin_prototype: bool,
    pub(super) all_indices_writable: bool,
    slots: Arc<[ShapeSlot]>,
}

impl ShapeMeta {
    #[inline]
    fn position(&self, key: &str) -> Result<usize, usize> {
        self.slots.binary_search_by(|s| s.name.as_str().cmp(key))
    }

    /// An own accessor still shadows a prototype. Only data slots can
    /// supply direct reads or writes, including on mixed global objects.
    #[inline]
    pub(super) fn data_slot(&self, key: &str) -> Option<(usize, bool)> {
        let slot = &self.slots[self.position(key).ok()?];
        (!slot.accessor).then_some((slot.index as usize, slot.writable))
    }

    /// Whether this shape defines `key` as either an own ordinary data property
    /// or an own accessor property.
    #[inline]
    pub(super) fn contains_own_key(&self, key: &str) -> bool {
        self.position(key).is_ok()
    }
}

/// Bounded deterministic hidden-class table & hash-consed `ShapeTransitionTree`
/// owned by `InterpreterCore` (zero `HashMap`; deterministic `BTreeMap` edges).
#[derive(Debug, Clone, Default)]
pub(super) struct ShapeTable {
    by_signature: BTreeMap<ShapeMeta, u32>,
    metas: Vec<ShapeMeta>,
    /// Shared immutable `ShapeDescriptor` per plain data shape (`descriptors[id - 1]`).
    /// `None` for shapes that contain own accessors or non-contiguous slots.
    descriptors: Vec<Option<Arc<ShapeDescriptor>>>,
    /// The first outgoing edge for each source shape. Its destination
    /// descriptor already owns the key and flags. Repeated records need no
    /// temporary String or tree lookup while following these edges.
    first_successors: Vec<u32>,
    /// Alternate branches, grouped so a hit can borrow the incoming key.
    transitions: BTreeMap<(u32, u8), BTreeMap<String, u32>>,
    empty_plain_shape_id: u32,
    empty_array_shape_id: u32,
    dense_array_with_length_shape_id: u32,
    iterator_result_shape_id: u32,
}

const MAX_SHAPES: usize = 4096;
// Each shape retains a slot array. Retaining every prefix of a growing
// dictionary would duplicate a quadratic number of entries, even
// with MAX_SHAPES. Bound both dimensions, including the cost of long keys.
// The ordinary map handles the rest. Dense array indices do not occupy slots.
const MAX_SHAPE_SLOTS: usize = 128;
const MAX_SHAPE_NAME_BYTES: usize = 4096;

impl ShapeTable {
    pub(super) fn clear(&mut self) {
        self.by_signature.clear();
        self.metas.clear();
        self.descriptors.clear();
        self.first_successors.clear();
        self.transitions.clear();
        self.empty_plain_shape_id = SHAPE_ID_UNVERIFIED;
        self.empty_array_shape_id = SHAPE_ID_UNVERIFIED;
        self.dense_array_with_length_shape_id = SHAPE_ID_UNVERIFIED;
        self.iterator_result_shape_id = SHAPE_ID_UNVERIFIED;
    }

    /// Cached deterministic `ShapeId` for a freshly allocated empty plain
    /// object (`HeapObject::new()`, non-array, non-frozen, non-prototype).
    #[inline]
    pub(super) fn empty_plain_shape_id(&mut self) -> u32 {
        if self.empty_plain_shape_id != SHAPE_ID_UNVERIFIED {
            return self.empty_plain_shape_id;
        }
        let shape_id = self.intern_plain_object(&HeapObject::new(), false);
        self.empty_plain_shape_id = shape_id;
        shape_id
    }

    /// Cached deterministic `ShapeId` for a freshly allocated empty array `[]`
    /// (`is_array = true`, no own properties yet).
    #[inline]
    pub(super) fn empty_array_shape_id(&mut self) -> u32 {
        if self.empty_array_shape_id != SHAPE_ID_UNVERIFIED {
            return self.empty_array_shape_id;
        }
        let mut obj = HeapObject::new();
        obj.is_array = true;
        let shape_id = self.intern_plain_object(&obj, false);
        self.empty_array_shape_id = shape_id;
        shape_id
    }

    /// Cached deterministic `ShapeId` for a plain dense array whose sole own
    /// ordinary property is `"length"` at slot 0.
    #[inline]
    pub(super) fn dense_array_with_length_shape_id(&mut self) -> u32 {
        if self.dense_array_with_length_shape_id != SHAPE_ID_UNVERIFIED {
            return self.dense_array_with_length_shape_id;
        }
        let mut obj = HeapObject::new();
        obj.is_array = true;
        obj.properties.insert("length".to_string(), Value::Int(1));
        let shape_id = self.intern_plain_object(&obj, false);
        self.dense_array_with_length_shape_id = shape_id;
        shape_id
    }

    /// Shared immutable `ShapeDescriptor` for a plain dense array with sole
    /// ordinary property `"length"` at slot 0.
    #[inline]
    pub(super) fn dense_array_with_length_descriptor(&mut self) -> Option<Arc<ShapeDescriptor>> {
        let id = self.dense_array_with_length_shape_id();
        self.descriptor(id).cloned()
    }

    /// A speculative array allocation must not intern a shape before
    /// the element checkpoints that can still abort the parse.
    #[inline]
    pub(super) fn cached_dense_array_with_length(&self) -> Option<&Arc<ShapeDescriptor>> {
        self.descriptor(self.dense_array_with_length_shape_id)
    }

    /// Probe a previously completed CreateIterResultObject transition.
    /// A speculative resume must leave a cold or exhausted table alone.
    #[inline]
    pub(super) fn has_iterator_result_descriptor(&self) -> bool {
        self.descriptor(self.iterator_result_shape_id).is_some()
    }

    /// Follow exactly the two ordinary transitions used by CreateIterResultObject.
    /// Reuse the final descriptor until the table is cleared.
    #[inline]
    pub(super) fn iterator_result_descriptor(&mut self) -> Option<Arc<ShapeDescriptor>> {
        if self.iterator_result_shape_id == SHAPE_ID_UNVERIFIED {
            let root = self.empty_plain_shape_id();
            let (value, _, _) =
                self.transition_add_property(root, "value", SHAPE_FLAG_DEFAULT_DATA)?;
            let (done, desc, _) =
                self.transition_add_property(value, "done", SHAPE_FLAG_DEFAULT_DATA)?;
            self.iterator_result_shape_id = done;
            return Some(desc);
        }
        self.descriptor(self.iterator_result_shape_id).cloned()
    }

    #[inline]
    pub(super) fn meta(&self, shape_id: u32) -> Option<&ShapeMeta> {
        let idx = shape_id.checked_sub(1)? as usize;
        self.metas.get(idx)
    }

    #[inline]
    pub(super) fn descriptor(&self, shape_id: u32) -> Option<&Arc<ShapeDescriptor>> {
        let idx = shape_id.checked_sub(1)? as usize;
        self.descriptors.get(idx)?.as_ref()
    }

    fn link_transition(&mut self, from: u32, key: &str, flags: u8, to: u32) {
        // Only reached after validating the parent descriptor. Shape IDs
        // start at one and are bounded by MAX_SHAPES.
        let len = from as usize;
        if self.first_successors.len() < len {
            self.first_successors.resize(len, SHAPE_ID_UNVERIFIED);
        }
        let first = &mut self.first_successors[len - 1];
        if *first == SHAPE_ID_UNVERIFIED {
            *first = to;
        } else {
            self.transitions
                .entry((from, flags))
                .or_default()
                .insert(key.to_owned(), to);
        }
    }

    /// Every linked edge extends its immutable parent by one *new* key.
    /// A caller holding that precise parent needs no separate slot lookup
    /// to exclude duplicate writes. Never infer the parent from its width.
    #[inline]
    pub(super) fn cached_extension(
        &self,
        from: u32,
        key: &str,
        flags: u8,
    ) -> Option<(u32, Arc<ShapeDescriptor>, usize)> {
        let &first = self.first_successors.get(from.checked_sub(1)? as usize)?;
        let desc = self.descriptor(first)?;
        if desc.flags.last() == Some(&flags) && desc.keys.last()?.as_str() == key {
            return Some((first, Arc::clone(desc), desc.len() - 1));
        }
        let &to = self.transitions.get(&(from, flags))?.get(key)?;
        let desc = self.descriptor(to)?;
        Some((to, Arc::clone(desc), desc.len().checked_sub(1)?))
    }

    /// Deterministic hash-consed shape transition: extend `from_shape_id` with
    /// one new ordinary data property `(key, attr_flags)` appended at the next
    /// contiguous slot (`DISC-013` insertion order).
    ///
    /// Returns `Some((to_shape_id, shared_descriptor, new_slot))` or `None` if
    /// `from_shape_id` is invalid/frozen/non-descriptor, `key` is already owned,
    /// `key == "__proto__"`, `key` is a canonical array index, or a shape
    /// or table limit would be exceeded.
    pub(super) fn transition_add_property(
        &mut self,
        from_shape_id: u32,
        key: &str,
        attr_flags: u8,
    ) -> Option<(u32, Arc<ShapeDescriptor>, usize)> {
        if from_shape_id == SHAPE_ID_UNVERIFIED
            || key.len() > MAX_SHAPE_NAME_BYTES
            || key == "__proto__"
            || frankenengine_core::object_model::canonical_array_index(key).is_some()
        {
            return None;
        }
        if let Some(edge) = self.cached_extension(from_shape_id, key, attr_flags) {
            return Some(edge);
        }
        let parent_desc = self.descriptor(from_shape_id)?;
        if parent_desc.is_frozen
            || parent_desc.len() >= MAX_SHAPE_SLOTS
            || (parent_desc.is_array && key == "length")
        {
            return None;
        }
        let parent = self.meta(from_shape_id)?;
        let name_bytes = parent.name_bytes.checked_add(key.len())?;
        if name_bytes > MAX_SHAPE_NAME_BYTES {
            return None;
        }
        let position = parent.position(key).err()?;
        let new_slot = parent_desc.len();
        let name = Arc::new(key.to_owned());
        // The parent descriptor is contiguous and contains only data
        // properties. Insert one entry into its lexical order while keeping
        // the physical slot order of every existing key.
        let mut slots = Vec::with_capacity(new_slot + 1);
        slots.extend_from_slice(&parent.slots[..position]);
        slots.push(ShapeSlot {
            name: Arc::clone(&name),
            index: u32::try_from(new_slot).ok()?,
            writable: attr_flags & SHAPE_FLAG_WRITABLE != 0,
            accessor: false,
        });
        slots.extend_from_slice(&parent.slots[position..]);
        let signature = ShapeMeta {
            name_bytes,
            slots: slots.into(),
            ..*parent
        };
        if let Some(&existing_id) = self.by_signature.get(&signature) {
            // The broad lookup signature only records writability. Sharing a
            // descriptor also requires identical enumeration and configuration.
            if let Some(existing_desc) = self.descriptor(existing_id).cloned()
                && existing_desc.len() == new_slot + 1
                && existing_desc.keys.get(..new_slot) == Some(parent_desc.keys.as_ref())
                && existing_desc.keys.get(new_slot) == Some(&name)
                && existing_desc.flags.get(..new_slot) == Some(parent_desc.flags.as_ref())
                && existing_desc.flags.get(new_slot) == Some(&attr_flags)
            {
                self.link_transition(from_shape_id, key, attr_flags, existing_id);
                return Some((existing_id, existing_desc, new_slot));
            }
            return None;
        }
        if self.metas.len() >= MAX_SHAPES {
            return None;
        }
        let to_id = (self.metas.len() + 1) as u32;
        let desc = parent_desc.with_appended_key(to_id, name, attr_flags);
        self.metas.push(signature.clone());
        self.descriptors.push(Some(Arc::clone(&desc)));
        self.by_signature.insert(signature, to_id);
        self.link_transition(from_shape_id, key, attr_flags, to_id);
        Some((to_id, desc, new_slot))
    }

    /// Verify and assign (or reuse) a deterministic `ShapeId` for an ordinary
    /// plain-data `HeapObject`. Returns `SHAPE_ID_UNVERIFIED` (0) when the
    /// object has exotic/proxy/host/tainted state or exceeds a cache limit.
    pub(super) fn intern_plain_object(
        &mut self,
        object: &HeapObject,
        is_builtin_prototype: bool,
    ) -> u32 {
        // Require Public-only property labels (sparse map empty) so IC reads
        // never bypass stored IFC labels, and no deleted canonical prototype
        // virtual keys so deleting a prototype method never re-interns a
        // pre-deletion shape.
        if object.properties.ordinary_len() > MAX_SHAPE_SLOTS
            || !object.property_labels_exact_empty()
            || !object.deleted_virtual_keys_is_empty()
        {
            return SHAPE_ID_UNVERIFIED;
        }
        let ordinary_entries = object.properties.ordinary_slot_meta();
        let mut slots = Vec::with_capacity(ordinary_entries.len());
        let mut has_accessor = false;
        let mut remaining = MAX_SHAPE_NAME_BYTES;
        for (name, slot, is_accessor) in &ordinary_entries {
            if name.len() > remaining || *name == "__proto__" {
                return SHAPE_ID_UNVERIFIED;
            }
            remaining -= name.len();
            let Ok(slot_u32) = u32::try_from(*slot) else {
                return SHAPE_ID_UNVERIFIED;
            };
            if *is_accessor {
                has_accessor = true;
            }
            let writable = !*is_accessor
                && !object.is_frozen
                && !(object.is_array && *name == "length")
                && object
                    .property_attributes()
                    .and_then(|attributes| {
                        attributes.get(&RuntimePropertyKey::String(JsString::from(*name)))
                    })
                    .is_none_or(|attrs| attrs.writable);
            slots.push(ShapeSlot {
                name: Arc::new((*name).to_owned()),
                index: slot_u32,
                writable,
                accessor: *is_accessor,
            });
        }
        // Canonicalize signature order by property name so shaped and fallback
        // objects with identical `(name, slot, writable, is_accessor)` intern identically.
        slots.sort_unstable_by(|a, b| a.name.cmp(&b.name));

        let all_indices_writable = !object.is_frozen
            && !object.properties.has_exact_only_keys()
            && object.property_attributes().is_none_or(|attributes| {
                attributes
                    .iter()
                    .all(|(k, attrs)| attrs.writable || k.as_str() == Some("length"))
            });

        let signature = ShapeMeta {
            name_bytes: MAX_SHAPE_NAME_BYTES - remaining,
            is_array: object.is_array,
            is_frozen: object.is_frozen,
            is_builtin_prototype,
            all_indices_writable,
            slots: slots.into(),
        };
        self.intern_signature(signature, has_accessor)
    }

    /// A complete batch on a fresh object has no observable intermediate
    /// shapes. Intern its final signature once, preserving insertion slots.
    pub(super) fn plain_batch_descriptor(
        &mut self,
        root: u32,
        props: &[(&str, Value)],
    ) -> Option<Arc<ShapeDescriptor>> {
        // Small batches usually reuse the single-key transition cache.
        if props.len() <= 8
            || props.len() > MAX_SHAPE_SLOTS
            || self.metas.len().saturating_add(props.len()) > MAX_SHAPES
        {
            return None;
        }
        let parent = self.descriptor(root)?;
        if !parent.is_empty()
            || parent.is_array
            || parent.is_frozen
            || parent.is_builtin_prototype
            || !parent.all_indices_writable
        {
            return None;
        }
        let mut remaining = MAX_SHAPE_NAME_BYTES;
        let mut slots = Vec::with_capacity(props.len());
        for (index, &(key, ref value)) in props.iter().enumerate() {
            remaining = remaining.checked_sub(key.len())?;
            if key == "__proto__"
                || frankenengine_core::object_model::canonical_array_index(key).is_some()
                || matches!(value, Value::Accessor { .. })
            {
                return None;
            }
            slots.push(ShapeSlot {
                name: Arc::new(key.to_owned()),
                index: u32::try_from(index).ok()?,
                writable: true,
                accessor: false,
            });
        }
        slots.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if slots.windows(2).any(|pair| pair[0].name == pair[1].name) {
            return None;
        }
        let id = self.intern_signature(
            ShapeMeta {
                name_bytes: MAX_SHAPE_NAME_BYTES - remaining,
                is_array: false,
                is_frozen: false,
                is_builtin_prototype: false,
                all_indices_writable: true,
                slots: slots.into(),
            },
            false,
        );
        let desc = self.descriptor(id)?;
        // Signatures only encode writability, so a descriptor created by
        // another path may differ in configurability or enumerability.
        desc.flags
            .iter()
            .all(|&flag| flag == SHAPE_FLAG_DEFAULT_DATA)
            .then(|| Arc::clone(desc))
    }

    fn intern_signature(&mut self, signature: ShapeMeta, has_accessor: bool) -> u32 {
        if let Some(&existing) = self.by_signature.get(&signature) {
            return existing;
        }
        if self.metas.len() >= MAX_SHAPES {
            return SHAPE_ID_UNVERIFIED;
        }
        let shape_id = (self.metas.len() + 1) as u32;

        // Build an immutable `ShapeDescriptor` whenever all own ordinary
        // properties are plain data slots occupying contiguous indices `0..len`.
        let descriptor = if !has_accessor {
            let mut by_slot: Vec<_> = signature.slots.iter().collect();
            by_slot.sort_unstable_by_key(|s| s.index);
            let contiguous = by_slot
                .iter()
                .enumerate()
                .all(|(idx, slot)| slot.index as usize == idx);
            if contiguous {
                let keys = by_slot.iter().map(|slot| Arc::clone(&slot.name)).collect();
                let flags = by_slot
                    .iter()
                    .map(|slot| {
                        if slot.writable {
                            SHAPE_FLAG_DEFAULT_DATA
                        } else {
                            SHAPE_FLAG_DEFAULT_DATA & !SHAPE_FLAG_WRITABLE
                        }
                    })
                    .collect();
                Some(ShapeDescriptor::new(
                    shape_id,
                    None,
                    ShapeDescriptorFlags {
                        is_array: signature.is_array,
                        is_frozen: signature.is_frozen,
                        is_builtin_prototype: signature.is_builtin_prototype,
                        all_indices_writable: signature.all_indices_writable,
                    },
                    keys,
                    flags,
                ))
            } else {
                None
            }
        } else {
            None
        };

        self.metas.push(signature.clone());
        self.descriptors.push(descriptor);
        self.by_signature.insert(signature, shape_id);
        shape_id
    }
}

/// Polymorphic read entry (`shape_id`, `key`, `slot`).
#[derive(Debug, Clone)]
pub(super) struct PolyPropEntry {
    pub(super) shape_id: u32,
    pub(super) key: JsString,
    pub(super) slot: usize,
}

/// Out-of-line payload for [`IpIcSlot::ProtoMethod`] so prototype method
/// entries do not bloat the hot `IpIcSlot` enum stride.
#[derive(Debug, Clone)]
pub(super) struct ProtoMethodIc {
    pub(super) receiver_shape_id: u32,
    pub(super) receiver_proto: Option<ObjectId>,
    pub(super) proto_id: Option<ObjectId>,
    pub(super) proto_shape_id: u32,
    pub(super) proto_slot: Option<usize>,
    pub(super) last_obj_id: ObjectId,
    pub(super) key: JsString,
    pub(super) value: Value,
    pub(super) witness: Option<PropertyWitnessWords>,
}

/// One object of a prototype chain, as a named read found it. Its shape says
/// what it stores, not which prototype it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChainLink {
    pub(super) id: ObjectId,
    pub(super) shape_id: u32,
    pub(super) prototype: Option<ObjectId>,
    pub(super) is_null_prototype: bool,
}

/// %Array.prototype% and %Object.prototype%: the links of objects that do not
/// store one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ImplicitPrototypes {
    pub(super) array: Option<ObjectId>,
    pub(super) object: Option<ObjectId>,
}

/// What ended a named read.
#[derive(Debug, Clone)]
pub(super) enum ChainAnswer {
    /// The last object has the value in this slot.
    Stored(usize),
    /// The last object has this member without storing it.
    Virtual(Value),
    /// No object has it. Objects of some kinds have methods behind the whole
    /// chain, so the receiver's kind counts here.
    Absent { brand: Option<Box<str>> },
}

/// A named read that went on behind the receiver, or that found nothing.
#[derive(Debug, Clone)]
pub(super) struct ChainRead {
    pub(super) key: JsString,
    /// Any object like this one.
    pub(super) receiver: ChainLink,
    /// But only this one: built-in prototypes have members of their own that
    /// no shape shows.
    pub(super) only_receiver: bool,
    /// The objects behind it, up to the last one.
    pub(super) links: Box<[ChainLink]>,
    pub(super) implicit: ImplicitPrototypes,
    pub(super) answer: ChainAnswer,
    /// The event, unless it names the receiver.
    pub(super) witness: PropertyWitnessWords,
}

/// Out-of-line payload for [`IpIcSlot::StringProtoMethod`].
#[derive(Debug, Clone)]
pub(super) struct StringProtoMethodIc {
    pub(super) key: JsString,
    pub(super) proto_id: Option<ObjectId>,
    pub(super) value: Value,
    pub(super) witness: Option<PropertyWitnessWords>,
}

/// Out-of-line payload for [`IpIcSlot::ConstructSite`] so constructor ICs do
/// not bloat the hot `IpIcSlot` enum stride past 96 bytes.
#[derive(Debug, Clone)]
pub(super) struct ConstructSiteIc {
    pub(super) closure_id: Option<u32>,
    pub(super) func_idx: u32,
    pub(super) prototype: ObjectId,
    pub(super) proto_shape_id: u32,
    pub(super) instance_shape_id: u32,
    pub(super) own_prop_key: (crate::hash_tiers::ContentHash, u32),
    pub(super) backing_id: Option<ObjectId>,
    pub(super) backing_shape_id: u32,
    pub(super) backing_proto_slot: Option<usize>,
}

/// Per-IP inline cache slot.
#[derive(Debug, Clone, Default)]
pub(super) enum IpIcSlot {
    #[default]
    Empty,
    /// Monomorphic global-object binding (`LoadName` / `PutName`) cache.
    GlobalName {
        global_id: ObjectId,
        global_shape_id: u32,
        scope_stamp: u64,
        closure_id: Option<u32>,
        slot: usize,
        writable: bool,
        witness: PropertyWitnessWords,
    },
    /// Monomorphic own-property read (`GetProperty`) cache.
    PropRead {
        shape_id: u32,
        key: JsString,
        slot: u32,
        last_obj_id: ObjectId,
        witness: PropertyWitnessWords,
    },
    /// Up to 4-entry polymorphic own-property read cache.
    PolyPropRead(Vec<PolyPropEntry>),
    /// Monomorphic own writable property overwrite (`SetProperty`/`SetPropertySloppy`).
    PropWrite {
        shape_id: u32,
        key: JsString,
        slot: usize,
    },
    /// Lexical environment cell cache (`LoadScoped` / `StoreScoped`), holding a
    /// non-owning `Weak` handle so GC reachability and `Rc::strong_count` stay
    /// untouched.
    ScopedCell {
        closure_id: Option<u32>,
        scope_stamp: u64,
        cell: Weak<RefCell<ScopeBindingState>>,
        immutable: bool,
    },
    /// Monomorphic depth-1 prototype method read (`GetProperty`) for plain
    /// objects/arrays/RegExps. Boxed so hot `GlobalName`/`PropRead`/`IndexRead`
    /// slots stay compact in L1 cache.
    ProtoMethod(Box<ProtoMethodIc>),
    /// Named reads of up to four kinds of receivers, wherever each one ends.
    ChainReads(Vec<ChainRead>),
    /// Resolution of the intrinsic Map/Set size getter. The backing store
    /// can change without a shape transition, so never cache its length.
    CollectionSize {
        receiver_shape_id: u32,
        proto_id: ObjectId,
        proto_shape_id: u32,
        owner: &'static str,
        witness: PropertyWitnessWords,
    },
    /// Monomorphic `String.prototype` method read (`GetProperty` on `Value::Str`).
    StringProtoMethod(Box<StringProtoMethodIc>),
    /// Monomorphic new own-property addition (`SetProperty`/`SetPropertySloppy`)
    /// on a plain extensible object (e.g. `this.x = v` in constructors).
    PropAdd {
        from_shape_id: u32,
        receiver_proto: Option<ObjectId>,
        proto_shape_id: u32,
        object_proto_id: Option<ObjectId>,
        object_proto_shape_id: u32,
        key: Arc<String>,
        entry_base_bytes: u64,
        steps: u32,
        to_shape_id: u32,
        to_slot: usize,
    },
    /// Monomorphic own-property creation (`CreateDataProperty`) shape transition
    /// on a plain extensible object literal (e.g. `{ a: i, b: i + 1 }`).
    CreateProp {
        from_shape_id: u32,
        key: Arc<String>,
        entry_base_bytes: u64,
        to_shape_id: u32,
        to_slot: usize,
    },
    /// Monomorphic own canonical array-index read (`arr[0]`, `arr[3]`, `a[r]`)
    /// caching pre-encoded `PropertyWitnessWords` for repeated `(object_id, index)`
    /// with 2-hit promotion (`prev_miss_*`) so outer-loop invariant reads like `a[r]`
    /// promote without thrashing inner-loop streaming reads like `a[r][k]`.
    IndexRead {
        last_obj_id: ObjectId,
        last_index: u32,
        prev_miss_obj_id: ObjectId,
        prev_miss_index: u32,
        witness: PropertyWitnessWords,
    },
    /// Monomorphic plain base constructor (`Construct`) cache.
    ConstructSite(Box<ConstructSiteIc>),
}

/// Per-module table of per-IP inline cache slots and loop-header bail cooldowns.
#[derive(Debug, Clone)]
pub(super) struct ModuleIcTable {
    pub(super) slots: Vec<IpIcSlot>,
    /// Per-header cooldown preventing bail-thrashing on loops whose body
    /// consistently hits an unspecialized op/type before completing 1 iteration.
    header_skip: Vec<u8>,
    /// Consecutive zero-progress bail streak per header so a one-time cold
    /// iteration-0 warmup bail retries immediately on iteration 1 before
    /// escalating cooldown (`0 -> 4 -> 16 -> 64`).
    header_bail_streak: Vec<u8>,
}

impl ModuleIcTable {
    pub(super) fn new(len: usize) -> Self {
        Self {
            slots: vec![IpIcSlot::Empty; len],
            header_skip: vec![0u8; len],
            header_bail_streak: vec![0u8; len],
        }
    }

    #[inline(always)]
    pub(super) fn should_skip_header(&mut self, header_ip: usize) -> bool {
        let Some(counter) = self.header_skip.get_mut(header_ip) else {
            return false;
        };
        if *counter == 0 {
            return false;
        }
        *counter -= 1;
        true
    }

    #[inline(always)]
    pub(super) fn note_header_bail(&mut self, header_ip: usize) {
        if let (Some(counter), Some(streak)) = (
            self.header_skip.get_mut(header_ip),
            self.header_bail_streak.get_mut(header_ip),
        ) {
            let next_streak = streak.saturating_add(1);
            *streak = next_streak;
            *counter = match next_streak {
                1 => 0,
                2 => 4,
                3 => 16,
                _ => 64,
            };
        }
    }

    #[inline(always)]
    pub(super) fn note_header_progress(&mut self, header_ip: usize) {
        if let Some(counter) = self.header_skip.get_mut(header_ip) {
            *counter = 0;
        }
        if let Some(streak) = self.header_bail_streak.get_mut(header_ip) {
            *streak = 0;
        }
    }
}

/// Collision-resistant identity key for a module's inline cache table.
///
/// Binding `constant_pool` pointer/length, `IrHeader::source_hash`, and
/// `witness_mode` prevents both allocator pointer-reuse aliasing across
/// dynamically lowered `eval`/`Function` modules and stale `PropertyWitnessWords`
/// reuse if the same core changes `WitnessMode` between executions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ModuleIcKey {
    instructions_ptr: usize,
    instructions_len: usize,
    constant_pool_ptr: usize,
    constant_pool_len: usize,
    source_hash: Option<ContentHash>,
    witness_mode: WitnessMode,
}

impl ModuleIcKey {
    #[inline]
    pub(super) fn for_module(module: &Ir3Module, witness_mode: WitnessMode) -> Self {
        Self {
            instructions_ptr: module.instructions.as_ptr() as usize,
            instructions_len: module.instructions.len(),
            constant_pool_ptr: module.constant_pool.as_ptr() as usize,
            constant_pool_len: module.constant_pool.len(),
            source_hash: module.header.source_hash,
            witness_mode,
        }
    }
}

/// Bounded map of `ModuleIcKey -> ModuleIcTable`.
#[derive(Debug, Clone, Default)]
pub(super) struct ModuleIcStore {
    tables: BTreeMap<ModuleIcKey, ModuleIcTable>,
    // A prediction, never proof of a hit. Ordinary dispatch can run without
    // a module table (and while a loop has borrowed one). Keep just 64 bytes
    // per interpreter, independent of module count and bytecode size.
    named_slots: [Cell<u16>; 32],
}

const MAX_IC_MODULES: usize = 32;

impl ModuleIcStore {
    pub(super) fn clear(&mut self) {
        self.tables.clear();
        self.named_slots = Default::default();
    }

    // Share a prediction for the same field across methods. Mixing just
    // the length and endpoint bytes bounds the cost even for huge names.
    #[inline]
    fn named_hint(&self, name: &str) -> &Cell<u16> {
        let bytes = name.as_bytes();
        let first = usize::from(bytes.first().copied().unwrap_or_default());
        let last = usize::from(bytes.last().copied().unwrap_or_default());
        let bucket = (bytes.len() % self.named_slots.len()) * 13 + first * 7 + last;
        &self.named_slots[bucket % self.named_slots.len()]
    }

    /// Resolve against the live storage even when the previous read in this
    /// bucket used a different module, shape, dynamic key or receiver. Checking
    /// the actual slot name makes stale hints harmless after deletion or GC.
    /// No value, label, access permission or heap reference is retained.
    #[inline]
    pub(super) fn read_named(
        &self,
        properties: &ObjectProperties,
        key: &JsString,
    ) -> Option<Value> {
        let Some(name) = key.as_str() else {
            return properties.get_exact_value(key);
        };
        if let Some(index) = frankenengine_core::object_model::canonical_array_index(name) {
            return properties.get_index_value(index);
        }
        let hint = self.named_hint(name);
        let slot = usize::from(hint.get());
        if properties.ordinary_key_at_slot(slot) == Some(name) {
            return properties.get_ordinary_slot_value(slot);
        }
        let slot = properties.ordinary_slot_of(name)?;
        if let Ok(narrow) = u16::try_from(slot) {
            hint.set(narrow);
        }
        properties.get_ordinary_slot_value(slot)
    }

    #[inline]
    pub(super) fn take_or_create(&mut self, key: ModuleIcKey) -> ModuleIcTable {
        if let Some(table) = self.tables.remove(&key)
            && table.slots.len() == key.instructions_len
        {
            return table;
        }
        ModuleIcTable::new(key.instructions_len)
    }

    #[inline]
    pub(super) fn restore(&mut self, key: ModuleIcKey, table: ModuleIcTable) {
        if self.tables.len() >= MAX_IC_MODULES && !self.tables.contains_key(&key) {
            self.tables.clear();
        }
        self.tables.insert(key, table);
    }
}

impl InterpreterCore {
    /// Ensure a verified non-zero `ShapeId` for `object_id` when it qualifies
    /// as a plain ordinary property carrier (no Proxy, wrapper, typed array,
    /// import.meta, module namespace, host facade, or non-Public labels).
    pub(super) fn ensure_plain_object_shape_id(&mut self, object_id: ObjectId) -> u32 {
        if let Some(existing) = self.heap.slot_shape_id(object_id.0 as usize)
            && existing != SHAPE_ID_UNVERIFIED
        {
            return existing;
        }
        let Some(object) = self.heap.get(object_id.0 as usize) else {
            return SHAPE_ID_UNVERIFIED;
        };
        if object.properties.ordinary_len() > MAX_SHAPE_SLOTS
            || object.is_import_meta
            || object.primitive_value().is_some()
            || object.array_buffer.is_some()
            || object.typed_array.is_some()
            || object.data_view.is_some()
            || object.brand() == Some(super::PROXY_TYPE_TAG)
            || self.is_module_namespace(object_id)
            || !self.object_is_free_of_host_tables(object_id)
        {
            return SHAPE_ID_UNVERIFIED;
        }
        let is_builtin_prototype = self.builtin_prototype_name(object_id).is_some();
        let shape_id = self
            .shape_table
            .intern_plain_object(object, is_builtin_prototype);
        if shape_id != SHAPE_ID_UNVERIFIED {
            self.heap.set_slot_shape_id(object_id.0 as usize, shape_id);
        }
        shape_id
    }

    #[inline]
    pub(super) fn object_is_free_of_host_tables(&self, object_id: ObjectId) -> bool {
        fn absent<V>(table: &BTreeMap<ObjectId, V>, id: &ObjectId) -> bool {
            table.is_empty() || !table.contains_key(id)
        }
        absent(&self.url_objects, &object_id)
            && absent(&self.url_search_params, &object_id)
            && absent(&self.cluster_facades, &object_id)
            && (self.cluster_facades.is_empty()
                || !self
                    .cluster_facades
                    .values()
                    .any(|state| state.settings == object_id))
            && absent(&self.readable_from_streams, &object_id)
            && absent(&self.readable_terminal_states, &object_id)
            && absent(&self.writable_streams, &object_id)
            && absent(&self.writable_terminal_states, &object_id)
            && absent(&self.loopback_servers, &object_id)
            && absent(&self.loopback_sockets, &object_id)
    }

    #[inline]
    pub(super) fn all_host_property_tables_empty(&self) -> bool {
        self.url_objects.is_empty()
            && self.url_search_params.is_empty()
            && self.cluster_facades.is_empty()
            && self.readable_from_streams.is_empty()
            && self.readable_terminal_states.is_empty()
            && self.writable_streams.is_empty()
            && self.writable_terminal_states.is_empty()
            && self.loopback_servers.is_empty()
            && self.loopback_sockets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_slot_predictions_follow_live_keys_and_storage() {
        let mut table = ShapeTable::default();
        let mut owner = ObjectProperties::new();
        let mut shape = table.empty_plain_shape_id();
        for (i, key) in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "field"]
            .into_iter()
            .enumerate()
        {
            let (next, desc, _) = table
                .transition_add_property(shape, key, SHAPE_FLAG_DEFAULT_DATA)
                .unwrap();
            owner.push_shaped_slot(desc, Value::Int(i as i64)).unwrap();
            shape = next;
        }
        let mut store = ModuleIcStore::default();
        let field = JsString::from("field");
        assert_eq!(store.read_named(&owner, &field), Some(Value::Int(9)));
        assert_eq!(store.named_hint("field").get(), 9);
        owner.insert("field".into(), Value::Int(83));
        assert_eq!(store.read_named(&owner, &field), Some(Value::Int(83)));
        assert_eq!(store.read_named(&owner, &JsString::from("flood")), None);

        // Same prediction bucket, different layout. Slot nine is live but
        // belongs to the wrong key. A subsequent miss must stay a miss.
        let mut other = ObjectProperties::new();
        other.insert("field".into(), Value::Bool(true));
        for i in 1..10 {
            other.insert(format!("key{i}"), Value::Int(i));
        }
        assert_eq!(store.read_named(&other, &field), Some(Value::Bool(true)));
        assert_eq!(store.named_hint("field").get(), 0);
        other.remove("field");
        assert_eq!(store.read_named(&other, &field), None);
        other.insert(
            "field".into(),
            Value::Accessor {
                get: None,
                set: None,
            },
        );
        assert!(matches!(
            store.read_named(&other, &field),
            Some(Value::Accessor { .. })
        ));
        let lone = JsString::from_code_units(&[0xD800]);
        other.insert_exact(lone.clone(), Value::Int(92));
        other.insert("0".into(), Value::Int(19));
        other.insert(String::new(), Value::Null);
        assert_eq!(
            store.read_named(&other, &JsString::from("")),
            Some(Value::Null)
        );
        assert_eq!(store.read_named(&other, &lone), Some(Value::Int(92)));
        assert_eq!(
            store.read_named(&other, &JsString::from("0")),
            Some(Value::Int(19))
        );
        assert_eq!(store.read_named(&owner, &field), Some(Value::Int(83)));
        store.clear();
        assert_eq!(store.named_hint("field").get(), 0);
    }

    #[test]
    fn repeated_witness_checks_every_input_before_reusing_a_digest() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        let seed = DeterministicEventWitness::default();
        let words = [11, 37, 59, 71, 2, 0, u64::MAX, 17];
        let check = |mut actual: DeterministicEventWitness, words: &[u64], events, trips, hit| {
            let mut expected = actual;
            for _ in 0..trips {
                for &word in words {
                    expected.digest = witness_mix(expected.digest, word);
                }
                expected.event_count = expected.event_count.saturating_add(events);
            }
            assert_eq!(folds.fold(mode, &mut actual, words, events, trips), hit);
            assert_eq!(actual, expected);
            actual
        };
        let next = check(seed, &words, 1, 150, false);
        check(next, &words, 1, 150, false);
        check(seed, &words, 1, 150, true);
        check(
            DeterministicEventWitness {
                event_count: u64::MAX - 400,
                ..next
            },
            &words,
            4,
            150,
            true,
        );
        check(
            DeterministicEventWitness {
                digest: seed.digest ^ 1,
                ..seed
            },
            &words,
            1,
            150,
            false,
        );
        check(seed, &words, 1, 151, false);
        let mut changed = words;
        for i in 0..words.len() {
            changed[i] ^= 0x80;
            check(seed, &changed, 1, 150, false);
            changed[i] ^= 0x80;
        }
        check(seed, &words, 1, 150, false); // evicted
        let locked = folds.0.lock().unwrap();
        assert_eq!(locked.len(), WitnessFolds::RUNS);
        std::thread::scope(|scope| {
            scope.spawn(|| check(seed, &words, 1, 150, false));
        });
        drop(locked);
        check(seed, &words, 1, 150, true);
        check(seed, &[7; WitnessFolds::WORDS + 1], 3, 5, false);
        let mut other = seed;
        assert!(!folds.fold(WitnessMode::ComposableV1, &mut other, &words, 8, 150));
        let mut expected = seed;
        expected.repeat_composable(&words, 150);
        assert_eq!(other, expected);
    }

    #[test]
    fn repeated_witness_retains_long_runs_across_short_branch_fragments() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        // Four runs interleaved with eight fragments exceed the key limit.
        // Each run starts from the actual output of the preceding fragment.
        let evaluate = |warm: bool| {
            let mut witness = DeterministicEventWitness::default();
            let mut reference = witness;
            for path in 0..4 {
                let words = [path, 37, 59, 71, 2, 0, u64::MAX, 17];
                for trips in [141, 512, 512, 512, 512, 159] {
                    let hit = folds.fold(mode, &mut witness, &words, 1, trips);
                    if trips == 512 {
                        assert_eq!(hit, warm, "branch {path}");
                    }
                    for _ in 0..trips {
                        for word in words {
                            reference.digest = witness_mix(reference.digest, word);
                        }
                        reference.event_count += 1;
                    }
                    assert_eq!(witness, reference);
                }
            }
            assert_eq!(folds.0.lock().unwrap().len(), WitnessFolds::RUNS);
        };
        evaluate(false);
        evaluate(true);
        evaluate(true);
        // A changed workload must still displace all formerly hot runs.
        for key in 0..2 * WitnessFolds::RUNS {
            let mut witness = DeterministicEventWitness::default();
            assert!(!folds.fold(mode, &mut witness, &[key as u64], 1, 1024));
        }
        assert!(folds.0.lock().unwrap().iter().all(|r| r.words.len() == 1));
    }

    #[test]
    fn repeated_witness_interrupted_keys_include_words_seed_count_and_mode() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        let words = [7, 11, 0, u64::MAX];
        let mut reference = DeterministicEventWitness::default();
        let mut recorded = Vec::new();
        for index in 0..28 {
            // Deliberately break the chain with a different event each time.
            reference.fold(NondeterminismSource::PropertyResolution, &[index]);
            let seed = reference.digest;
            for reads in [257, 256] {
                let mut digest = seed;
                for _ in 0..reads {
                    for word in words {
                        digest = witness_mix(digest, word);
                    }
                }
                assert_eq!(folds.segment(mode, &words, reads, seed), None);
                // Two evaluators can finish computing the same segment.
                for _ in 0..2 {
                    folds.remember_segment(mode, &words, reads, seed, digest);
                }
                recorded.push((seed, reads, digest));
                reference.digest = digest;
            }
        }
        for (seed, reads, digest) in recorded.into_iter().rev() {
            assert_eq!(folds.segment(mode, &words, reads, seed), Some(digest));
            assert_eq!(folds.segment(mode, &words, reads + 2, seed), None);
            assert_eq!(folds.segment(mode, &words, reads, seed ^ 1), None);
            for index in 0..words.len() {
                let mut different = words;
                different[index] ^= 1;
                assert_eq!(folds.segment(mode, &different, reads, seed), None);
            }
            for other in [
                WitnessMode::BoundaryOnly,
                WitnessMode::CompactDiagnosticTuple,
                WitnessMode::ComposableV1,
            ] {
                assert_eq!(folds.segment(other, &words, reads, seed), None);
            }
        }
        let runs = folds.0.lock().unwrap();
        assert_eq!(runs.len(), 1);
        assert!(matches!(
            &runs[0].boundaries,
            WitnessBoundaries::Interrupted(SegmentKind::Repeated, entries) if entries.len() == 56
        ));
    }

    #[test]
    fn repeated_witness_interrupted_charges_the_current_path_on_hits() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        let words = [7, 11, 0, u64::MAX];
        for (start, events) in [(0, 1), (12, 3), (u64::MAX - 300, 2)] {
            let mut witness = DeterministicEventWitness {
                event_count: start,
                ..Default::default()
            };
            let mut expected = witness;
            for _ in 0..256 {
                for word in words {
                    expected.digest = witness_mix(expected.digest, word);
                }
                expected.event_count = expected.event_count.saturating_add(events);
            }
            folds.fold_interrupted(mode, &mut witness, &words, events, 256);
            assert_eq!(witness, expected);
        }
        assert_eq!(folds.hits(), 2);
    }

    #[test]
    fn repeated_witness_interrupted_runs_share_the_loop_storage_budget() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        let mut witness = DeterministicEventWitness::default();
        for key in 0..WitnessFolds::RUNS {
            let words = [key as u64; 8];
            assert!(!folds.fold(mode, &mut witness, &words, 1, 128));
            let first = witness;
            for _ in 0..=WitnessFolds::SEGMENTS {
                let seed = witness.digest;
                fold_witness_words_repeated(mode, &mut witness, &words, 1, 128);
                folds.remember_segment(mode, &words, 128, seed, witness.digest);
                assert_eq!(folds.segment(mode, &words, 128, seed), Some(witness.digest));
            }
            let mut reference = first;
            fold_witness_words_repeated(mode, &mut reference, &words, 1, 128);
            assert_eq!(
                folds.segment(mode, &words, 128, first.digest),
                Some(reference.digest)
            );
            let runs = folds.0.lock().unwrap();
            assert!(runs.len() <= 8);
            let held: usize = runs
                .iter()
                .map(|run| {
                    run.words.len() * size_of::<u64>()
                        + match &run.boundaries {
                            WitnessBoundaries::Interrupted(_, entries) => {
                                assert!(entries.len() <= WitnessFolds::SEGMENTS);
                                entries.capacity() * size_of::<WitnessSegment>()
                            }
                            WitnessBoundaries::Consecutive { digests, .. } => {
                                digests.capacity() * size_of::<u64>()
                            }
                        }
                })
                .sum();
            assert!(held <= 144 * 1024);
        }
    }

    #[test]
    fn repeated_witness_prepared_recursive_calls_preserve_scalar_execution() {
        check_prepared_segments(
            "function tree(n) {
                if (n < 1) return 1;
                return tree(n-1) + tree(n-1);
             }
             var i=0, total=0;
             while (i<12) {
               total=total+tree(10+(i & 1));
               i=i+1;
             }
             total;",
            "18432",
            1,
            SegmentKind::Repeated,
        );
    }

    #[test]
    fn repeated_witness_record_ranges_require_exact_ids_and_the_record_encoding() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        // Even an identical word slice, count and seed cannot substitute
        // a repeated name lookup for a read from each successive object.
        let words = [0, 0, 1, 0x78];
        let mut witness = DeterministicEventWitness::default();
        let seed = witness.digest;
        let key = SegmentKey::records(mode, &words, 0, 256, seed).unwrap();
        folds.fold_interrupted(mode, &mut witness, &words, 1, 256);
        assert_eq!(folds.lookup(key), None);
        let mut expected = DeterministicEventWitness::default();
        for id in 0..256 {
            fold_own_string_property_found(&mut expected, "x", ObjectId(id));
        }
        folds.remember(key, expected.digest);
        assert_eq!(folds.lookup(key), Some(expected.digest));
        assert_eq!(folds.segment(mode, &words, 256, seed), Some(witness.digest));
        for (first, count, input) in [(1, 256, seed), (0, 257, seed), (0, 256, seed ^ 1)] {
            let other = SegmentKey::records(mode, &words, first, count, input).unwrap();
            assert_eq!(folds.lookup(other), None);
        }
        for i in 0..words.len() {
            let mut changed = words;
            changed[i] ^= 1;
            let other = SegmentKey::records(mode, &changed, 0, 256, seed).unwrap();
            assert_eq!(folds.lookup(other), None);
        }
        assert!(SegmentKey::records(mode, &words, u32::MAX, 256, seed).is_none());
        assert!(SegmentKey::records(mode, &words, 0, 1 << 32, seed).is_none());
        for other in [
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::ComposableV1,
        ] {
            assert!(SegmentKey::records(other, &words, 0, 256, seed).is_none());
        }
    }

    #[test]
    fn repeated_witness_fresh_records_keep_fields_and_prototype_reads_on_hits() {
        check_prepared_segments(
            "var i=0,s=0;
             while(i<4096){var o={a:i,b:i+2};s=s+o.b+o.a;i=i+1;}
             s+o.b;",
            "16785409",
            1,
            SegmentKind::FreshRecords,
        );
        check_prepared_segments(
            "class T{constructor(x){this.n=x;} bump(){this.n=this.n+1;return this.n;}}
             var i=0,s=0;
             while(i<4096){var c=new T(i);s=s+c.bump();i=i+1;}
             s+c.n;",
            "8394752",
            1,
            SegmentKind::FreshRecords,
        );
        check_prepared_segments(
            "var i=0;while(i<4096){var o={x:i-2,y:i+2};i=i+1;}o.x+o.y;",
            "8190",
            1,
            SegmentKind::Repeated,
        );
    }

    #[test]
    fn repeated_witness_staged_array_edits_survive_scalar_trips() {
        // More batches than the entire consecutive run cache. Both the
        // element and length must come from the newly executed edits.
        check_prepared_segments(
            "var a = [], i = 0;
             while (i < 12357) {
               a.push(i);
               a.push(i+3);
               a.pop();
               i = i+1;
             }
             a[12356] + a.length;",
            "24713",
            WitnessFolds::RUNS + 1,
            SegmentKind::Repeated,
        );
    }

    fn check_prepared_segments(source: &str, expected: &str, min_hits: usize, kind: SegmentKind) {
        use crate::{HybridRouter, PreparedTierDispatchPolicy};
        let prepared = HybridRouter::prepare_eval(source).unwrap();
        let folds = &prepared.compact_tier1.as_ref().unwrap().witness_folds;
        let run = |policy, budget| {
            HybridRouter::default()
                .eval_prepared_with_budgets_and_dispatch_policy(&prepared, budget, None, policy)
                .unwrap()
        };
        let scalar = run(PreparedTierDispatchPolicy::ForceTierR, 1_000_000);
        assert_eq!(scalar.outcome.value, expected);
        let budget = scalar.outcome.instructions_executed;
        let check = |limit| {
            let actual = run(PreparedTierDispatchPolicy::Production, limit);
            assert_eq!(actual.outcome.value, scalar.outcome.value);
            assert_eq!(actual.outcome.instructions_executed, budget);
            assert_eq!(actual.deterministic_witness, scalar.deterministic_witness);
            assert_eq!(
                actual.tier_neutral_execution_artifact_sha256,
                scalar.tier_neutral_execution_artifact_sha256
            );
        };
        check(1_000_000);
        let segment_hits = || {
            folds
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|run| {
                    matches!(run.boundaries, WitnessBoundaries::Interrupted(k, _) if k == kind)
                })
                .map(|run| run.hits)
                .sum::<usize>()
        };
        let before = segment_hits();
        check(1_000_000);
        assert!(segment_hits() >= before + min_hits);
        let locked = folds.0.lock().unwrap();
        check(1_000_000);
        drop(locked);
        let error = HybridRouter::default()
            .eval_prepared_with_instruction_budget(&prepared, budget - 1)
            .unwrap_err();
        assert!(error.to_string().contains("instruction budget exhausted"));
        check(budget);
    }

    #[test]
    fn repeated_witness_prepared_branch_changes_preserve_scalar_execution() {
        use crate::{HybridRouter, PreparedTierDispatchPolicy};
        let prepared = HybridRouter::prepare_eval(
            "var i = 0, total = 0;
             while (i < 96017) {
                if (i < 49001) total = total + 1;
                if (i >= 22001 && i <= 72001) total = total + 1;
                i = i + 1;
             }
             total;",
        )
        .unwrap();
        let folds = &prepared.compact_tier1.as_ref().unwrap().witness_folds;
        let evaluate = |policy| {
            HybridRouter::default()
                .eval_prepared_with_budgets_and_dispatch_policy(&prepared, 4_000_000, None, policy)
                .unwrap()
        };
        let reference = evaluate(PreparedTierDispatchPolicy::ForceTierR);
        assert_eq!(reference.outcome.value, "99002");
        let check = || {
            let actual = evaluate(PreparedTierDispatchPolicy::Production);
            assert_eq!(
                actual.deterministic_witness,
                reference.deterministic_witness
            );
            assert_eq!(
                actual.tier_neutral_execution_artifact_sha256,
                reference.tier_neutral_execution_artifact_sha256
            );
            assert_eq!(
                actual.outcome.instructions_executed,
                reference.outcome.instructions_executed
            );
            assert_eq!(actual.outcome.value, reference.outcome.value);
        };
        check();
        let before = folds.hits();
        check();
        assert!(folds.hits() >= before + 12);
        let budget = reference.outcome.instructions_executed;
        let short = HybridRouter::default()
            .eval_prepared_with_instruction_budget(&prepared, budget - 1)
            .unwrap_err();
        assert!(short.to_string().contains("instruction budget exhausted"));
        let exact = HybridRouter::default()
            .eval_prepared_with_witness(&prepared, Some(budget), None)
            .unwrap();
        assert_eq!(exact.deterministic_witness, reference.deterministic_witness);
        assert_eq!(exact.outcome.instructions_executed, budget);
    }

    #[test]
    fn repeated_witness_prepared_eval_reuses_runs_across_promotion_and_partial_trips() {
        use crate::HybridRouter;
        let prepared = HybridRouter::prepare_eval(
            "function update(n) {
                const item = {value: 0}; let total = 0;
                for (let i=0; i<n; ++i) { item.value = i; total += item.value; }
                return total + item.value;
             }
             update(65537);",
        )
        .unwrap();
        let folds = &prepared.compact_tier1.as_ref().unwrap().witness_folds;
        let first = HybridRouter::default()
            .eval_prepared_with_instruction_budget(&prepared, 2_000_000)
            .unwrap();
        assert_eq!(first.value, (65537_u64 * 65536 / 2 + 65536).to_string());
        assert!(first.tier_i_specialized_instructions_executed > 65_536);
        for _ in 0..2 {
            let before = folds.hits();
            let next = HybridRouter::default()
                .eval_prepared_with_instruction_budget(&prepared, 2_000_000)
                .unwrap();
            assert_eq!(first, next);
            assert!(
                folds.hits() >= before + 8,
                "lost the full runs around promotion"
            );
        }
        let mut retry = HybridRouter::default();
        let err = retry
            .eval_prepared_with_instruction_budget(&prepared, first.instructions_executed - 1)
            .unwrap_err();
        assert!(
            err.to_string().contains("instruction budget exhausted"),
            "{err}"
        );
        let exact = retry
            .eval_prepared_with_instruction_budget(&prepared, first.instructions_executed)
            .unwrap();
        assert_eq!(exact.value, first.value);
        assert_eq!(exact.instructions_executed, first.instructions_executed);
        assert_eq!(exact.completion_label, first.completion_label);
    }

    #[test]
    fn repeated_witness_eviction_charges_capacity_across_all_keys() {
        let folds = WitnessFolds::default();
        let mode = WitnessMode::CanonicalPropertyResolution;
        for key in 0..WitnessFolds::RUNS {
            let mut witness = DeterministicEventWitness::default();
            for _ in 1..WitnessFolds::BOUNDARIES {
                assert!(!folds.fold(mode, &mut witness, &[key as u64], 1, 1024));
            }
            let runs = folds.0.lock().unwrap();
            assert_eq!(runs[0].chain().len(), WitnessFolds::BOUNDARIES);
            assert_eq!(runs[0].chain().last(), Some(&witness.digest));
            let held: usize = runs
                .iter()
                .map(|r| r.words.len() + r.chain().capacity())
                .sum();
            assert!(held * size_of::<u64>() <= 144 * 1024);
        }
    }

    #[test]
    fn repeated_witness_bounds_storage_and_resumes_after_a_full_run() {
        let folds = WitnessFolds::default();
        let mut state = DeterministicEventWitness::default();
        let mut expected = state;
        for _ in 0..WitnessFolds::BOUNDARIES + 3 {
            for _ in 0..1024 {
                expected.digest = witness_mix(expected.digest, 7);
                expected.event_count += 1;
            }
            folds.fold(
                WitnessMode::CanonicalPropertyResolution,
                &mut state,
                &[7],
                1,
                1024,
            );
            assert_eq!(state, expected);
        }
        let runs = folds.0.lock().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[1].chain().len(), WitnessFolds::BOUNDARIES);
        assert_eq!(runs[0].chain().len(), 5);
    }

    #[test]
    fn repeated_witness_preserves_the_scalar_digest_for_every_tail_and_seed() {
        let words: [u64; 128] = std::array::from_fn(|i| {
            (i as u64)
                .wrapping_mul(WITNESS_MULTIPLIER)
                .rotate_left(i as u32)
        });
        for seed in [0, 1, u64::MAX, 0x7fff_ffff_0000_0000, 0x2135_d7f9_ca6e_ab3c] {
            for n in 0..=words.len() {
                for count in [0, 1, 2, 7, 37] {
                    let mut batch = DeterministicEventWitness {
                        digest: seed,
                        event_count: seed,
                    };
                    let events = if n == 0 { 0 } else { 3 };
                    let mut single = batch;
                    for _ in 0..count {
                        for &word in &words[..n] {
                            single.digest = witness_mix(single.digest, word);
                        }
                        single.event_count = single.event_count.saturating_add(events);
                    }
                    fold_witness_words_repeated(
                        WitnessMode::CanonicalPropertyResolution,
                        &mut batch,
                        &words[..n],
                        events,
                        count,
                    );
                    assert_eq!(batch, single, "{seed:x} {n} words {count} trips");
                }
            }
        }
    }

    #[test]
    fn property_witness_reserved_names_match_generic_reads_in_every_mode() {
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::BoundaryOnly,
        ] {
            let mut reference = crate::deterministic_replay::NondeterminismTrace::new("reference");
            let mut direct = DeterministicEventWitness::default();
            let mut cached = direct;
            let owner = ObjectId(u32::MAX);
            for name in [
                "~pk~",
                "~pk~s:9",
                "~pk~x:D800",
                "~pk~☃",
                &"~pk~".repeat(8),
                &format!("{}x", "~pk~".repeat(8)),
                &"~pk~".repeat(80),
            ] {
                let key = RuntimePropertyKey::String(JsString::from(name));
                for depth in [0, 1, u32::MAX] {
                    match mode {
                        WitnessMode::BoundaryOnly => {}
                        WitnessMode::CompactDiagnosticTuple => {
                            reference.deterministic_witness.fold_compact_tuple(
                                COMPACT_TAG_STRING_FOUND,
                                owner.0,
                                compact_runtime_property_key_word(&key),
                                depth.min(u16::MAX as u32) as u16,
                            );
                        }
                        WitnessMode::CanonicalPropertyResolution | WitnessMode::ComposableV1 => {
                            let payload = format!(
                                "property_found:key={},object_id={},depth={depth}",
                                key.diagnostic(),
                                owner.0
                            );
                            reference.witness_full_payload(
                                mode,
                                NondeterminismSource::PropertyResolution,
                                payload.as_bytes(),
                            );
                        }
                    }
                    if depth == 0 {
                        let mut own = direct;
                        fold_own_string_property_found_mode(mode, &mut own, name, owner);
                        assert_eq!(own, reference.deterministic_witness, "{mode:?} {name}");
                    }
                    fold_string_property_found_at_depth_mode(mode, &mut direct, name, owner, depth);
                    PropertyWitnessWords::for_string_at_depth_mode(mode, name, owner, depth)
                        .fold_into_mode(mode, &mut cached);
                    assert_eq!(direct, reference.deterministic_witness, "{mode:?} {name}");
                    assert_eq!(cached, direct, "{mode:?} {name}");
                }
            }
        }
    }

    #[test]
    fn an_absent_property_has_one_witness_however_it_was_read() {
        for mode in [
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
        ] {
            let mut reference = crate::deterministic_replay::NondeterminismTrace::new("reference");
            let mut direct = DeterministicEventWitness::default();
            for name in ["", "x", "options", "~pk~x:D800", &"long".repeat(60)] {
                let key = RuntimePropertyKey::String(JsString::from(name));
                for depth in [1, 3, 1024] {
                    match mode {
                        WitnessMode::BoundaryOnly => {}
                        WitnessMode::CompactDiagnosticTuple => {
                            reference.deterministic_witness.fold_compact_tuple(
                                COMPACT_TAG_NOT_FOUND,
                                7,
                                compact_runtime_property_key_word(&key),
                                depth as u16,
                            );
                        }
                        WitnessMode::CanonicalPropertyResolution | WitnessMode::ComposableV1 => {
                            reference.witness_full_payload(
                                mode,
                                NondeterminismSource::PropertyResolution,
                                format!(
                                    "property_not_found:key={},final_depth={depth}",
                                    key.diagnostic()
                                )
                                .as_bytes(),
                            );
                        }
                    }
                    fold_string_property_absent_mode(mode, &mut direct, name, ObjectId(7), depth);
                    assert_eq!(direct, reference.deterministic_witness, "{mode:?} {name}");
                }
            }
        }
    }

    #[test]
    fn property_witness_computed_reserved_names_match_scalar_execution() {
        use crate::{HybridRouter, PreparedTierDispatchPolicy};
        let prepared = HybridRouter::prepare_eval(
            "var keys = ['~pk~x:D800', '~pk~s:9'];
             var obj = {};
             obj[keys[0]] = 7; obj[keys[1]] = 11;
             var total = 0, i = 0;
             while (i < 4096) { total += obj[keys[i & 1]]; i++; }
             total;",
        )
        .unwrap();
        let evaluate = |policy| {
            HybridRouter::default()
                .eval_prepared_with_budgets_and_dispatch_policy(&prepared, 500_000, None, policy)
                .unwrap()
        };
        let scalar = evaluate(PreparedTierDispatchPolicy::ForceTierR);
        assert_eq!(scalar.outcome.value, "36864");
        for _ in 0..2 {
            let compact = evaluate(PreparedTierDispatchPolicy::Production);
            assert!(compact.outcome.tier_i_specialized_instructions_executed > 0);
            assert_eq!(compact.outcome.value, scalar.outcome.value);
            assert_eq!(compact.deterministic_witness, scalar.deterministic_witness);
            assert_eq!(
                compact.tier_neutral_execution_artifact_sha256,
                scalar.tier_neutral_execution_artifact_sha256
            );
        }
    }

    #[test]
    fn property_witness_matches_unaligned_keys_in_both_full_modes() {
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
        ] {
            let mut reference = crate::deterministic_replay::NondeterminismTrace::new("reference");
            let mut direct = DeterministicEventWitness::default();
            let mut cached = direct;
            // Split a multibyte character across the first word, exercise
            // every tail alignment and include a zero byte in the key.
            for len in (STACK_KEY_LIMIT - 1..=STACK_KEY_LIMIT + 8).chain([256, 4097]) {
                let mut key = String::from("abcd🦀\0");
                key.push_str(&"k".repeat(len - key.len()));
                for (id, depth) in [(0, 0), (10, 9), (u32::MAX, u32::MAX)] {
                    let payload = format!("property_found:key={key},object_id={id},depth={depth}");
                    reference.witness_full_payload(
                        mode,
                        NondeterminismSource::PropertyResolution,
                        payload.as_bytes(),
                    );
                    fold_string_property_found_at_depth_mode(
                        mode,
                        &mut direct,
                        &key,
                        ObjectId(id),
                        depth,
                    );
                    PropertyWitnessWords::for_string_at_depth_mode(mode, &key, ObjectId(id), depth)
                        .fold_into_mode(mode, &mut cached);
                    assert_eq!(
                        direct, reference.deterministic_witness,
                        "{mode:?} {len} {id}"
                    );
                    assert_eq!(cached, direct, "{mode:?} {len} {id}");
                }
            }
        }
    }

    #[test]
    fn property_witness_words_match_canonical_fold_bit_for_bit() {
        let keys = [
            "",
            "a",
            "i",
            "sum",
            "length",
            "x1234567",
            "x12345678",
            "long_property_name_exceeding_ten_inline_u64_words_for_overflow_coverage_0123456789abcdef",
        ];
        let ids = [ObjectId(0), ObjectId(1), ObjectId(42), ObjectId(999_999)];
        for &oid in &ids {
            for &key in &keys {
                let mut canonical = DeterministicEventWitness::default();
                let payload = format!("property_found:key={key},object_id={},depth=0", oid.0);
                canonical.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());

                let mut pre = DeterministicEventWitness::default();
                let words = PropertyWitnessWords::for_own_string(key, oid);
                words.fold_into(&mut pre);
                assert_eq!(
                    pre, canonical,
                    "PropertyWitnessWords mismatch for key={key:?} oid={oid:?}"
                );

                let mut stack = DeterministicEventWitness::default();
                fold_own_string_property_found(&mut stack, key, oid);
                assert_eq!(
                    stack, canonical,
                    "fold_own_string mismatch for key={key:?} oid={oid:?}"
                );
                for depth in [1u32, 2, 7] {
                    let mut canon_d = DeterministicEventWitness::default();
                    let payload_d =
                        format!("property_found:key={key},object_id={},depth={depth}", oid.0);
                    canon_d.fold(
                        NondeterminismSource::PropertyResolution,
                        payload_d.as_bytes(),
                    );

                    let mut pre_d = DeterministicEventWitness::default();
                    PropertyWitnessWords::for_string_at_depth(key, oid, depth)
                        .fold_into(&mut pre_d);
                    assert_eq!(pre_d, canon_d);

                    let mut stack_d = DeterministicEventWitness::default();
                    fold_string_property_found_at_depth(&mut stack_d, key, oid, depth);
                    assert_eq!(stack_d, canon_d);
                }
            }
        }
    }

    #[test]
    fn index_property_witness_matches_canonical_fold_bit_for_bit() {
        for &oid in &[ObjectId(0), ObjectId(7), ObjectId(123_456)] {
            for &idx in &[0u32, 1, 9, 10, 999, 65_535, u32::MAX - 1] {
                let mut canonical = DeterministicEventWitness::default();
                let payload = format!("property_found:key={idx},object_id={},depth=0", oid.0);
                canonical.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());

                let mut stack = DeterministicEventWitness::default();
                fold_own_index_property_found(&mut stack, idx, oid);
                assert_eq!(
                    stack, canonical,
                    "index witness mismatch for idx={idx} oid={oid:?}"
                );

                // CompactDiagnosticTuple must match string-keyed Tier-R `[[Get]]`
                // bit-for-bit (`arr[idx]` == `arr[String(idx)]`).
                let idx_str = idx.to_string();
                let mut str_compact = DeterministicEventWitness::default();
                fold_own_string_property_found_mode(
                    WitnessMode::CompactDiagnosticTuple,
                    &mut str_compact,
                    &idx_str,
                    oid,
                );
                let mut idx_compact = DeterministicEventWitness::default();
                fold_own_index_property_found_mode(
                    WitnessMode::CompactDiagnosticTuple,
                    &mut idx_compact,
                    idx,
                    oid,
                );
                assert_eq!(
                    idx_compact, str_compact,
                    "compact diagnostic index witness mismatch for idx={idx} oid={oid:?}"
                );
                let mut cached_compact = DeterministicEventWitness::default();
                PropertyWitnessWords::for_own_index_mode(
                    WitnessMode::CompactDiagnosticTuple,
                    idx,
                    oid,
                )
                .fold_into_mode(WitnessMode::CompactDiagnosticTuple, &mut cached_compact);
                assert_eq!(
                    cached_compact, str_compact,
                    "cached compact diagnostic index witness mismatch for idx={idx} oid={oid:?}"
                );
            }
        }
    }

    #[test]
    fn own_property_witness_matches_serialized_events_in_both_full_modes() {
        let mut keys: Vec<String> = (0..=13).map(|n| "x".repeat(n)).collect();
        keys.extend(["é浙🙂xyz", "\0,object_id=", "😄😄😄!", &"λ".repeat(80)].map(String::from));
        let mut numbers = vec![0, u32::MAX - 1, u32::MAX];
        for n in 0..=9 {
            let power = 10u32.pow(n);
            numbers.extend([power - 1, power, power + 1]);
        }
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
        ] {
            let mut reference = DeterministicEventWitness::default();
            let mut direct = reference;
            let mut cached = reference;
            for &id in &numbers {
                let owner = ObjectId(id);
                for (key, index) in keys
                    .iter()
                    .map(|s| (s.clone(), None))
                    .chain(numbers.iter().map(|&i| (i.to_string(), Some(i))))
                {
                    let payload = format!("property_found:key={key},object_id={id},depth=0");
                    let encode = |event: &mut DeterministicEventWitness| {
                        event.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());
                    };
                    if mode == WitnessMode::ComposableV1 {
                        reference.fold_composable(encode);
                    } else {
                        encode(&mut reference);
                    }
                    let words = if let Some(i) = index {
                        fold_own_index_property_found_mode(mode, &mut direct, i, owner);
                        PropertyWitnessWords::for_own_index_mode(mode, i, owner)
                    } else {
                        fold_own_string_property_found_mode(mode, &mut direct, &key, owner);
                        PropertyWitnessWords::for_own_string_mode(mode, &key, owner)
                    };
                    words.fold_into(&mut cached);
                    assert_eq!(direct, reference, "direct {mode:?} {payload}");
                    assert_eq!(cached, reference, "cached {mode:?} {payload}");
                }
            }
        }
    }

    #[test]
    fn shape_table_keeps_sibling_data_slots_when_object_also_owns_accessor() {
        let mut table = ShapeTable::default();
        let mut obj = HeapObject::new();
        obj.properties.insert("count".to_string(), Value::Int(1));
        obj.properties.insert(
            "lazy".to_string(),
            Value::Accessor {
                get: None,
                set: None,
            },
        );
        let shape_with_accessor = table.intern_plain_object(&obj, false);
        assert_ne!(
            shape_with_accessor, SHAPE_ID_UNVERIFIED,
            "sibling data properties must remain IC-eligible alongside own accessors"
        );
        let meta = table.meta(shape_with_accessor).expect("shape metadata");
        assert_eq!(meta.data_slot("count"), Some((0, true)));
        assert_eq!(meta.data_slot("lazy"), None);
        assert!(meta.slots[meta.position("lazy").unwrap()].accessor);
        assert!(meta.contains_own_key("count"));
        assert!(meta.contains_own_key("lazy"));

        // Converting the accessor into a data property must assign a distinct ShapeId.
        obj.properties.insert("lazy".to_string(), Value::Int(2));
        let shape_all_data = table.intern_plain_object(&obj, false);
        assert_ne!(shape_all_data, SHAPE_ID_UNVERIFIED);
        assert_ne!(shape_all_data, shape_with_accessor);
        let meta_data = table.meta(shape_all_data).expect("data shape metadata");
        assert_eq!(meta_data.data_slot("lazy"), Some((1, true)));
        assert!(meta_data.slots.iter().all(|slot| !slot.accessor));
    }

    #[test]
    fn module_ic_table_header_bail_backoff_retries_once_then_backs_off() {
        let mut table = ModuleIcTable::new(8);
        assert!(!table.should_skip_header(3));

        // 1st zero-progress bail (e.g. cold iteration-0 warmup): immediate retry on next iter.
        table.note_header_bail(3);
        assert!(!table.should_skip_header(3));

        // 2nd consecutive bail: short 4-iteration cooldown.
        table.note_header_bail(3);
        for _ in 0..4 {
            assert!(table.should_skip_header(3));
        }
        assert!(!table.should_skip_header(3));

        // 3rd consecutive bail: 16-iteration cooldown.
        table.note_header_bail(3);
        for _ in 0..16 {
            assert!(table.should_skip_header(3));
        }
        assert!(!table.should_skip_header(3));

        // 4th consecutive bail: capped 64-iteration cooldown.
        table.note_header_bail(3);
        for _ in 0..64 {
            assert!(table.should_skip_header(3));
        }
        assert!(!table.should_skip_header(3));

        // Any real progress resets both skip counter and streak.
        table.note_header_bail(3);
        table.note_header_progress(3);
        assert!(!table.should_skip_header(3));
        table.note_header_bail(3);
        assert!(!table.should_skip_header(3));
    }

    #[test]
    fn reset_repeat_execution_state_clears_heap_shape_ids_before_clearing_shape_table() {
        let mut core = InterpreterCore::new(
            super::super::InterpreterConfig::quickjs_defaults(),
            "shape-reset-repeat",
        );
        let first_idx = core.heap.value.len();
        let mut first = HeapObject::new();
        first.properties.insert("a".to_string(), Value::Int(1));
        core.heap.value.push(first);
        let first_oid = ObjectId(first_idx as u32);
        let first_shape = core.ensure_plain_object_shape_id(first_oid);
        assert_ne!(first_shape, SHAPE_ID_UNVERIFIED);

        core.reset_repeat_execution_state()
            .expect("repeat reset succeeds");
        assert_eq!(
            core.heap.value.slot_shape_id(first_idx),
            Some(SHAPE_ID_UNVERIFIED),
            "repeat reset must clear cached slot shape_ids alongside shape_table.clear()"
        );

        // Allocate a different shape so it claims the old numeric ShapeId in the fresh table.
        let second_idx = core.heap.value.len();
        let mut second = HeapObject::new();
        second.properties.insert("x".to_string(), Value::Int(10));
        second.properties.insert("y".to_string(), Value::Int(20));
        core.heap.value.push(second);
        let second_oid = ObjectId(second_idx as u32);
        let second_shape = core.ensure_plain_object_shape_id(second_oid);
        assert_eq!(second_shape, first_shape);

        let re_interned_first = core.ensure_plain_object_shape_id(first_oid);
        assert_ne!(re_interned_first, SHAPE_ID_UNVERIFIED);
        assert_ne!(
            re_interned_first, second_shape,
            "retained heap object must not alias the newly interned shape id"
        );
        let first_meta = core
            .shape_table
            .meta(re_interned_first)
            .expect("re-interned shape metadata");
        assert!(first_meta.data_slot("a").is_some());
        assert!(!first_meta.contains_own_key("x"));
    }

    #[test]
    fn heap_object_rare_keeps_plain_object_compact_and_preserves_equality_and_wire_parity() {
        let object_size = std::mem::size_of::<HeapObject>();
        assert!(
            object_size <= 176,
            "HeapObject should stay compact (<= 176 bytes with out-of-line HeapObjectRare), got {object_size}"
        );

        let mut plain = HeapObject::new();
        assert!(plain.has_no_rare_slots());
        plain.properties.insert("k".to_string(), Value::Int(42));
        assert!(plain.has_no_rare_slots());

        // Inserting and removing a rare entry leaves an allocated empty rare box
        // that must still compare equal to a plain object with `rare: None`, and
        // deserialize back to `rare: None` with zero wire-format change.
        let mut touched = plain.clone();
        touched
            .property_labels_mut()
            .insert("k".to_string(), crate::ifc_artifacts::Label::Secret);
        assert_ne!(touched, plain);
        touched.property_labels_mut().remove("k");
        assert_eq!(touched, plain);

        let plain_wire = serde_json::to_string(&plain).expect("serialize plain");
        let touched_wire = serde_json::to_string(&touched).expect("serialize touched");
        assert_eq!(plain_wire, touched_wire);
        let decoded_plain: HeapObject =
            serde_json::from_str(&plain_wire).expect("deserialize plain");
        assert!(decoded_plain.has_no_rare_slots());
        assert_eq!(decoded_plain, plain);

        // Verify rare fields round-trip losslessly.
        let mut rich = plain.clone();
        rich.set_brand(crate::baseline_interpreter::JsString::from("Date"));
        rich.set_date_value(crate::baseline_interpreter::Float64::new(1234.5));
        rich.set_collection_storage(ObjectId(7));
        rich.property_labels_mut()
            .insert("k".to_string(), crate::ifc_artifacts::Label::Secret);
        let rich_wire = serde_json::to_string(&rich).expect("serialize rich");
        let decoded_rich: HeapObject = serde_json::from_str(&rich_wire).expect("deserialize rich");
        assert_eq!(decoded_rich, rich);
        assert_eq!(decoded_rich.brand(), Some("Date"));
        assert_eq!(decoded_rich.date_time(), Some(1234.5));
        assert_eq!(decoded_rich.collection_storage(), Some(ObjectId(7)));
    }

    #[test]
    fn heap_object_preserves_lone_surrogate_and_symbol_property_labels_across_serde_and_guards() {
        use crate::baseline_interpreter::{
            BaselineSymbolProperty, JsString, RuntimeSymbolKind, RuntimeSymbolState, SymbolId,
            WellKnownSymbol, core_symbol_id, heap_object_contains_symbols,
            validate_heap_symbol_references,
        };
        use crate::ifc_artifacts::Label;

        let plain = HeapObject::new();
        assert!(plain.property_labels_exact_empty());
        assert!(plain.property_labels_is_empty());

        // 1. Lone-surrogate-only property_labels must not be skipped by
        //    property_labels_is_empty() or omitted during HeapObject::serialize.
        let lone = JsString::from_code_units(&[0xD800]);
        let mut lone_obj = HeapObject::new();
        lone_obj
            .properties
            .insert_exact(lone.clone(), Value::Int(7));
        lone_obj
            .property_labels_mut()
            .insert_exact(lone.clone(), Label::Secret);
        assert!(!lone_obj.property_labels_exact_empty());
        assert!(!lone_obj.property_labels_is_empty());
        assert_ne!(lone_obj, plain);

        let lone_wire = serde_json::to_string(&lone_obj).expect("serialize lone-surrogate label");
        let lone_decoded: HeapObject =
            serde_json::from_str(&lone_wire).expect("deserialize lone-surrogate label");
        assert_eq!(lone_decoded, lone_obj);
        assert!(!lone_decoded.property_labels_exact_empty());
        assert!(!lone_decoded.property_labels_is_empty());
        assert_eq!(
            lone_decoded
                .property_labels()
                .and_then(|labels| labels.get_exact(&lone)),
            Some(&Label::Secret)
        );

        // 2. Symbol-only property_labels (both data and accessor) must not be
        //    masked by property_labels_is_empty()/property_labels_exact_empty(),
        //    must round-trip losslessly across serde, and must participate in
        //    symbol presence/resolution validation.
        let mut symbols = RuntimeSymbolState::default();
        let dyn_sym = symbols
            .allocate(
                RuntimeSymbolKind::Private,
                Some(JsString::from("tag")),
                None,
            )
            .expect("allocate dynamic symbol");
        let species_sym = WellKnownSymbol::Species.id();

        let mut sym_obj = HeapObject::new();
        sym_obj
            .property_labels_mut()
            .insert_baseline_symbol_property(
                core_symbol_id(species_sym),
                BaselineSymbolProperty::Accessor {
                    get: Some(Label::Secret),
                    set: None,
                },
            );
        sym_obj
            .property_labels_mut()
            .insert_baseline_symbol_property(
                core_symbol_id(dyn_sym),
                BaselineSymbolProperty::Data(Label::Confidential),
            );
        assert!(!sym_obj.property_labels_exact_empty());
        assert!(!sym_obj.property_labels_is_empty());
        assert!(heap_object_contains_symbols(&sym_obj));
        assert!(
            validate_heap_symbol_references(&RuntimeSymbolState::default(), &sym_obj).is_err(),
            "unresolved dynamic symbol in property_labels must fail validation"
        );
        validate_heap_symbol_references(&symbols, &sym_obj)
            .expect("registered symbol in property_labels must validate");

        let sym_wire = serde_json::to_string(&sym_obj).expect("serialize symbol property labels");
        let sym_decoded: HeapObject =
            serde_json::from_str(&sym_wire).expect("deserialize symbol property labels");
        assert_eq!(sym_decoded, sym_obj);
        assert!(!sym_decoded.property_labels_exact_empty());
        assert!(!sym_decoded.property_labels_is_empty());
        assert_eq!(
            sym_decoded
                .property_labels()
                .and_then(|labels| labels.baseline_symbol_property(core_symbol_id(species_sym))),
            Some(&BaselineSymbolProperty::Accessor {
                get: Some(Label::Secret),
                set: None,
            })
        );
        assert_eq!(
            sym_decoded
                .property_labels()
                .and_then(|labels| labels.baseline_symbol_property(core_symbol_id(dyn_sym))),
            Some(&BaselineSymbolProperty::Data(Label::Confidential))
        );

        // 3. Malformed symbol_property_labels wire payloads must fail closed.
        let mut base_json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&plain).expect("plain json"))
                .expect("parse plain json");
        for malformed in [
            serde_json::json!([{"symbol_id": 0, "kind": "data", "value": "Secret"}]),
            serde_json::json!([
                {"symbol_id": species_sym.0, "kind": "data", "value": "Secret"},
                {"symbol_id": species_sym.0, "kind": "data", "value": "Confidential"}
            ]),
            serde_json::json!([{"symbol_id": species_sym.0, "kind": "data", "value": "Secret", "get": null}]),
            serde_json::json!([{"symbol_id": species_sym.0, "kind": "accessor", "value": "Secret", "get": null, "set": null}]),
            serde_json::json!([{"symbol_id": species_sym.0, "kind": "unknown", "value": "Secret"}]),
        ] {
            let mut mutated = base_json.clone();
            mutated["symbol_property_labels"] = malformed;
            assert!(
                serde_json::from_value::<HeapObject>(mutated).is_err(),
                "malformed symbol_property_labels wire entry must be rejected"
            );
        }
        base_json["symbol_property_labels"] = serde_json::json!([]);
        assert_eq!(
            serde_json::from_value::<HeapObject>(base_json).expect("empty symbol_property_labels"),
            plain
        );

        // Verify unregistered well-known vs dynamic symbol id boundaries.
        let mut bad_sym = HeapObject::new();
        bad_sym
            .property_labels_mut()
            .insert_baseline_symbol_property(
                core_symbol_id(SymbolId(999_999)),
                BaselineSymbolProperty::Data(Label::Secret),
            );
        assert!(validate_heap_symbol_references(&symbols, &bad_sym).is_err());
    }

    #[test]
    fn decimal_witness_fields_write_only_the_canonical_digits() {
        let boundaries = (0..=9).flat_map(|exponent| {
            let power = 10_u32.pow(exponent);
            [power - 1, power, power + 1, power.saturating_mul(7)]
        });
        for value in (0..=10_000)
            .chain(boundaries)
            .chain([1_000_020_003, u32::MAX])
        {
            let expected = value.to_string();
            let start = value as usize % 13;
            let mut payload = [0xab; 24];
            let end = super::write_u32_decimal(&mut payload, start, value);
            assert_eq!(end, start + expected.len());
            assert_eq!(&payload[start..end], expected.as_bytes());
            assert!(
                payload[..start]
                    .iter()
                    .chain(&payload[end..])
                    .all(|&b| b == 0xab)
            );
        }
    }

    #[test]
    fn index_witness_words_and_decimal_formatter_match_canonical_bit_for_bit() {
        let indices = [
            0u32,
            1,
            9,
            10,
            11,
            99,
            100,
            101,
            999,
            1_000,
            9_999,
            65_535,
            1_000_000,
            u32::MAX - 1,
        ];
        let ids = [ObjectId(0), ObjectId(9), ObjectId(42), ObjectId(999_999)];
        for &oid in &ids {
            for &index in &indices {
                let mut canonical = DeterministicEventWitness::default();
                let payload = format!("property_found:key={index},object_id={},depth=0", oid.0);
                canonical.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());

                let mut pre = DeterministicEventWitness::default();
                let words = PropertyWitnessWords::for_own_index(index, oid);
                words.fold_into(&mut pre);
                assert_eq!(
                    pre, canonical,
                    "for_own_index witness diverged for index={index}, oid={oid:?}"
                );

                let mut direct = DeterministicEventWitness::default();
                fold_own_index_property_found(&mut direct, index, oid);
                assert_eq!(
                    direct, canonical,
                    "fold_own_index_property_found diverged for index={index}, oid={oid:?}"
                );
            }
        }
    }

    #[test]
    fn array_cached_shape_ids_match_intern_plain_object_and_reset_on_clear() {
        let mut table = ShapeTable::default();
        assert!(table.cached_dense_array_with_length().is_none());
        let empty_arr = table.empty_array_shape_id();
        let dense_arr = table.dense_array_with_length_shape_id();
        let first = Arc::clone(table.cached_dense_array_with_length().unwrap());
        assert_eq!(first.id, dense_arr);
        assert_ne!(empty_arr, SHAPE_ID_UNVERIFIED);
        assert_ne!(dense_arr, SHAPE_ID_UNVERIFIED);
        assert_ne!(empty_arr, dense_arr);
        assert_ne!(empty_arr, table.empty_plain_shape_id());

        let mut raw_empty = HeapObject::new();
        raw_empty.is_array = true;
        assert_eq!(table.intern_plain_object(&raw_empty, false), empty_arr);

        let mut raw_dense = HeapObject::new();
        raw_dense.is_array = true;
        raw_dense.properties.insert_index(0, Value::Int(42));
        raw_dense
            .properties
            .insert_new_ordinary_unchecked("length".to_string(), Value::Int(1));
        assert_eq!(table.intern_plain_object(&raw_dense, false), dense_arr);

        table.clear();
        assert_eq!(table.empty_array_shape_id, SHAPE_ID_UNVERIFIED);
        assert_eq!(table.dense_array_with_length_shape_id, SHAPE_ID_UNVERIFIED);
        assert!(table.cached_dense_array_with_length().is_none());
        assert_ne!(table.empty_array_shape_id(), SHAPE_ID_UNVERIFIED);
        assert_ne!(
            table.dense_array_with_length_shape_id(),
            SHAPE_ID_UNVERIFIED
        );
        assert!(!Arc::ptr_eq(
            &first,
            table.cached_dense_array_with_length().unwrap()
        ));
    }

    #[test]
    fn compact_ic_slot_layout_and_put_global_preserves_shape_id() {
        assert!(
            std::mem::size_of::<PropertyWitnessWords>() <= 72,
            "PropertyWitnessWords bloated to {} bytes",
            std::mem::size_of::<PropertyWitnessWords>()
        );
        assert!(
            std::mem::size_of::<IpIcSlot>() <= 128,
            "IpIcSlot bloated to {} bytes",
            std::mem::size_of::<IpIcSlot>()
        );
        assert!(matches!(
            PropertyWitnessWords::for_own_string("a", ObjectId(1)),
            PropertyWitnessWords::Inline6(_)
        ));
        assert!(matches!(
            PropertyWitnessWords::for_own_string("sum", ObjectId(12)),
            PropertyWitnessWords::Inline7(_)
        ));
        assert!(matches!(
            PropertyWitnessWords::for_own_string("long_prop_name", ObjectId(12)),
            PropertyWitnessWords::Inline8(_)
        ));
        assert!(matches!(
            PropertyWitnessWords::for_own_string(
                "very_long_property_identifier_overflow",
                ObjectId(12)
            ),
            PropertyWitnessWords::Overflow(_)
        ));

        use crate::ir_contract::{Ir3Instruction, Ir3Module, IrHeader, IrLevel, IrSchemaVersion};

        let mut config = super::super::InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            crate::capability::RuntimeCapability::VmDispatch,
            crate::capability::RuntimeCapability::HeapAllocate,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "wave15b-global-shape");
        let bootstrap = Ir3Module {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir3,
                source_hash: None,
                source_label: "wave15b-global-shape".to_string(),
            },
            instructions: vec![Ir3Instruction::Halt],
            constant_pool: Vec::new(),
            function_table: Vec::new(),
            specialization: None,
            required_capabilities: Vec::new(),
            function_lengths: Default::default(),
            function_sources: Default::default(),
            sloppy_functions: Default::default(),
            instruction_locations: Vec::new(),
        };
        core.execute(&bootstrap).expect("initialize realm global");
        core.put_runtime_name("counter", Value::Int(0), false)
            .expect("define counter");
        let global_id = core
            .name_resolving_global_object()
            .expect("realm global object");

        let shape_before = core.ensure_plain_object_shape_id(global_id);
        assert_ne!(shape_before, SHAPE_ID_UNVERIFIED);
        let mem_before = core.estimated_memory_bytes;
        let slot = core
            .shape_table
            .meta(shape_before)
            .expect("meta")
            .data_slot("counter")
            .unwrap()
            .0;

        // Static overwrite (Int -> Int) via Tier-R put_global_object_name must preserve shape_id.
        core.put_runtime_name("counter", Value::Int(42), false)
            .expect("put Int");
        assert_eq!(
            core.heap.slot_shape_id(global_id.0 as usize),
            Some(shape_before),
            "Tier-R global static overwrite must preserve cached shape_id"
        );
        assert_eq!(core.estimated_memory_bytes, mem_before);
        assert_eq!(
            core.heap
                .get_with_shape(global_id.0 as usize)
                .map(|(s, o)| (s, o.properties.get_ordinary_slot(slot).cloned())),
            Some((shape_before, Some(Value::Int(42))))
        );

        // Dynamic overwrite (Int -> Str -> Int) via Tier-R must also preserve shape_id and memory parity.
        core.put_runtime_name("counter", Value::Str(JsString::from("hello_world")), false)
            .expect("put Str");
        assert_eq!(
            core.heap.slot_shape_id(global_id.0 as usize),
            Some(shape_before),
            "Tier-R global string overwrite must preserve cached shape_id"
        );
        assert!(core.estimated_memory_bytes > mem_before);
        core.put_runtime_name("counter", Value::Int(7), false)
            .expect("put Int back");
        assert_eq!(
            core.heap.slot_shape_id(global_id.0 as usize),
            Some(shape_before)
        );
        assert_eq!(core.estimated_memory_bytes, mem_before);

        // Single-lookup overwrite_plain_ordinary_slot_with_shape verifies shape guard.
        assert_eq!(
            core.heap.value.overwrite_plain_ordinary_slot_with_shape(
                global_id.0 as usize,
                shape_before.wrapping_add(1),
                slot,
                &Value::Int(99),
            ),
            None,
            "mismatched shape must return None (IC miss)"
        );
        assert_eq!(
            core.heap.value.overwrite_plain_ordinary_slot_with_shape(
                global_id.0 as usize,
                shape_before,
                slot,
                &Value::Int(99),
            ),
            Some(true)
        );
        assert_eq!(
            core.heap
                .get(global_id.0 as usize)
                .and_then(|o| o.properties.get_ordinary_slot(slot)),
            Some(&Value::Int(99))
        );
    }

    #[test]
    fn tier_r_new_object_array_stamps_shapes_and_mutate_builtin_prototypes_invalidates() {
        use crate::ir_contract::{Ir3Instruction, Ir3Module, IrHeader, IrLevel, IrSchemaVersion};

        let mut config = super::super::InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            crate::capability::RuntimeCapability::VmDispatch,
            crate::capability::RuntimeCapability::HeapAllocate,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "wave15-shape-stamp");
        let module = Ir3Module {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir3,
                source_hash: None,
                source_label: "wave15-shape-stamp".to_string(),
            },
            instructions: vec![
                Ir3Instruction::NewObject { dst: 0 },
                Ir3Instruction::NewArray { dst: 1 },
                Ir3Instruction::Halt,
            ],
            constant_pool: Vec::new(),
            function_table: Vec::new(),
            specialization: None,
            required_capabilities: Vec::new(),
            function_lengths: Default::default(),
            function_sources: Default::default(),
            sloppy_functions: Default::default(),
            instruction_locations: Vec::new(),
        };
        core.execute(&module).expect("execute NewObject/NewArray");

        let obj_id = match core.read_reg(0).expect("reg 0") {
            Value::Object(id) => id,
            other => panic!("expected Object in r0, got {other:?}"),
        };
        let arr_id = match core.read_reg(1).expect("reg 1") {
            Value::Object(id) => id,
            other => panic!("expected Array in r1, got {other:?}"),
        };

        let expected_plain = core.shape_table.empty_plain_shape_id();
        let expected_array = core.shape_table.empty_array_shape_id();
        assert_eq!(
            core.heap.slot_shape_id(obj_id.0 as usize),
            Some(expected_plain),
            "Tier-R NewObject must stamp empty_plain_shape_id immediately"
        );
        assert_eq!(
            core.heap.slot_shape_id(arr_id.0 as usize),
            Some(expected_array),
            "Tier-R NewArray must stamp empty_array_shape_id immediately"
        );
        assert_eq!(core.ensure_plain_object_shape_id(obj_id), expected_plain);
        assert_eq!(core.ensure_plain_object_shape_id(arr_id), expected_array);

        // Promoting an already-shaped object into builtin_prototypes must
        // invalidate its cached non-builtin shape and re-intern as a builtin prototype.
        core.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert("__wave15_test_proto".to_string(), obj_id);
        });
        assert_eq!(
            core.heap.slot_shape_id(obj_id.0 as usize),
            Some(SHAPE_ID_UNVERIFIED),
            "mutate_builtin_prototypes insertion must invalidate cached shape_id"
        );
        let proto_shape = core.ensure_plain_object_shape_id(obj_id);
        assert_ne!(proto_shape, SHAPE_ID_UNVERIFIED);
        assert_ne!(
            proto_shape, expected_plain,
            "builtin prototype must get a distinct ShapeId with is_builtin_prototype=true"
        );

        // Removing it from builtin_prototypes must also invalidate its cached shape.
        core.mutate_builtin_prototypes(|prototypes| {
            prototypes.remove("__wave15_test_proto");
        });
        assert_eq!(
            core.heap.slot_shape_id(obj_id.0 as usize),
            Some(SHAPE_ID_UNVERIFIED),
            "mutate_builtin_prototypes removal must invalidate cached shape_id"
        );
        assert_eq!(
            core.ensure_plain_object_shape_id(obj_id),
            expected_plain,
            "removed prototype must re-intern back to plain empty shape"
        );
    }

    #[test]
    fn wave20_prefix_hoisted_index_witness_matches_canonical_across_word_boundaries() {
        // Cover every tail-word boundary (24, 25..32, 33..40, 41..42 bytes)
        // plus cumulative multi-event chaining from a non-zero seed witness.
        let indices = [
            0u32,
            9,
            10,
            39,
            99,
            100,
            999,
            1_000,
            99_999,
            1_000_000,
            999_999_999,
            u32::MAX - 1,
            u32::MAX,
        ];
        let oids = [
            0u32,
            9,
            10,
            99,
            100,
            999,
            1_000,
            100_000,
            999_999_999,
            u32::MAX,
        ];
        let mut chained_fast = DeterministicEventWitness::default();
        let mut chained_canon = DeterministicEventWitness::default();
        for &idx in &indices {
            for &oid_raw in &oids {
                let oid = ObjectId(oid_raw);
                let payload = format!("property_found:key={idx},object_id={oid_raw},depth=0");
                let mut single_fast = DeterministicEventWitness::default();
                let mut single_canon = DeterministicEventWitness::default();
                fold_own_index_property_found(&mut single_fast, idx, oid);
                single_canon.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());
                assert_eq!(
                    single_fast, single_canon,
                    "single index witness mismatch for idx={idx}, oid={oid_raw}"
                );
                fold_own_index_property_found(&mut chained_fast, idx, oid);
                chained_canon.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());
            }
        }
        assert_eq!(chained_fast, chained_canon);
        assert_eq!(
            chained_fast.event_count,
            (indices.len() * oids.len()) as u64
        );
    }

    #[test]
    fn wave22_prefix_elided_witness_words_and_fast_own_string_fold_match_canonical() {
        assert!(
            std::mem::size_of::<PropertyWitnessWords>() <= 56,
            "PropertyWitnessWords exceeded 56 bytes: {}",
            std::mem::size_of::<PropertyWitnessWords>()
        );
        assert!(
            std::mem::size_of::<IpIcSlot>() <= 96,
            "IpIcSlot exceeded 96 bytes: {}",
            std::mem::size_of::<IpIcSlot>()
        );

        let oids = [0u32, 1, 9, 10, 99, 100, 9999, 1_000_000, u32::MAX];
        let mut chained_words = DeterministicEventWitness::default();
        let mut chained_fast = DeterministicEventWitness::default();
        let mut chained_canon = DeterministicEventWitness::default();
        for key_len in 0usize..=32 {
            let key: String = (0..key_len)
                .map(|i| (b'a' + (i as u8 % 26)) as char)
                .collect();
            for &oid_raw in &oids {
                let oid = ObjectId(oid_raw);
                let payload = format!("property_found:key={key},object_id={oid_raw},depth=0");
                let mut single_canon = DeterministicEventWitness::default();
                single_canon.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());

                let mut single_words = DeterministicEventWitness::default();
                PropertyWitnessWords::for_own_string(&key, oid).fold_into(&mut single_words);
                assert_eq!(
                    single_words, single_canon,
                    "PropertyWitnessWords mismatch for key_len={key_len}, oid={oid_raw}"
                );

                let mut single_fast = DeterministicEventWitness::default();
                fold_own_string_property_found(&mut single_fast, &key, oid);
                assert_eq!(
                    single_fast, single_canon,
                    "fold_own_string_property_found mismatch for key_len={key_len}, oid={oid_raw}"
                );

                PropertyWitnessWords::for_own_string(&key, oid).fold_into(&mut chained_words);
                fold_own_string_property_found(&mut chained_fast, &key, oid);
                chained_canon.fold(NondeterminismSource::PropertyResolution, payload.as_bytes());
            }
        }
        assert_eq!(chained_words, chained_canon);
        assert_eq!(chained_fast, chained_canon);
        assert_eq!(chained_fast.event_count, (33 * oids.len()) as u64);
    }

    #[test]
    fn plain_batch_publishes_only_the_final_shape_and_matches_sequential_slots() {
        use super::super::{Float64, InterpreterConfig, ObjectProperties};
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [crate::capability::RuntimeCapability::HeapAllocate]
            .into_iter()
            .collect();
        let mut core = InterpreterCore::new(config, "shape-batch");
        let id = core.alloc_object_with_prototype(None).unwrap();
        let root = core.ensure_plain_object_shape_id(id);
        let before = core.shape_table.metas.len();
        let names = (0..100).rev().map(|n| format!("p{n}")).collect::<Vec<_>>();
        let props: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let value = match i {
                    6 => Value::str("a string in overflow"),
                    10 => Value::Float(Float64::new(-0.0)),
                    30 => Value::Int(i64::MAX),
                    82 => Value::Object(id),
                    _ => Value::Int(i as i64),
                };
                (name.as_str(), value)
            })
            .collect();
        core.set_plain_object_properties_batch(id, &props).unwrap();
        let final_id = core.ensure_plain_object_shape_id(id);
        assert_ne!(final_id, SHAPE_ID_UNVERIFIED);
        assert_eq!(core.shape_table.metas.len(), before + 1);
        let mut sequential = ObjectProperties::new();
        let mut parent = root;
        for (index, (key, value)) in props.iter().enumerate() {
            let (shape, desc, slot) = core
                .shape_table
                .transition_add_property(parent, key, SHAPE_FLAG_DEFAULT_DATA)
                .unwrap();
            assert_eq!(slot, index);
            assert_eq!(
                sequential.push_shaped_slot(desc, value.clone()).unwrap(),
                index
            );
            parent = shape;
        }
        assert_eq!(final_id, parent);
        let result = &core.heap[id.0 as usize].properties;
        assert!(result.is_shaped());
        assert_eq!(result.exact_keys(), sequential.exact_keys());
        assert_eq!(result.estimated_bytes(), sequential.estimated_bytes());
        for (index, (name, value)) in props.iter().enumerate() {
            assert_eq!(result.ordinary_slot_of(name), Some(index));
            assert_eq!(result.get_ordinary_slot_value(index).as_ref(), Some(value));
            assert_eq!(
                result.get_ordinary_slot_tagged(index),
                sequential.get_ordinary_slot_tagged(index)
            );
        }
        let another = core.alloc_object_with_properties(&props).unwrap();
        assert_eq!(core.ensure_plain_object_shape_id(another), final_id);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn global_seed_interns_the_complete_shape_in_first_occurrence_order() {
        use super::super::InterpreterConfig;
        use crate::capability::RuntimeCapability;

        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "global-seed-shape");
        core.inject_runtime_globals().expect("seed realm");
        let mut found = false;
        for layout in core.shape_table.descriptors.iter().flatten() {
            let keys = layout
                .keys
                .iter()
                .map(|key| key.as_str())
                .collect::<Vec<_>>();
            if !keys.starts_with(&["console", "performance"]) {
                continue;
            }
            assert!(
                keys.contains(&"WebAssembly"),
                "intermediate global layout retained {keys:?}"
            );
            assert_eq!(keys.iter().filter(|&&key| key == "Symbol").count(), 1);
            assert!(
                keys.windows(3)
                    .any(|w| w == ["Atomics", "Symbol", "setTimeout"])
            );
            found = true;
        }
        assert!(found, "global properties never acquired a shared layout");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn plain_batch_preserves_descriptor_and_name_guards() {
        let mut table = ShapeTable::default();
        let root = table.empty_plain_shape_id();
        let mut props = ["a", "b", "c", "d", "e", "f", "g", "h", "i"].map(|k| (k, Value::Int(1)));
        let original = props[8].clone();
        let too_long = "x".repeat(MAX_SHAPE_NAME_BYTES);
        for key in ["a", "1", "__proto__", too_long.as_str()] {
            props[8] = (key, Value::Int(3));
            assert!(table.plain_batch_descriptor(root, &props).is_none());
        }
        props[8] = (
            "i",
            Value::Accessor {
                get: None,
                set: None,
            },
        );
        assert!(table.plain_batch_descriptor(root, &props).is_none());
        props[8] = original;
        assert!(
            table
                .plain_batch_descriptor(SHAPE_ID_UNVERIFIED, &props)
                .is_none()
        );
        let mut parent = root;
        for (name, _) in &props {
            let flags = if *name == "i" {
                SHAPE_FLAG_WRITABLE
            } else {
                SHAPE_FLAG_DEFAULT_DATA
            };
            parent = table
                .transition_add_property(parent, name, flags)
                .unwrap()
                .0;
        }
        assert!(table.plain_batch_descriptor(root, &props).is_none());
        assert!(table.plain_batch_descriptor(parent, &props).is_none());
        table.clear();
        let root = table.empty_plain_shape_id();
        let desc = table.plain_batch_descriptor(root, &props).unwrap();
        assert!(desc.flags.iter().all(|&f| f == SHAPE_FLAG_DEFAULT_DATA));
    }

    #[test]
    fn wide_objects_leave_shared_shapes_without_losing_order_or_accounting() {
        let mut config = super::super::InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [crate::capability::RuntimeCapability::HeapAllocate]
            .into_iter()
            .collect();
        let mut core = InterpreterCore::new(config, "shape-width");
        let first = core.alloc_object_with_prototype(None).unwrap();
        let second = core.alloc_object_with_prototype(None).unwrap();
        let index = first.0 as usize;
        let entry = |n: usize| (format!("key{n}"), Value::Int(n as i64));
        let mut map_bytes = 0;
        for i in 0..MAX_SHAPE_SLOTS {
            let (key, value) = entry(i);
            map_bytes += InterpreterCore::estimate_property_entry_bytes(&key, &value);
            for id in [first, second] {
                core.set_object_property(id, key.clone(), value.clone())
                    .unwrap();
            }
        }
        let last = core.ensure_plain_object_shape_id(first);
        assert_ne!(last, SHAPE_ID_UNVERIFIED);
        assert_eq!(last, core.ensure_plain_object_shape_id(second));
        assert!(core.heap[index].properties.is_shaped());
        let shapes = core.shape_table.metas.len();
        let (key, value) = entry(MAX_SHAPE_SLOTS);
        map_bytes += InterpreterCore::estimate_property_entry_bytes(&key, &value);
        let before = core.estimated_memory_bytes();
        let after = before - core.heap[index].properties.ordinary_estimated_bytes() + map_bytes;
        let limit = core.config.max_total_memory_bytes;
        core.gc_clear_remembered_set();
        core.config.max_total_memory_bytes = after - 1;
        assert!(matches!(
            core.set_object_property(first, key.clone(), value.clone()),
            Err(super::super::InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert!(!core.gc_is_remembered(first));
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.heap.slot_shape_id(index), Some(last));
        assert!(!core.heap[index].properties.contains_key(&key));

        core.config.max_total_memory_bytes = after;
        core.set_object_property(first, key, value).unwrap();
        assert!(core.gc_is_remembered(first));
        assert_eq!(core.estimated_memory_bytes(), after);
        assert!(core.heap[index].properties.is_fallback_only());
        core.config.max_total_memory_bytes = limit;
        for i in MAX_SHAPE_SLOTS + 1..2048 {
            let (key, value) = entry(i);
            core.set_object_property(first, key, value).unwrap();
            assert_eq!(
                core.ensure_plain_object_shape_id(first),
                SHAPE_ID_UNVERIFIED
            );
        }
        let properties = &core.heap[index].properties;
        for i in 0..2048 {
            let (key, value) = entry(i);
            assert_eq!(properties.ordinary_key_at_slot(i), Some(key.as_str()));
            assert_eq!(properties.get_value(&key), Some(value));
        }
        assert_eq!(core.shape_table.metas.len(), shapes);
        assert_eq!(core.heap.slot_shape_id(second.0 as usize), Some(last));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn name_budget_applies_to_transitions_and_direct_interning_but_excludes_indices() {
        let mut table = ShapeTable::default();
        let root = table.empty_plain_shape_id();
        let name = "λ".repeat(MAX_SHAPE_NAME_BYTES / 2);
        let (last, _, _) = table
            .transition_add_property(root, &name, SHAPE_FLAG_DEFAULT_DATA)
            .unwrap();
        let mut object = HeapObject::new();
        object.properties.insert(name.clone(), Value::Int(1));
        for i in 0..1024 {
            object.properties.insert(i.to_string(), Value::Int(i));
        }
        assert_eq!(table.intern_plain_object(&object, false), last);
        let count = table.metas.len();
        assert!(
            table
                .transition_add_property(last, "x", SHAPE_FLAG_DEFAULT_DATA)
                .is_none()
        );
        let huge = name + "x";
        assert!(
            table
                .transition_add_property(root, &huge, SHAPE_FLAG_DEFAULT_DATA)
                .is_none()
        );
        object.properties.insert("x".into(), Value::Int(2));
        assert_eq!(
            table.intern_plain_object(&object, false),
            SHAPE_ID_UNVERIFIED
        );
        assert_eq!(table.metas.len(), count);
    }

    #[test]
    fn iterator_result_descriptor_obeys_reset_and_attribute_conflicts() {
        let mut table = ShapeTable::default();
        assert!(!table.has_iterator_result_descriptor());
        let first = table.iterator_result_descriptor().unwrap();
        assert!(table.has_iterator_result_descriptor());
        assert!(Arc::ptr_eq(
            &first,
            &table.iterator_result_descriptor().unwrap()
        ));
        table.clear();
        assert!(!table.has_iterator_result_descriptor());
        let root = table.empty_plain_shape_id();
        table
            .transition_add_property(root, "value", SHAPE_FLAG_WRITABLE)
            .unwrap();
        assert!(table.iterator_result_descriptor().is_none());
        assert!(!table.has_iterator_result_descriptor());
        table.clear();
        let fresh = table.iterator_result_descriptor().unwrap();
        assert!(table.has_iterator_result_descriptor());
        assert_eq!(first, fresh);
        assert!(!Arc::ptr_eq(&first, &fresh));
    }

    #[test]
    fn growing_shapes_share_sorted_keys_and_match_direct_interning() {
        let mut table = ShapeTable::default();
        let mut parent = table.empty_plain_shape_id();
        let mut plain = HeapObject::new();
        let mut names = vec![String::new(), "λ".to_owned(), "配送".to_owned()];
        names.extend((0..96).map(|i| format!("section_{:03}", (41 * i + 89) % 96)));
        let mut bytes = 0;
        for (i, key) in names.iter().enumerate() {
            let previous = table.descriptor(parent).unwrap().clone();
            let (id, desc, slot) = table
                .transition_add_property(parent, key, SHAPE_FLAG_DEFAULT_DATA)
                .unwrap();
            bytes += key.len();
            assert_eq!(slot, i);
            assert_eq!(desc.parent, Some(parent));
            assert_eq!(desc.key_index.is_some(), i >= 8);
            assert_eq!(previous.slot_of(key), None);
            plain.properties.insert(key.clone(), Value::Int(i as i64));
            assert_eq!(table.intern_plain_object(&plain, false), id);
            let meta = table.meta(id).unwrap();
            let (signature, _) = table.by_signature.get_key_value(meta).unwrap();
            assert!(Arc::ptr_eq(&meta.slots, &signature.slots));
            assert_eq!(meta.name_bytes, bytes);
            assert_eq!(meta.slots.len(), i + 1);
            assert!(meta.slots.windows(2).all(|p| p[0].name < p[1].name));
            for (j, name) in names[..=i].iter().enumerate() {
                assert_eq!(desc.slot_of(name), Some(j));
                assert_eq!(meta.data_slot(name), Some((j, true)));
                let entry = &meta.slots[meta.position(name).unwrap()];
                assert!(Arc::ptr_eq(&entry.name, &desc.keys[j]));
                if j < i {
                    assert!(Arc::ptr_eq(&previous.keys[j], &desc.keys[j]));
                }
            }
            assert!(!meta.contains_own_key("absent"));
            parent = id;
        }
        let (sibling, desc, slot) = table
            .transition_add_property(
                parent,
                "readonly",
                SHAPE_FLAG_DEFAULT_DATA & !SHAPE_FLAG_WRITABLE,
            )
            .unwrap();
        assert_eq!(slot, names.len());
        assert_eq!(desc.slot_of("readonly"), Some(slot));
        assert_eq!(
            table.meta(sibling).unwrap().data_slot("readonly"),
            Some((slot, false))
        );
        assert!(!table.meta(parent).unwrap().contains_own_key("readonly"));
        let (child, desc, _) = table
            .transition_add_property(sibling, "a", SHAPE_FLAG_DEFAULT_DATA)
            .unwrap();
        assert_eq!(
            table.meta(child).unwrap().data_slot("readonly"),
            Some((slot, false))
        );
        assert!(!desc.is_slot_writable(slot));
        assert_eq!(desc.slot_of("a"), Some(slot + 1));
    }

    #[test]
    fn shape_transition_tree_is_deterministic_and_shares_descriptors() {
        let mut t1 = ShapeTable::default();
        let mut t2 = ShapeTable::default();

        let root1 = t1.empty_plain_shape_id();
        let root2 = t2.empty_plain_shape_id();
        assert_eq!(root1, root2);

        let (sx1, desc_x1, slot_x1) = t1
            .transition_add_property(root1, "x", SHAPE_FLAG_DEFAULT_DATA)
            .expect("x transition");
        let (sxy1, desc_xy1, slot_y1) = t1
            .transition_add_property(sx1, "y", SHAPE_FLAG_DEFAULT_DATA)
            .expect("y transition");
        let (sxyz1, desc_xyz1, slot_z1) = t1
            .transition_add_property(sxy1, "z", SHAPE_FLAG_DEFAULT_DATA)
            .expect("z transition");

        let (sx2, desc_x2, slot_x2) = t2
            .transition_add_property(root2, "x", SHAPE_FLAG_DEFAULT_DATA)
            .expect("x transition");
        let (sxy2, desc_xy2, slot_y2) = t2
            .transition_add_property(sx2, "y", SHAPE_FLAG_DEFAULT_DATA)
            .expect("y transition");
        let (sxyz2, desc_xyz2, slot_z2) = t2
            .transition_add_property(sxy2, "z", SHAPE_FLAG_DEFAULT_DATA)
            .expect("z transition");

        // Independent runs produce bit-identical ShapeIds and slot indices.
        assert_eq!((sx1, slot_x1), (sx2, slot_x2));
        assert_eq!((sxy1, slot_y1), (sxy2, slot_y2));
        assert_eq!((sxyz1, slot_z1), (sxyz2, slot_z2));
        assert_eq!((slot_x1, slot_y1, slot_z1), (0, 1, 2));
        assert_eq!(desc_xyz1.keys.len(), 3);
        assert_eq!(desc_xyz1.key_at(0), Some("x"));
        assert_eq!(desc_xyz1.key_at(1), Some("y"));
        assert_eq!(desc_xyz1.key_at(2), Some("z"));
        assert_eq!(desc_x1.id, desc_x2.id);
        assert_eq!(desc_xy1.id, desc_xy2.id);
        assert_eq!(desc_xyz1.id, desc_xyz2.id);

        // Hash-consed reuse returns the exact same Arc<ShapeDescriptor> pointer.
        let (sxyz1_again, desc_xyz1_again, slot_z1_again) = t1
            .transition_add_property(sxy1, "z", SHAPE_FLAG_DEFAULT_DATA)
            .expect("cached z transition");
        assert_eq!(sxyz1_again, sxyz1);
        assert_eq!(slot_z1_again, slot_z1);
        assert!(Arc::ptr_eq(&desc_xyz1, &desc_xyz1_again));

        // Different insertion order produces a distinct ShapeId (DISC-013 order).
        let (sy1, _, _) = t1
            .transition_add_property(root1, "y", SHAPE_FLAG_DEFAULT_DATA)
            .expect("y-first transition");
        let (syx1, desc_syx1, _) = t1
            .transition_add_property(sy1, "x", SHAPE_FLAG_DEFAULT_DATA)
            .expect("x-second transition");
        assert_ne!(syx1, sxy1);
        assert_eq!(desc_syx1.key_at(0), Some("y"));
        assert_eq!(desc_syx1.key_at(1), Some("x"));

        // Re-adding an already-present key refuses transition.
        assert!(
            t1.transition_add_property(sxy1, "x", SHAPE_FLAG_DEFAULT_DATA)
                .is_none()
        );
    }

    #[test]
    fn shape_transition_branches_preserve_attributes_and_clear_with_the_table() {
        let mut table = ShapeTable::default();
        let root = table.empty_plain_shape_id();
        let first = table
            .transition_add_property(root, "first", SHAPE_FLAG_DEFAULT_DATA)
            .unwrap();
        let other = table
            .transition_add_property(root, "other", SHAPE_FLAG_DEFAULT_DATA)
            .unwrap();
        for expected in [&first, &other, &first, &other] {
            let key = expected.1.key_at(0).unwrap();
            let (id, desc, slot) = table
                .transition_add_property(root, key, SHAPE_FLAG_DEFAULT_DATA)
                .unwrap();
            assert_eq!(id, expected.0);
            assert_eq!(slot, 0);
            assert!(Arc::ptr_eq(&desc, &expected.1));
            // Same writability, but absent enumerable/configurable bits.
            assert!(
                table
                    .transition_add_property(root, key, SHAPE_FLAG_WRITABLE)
                    .is_none()
            );
        }
        assert!(
            table
                .transition_add_property(0, "first", SHAPE_FLAG_DEFAULT_DATA)
                .is_none()
        );
        assert!(
            table
                .transition_add_property(u32::MAX, "first", SHAPE_FLAG_DEFAULT_DATA)
                .is_none()
        );
        for key in ["0", "231", "__proto__"] {
            assert!(
                table
                    .transition_add_property(root, key, SHAPE_FLAG_DEFAULT_DATA)
                    .is_none()
            );
        }
        table.clear();
        let fresh = table.empty_plain_shape_id();
        assert_eq!(fresh, root);
        let (id, desc, _) = table
            .transition_add_property(fresh, "other", SHAPE_FLAG_DEFAULT_DATA)
            .unwrap();
        assert_eq!(id, first.0);
        assert_eq!(desc.key_at(0), Some("other"));
        let (_, desc, _) = table
            .transition_add_property(fresh, "first", SHAPE_FLAG_DEFAULT_DATA)
            .unwrap();
        assert_eq!(desc.key_at(0), Some("first"));
    }
}
