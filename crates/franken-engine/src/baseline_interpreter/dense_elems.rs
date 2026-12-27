//! Safe-Rust monotone element-kind lattice (`DenseElems`) and hash-consed
//! shared shapes with compact property slots (`ObjectProperties`) for Lever 4B
//! (`RC-1210-4B`, `bd-rc-2026-12-10-epic-jjbob.16`).
//!
//! Architectural properties (`#![forbid(unsafe_code)]`, deterministic `BTreeMap` only):
//! - **Dense array elements (`DenseElems`)** follow a strictly monotone lattice:
//!   `Empty -> PackedSmi [4 B/elem] -> PackedF64 [8 B/elem]
//!    -> PackedVal [8 B/elem] -> Sparse`. Up to three generic tags fit
//!   in the dense carrier before a deque or side table is needed.
//!   A `1,000,000`-integer array occupies `4.0 MiB` instead of `67.1 MiB`, with
//!   O(1) GC root skipping for `Empty`/`PackedSmi`/`PackedF64`.
//! - **Ordinary named properties (`OrdinaryProps`)** share immutable
//!   `Arc<ShapeDescriptor>` key tables across all instances of a shape and store
//!   one eight-byte tag per property. The first three tags fit in the
//!   property carrier. Larger shapes share the same slice interface.
//! - **Zero split-brain**: `ObjectProperties` exposes zero-materialization hot
//!   methods (`get_value`, `get_index_value`, `get_index_tagged`,
//!   `get_ordinary_slot_tagged`, `overwrite_ordinary_slot_tagged`,
//!   `push_shaped_slot`, `append_dense_value`, `estimated_bytes`,
//!   `visit_gc_roots`) alongside full `OrderedStringMap<Value>` API compatibility
//!   for cold/test callers via an on-demand `OnceLock` view invalidated on every
//!   `&mut self` mutation.

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use frankenengine_core::object_model::{
    BaselineSymbolProperty, OrderedStringMap, SymbolId as CoreSymbolId, canonical_array_index,
    static_length_key,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::js_string::JsString;

use super::tagged_val::TaggedVal;
use super::{
    CANONICAL_NAN_BITS, Float64, InterpreterCore, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, Value,
};

/// Exclusive upper bound for dense canonical array indices (matches
/// `franken_core::object_model::indexed_values::STATIC_INDEX_KEY_LIMIT`).
pub(crate) const DENSE_INDEX_LIMIT: u32 = 16_777_216;

/// Monotone element-kind lattice rank for [`DenseElems`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DenseElementKind {
    Empty = 0,
    PackedSmi = 1,
    PackedF64 = 2,
    PackedVal = 3,
    Sparse = 4,
}

/// Bitflags packed per slot in a [`ShapeDescriptor`].
pub(crate) const SHAPE_FLAG_WRITABLE: u8 = 1 << 0;
pub(crate) const SHAPE_FLAG_ENUMERABLE: u8 = 1 << 1;
pub(crate) const SHAPE_FLAG_CONFIGURABLE: u8 = 1 << 2;
pub(crate) const SHAPE_FLAG_DEFAULT_DATA: u8 =
    SHAPE_FLAG_WRITABLE | SHAPE_FLAG_ENUMERABLE | SHAPE_FLAG_CONFIGURABLE;

/// Immutable, hash-consed shape node shared by all objects with identical
/// `(is_array, is_frozen, is_builtin_prototype, all_indices_writable, keys, flags)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeDescriptor {
    pub id: u32,
    pub parent: Option<u32>,
    pub is_array: bool,
    pub is_frozen: bool,
    pub is_builtin_prototype: bool,
    pub all_indices_writable: bool,
    /// Property keys in exact ECMAScript `DISC-013` insertion order (slot `0..len`).
    pub keys: Box<[Arc<String>]>,
    /// Per-slot descriptor attribute flags (`SHAPE_FLAG_*`).
    pub flags: Box<[u8]>,
    /// Deterministic key -> slot index map built when `keys.len() > 8`.
    pub key_index: Option<BTreeMap<String, usize>>,
}

/// Boolean object-kind flags carried by an immutable [`ShapeDescriptor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShapeDescriptorFlags {
    pub is_array: bool,
    pub is_frozen: bool,
    pub is_builtin_prototype: bool,
    pub all_indices_writable: bool,
}

impl ShapeDescriptor {
    /// Extend a verified shape by one absent key. After the first indexed
    /// shape the parent's tree is already ordered, so only the new key
    /// needs a search. The parent stays immutable for sibling transitions.
    pub(super) fn with_appended_key(&self, id: u32, key: Arc<String>, attributes: u8) -> Arc<Self> {
        debug_assert!(self.slot_of(&key).is_none());
        let mut keys = Vec::with_capacity(self.len() + 1);
        keys.extend_from_slice(&self.keys);
        keys.push(key);
        let mut flags = Vec::with_capacity(keys.len());
        flags.extend_from_slice(&self.flags);
        flags.push(attributes);
        let mut key_index = self.key_index.clone();
        if let Some(index) = &mut key_index {
            index.insert((*keys[self.len()]).clone(), self.len());
        } else {
            key_index = Self::build_key_index(&keys);
        }
        Arc::new(Self {
            id,
            parent: Some(self.id),
            is_array: self.is_array,
            is_frozen: self.is_frozen,
            is_builtin_prototype: self.is_builtin_prototype,
            all_indices_writable: self.all_indices_writable,
            keys: keys.into_boxed_slice(),
            flags: flags.into_boxed_slice(),
            key_index,
        })
    }

    fn build_key_index(keys: &[Arc<String>]) -> Option<BTreeMap<String, usize>> {
        (keys.len() > 8).then(|| {
            keys.iter()
                .enumerate()
                .map(|(i, key)| (key.as_ref().clone(), i))
                .collect()
        })
    }

    pub(crate) fn new(
        id: u32,
        parent: Option<u32>,
        kind: ShapeDescriptorFlags,
        keys: Vec<Arc<String>>,
        flags: Vec<u8>,
    ) -> Arc<Self> {
        debug_assert_eq!(keys.len(), flags.len());
        let key_index = Self::build_key_index(&keys);
        Arc::new(Self {
            id,
            parent,
            is_array: kind.is_array,
            is_frozen: kind.is_frozen,
            is_builtin_prototype: kind.is_builtin_prototype,
            all_indices_writable: kind.all_indices_writable,
            keys: keys.into_boxed_slice(),
            flags: flags.into_boxed_slice(),
            key_index,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[inline]
    pub fn slot_of(&self, key: &str) -> Option<usize> {
        if let Some(index) = self.key_index.as_ref() {
            return index.get(key).copied();
        }
        let key_bytes = key.as_bytes();
        let key_len = key_bytes.len();
        for (idx, candidate) in self.keys.iter().enumerate() {
            let s = candidate.as_str();
            if s.len() == key_len && s.as_bytes() == key_bytes {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    pub fn key_at(&self, slot: usize) -> Option<&str> {
        self.keys.get(slot).map(|k| k.as_str())
    }

    #[inline]
    pub fn key_string_at(&self, slot: usize) -> Option<&String> {
        self.keys.get(slot).map(|k| k.as_ref())
    }

    #[inline]
    pub fn is_slot_writable(&self, slot: usize) -> bool {
        self.flags
            .get(slot)
            .is_some_and(|f| (*f & SHAPE_FLAG_WRITABLE) != 0)
    }
}

/// Process-static descriptor for a plain array's sole `"length"` slot when
/// initialized outside a `ShapeTable` (e.g., standalone `HeapObject` fixtures).
#[inline]
pub(crate) fn static_array_length_descriptor() -> &'static Arc<ShapeDescriptor> {
    static LENGTH_DESC: OnceLock<Arc<ShapeDescriptor>> = OnceLock::new();
    LENGTH_DESC.get_or_init(|| {
        ShapeDescriptor::new(
            0,
            None,
            ShapeDescriptorFlags {
                is_array: true,
                is_frozen: false,
                is_builtin_prototype: false,
                all_indices_writable: true,
            },
            vec![Arc::new("length".to_string())],
            vec![SHAPE_FLAG_WRITABLE],
        )
    })
}

/// A shaped record or short array often spills just one property, such as a
/// long string. Store its first side-table cell in the already boxed carrier.
/// Indices still count retained cells, including holes until compaction.
#[derive(Debug, Clone, Default)]
pub(crate) enum OverflowValues {
    #[default]
    Empty,
    One(Value),
    Many(Vec<Value>),
}

const _: () = assert!(std::mem::size_of::<OverflowValues>() <= 40);

impl OverflowValues {
    #[inline]
    fn push(&mut self, value: Value) {
        match self {
            Self::Empty => *self = Self::One(value),
            Self::One(first) => {
                let first = std::mem::replace(first, Value::Undefined);
                *self = Self::Many(vec![first, value]);
            }
            Self::Many(values) => values.push(value),
        }
    }
}

impl std::ops::Deref for OverflowValues {
    type Target = [Value];

    #[inline]
    fn deref(&self) -> &[Value] {
        match self {
            Self::Empty => &[],
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

impl std::ops::DerefMut for OverflowValues {
    #[inline]
    fn deref_mut(&mut self) -> &mut [Value] {
        match self {
            Self::Empty => &mut [],
            Self::One(value) => std::slice::from_mut(value),
            Self::Many(values) => values,
        }
    }
}

/// Out-of-line backing for `DenseElems::PackedVal`, holding 8-byte `TaggedVal`
/// elements plus a local overflow table only for non-inline values (strings > 6B
/// or non-ASCII, BigInts, Symbols, BuiltinFunctions, out-of-safe-int i64s).
#[derive(Debug, Clone, Default)]
pub struct PackedValElems {
    pub(crate) values: VecDeque<TaggedVal>,
    pub(crate) overflow: OverflowValues,
    /// Charge 32 bytes per retained cell plus each live value's payload.
    pub(crate) overflow_bytes: u64,
    pub(crate) live_overflow: usize,
}

impl PackedValElems {
    /// Remove one tag from the overflow bookkeeping. The caller compacts
    /// once at the end of the range so the admission and release agree.
    fn take_tagged(&mut self, tag: TaggedVal) -> Value {
        let Some(index) = tag.as_side_table() else {
            return tag.try_to_scalar_value().unwrap_or(Value::Undefined);
        };
        let slot = &mut self.overflow[index as usize];
        self.overflow_bytes = self
            .overflow_bytes
            .saturating_sub(InterpreterCore::estimate_value_bytes(slot));
        self.live_overflow -= 1;
        std::mem::replace(slot, Value::Undefined)
    }

    /// Dropped side-table entries keep their fixed charge until the table
    /// is emptied or compacted. An alternating push/shift must never grow
    /// that table without bound. Scan the live tags only after at least as
    /// many slots have died as there are tags left to scan.
    fn trim_after_removal(&mut self) {
        if self.values.is_empty() {
            *self = Self::default();
            return;
        }
        if self.values.len() < self.values.capacity() / 2 {
            self.values
                .shrink_to(self.values.len() + self.values.len() / 2);
        }
        compact_overflow(
            self.values.iter_mut(),
            &mut self.overflow,
            &mut self.overflow_bytes,
            self.live_overflow,
        );
    }
}

// Switching a single field between inline and out-of-line values can
// leave holes even if the array length or the object shape never changes.
// Charge holes until a scan of all tags can be paid for by dead entries.
#[inline]
fn reclaimable_cells(tags: usize, allocated: usize, live: usize) -> usize {
    let dead = allocated - live;
    if live == 0 || dead >= tags { dead } else { 0 }
}

fn compact_overflow<'a>(
    tags: impl ExactSizeIterator<Item = &'a mut TaggedVal>,
    values: &mut OverflowValues,
    bytes: &mut u64,
    live: usize,
) {
    let dead = reclaimable_cells(tags.len(), values.len(), live);
    if dead == 0 {
        return;
    }
    if live == 0 {
        *values = OverflowValues::Empty;
        *bytes = 0;
        return;
    }
    let mut compact = if live == 1 {
        OverflowValues::Empty
    } else {
        OverflowValues::Many(Vec::with_capacity(live))
    };
    for tag in tags {
        if let Some(old) = tag.as_side_table() {
            *tag = TaggedVal::from_side_table(compact.len() as u32);
            compact.push(std::mem::replace(
                &mut values[old as usize],
                Value::Undefined,
            ));
        }
    }
    debug_assert_eq!(compact.len(), live);
    *values = compact;
    *bytes = bytes.saturating_sub(32 * dead as u64);
}

const INLINE_DENSE_WORDS: usize = 3;

/// Strictly monotone element-kind lattice for dense canonical array indices.
#[derive(Debug, Clone, Default)]
pub enum DenseElems {
    #[default]
    Empty,
    /// Live values start at the second field. Its u32 fits alongside
    /// the discriminant without increasing the 32-byte carrier.
    PackedSmi(Vec<i32>, u32),
    PackedF64(Vec<f64>, u32),
    /// PackedVal storage for a short prefix without overflow cells. A fourth
    /// element or the first side-table value moves the live tags to the deque.
    #[non_exhaustive]
    InlineVal {
        len: u8,
        tags: [TaggedVal; INLINE_DENSE_WORDS],
    },
    PackedVal(Box<PackedValElems>),
    /// Permanently widened to sparse/holey/accessor storage in `OrdinaryProps::Fallback`.
    Sparse,
}

const _: () = assert!(std::mem::size_of::<DenseElems>() <= 32);

/// Whether `value` is a canonical non-`-0.0` IEEE-754 float suitable for
/// `DenseElems::PackedF64` without losing `Value::Float(int)` vs `Value::Int`
/// Rust `PartialEq` distinction.
#[inline]
fn value_as_packed_f64(value: &Value) -> Option<f64> {
    match *value {
        Value::Int(n) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) => Some(n as f64),
        Value::Float(f) => {
            let raw = f.0;
            let bits = raw.to_bits();
            if raw.is_nan() {
                if bits == CANONICAL_NAN_BITS {
                    Some(f64::from_bits(CANONICAL_NAN_BITS))
                } else {
                    None
                }
            } else if bits == (-0.0f64).to_bits() {
                Some(-0.0)
            } else if raw.is_finite()
                && raw.fract() == 0.0
                && raw >= (MIN_SAFE_INTEGER as f64)
                && raw <= (MAX_SAFE_INTEGER as f64)
            {
                // Non-canonical `Value::Float(1.0)` (distinct from `Value::Int(1)` in
                // Rust `PartialEq`) widens to `PackedVal` to preserve exact variant identity.
                None
            } else {
                Some(raw)
            }
        }
        _ => None,
    }
}

/// Decode an `f64` stored in `DenseElems::PackedF64` back into canonical [`Value`],
/// preserving `-0.0` vs `+0`, canonical NaN, and safe integers.
#[inline(always)]
pub(crate) fn decode_packed_f64(f: f64) -> Value {
    let bits = f.to_bits();
    if bits == (-0.0f64).to_bits() {
        return Value::Float(Float64::new(-0.0));
    }
    if f.is_finite()
        && f.fract() == 0.0
        && f >= (MIN_SAFE_INTEGER as f64)
        && f <= (MAX_SAFE_INTEGER as f64)
    {
        return Value::Int(f as i64);
    }
    Value::Float(Float64::new(f))
}

/// A small integral f64 in packed numeric storage came from Value::Int.
/// TaggedVal deliberately keeps a small integral double as Value::Float,
/// so canonicalize it here exactly as the untagged read would. Comparing
/// bits distinguishes -0 from the integer zero.
#[inline]
fn tag_packed_f64(value: f64) -> TaggedVal {
    let integer = value as i32;
    if f64::from(integer).to_bits() == value.to_bits() {
        TaggedVal::from_smi(integer)
    } else {
        TaggedVal::from_f64(value)
    }
}

/// Encode `value` into an inline 8-byte [`TaggedVal`] ONLY when decoding via
/// `TaggedVal::try_to_scalar_value` is guaranteed bit-for-bit identical to `value`.
#[inline]
pub(crate) fn try_encode_lossless_inline_tagged(value: &Value) -> Option<TaggedVal> {
    match value {
        Value::Int(n) => {
            if let Ok(smi) = i32::try_from(*n) {
                Some(TaggedVal::from_smi(smi))
            } else if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(n) {
                Some(TaggedVal::from_f64(*n as f64))
            } else {
                None
            }
        }
        Value::Float(f) => {
            let raw = f.0;
            let bits = raw.to_bits();
            if raw.is_nan() {
                if bits == CANONICAL_NAN_BITS {
                    Some(TaggedVal::CANONICAL_NAN)
                } else {
                    None
                }
            } else if raw.is_finite()
                && raw.fract() == 0.0
                && raw.abs() >= 2_147_483_648.0
                && raw.abs() <= (MAX_SAFE_INTEGER as f64)
            {
                // `try_to_scalar_value` projects exact safe integers in [2^31, 2^53)
                // back to `Value::Int`, so keep non-canonical `Value::Float(2^32)` in overflow.
                None
            } else {
                Some(TaggedVal::from_f64(raw))
            }
        }
        // The tag holds at most six bytes. JsString::len reads the cached
        // byte length, while asking for a str joins every piece of a rope.
        // Even a speculative memory estimate must leave long values intact.
        Value::Str(s) if s.len() <= 6 => TaggedVal::from_inline_str(s.as_str()?),
        Value::Str(_) => None,
        Value::Bool(b) => Some(TaggedVal::from_bool(*b)),
        Value::Null => Some(TaggedVal::NULL),
        Value::Undefined => Some(TaggedVal::UNDEFINED),
        Value::Object(id) => Some(TaggedVal::from_object_id(*id)),
        Value::Function(idx) => Some(TaggedVal::from_function(*idx)),
        Value::Closure(idx) => Some(TaggedVal::from_closure(*idx)),
        Value::Iterator(idx) => Some(TaggedVal::from_iterator(*idx)),
        Value::GeneratorFunction(idx) => Some(TaggedVal::from_generator_function(*idx)),
        Value::Generator(idx) => Some(TaggedVal::from_generator(*idx)),
        Value::AsyncFunction(idx) => Some(TaggedVal::from_async_function(*idx)),
        Value::AsyncFunctionObject(idx) => Some(TaggedVal::from_async_function_object(*idx)),
        Value::AsyncGeneratorFunction(idx) => Some(TaggedVal::from_async_generator_function(*idx)),
        Value::AsyncGeneratorObject(idx) => Some(TaggedVal::from_async_generator_object(*idx)),
        Value::Promise(idx) => Some(TaggedVal::from_promise(*idx)),
        Value::Symbol(_)
        | Value::BigInt(_)
        | Value::BuiltinFunction(_)
        | Value::Accessor { .. } => None,
    }
}

/// The extra allocation depends on lossless encodability, not the size
/// of the value. A short string can fit in the tag. A floating-point
/// payload that cannot round-trip can require an entire overflow cell.
#[inline]
fn overflow_charge(value: &Value) -> u64 {
    if try_encode_lossless_inline_tagged(value).is_some() {
        0
    } else {
        32u64.saturating_add(InterpreterCore::estimate_value_bytes(value))
    }
}

#[inline]
pub(super) fn shaped_entry_bytes(value: &Value) -> u64 {
    8u64.saturating_add(overflow_charge(value))
}

/// Returns (released bytes, acquired bytes) for a single tagged overwrite.
/// A replacement reuses the cell. An inline replacement may also release
/// the other dead cells in the same compaction.
#[inline]
fn tagged_overwrite_delta(
    tag: TaggedVal,
    count: usize,
    overflow: &[Value],
    live: usize,
    value: &Value,
) -> (u64, u64) {
    let Some(index) = tag.as_side_table() else {
        return (0, overflow_charge(value));
    };
    let old = InterpreterCore::estimate_value_bytes(&overflow[index as usize]);
    if try_encode_lossless_inline_tagged(value).is_none() {
        return (old, InterpreterCore::estimate_value_bytes(value));
    }
    let released = reclaimable_cells(count, overflow.len(), live - 1) as u64;
    (old.saturating_add(32 * released), 0)
}

/// Decode a `TaggedVal` stored in `PackedValElems` or `ShapeSlots` back to [`Value`].
#[inline(always)]
pub(crate) fn decode_tagged_with_overflow(tv: TaggedVal, overflow: &[Value]) -> Value {
    if let Some(idx) = tv.as_side_table() {
        return overflow
            .get(idx as usize)
            .cloned()
            .unwrap_or(Value::Undefined);
    }
    tv.try_to_scalar_value().unwrap_or(Value::Undefined)
}

/// Encode `value` into a `TaggedVal` using `overflow` when non-inline.
/// Rejects `Value::Accessor` with `Err(value)`.
#[inline]
fn encode_tagged_into_overflow(
    value: Value,
    overflow: &mut OverflowValues,
    overflow_bytes: &mut u64,
    live_overflow: &mut usize,
) -> Result<TaggedVal, Value> {
    if matches!(value, Value::Accessor { .. }) {
        return Err(value);
    }
    if let Some(tv) = try_encode_lossless_inline_tagged(&value) {
        return Ok(tv);
    }
    let Ok(idx) = u32::try_from(overflow.len()) else {
        return Err(value);
    };
    let val_bytes = 32u64.saturating_add(InterpreterCore::estimate_value_bytes(&value));
    overflow.push(value);
    *overflow_bytes = overflow_bytes.saturating_add(val_bytes);
    *live_overflow = live_overflow.saturating_add(1);
    Ok(TaggedVal::from_side_table(idx))
}

/// Overwrite an existing `TaggedVal` slot in place, reusing any existing
/// overflow slot to prevent unbounded overflow growth.
#[inline]
fn overwrite_tagged_in_overflow(
    slot: &mut TaggedVal,
    value: Value,
    overflow: &mut OverflowValues,
    overflow_bytes: &mut u64,
    live_overflow: &mut usize,
) -> Result<Value, Value> {
    if matches!(value, Value::Accessor { .. }) {
        return Err(value);
    }
    if let Some(old_idx) = slot.as_side_table() {
        let old_slot = &mut overflow[old_idx as usize];
        let old_dyn = InterpreterCore::estimate_value_bytes(old_slot);
        if let Some(tv) = try_encode_lossless_inline_tagged(&value) {
            let prev = std::mem::replace(old_slot, Value::Undefined);
            *overflow_bytes = overflow_bytes.saturating_sub(old_dyn);
            *live_overflow = live_overflow.saturating_sub(1);
            if *live_overflow == 0 {
                *overflow = OverflowValues::Empty;
                *overflow_bytes = 0;
            }
            *slot = tv;
            return Ok(prev);
        }
        let new_dyn = InterpreterCore::estimate_value_bytes(&value);
        let prev = std::mem::replace(old_slot, value);
        *overflow_bytes = overflow_bytes
            .saturating_sub(old_dyn)
            .saturating_add(new_dyn);
        return Ok(prev);
    }
    let prev = slot.try_to_scalar_value().unwrap_or(Value::Undefined);
    let next_tv = encode_tagged_into_overflow(value, overflow, overflow_bytes, live_overflow)?;
    *slot = next_tv;
    Ok(prev)
}

#[inline]
fn maybe_shrink_vec<T>(vec: &mut Vec<T>) {
    if vec.is_empty() {
        *vec = Vec::new();
    } else if vec.len() < vec.capacity() / 2 {
        let target = vec.len().saturating_add(vec.len() / 2);
        vec.shrink_to(target);
        if vec.len() < vec.capacity() / 2 {
            vec.shrink_to_fit();
        }
    }
}

/// A front removal advances the head instead of moving every element.
/// Copy the suffix back only when at least as many slots have been
/// consumed as remain. This charges at most one copy per removal, even
/// when front removals alternate with appends, pops and truncations.
#[inline]
fn trim_numeric_prefix<T: Copy>(values: &mut Vec<T>, head: &mut u32) {
    let first = *head as usize;
    let live = values.len() - first;
    if first >= live {
        values.copy_within(first.., 0);
        values.truncate(live);
        *head = 0;
    }
    maybe_shrink_vec(values);
}

#[inline]
fn take_numeric<T: Copy>(values: &mut Vec<T>, head: &mut u32, front: bool) -> Option<T> {
    let value = if front {
        let value = *values.get(*head as usize)?;
        *head += 1;
        value
    } else {
        values.pop()?
    };
    trim_numeric_prefix(values, head);
    Some(value)
}

/// Consume the unused prefix before moving a numeric vector. When the
/// prefix runs out, leave room for half the live elements. Repeated
/// prepends now pay for one suffix copy per geometrically growing block.
fn splice_numeric<T: Copy + Default>(
    values: &mut Vec<T>,
    head: &mut u32,
    start: usize,
    delete: usize,
    items: impl ExactSizeIterator<Item = T>,
    decode: impl Fn(T) -> Value,
) -> Vec<Value> {
    let first = *head as usize + start;
    let end = first + delete;
    let removed = if start == 0 {
        let removed = values[first..end].iter().copied().map(decode).collect();
        let count = items.len();
        let offset = if end >= count {
            end - count
        } else {
            let old_len = values.len();
            let keep = old_len - end;
            let reserve = (keep + count) / 2;
            values.resize(reserve + count + keep, T::default());
            values.copy_within(end..old_len, reserve + count);
            reserve
        };
        *head = offset as u32;
        for (dst, item) in values[offset..offset + count].iter_mut().zip(items) {
            *dst = item;
        }
        removed
    } else {
        values.splice(first..end, items).map(decode).collect()
    };
    trim_numeric_prefix(values, head);
    removed
}

impl DenseElems {
    #[inline(always)]
    pub fn kind(&self) -> DenseElementKind {
        match self {
            Self::Empty => DenseElementKind::Empty,
            Self::PackedSmi(..) => DenseElementKind::PackedSmi,
            Self::PackedF64(..) => DenseElementKind::PackedF64,
            Self::InlineVal { .. } | Self::PackedVal(_) => DenseElementKind::PackedVal,
            Self::Sparse => DenseElementKind::Sparse,
        }
    }

    #[inline(always)]
    pub fn is_sparse(&self) -> bool {
        matches!(self, Self::Sparse)
    }

    #[inline(always)]
    pub fn dense_len(&self) -> usize {
        match self {
            Self::Empty | Self::Sparse => 0,
            Self::PackedSmi(v, head) => v.len() - *head as usize,
            Self::PackedF64(v, head) => v.len() - *head as usize,
            Self::InlineVal { len, .. } => usize::from(*len),
            Self::PackedVal(p) => p.values.len(),
        }
    }

    #[inline(always)]
    pub fn is_dense_empty(&self) -> bool {
        self.dense_len() == 0
    }

    /// Exact deterministic backing bytes of `DenseElems` in O(1):
    /// - `PackedSmi`: `4 * len`
    /// - `PackedF64`: `8 * len`
    /// - `PackedVal`: `8 * len + overflow_bytes`
    /// - `Empty` / `Sparse`: `0` (sparse bytes are tracked in `Fallback`).
    #[inline(always)]
    pub fn estimated_bytes(&self) -> u64 {
        match self {
            Self::Empty | Self::Sparse => 0,
            Self::PackedSmi(..) => (self.dense_len() as u64).saturating_mul(4),
            Self::PackedF64(..) | Self::InlineVal { .. } => {
                (self.dense_len() as u64).saturating_mul(8)
            }
            Self::PackedVal(p) => (p.values.len() as u64)
                .saturating_mul(8)
                .saturating_add(p.overflow_bytes),
        }
    }

    #[inline(always)]
    pub fn get_value(&self, index: u32) -> Option<Value> {
        let idx = index as usize;
        match self {
            Self::Empty | Self::Sparse => None,
            Self::PackedSmi(v, head) => v[*head as usize..]
                .get(idx)
                .map(|&n| Value::Int(i64::from(n))),
            Self::PackedF64(v, head) => v[*head as usize..].get(idx).map(|&f| decode_packed_f64(f)),
            Self::InlineVal { tags, len } => tags[..usize::from(*len)]
                .get(idx)
                .map(|&tag| decode_tagged_with_overflow(tag, &[])),
            Self::PackedVal(p) => p
                .values
                .get(idx)
                .map(|&tv| decode_tagged_with_overflow(tv, &p.overflow)),
        }
    }

    #[inline(always)]
    pub fn get_tagged(&self, index: u32) -> Option<TaggedVal> {
        let idx = index as usize;
        match self {
            Self::Empty | Self::Sparse => None,
            Self::PackedSmi(v, head) => v[*head as usize..]
                .get(idx)
                .map(|&n| TaggedVal::from_smi(n)),
            Self::PackedF64(v, head) => v[*head as usize..].get(idx).copied().map(tag_packed_f64),
            Self::InlineVal { tags, len } => tags[..usize::from(*len)].get(idx).copied(),
            Self::PackedVal(p) => p.values.get(idx).copied(),
        }
    }

    /// Borrow the contiguous live `i32` slice when elements are stored as
    /// `DenseElems::PackedSmi` (zero-copy hot-loop read path).
    #[inline(always)]
    pub fn packed_smi_slice(&self) -> Option<&[i32]> {
        match self {
            Self::PackedSmi(v, head) => Some(&v[*head as usize..]),
            _ => None,
        }
    }

    /// Monotonically widen `PackedSmi` -> `PackedF64`.
    fn widen_smi_to_f64(&mut self) {
        let Self::PackedSmi(smis, head) = std::mem::take(self) else {
            unreachable!()
        };
        let mut floats = Vec::with_capacity(smis.len() - head as usize + 1);
        for n in smis.into_iter().skip(head as usize) {
            floats.push(f64::from(n));
        }
        *self = Self::PackedF64(floats, 0);
    }

    /// A numeric prefix that gains a nonnumeric element already needs wide
    /// tags, but it need not allocate a deque. Preserve the live prefix for
    /// the edit (including elements it will return) and ignore shifted slots.
    #[inline]
    fn widen_numeric_for_tagged_edit(&mut self, next_len: usize) {
        let len = self.dense_len();
        if len.max(next_len) > INLINE_DENSE_WORDS {
            self.widen_to_packed_val();
            return;
        }
        let mut tags = [TaggedVal::UNDEFINED; INLINE_DENSE_WORDS];
        match self {
            Self::PackedSmi(values, head) => {
                for (slot, &n) in tags.iter_mut().zip(&values[*head as usize..]) {
                    *slot = TaggedVal::from_smi(n);
                }
            }
            Self::PackedF64(values, head) => {
                for (slot, &n) in tags.iter_mut().zip(&values[*head as usize..]) {
                    *slot = tag_packed_f64(n);
                }
            }
            _ => unreachable!("only numeric arrays widen to inline tags"),
        }
        *self = Self::InlineVal {
            len: len as u8,
            tags,
        };
    }

    /// Monotonically widen to a tagged deque, preserving the live prefix.
    fn widen_to_packed_val(&mut self) {
        let prev = std::mem::take(self);
        let values = match prev {
            Self::Empty => Vec::new(),
            Self::InlineVal { len, tags } => {
                let mut out = Vec::with_capacity(INLINE_DENSE_WORDS + 1);
                out.extend_from_slice(&tags[..usize::from(len)]);
                out
            }
            Self::PackedSmi(smis, head) => {
                let mut out = Vec::with_capacity(smis.len() - head as usize + 1);
                for n in smis.into_iter().skip(head as usize) {
                    out.push(TaggedVal::from_smi(n));
                }
                out
            }
            Self::PackedF64(floats, head) => {
                let mut out = Vec::with_capacity(floats.len() - head as usize + 1);
                for f in floats.into_iter().skip(head as usize) {
                    out.push(tag_packed_f64(f));
                }
                out
            }
            Self::PackedVal(p) => {
                *self = Self::PackedVal(p);
                return;
            }
            Self::Sparse => {
                *self = Self::Sparse;
                return;
            }
        };
        *self = Self::PackedVal(Box::new(PackedValElems {
            values: values.into(),
            overflow: OverflowValues::Empty,
            overflow_bytes: 0,
            live_overflow: 0,
        }));
    }

    #[inline]
    fn tagged_deque(&mut self) -> &mut PackedValElems {
        if !matches!(self, Self::PackedVal(_)) {
            self.widen_to_packed_val();
        }
        let Self::PackedVal(packed) = self else {
            unreachable!("sparse storage was excluded before the dense edit")
        };
        packed
    }

    /// Only tags with no side-table dependency can be appended here.
    #[inline]
    fn push_inline_tag(&mut self, tag: TaggedVal) {
        debug_assert!(tag.as_side_table().is_none());
        if matches!(self, Self::PackedSmi(..) | Self::PackedF64(..)) {
            self.widen_numeric_for_tagged_edit(self.dense_len() + 1);
        }
        match self {
            Self::Empty => {
                let mut tags = [TaggedVal::UNDEFINED; INLINE_DENSE_WORDS];
                tags[0] = tag;
                *self = Self::InlineVal { len: 1, tags };
            }
            Self::InlineVal { len, tags } if usize::from(*len) < tags.len() => {
                tags[usize::from(*len)] = tag;
                *len += 1;
            }
            _ => self.tagged_deque().values.push_back(tag),
        }
    }

    /// The caller has claimed these consecutive IDs. Don't convert a
    /// narrow array or change its representation on a failed append.
    fn extend_object_ids(&mut self, index: u32, ids: Range<u32>) -> Option<u32> {
        let Self::PackedVal(packed) = self else {
            return None;
        };
        let after = index.checked_add(ids.end.checked_sub(ids.start)?)?;
        if after == index || after > DENSE_INDEX_LIMIT || packed.values.len() != index as usize {
            return None;
        }
        packed
            .values
            .extend(ids.map(|id| TaggedVal::from_object_id(super::ObjectId(id))));
        Some(after)
    }

    /// Append `value` at `self.dense_len()`. Returns `Err(value)` ONLY if `self`
    /// is already `Sparse`, `value` is `Value::Accessor`, or `dense_len >= DENSE_INDEX_LIMIT`.
    #[inline]
    pub fn push_value(&mut self, value: Value) -> Result<(), Value> {
        if matches!(value, Value::Accessor { .. })
            || self.is_sparse()
            || self.dense_len() >= DENSE_INDEX_LIMIT as usize
        {
            return Err(value);
        }
        match self {
            Self::Empty => {
                if let Value::Int(n) = value
                    && let Ok(smi) = i32::try_from(n)
                {
                    *self = Self::PackedSmi(vec![smi], 0);
                    return Ok(());
                }
                if let Some(f) = value_as_packed_f64(&value) {
                    *self = Self::PackedF64(vec![f], 0);
                    return Ok(());
                }
            }
            Self::PackedSmi(v, _) => {
                if let Value::Int(n) = value
                    && let Ok(smi) = i32::try_from(n)
                {
                    v.push(smi);
                    return Ok(());
                }
                if let Some(f) = value_as_packed_f64(&value) {
                    self.widen_smi_to_f64();
                    let Self::PackedF64(floats, _) = self else {
                        unreachable!()
                    };
                    floats.push(f);
                    return Ok(());
                }
            }
            Self::PackedF64(v, _) => {
                if let Some(f) = value_as_packed_f64(&value) {
                    v.push(f);
                    return Ok(());
                }
            }
            Self::InlineVal { .. } | Self::PackedVal(_) => {}
            Self::Sparse => return Err(value),
        }
        if !matches!(self, Self::PackedVal(_))
            && self.dense_len() < INLINE_DENSE_WORDS
            && let Some(tag) = try_encode_lossless_inline_tagged(&value)
        {
            self.push_inline_tag(tag);
            return Ok(());
        }
        let p = self.tagged_deque();
        let tag = encode_tagged_into_overflow(
            value,
            &mut p.overflow,
            &mut p.overflow_bytes,
            &mut p.live_overflow,
        )?;
        p.values.push_back(tag);
        Ok(())
    }

    /// Overwrite an existing element `index < self.dense_len()`.
    /// Monotonically widens if `value` does not fit the current variant.
    /// Returns `Ok(prev_value)` on success, or `Err(value)` if out of bounds,
    /// `Sparse`, or `Value::Accessor`.
    #[inline]
    pub fn set_existing_value(&mut self, index: u32, value: Value) -> Result<Value, Value> {
        let idx = index as usize;
        if matches!(value, Value::Accessor { .. }) || idx >= self.dense_len() {
            return Err(value);
        }
        match self {
            Self::PackedSmi(v, head) => {
                if let Value::Int(n) = value
                    && let Ok(smi) = i32::try_from(n)
                {
                    let idx = *head as usize + idx;
                    let prev = v[idx];
                    v[idx] = smi;
                    return Ok(Value::Int(i64::from(prev)));
                }
                if let Some(f) = value_as_packed_f64(&value) {
                    self.widen_smi_to_f64();
                    let Self::PackedF64(floats, _) = self else {
                        unreachable!()
                    };
                    let prev = decode_packed_f64(floats[idx]);
                    floats[idx] = f;
                    return Ok(prev);
                }
            }
            Self::PackedF64(v, head) => {
                if let Some(f) = value_as_packed_f64(&value) {
                    let idx = *head as usize + idx;
                    let prev = decode_packed_f64(v[idx]);
                    v[idx] = f;
                    return Ok(prev);
                }
            }
            Self::InlineVal { .. } | Self::PackedVal(_) => {}
            Self::Empty | Self::Sparse => return Err(value),
        }
        if !matches!(self, Self::PackedVal(_))
            && self.dense_len() <= INLINE_DENSE_WORDS
            && let Some(tag) = try_encode_lossless_inline_tagged(&value)
        {
            if !matches!(self, Self::InlineVal { .. }) {
                self.widen_numeric_for_tagged_edit(self.dense_len());
            }
            let Self::InlineVal { tags, .. } = self else {
                unreachable!("live tags fit the carrier")
            };
            let old = std::mem::replace(&mut tags[idx], tag);
            return Ok(decode_tagged_with_overflow(old, &[]));
        }
        let p = self.tagged_deque();
        let live = p.live_overflow;
        let old = overwrite_tagged_in_overflow(
            &mut p.values[idx],
            value,
            &mut p.overflow,
            &mut p.overflow_bytes,
            &mut p.live_overflow,
        )?;
        if p.live_overflow < live {
            compact_overflow(
                p.values.iter_mut(),
                &mut p.overflow,
                &mut p.overflow_bytes,
                p.live_overflow,
            );
        }
        Ok(old)
    }

    /// Overwrite an existing dense element from a borrowed `&Value` WITHOUT
    /// widening or allocating, guaranteeing a zero memory-budget delta.
    #[inline(always)]
    pub fn overwrite_existing_ref_same_kind(&mut self, index: u32, value: &Value) -> bool {
        let idx = index as usize;
        if idx >= self.dense_len() {
            return false;
        }
        match self {
            Self::PackedSmi(v, head) => {
                if let Value::Int(n) = *value
                    && let Ok(smi) = i32::try_from(n)
                {
                    v[*head as usize + idx] = smi;
                    true
                } else {
                    false
                }
            }
            Self::PackedF64(v, head) => {
                if let Some(f) = value_as_packed_f64(value) {
                    v[*head as usize + idx] = f;
                    true
                } else {
                    false
                }
            }
            Self::InlineVal { tags, .. } => {
                let Some(tag) = try_encode_lossless_inline_tagged(value) else {
                    return false;
                };
                tags[idx] = tag;
                true
            }
            Self::PackedVal(p) => {
                if p.values[idx].as_side_table().is_none()
                    && let Some(tv) = try_encode_lossless_inline_tagged(value)
                {
                    p.values[idx] = tv;
                    true
                } else {
                    false
                }
            }
            Self::Empty | Self::Sparse => false,
        }
    }

    /// Predict the exact byte increase of pushing `value` onto `self` without mutating.
    #[inline]
    pub fn predict_push_delta(&self, value: &Value) -> Option<u64> {
        self.predict_extend_delta(std::slice::from_ref(value))
    }

    /// Project the final width once for the whole argument list. A mixed
    /// push can widen the old prefix only once, and *all* new elements use
    /// the final width, even the integers before the first wide value.
    #[inline]
    pub(super) fn predict_extend_delta(&self, values: &[Value]) -> Option<u64> {
        self.predict_growth(self.dense_len(), values)
    }

    fn predict_growth(&self, len: usize, values: &[Value]) -> Option<u64> {
        if self.is_sparse() || len.checked_add(values.len())? > DENSE_INDEX_LIMIT as usize {
            return None;
        }
        let narrow = matches!(self, Self::Empty | Self::PackedSmi(..));
        let mut wide = !narrow;
        let mut overflow = 0u64;
        for value in values {
            if matches!(value, Value::Int(n) if i32::try_from(*n).is_ok()) {
                continue;
            }
            if matches!(value, Value::Accessor { .. }) {
                return None;
            }
            wide = true;
            // Every value admissible to PackedF64 also fits a tagged
            // slot. Only non-inline PackedVal entries need extra storage.
            overflow = overflow.saturating_add(overflow_charge(value));
        }
        Some(Self::growth_bytes(
            len,
            values.len(),
            narrow,
            wide,
            overflow,
        ))
    }

    #[inline]
    fn growth_bytes(len: usize, count: usize, narrow: bool, wide: bool, overflow: u64) -> u64 {
        let widened = if wide && narrow { len as u64 * 4 } else { 0 };
        let added = count as u64 * if wide { 8 } else { 4 };
        overflow.saturating_add(widened + added)
    }

    /// An inline string, object reference, boolean or null takes one wide
    /// slot and never uses the overflow table. The first can still widen
    /// every existing integer in this array.
    #[inline]
    pub(super) fn predict_inline_json_push(&self, index: u32) -> Option<u64> {
        if index >= DENSE_INDEX_LIMIT || self.is_sparse() || self.dense_len() != index as usize {
            return None;
        }
        let narrow = matches!(self, Self::Empty | Self::PackedSmi(..));
        Some(Self::growth_bytes(index as usize, 1, narrow, true, 0))
    }

    /// Project a write to an already present data element. The only
    /// change in tag width is the first widening of an i32 vector.
    #[inline]
    fn overwrite_delta(&self, index: u32, value: &Value) -> (u64, u64) {
        debug_assert!((index as usize) < self.dense_len());
        match self {
            Self::PackedVal(p) => tagged_overwrite_delta(
                p.values[index as usize],
                p.values.len(),
                &p.overflow,
                p.live_overflow,
                value,
            ),
            Self::PackedSmi(..) if matches!(value, Value::Int(n) if i32::try_from(*n).is_ok()) => {
                (0, 0)
            }
            Self::PackedSmi(..) => (
                0,
                (self.dense_len() as u64 * 4).saturating_add(overflow_charge(value)),
            ),
            Self::PackedF64(..) | Self::InlineVal { .. } => (0, overflow_charge(value)),
            Self::Empty | Self::Sparse => unreachable!(),
        }
    }

    fn truncation_release(&self, new_len: usize) -> u64 {
        let len = self.dense_len();
        self.range_release(new_len.min(len)..len)
    }

    fn range_release(&self, range: Range<usize>) -> u64 {
        let removed = range.len() as u64;
        if removed == 0 {
            return 0;
        }
        match self {
            Self::PackedSmi(..) => 4 * removed,
            Self::PackedF64(..) | Self::InlineVal { .. } => 8 * removed,
            Self::PackedVal(p) => {
                let mut live = p.live_overflow;
                let mut released = 8 * removed;
                let new_len = p.values.len() - range.len();
                for tag in p.values.range(range) {
                    if let Some(idx) = tag.as_side_table() {
                        live -= 1;
                        released = released.saturating_add(InterpreterCore::estimate_value_bytes(
                            &p.overflow[idx as usize],
                        ));
                    }
                }
                let dead = reclaimable_cells(new_len, p.overflow.len(), live);
                released.saturating_add(32 * dead as u64)
            }
            Self::Empty | Self::Sparse => 0,
        }
    }

    /// Overwrite an existing dense element from a borrowed `&Value` WITHOUT
    /// allocating or dropping `Value` when it fits in the current variant.
    #[inline]
    pub fn overwrite_existing_ref(&mut self, index: u32, value: &Value) -> bool {
        let idx = index as usize;
        if matches!(value, Value::Accessor { .. }) || idx >= self.dense_len() {
            return false;
        }
        match self {
            Self::PackedSmi(v, head) => {
                if let Value::Int(n) = *value
                    && let Ok(smi) = i32::try_from(n)
                {
                    v[*head as usize + idx] = smi;
                    return true;
                }
                if let Some(f) = value_as_packed_f64(value) {
                    self.widen_smi_to_f64();
                    if let Self::PackedF64(floats, _) = self {
                        floats[idx] = f;
                        return true;
                    }
                }
                false
            }
            Self::PackedF64(v, head) => {
                if let Some(f) = value_as_packed_f64(value) {
                    v[*head as usize + idx] = f;
                    return true;
                }
                false
            }
            Self::InlineVal { .. } | Self::PackedVal(_) => {
                self.overwrite_existing_ref_same_kind(index, value)
            }
            Self::Empty | Self::Sparse => false,
        }
    }

    /// Pop the tail element while preserving the current dense variant.
    #[inline]
    pub fn pop_value(&mut self) -> Option<Value> {
        self.take_value(false)
    }

    #[inline]
    fn take_value(&mut self, front: bool) -> Option<Value> {
        match self {
            Self::Empty | Self::Sparse => None,
            Self::PackedSmi(v, head) => {
                let val = take_numeric(v, head, front)?;
                Some(Value::Int(i64::from(val)))
            }
            Self::PackedF64(v, head) => {
                let val = take_numeric(v, head, front)?;
                Some(decode_packed_f64(val))
            }
            Self::InlineVal { tags, len } => {
                *len = len.checked_sub(1)?;
                let last = usize::from(*len);
                let tag = tags[if front { 0 } else { last }];
                if front {
                    tags.copy_within(1..last + 1, 0);
                }
                tags[last] = TaggedVal::UNDEFINED;
                Some(decode_tagged_with_overflow(tag, &[]))
            }
            Self::PackedVal(p) => {
                let tv = if front {
                    p.values.pop_front()?
                } else {
                    p.values.pop_back()?
                };
                let out = p.take_tagged(tv);
                p.trim_after_removal();
                Some(out)
            }
        }
    }

    fn splice_values(
        &mut self,
        start: usize,
        delete: usize,
        items: Vec<Value>,
    ) -> Result<Vec<Value>, Vec<Value>> {
        let len = self.dense_len();
        if self.is_sparse()
            || start.checked_add(delete).is_none_or(|end| end > len)
            || (len - delete)
                .checked_add(items.len())
                .is_none_or(|n| n > DENSE_INDEX_LIMIT as usize)
            || items.iter().any(|v| matches!(v, Value::Accessor { .. }))
        {
            return Err(items);
        }
        if matches!(self, Self::Empty) {
            for item in items {
                self.push_value(item).expect("preflighted dense data");
            }
            return Ok(Vec::new());
        }
        let new_len = len - delete + items.len();
        if matches!(self, Self::PackedSmi(..))
            && items
                .iter()
                .any(|v| !matches!(v, Value::Int(n) if i32::try_from(*n).is_ok()))
        {
            if items.iter().all(|v| value_as_packed_f64(v).is_some()) {
                self.widen_smi_to_f64();
            } else {
                self.widen_numeric_for_tagged_edit(new_len);
            }
        } else if matches!(self, Self::PackedF64(..))
            && items.iter().any(|v| value_as_packed_f64(v).is_none())
        {
            self.widen_numeric_for_tagged_edit(new_len);
        }
        if let Self::InlineVal { len: count, tags } = self {
            let mut inserted = [TaggedVal::UNDEFINED; INLINE_DENSE_WORDS];
            if new_len <= tags.len()
                && items.iter().zip(&mut inserted).all(|(value, slot)| {
                    if let Some(tag) = try_encode_lossless_inline_tagged(value) {
                        *slot = tag;
                        true
                    } else {
                        false
                    }
                })
            {
                let removed = tags[start..start + delete]
                    .iter()
                    .map(|&tag| decode_tagged_with_overflow(tag, &[]))
                    .collect();
                tags.copy_within(start + delete..len, start + items.len());
                tags[start..start + items.len()].copy_from_slice(&inserted[..items.len()]);
                tags[new_len..].fill(TaggedVal::UNDEFINED);
                *count = new_len as u8;
                return Ok(removed);
            }
            self.widen_to_packed_val();
        }
        let removed = match self {
            Self::PackedSmi(values, head) => splice_numeric(
                values,
                head,
                start,
                delete,
                items.into_iter().map(|value| {
                    let Value::Int(n) = value else { unreachable!() };
                    n as i32
                }),
                |n| Value::Int(i64::from(n)),
            ),
            Self::PackedF64(values, head) => splice_numeric(
                values,
                head,
                start,
                delete,
                items
                    .iter()
                    .map(|v| value_as_packed_f64(v).expect("numeric batch")),
                decode_packed_f64,
            ),
            Self::PackedVal(p) => {
                // Bring the edit to the front of the deque and restore
                // logical order afterwards. Prefix edits need no rotation.
                p.values.rotate_left(start);
                let mut removed = Vec::with_capacity(delete);
                for _ in 0..delete {
                    let tag = p.values.pop_front().expect("checked range");
                    removed.push(p.take_tagged(tag));
                }
                p.trim_after_removal();
                for item in items.into_iter().rev() {
                    let tag = encode_tagged_into_overflow(
                        item,
                        &mut p.overflow,
                        &mut p.overflow_bytes,
                        &mut p.live_overflow,
                    )
                    .expect("bounded dense data");
                    p.values.push_front(tag);
                }
                p.values.rotate_right(start);
                removed
            }
            Self::Empty | Self::InlineVal { .. } | Self::Sparse => unreachable!(),
        };
        Ok(removed)
    }

    /// Truncate dense elements to `new_len` (used by `arr.length = new_len`).
    pub fn truncate(&mut self, new_len: usize) {
        if new_len >= self.dense_len() {
            return;
        }
        match self {
            Self::Empty | Self::Sparse => {}
            Self::PackedSmi(v, head) => {
                v.truncate(*head as usize + new_len);
                trim_numeric_prefix(v, head);
            }
            Self::PackedF64(v, head) => {
                v.truncate(*head as usize + new_len);
                trim_numeric_prefix(v, head);
            }
            Self::InlineVal { len, tags } => {
                tags[new_len..].fill(TaggedVal::UNDEFINED);
                *len = new_len as u8;
            }
            Self::PackedVal(p) => {
                for tv in p.values.drain(new_len..) {
                    if let Some(idx) = tv.as_side_table() {
                        let slot = &mut p.overflow[idx as usize];
                        let old_dyn = InterpreterCore::estimate_value_bytes(slot);
                        p.overflow_bytes = p.overflow_bytes.saturating_sub(old_dyn);
                        p.live_overflow = p.live_overflow.saturating_sub(1);
                        *slot = Value::Undefined;
                    }
                }
                p.trim_after_removal();
            }
        }
    }

    /// Drain all elements in numeric order and permanently transition to `Sparse`.
    pub fn drain_into_sparse(&mut self) -> Vec<Value> {
        let prev = std::mem::replace(self, Self::Sparse);
        match prev {
            Self::Empty | Self::Sparse => Vec::new(),
            Self::PackedSmi(v, head) => v
                .into_iter()
                .skip(head as usize)
                .map(|n| Value::Int(i64::from(n)))
                .collect(),
            Self::PackedF64(v, head) => v
                .into_iter()
                .skip(head as usize)
                .map(decode_packed_f64)
                .collect(),
            Self::InlineVal { tags, len } => tags[..usize::from(len)]
                .iter()
                .map(|&tag| decode_tagged_with_overflow(tag, &[]))
                .collect(),
            Self::PackedVal(mut p) => p
                .values
                .into_iter()
                .map(|tv| {
                    if let Some(idx) = tv.as_side_table() {
                        std::mem::replace(&mut p.overflow[idx as usize], Value::Undefined)
                    } else {
                        tv.try_to_scalar_value().unwrap_or(Value::Undefined)
                    }
                })
                .collect(),
        }
    }

    /// Visit GC heap references stored in `DenseElems`.
    /// `Empty`, `PackedSmi`, and `PackedF64` contain ZERO heap handles and return
    /// in O(1) without scanning any array elements!
    #[inline]
    pub fn visit_gc_roots_with<C>(
        &self,
        ctx: &mut C,
        mut visit_tagged: impl FnMut(&mut C, TaggedVal),
        mut visit_val: impl FnMut(&mut C, &Value),
    ) {
        if let Self::InlineVal { len, tags } = self {
            for &tag in &tags[..usize::from(*len)] {
                visit_tagged(ctx, tag);
            }
        } else if let Self::PackedVal(p) = self {
            for &tv in &p.values {
                if tv.as_side_table().is_none() {
                    visit_tagged(ctx, tv);
                }
            }
            for val in p.overflow.iter() {
                if !matches!(val, Value::Undefined) {
                    visit_val(ctx, val);
                }
            }
        }
    }
}

const INLINE_SHAPE_WORDS: usize = 3;

/// Most object literals, iterator results and array length slots need
/// just a few tags. Store them in the space already budgeted for the
/// ordinary property carrier. A fourth slot moves the prefix once into a
/// growable vector. Only the occupied slice participates in reads, roots,
/// equality and guest memory accounting.
#[derive(Debug, Clone)]
pub(crate) enum ShapeWords {
    Inline {
        len: u8,
        tags: [TaggedVal; INLINE_SHAPE_WORDS],
    },
    Grow(Vec<TaggedVal>),
}

impl Default for ShapeWords {
    #[inline]
    fn default() -> Self {
        Self::Inline {
            len: 0,
            tags: [TaggedVal::UNDEFINED; INLINE_SHAPE_WORDS],
        }
    }
}

impl ShapeWords {
    #[inline]
    fn with_capacity(capacity: usize) -> Self {
        if capacity <= INLINE_SHAPE_WORDS {
            Self::default()
        } else {
            Self::Grow(Vec::with_capacity(capacity))
        }
    }

    #[inline]
    fn from_slice(values: &[TaggedVal]) -> Self {
        if values.len() > INLINE_SHAPE_WORDS {
            return Self::Grow(values.to_vec());
        }
        let mut tags = [TaggedVal::UNDEFINED; INLINE_SHAPE_WORDS];
        tags[..values.len()].copy_from_slice(values);
        Self::Inline {
            len: values.len() as u8,
            tags,
        }
    }

    #[inline]
    fn push(&mut self, value: TaggedVal) {
        match self {
            Self::Inline { len, tags } if usize::from(*len) < tags.len() => {
                tags[usize::from(*len)] = value;
                *len += 1;
            }
            Self::Inline { tags, .. } => {
                let mut values = Vec::with_capacity(tags.len() + 1);
                values.extend_from_slice(tags);
                values.push(value);
                *self = Self::Grow(values);
            }
            Self::Grow(values) => values.push(value),
        }
    }

    fn reserve(&mut self, additional: usize) {
        match self {
            Self::Inline { len, tags } => {
                let used = usize::from(*len);
                let needed = used.saturating_add(additional);
                if needed > tags.len() {
                    let mut values = Vec::with_capacity(needed);
                    values.extend_from_slice(&tags[..used]);
                    *self = Self::Grow(values);
                }
            }
            Self::Grow(values) => values.reserve(additional),
        }
    }
}

impl std::ops::Deref for ShapeWords {
    type Target = [TaggedVal];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { len, tags } => &tags[..usize::from(*len)],
            Self::Grow(values) => values,
        }
    }
}

impl std::ops::DerefMut for ShapeWords {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Inline { len, tags } => &mut tags[..usize::from(*len)],
            Self::Grow(values) => values,
        }
    }
}

/// Out-of-line storage for a shaped object that holds at least one non-inline
/// property value (e.g. a string > 6 bytes, non-ASCII string, BigInt, or Builtin).
/// Property keys are STILL shared via `Arc<ShapeDescriptor>` (zero per-object key cost).
#[derive(Debug, Clone)]
pub(crate) struct ShapeSlotsOverflow {
    pub(crate) shape: Arc<ShapeDescriptor>,
    pub(crate) slots: ShapeWords,
    pub(crate) overflow: OverflowValues,
    pub(crate) overflow_bytes: u64,
    pub(crate) live_overflow: usize,
}

impl ShapeSlotsOverflow {
    /// Build in the final representation. An all-inline batch never needs
    /// the overflow vector's backing allocation or the box.
    pub(super) fn for_batch(shape: Arc<ShapeDescriptor>) -> Self {
        Self {
            slots: ShapeWords::with_capacity(shape.len()),
            shape,
            overflow: OverflowValues::Empty,
            overflow_bytes: 0,
            live_overflow: 0,
        }
    }

    /// Match the next key before consuming the value. Report the exact
    /// increase in guest storage, including a possible overflow cell.
    #[inline]
    pub(super) fn append_field(&mut self, key: &str, value: Value) -> Result<u64, Value> {
        if self.shape.key_at(self.slots.len()) != Some(key) {
            return Err(value);
        }
        let before = self.overflow_bytes;
        self.slots.push(encode_tagged_into_overflow(
            value,
            &mut self.overflow,
            &mut self.overflow_bytes,
            &mut self.live_overflow,
        )?);
        Ok(8u64.saturating_add(self.overflow_bytes.saturating_sub(before)))
    }

    fn finish_batch(self) -> Option<OrdinaryProps> {
        if self.slots.len() != self.shape.len() {
            return None;
        }
        Some(if self.overflow.is_empty() {
            OrdinaryProps::ShapedInline {
                shape: self.shape,
                slots: self.slots,
            }
        } else {
            OrdinaryProps::ShapedOverflow(Box::new(self))
        })
    }
}

/// Storage for ordinary (non-index) properties of a [`HeapObject`].
#[derive(Debug, Clone, Default)]
pub(crate) enum OrdinaryProps {
    #[default]
    Empty,
    /// Compact shaped object: shared immutable `ShapeDescriptor` + flat 8-byte
    /// `TaggedVal` slots (`8 B/prop`, ZERO per-object key strings!).
    ShapedInline {
        shape: Arc<ShapeDescriptor>,
        slots: ShapeWords,
    },
    /// Shaped object with one or more non-inline values in `overflow` (`8 B/prop`
    /// + real overflow value bytes; keys STILL shared in `ShapeDescriptor`).
    ShapedOverflow(Box<ShapeSlotsOverflow>),
    /// Full ES2020 fallback map (exact-only WTF-16 keys, accessors, symbols,
    /// deleted/re-inserted keys, or unshaped dictionary objects).
    Fallback(Box<OrderedStringMap<Value>>),
}

const _: () = assert!(std::mem::size_of::<OrdinaryProps>() <= 40);

/// Unified compact property carrier for [`HeapObject`].
///
/// Combines:
/// - `ordinary`: hash-consed `ShapeSlots` (`8 B/prop`) or `Fallback` `OrderedStringMap<Value>`
/// - `dense_elems`: monotone `DenseElems` lattice (`4 B/elem` `PackedSmi`, `8 B/elem` `PackedF64`/`PackedVal`, or `Sparse`)
/// - `materialized_view`: lazy cold `&Value` compatibility view invalidated on every `&mut self` mutation
#[derive(Debug)]
pub struct ObjectProperties {
    pub(crate) ordinary: OrdinaryProps,
    pub(crate) dense_elems: DenseElems,
    materialized_view: OnceLock<Box<OrderedStringMap<Value>>>,
}

const _: () = assert!(std::mem::size_of::<ObjectProperties>() <= 88);

impl Default for ObjectProperties {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for ObjectProperties {
    fn clone(&self) -> Self {
        Self {
            ordinary: self.ordinary.clone(),
            dense_elems: self.dense_elems.clone(),
            materialized_view: OnceLock::new(),
        }
    }
}

impl ObjectProperties {
    /// Copy the fields of a watched JSON tree. Every object reference is a
    /// child allocated in the same parse. Shift those IDs into the new heap
    /// suffix, leaving the shape, property order and scalar encodings intact.
    pub(super) fn copy_json_fields(&self, source: Range<u32>, first: u32) -> Option<Self> {
        let shift = |tag: &mut TaggedVal| -> Option<()> {
            if let Some(id) = tag.as_object_id() {
                if !source.contains(&id.0) {
                    return None;
                }
                let new_id = first.checked_add(id.0 - source.start)?;
                *tag = TaggedVal::from_object_id(super::ObjectId(new_id));
            }
            Some(())
        };
        // Object IDs always fit a tag. An overflow value must be an
        // immutable scalar, never an indirect reference to the old tree.
        let scalar =
            |value: &Value| matches!(value, Value::Str(_) | Value::Int(_) | Value::Float(_));
        // Build only the carriers admitted by the JSON reader. In particular
        // a rejected dictionary must never clone the whole ordered map, and
        // the copy never inherits a materialized view of the old object IDs.
        let ordinary = match &self.ordinary {
            OrdinaryProps::Empty => OrdinaryProps::Empty,
            OrdinaryProps::ShapedInline { shape, slots } => {
                let mut slots = slots.clone();
                slots.iter_mut().try_for_each(shift)?;
                OrdinaryProps::ShapedInline {
                    shape: Arc::clone(shape),
                    slots,
                }
            }
            OrdinaryProps::ShapedOverflow(fields) if fields.overflow.iter().all(scalar) => {
                let mut fields = fields.clone();
                fields.slots.iter_mut().try_for_each(shift)?;
                OrdinaryProps::ShapedOverflow(fields)
            }
            _ => return None,
        };
        let dense_elems = match &self.dense_elems {
            DenseElems::Empty => DenseElems::Empty,
            DenseElems::PackedSmi(values, start) => DenseElems::PackedSmi(values.clone(), *start),
            DenseElems::PackedF64(values, start) => DenseElems::PackedF64(values.clone(), *start),
            DenseElems::InlineVal { len, tags } => {
                let mut tags = *tags;
                tags.get_mut(..usize::from(*len))?
                    .iter_mut()
                    .try_for_each(shift)?;
                DenseElems::InlineVal { len: *len, tags }
            }
            DenseElems::PackedVal(data) if data.overflow.iter().all(scalar) => {
                let mut data = data.clone();
                data.values.iter_mut().try_for_each(shift)?;
                DenseElems::PackedVal(data)
            }
            _ => return None,
        };
        Some(Self {
            ordinary,
            dense_elems,
            materialized_view: OnceLock::new(),
        })
    }

    /// Direct construction after a literal's complete key sequence and
    /// lossless, self-contained tags have been checked.
    #[inline]
    pub(super) fn from_inline_tags(shape: Arc<ShapeDescriptor>, tags: &[TaggedVal]) -> Self {
        debug_assert_eq!(shape.len(), tags.len());
        debug_assert!(
            tags.iter()
                .all(|tag| !tag.is_hole() && tag.as_side_table().is_none())
        );
        Self {
            ordinary: OrdinaryProps::ShapedInline {
                shape,
                slots: ShapeWords::from_slice(tags),
            },
            ..Self::new()
        }
    }

    /// Install a complete sequence of already checked scalar JSON fields
    /// on a new object. As in push_shaped_slot, each inline tag costs
    /// exactly one word and has no reference into an overflow table.
    pub(super) fn init_inline_json_fields(
        &mut self,
        shape: &Arc<ShapeDescriptor>,
        fields: &[TaggedVal],
    ) -> bool {
        if !matches!(self.ordinary, OrdinaryProps::Empty)
            || !self.dense_elems.is_dense_empty()
            || shape.len() != fields.len()
            || fields
                .iter()
                .any(|tag| tag.is_hole() || tag.as_side_table().is_some())
        {
            return false;
        }
        self.invalidate_view();
        self.ordinary = OrdinaryProps::ShapedInline {
            shape: Arc::clone(shape),
            slots: ShapeWords::from_slice(fields),
        };
        true
    }

    /// Encode a complete immutable layout with the same tag and overflow
    /// choices as sequential shaped writes. Check order before taking slots.
    pub(super) fn from_shaped_batch(
        shape: Arc<ShapeDescriptor>,
        props: &[(&str, Value)],
    ) -> Option<Self> {
        if shape.len() != props.len() {
            return None;
        }
        let mut batch = ShapeSlotsOverflow::for_batch(shape);
        for (name, value) in props {
            batch.append_field(name, value.clone()).ok()?;
        }
        Some(Self {
            ordinary: batch.finish_batch()?,
            ..Self::new()
        })
    }

    pub(super) fn init_json_batch(&mut self, batch: ShapeSlotsOverflow) -> bool {
        if !matches!(self.ordinary, OrdinaryProps::Empty) || !self.dense_elems.is_dense_empty() {
            return false;
        }
        let Some(fields) = batch.finish_batch() else {
            return false;
        };
        self.invalidate_view();
        self.ordinary = fields;
        true
    }

    #[inline]
    pub fn new() -> Self {
        Self {
            ordinary: OrdinaryProps::Empty,
            dense_elems: DenseElems::Empty,
            materialized_view: OnceLock::new(),
        }
    }

    #[inline]
    pub fn with_ordinary_capacity(ordinary_cap: usize) -> Self {
        if ordinary_cap == 0 {
            return Self::new();
        }
        Self {
            ordinary: OrdinaryProps::Fallback(Box::new(OrderedStringMap::with_ordinary_capacity(
                ordinary_cap,
            ))),
            dense_elems: DenseElems::Empty,
            materialized_view: OnceLock::new(),
        }
    }

    #[inline(always)]
    fn invalidate_view(&mut self) {
        if self.materialized_view.get().is_some() {
            let _ = self.materialized_view.take();
        }
    }

    /// True if the cold compatibility `materialized_view` was ever populated on this object.
    #[inline]
    pub fn is_materialized_view_cached(&self) -> bool {
        self.materialized_view.get().is_some()
    }

    #[inline(always)]
    pub fn dense_kind(&self) -> DenseElementKind {
        self.dense_elems.kind()
    }

    #[inline(always)]
    pub fn is_shaped(&self) -> bool {
        matches!(
            self.ordinary,
            OrdinaryProps::ShapedInline { .. } | OrdinaryProps::ShapedOverflow(_)
        )
    }

    #[inline(always)]
    pub fn shape_descriptor(&self) -> Option<&Arc<ShapeDescriptor>> {
        match &self.ordinary {
            OrdinaryProps::ShapedInline { shape, .. } => Some(shape),
            OrdinaryProps::ShapedOverflow(ov) => Some(&ov.shape),
            OrdinaryProps::Empty | OrdinaryProps::Fallback(_) => None,
        }
    }

    /// True when all entries already live directly in `OrdinaryProps::Fallback`
    /// (so `&Value`-returning calls need no `materialized_view` allocation).
    #[inline(always)]
    fn fallback_ref_if_authoritative(&self) -> Option<&OrderedStringMap<Value>> {
        if self.dense_elems.is_dense_empty()
            && let OrdinaryProps::Fallback(map) = &self.ordinary
        {
            Some(map)
        } else {
            None
        }
    }

    /// Build an exact [`OrderedStringMap<Value>`] snapshot of all entries in
    /// canonical ES `DISC-013` order.
    pub fn to_ordered_string_map(&self) -> OrderedStringMap<Value> {
        let mut out = match &self.ordinary {
            OrdinaryProps::Empty => OrderedStringMap::new(),
            OrdinaryProps::ShapedInline { shape, slots } => {
                let mut map = OrderedStringMap::with_ordinary_capacity(slots.len());
                for (key, &tv) in shape.keys.iter().zip(slots.iter()) {
                    let val = tv.try_to_scalar_value().unwrap_or(Value::Undefined);
                    map.insert_new_ordinary_shared_unchecked(Arc::clone(key), val);
                }
                map
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                let mut map = OrderedStringMap::with_ordinary_capacity(ov.slots.len());
                for (key, &tv) in ov.shape.keys.iter().zip(ov.slots.iter()) {
                    let val = decode_tagged_with_overflow(tv, &ov.overflow);
                    map.insert_new_ordinary_shared_unchecked(Arc::clone(key), val);
                }
                map
            }
            OrdinaryProps::Fallback(map) => (**map).clone(),
        };
        match &self.dense_elems {
            DenseElems::Empty | DenseElems::Sparse => {}
            DenseElems::PackedSmi(v, head) => {
                for (i, &n) in v[*head as usize..].iter().enumerate() {
                    out.insert_index(i as u32, Value::Int(i64::from(n)));
                }
            }
            DenseElems::PackedF64(v, head) => {
                for (i, &f) in v[*head as usize..].iter().enumerate() {
                    out.insert_index(i as u32, decode_packed_f64(f));
                }
            }
            DenseElems::InlineVal { len, tags } => {
                for (i, &tag) in tags[..usize::from(*len)].iter().enumerate() {
                    out.insert_index(i as u32, decode_tagged_with_overflow(tag, &[]));
                }
            }
            DenseElems::PackedVal(p) => {
                for (i, &tv) in p.values.iter().enumerate() {
                    out.insert_index(i as u32, decode_tagged_with_overflow(tv, &p.overflow));
                }
            }
        }
        out
    }

    #[inline]
    fn view(&self) -> &OrderedStringMap<Value> {
        if let Some(map) = self.fallback_ref_if_authoritative() {
            return map;
        }
        self.materialized_view
            .get_or_init(|| Box::new(self.to_ordered_string_map()))
    }

    /// Ensure `self.ordinary` is `Fallback` (moving `ShapedInline`/`ShapedOverflow`
    /// into `OrderedStringMap` in exact slot order, while keeping `dense_elems` intact!).
    fn ensure_ordinary_fallback_mut(&mut self) -> &mut OrderedStringMap<Value> {
        self.invalidate_view();
        if !matches!(self.ordinary, OrdinaryProps::Fallback(_)) {
            let prev = std::mem::take(&mut self.ordinary);
            let map = match prev {
                OrdinaryProps::Empty => OrderedStringMap::new(),
                OrdinaryProps::ShapedInline { shape, slots } => {
                    let mut map = OrderedStringMap::with_ordinary_capacity(slots.len());
                    for (key, &tv) in shape.keys.iter().zip(slots.iter()) {
                        let val = tv.try_to_scalar_value().unwrap_or(Value::Undefined);
                        map.insert_new_ordinary_shared_unchecked(Arc::clone(key), val);
                    }
                    map
                }
                OrdinaryProps::ShapedOverflow(mut ov) => {
                    let mut map = OrderedStringMap::with_ordinary_capacity(ov.slots.len());
                    for (key, &tv) in ov.shape.keys.iter().zip(ov.slots.iter()) {
                        let val = if let Some(idx) = tv.as_side_table() {
                            std::mem::replace(&mut ov.overflow[idx as usize], Value::Undefined)
                        } else {
                            tv.try_to_scalar_value().unwrap_or(Value::Undefined)
                        };
                        map.insert_new_ordinary_shared_unchecked(Arc::clone(key), val);
                    }
                    map
                }
                OrdinaryProps::Fallback(m) => *m,
            };
            self.ordinary = OrdinaryProps::Fallback(Box::new(map));
        }
        let OrdinaryProps::Fallback(map) = &mut self.ordinary else {
            unreachable!()
        };
        map
    }

    /// Permanently widen `dense_elems` to `Sparse` (moving all elements into
    /// `Fallback::array_entries`) and return `&mut OrderedStringMap<Value>`.
    pub(crate) fn materialize_all_to_fallback_mut(&mut self) -> &mut OrderedStringMap<Value> {
        self.invalidate_view();
        if !self.dense_elems.is_sparse() {
            let drained = self.dense_elems.drain_into_sparse();
            let map = self.ensure_ordinary_fallback_mut();
            for (i, val) in drained.into_iter().enumerate() {
                map.insert_index(i as u32, val);
            }
            return map;
        }
        self.ensure_ordinary_fallback_mut()
    }

    /// Exact deterministic memory estimate of all properties in this carrier.
    /// O(1) for all shaped objects and dense arrays (`4 B/elem` for `PackedSmi`,
    /// `8 B/elem` for `PackedF64`/`PackedVal`, `8 B/prop` for `ShapeSlots`)!
    #[inline]
    pub fn estimated_bytes(&self) -> u64 {
        let ordinary_bytes = match &self.ordinary {
            OrdinaryProps::Empty => 0,
            OrdinaryProps::ShapedInline { slots, .. } => (slots.len() as u64).saturating_mul(8),
            OrdinaryProps::ShapedOverflow(ov) => (ov.slots.len() as u64)
                .saturating_mul(8)
                .saturating_add(ov.overflow_bytes),
            OrdinaryProps::Fallback(map) => {
                InterpreterCore::estimate_raw_ordered_string_map_bytes(map)
            }
        };
        ordinary_bytes.saturating_add(self.dense_elems.estimated_bytes())
    }

    /// Non-allocating exact deterministic memory estimate matching
    /// `estimate_execution_seed_heap_object_bytes`. O(1) on shaped/dense objects.
    #[inline]
    pub fn estimated_bytes_nonalloc(&self) -> u64 {
        let ordinary_bytes = match &self.ordinary {
            OrdinaryProps::Empty => 0,
            OrdinaryProps::ShapedInline { slots, .. } => (slots.len() as u64).saturating_mul(8),
            OrdinaryProps::ShapedOverflow(ov) => (ov.slots.len() as u64)
                .saturating_mul(8)
                .saturating_add(ov.overflow_bytes),
            OrdinaryProps::Fallback(map) => {
                InterpreterCore::estimate_raw_execution_seed_ordered_value_map_bytes(map)
            }
        };
        ordinary_bytes.saturating_add(self.dense_elems.estimated_bytes())
    }

    /// True if ordinary properties are already in `Fallback(OrderedStringMap)`.
    #[inline]
    pub fn is_ordinary_fallback(&self) -> bool {
        matches!(self.ordinary, OrdinaryProps::Fallback(_))
    }

    /// True if this carrier is purely `Fallback(OrderedStringMap)` with no
    /// active packed `DenseElems` elements waiting to downgrade.
    #[inline]
    pub fn is_fallback_only(&self) -> bool {
        matches!(self.ordinary, OrdinaryProps::Fallback(_))
            && (self.dense_elems.is_dense_empty() || self.dense_elems.is_sparse())
    }

    /// Exact memory estimate of ordinary (non-index) properties only.
    #[inline]
    pub fn ordinary_estimated_bytes(&self) -> u64 {
        match &self.ordinary {
            OrdinaryProps::Empty => 0,
            OrdinaryProps::ShapedInline { slots, .. } => (slots.len() as u64).saturating_mul(8),
            OrdinaryProps::ShapedOverflow(ov) => (ov.slots.len() as u64)
                .saturating_mul(8)
                .saturating_add(ov.overflow_bytes),
            OrdinaryProps::Fallback(map) => {
                InterpreterCore::estimate_raw_ordered_string_map_bytes(map)
            }
        }
    }

    fn ordinary_map_bytes(&self) -> u64 {
        if self.is_ordinary_fallback() {
            return self.ordinary_estimated_bytes();
        }
        let mut bytes = 0u64;
        self.try_for_each_ordinary_entry(|key, value| {
            bytes =
                bytes.saturating_add(InterpreterCore::estimate_property_entry_bytes(key, &value));
        });
        bytes
    }

    /// Account for converting both compact carriers to one ordered map.
    /// Walk only when the operation will itself convert the whole store.
    pub(super) fn fallback_bytes(&self) -> u64 {
        let mut bytes = self.ordinary_map_bytes();
        for index in 0..self.dense_elems_len() {
            let payload = match &self.dense_elems {
                DenseElems::InlineVal { tags, .. } => {
                    let tag = tags[index as usize];
                    if tag.is_inline_str() {
                        tag.try_to_scalar_value()
                            .as_ref()
                            .map_or(0, InterpreterCore::estimate_value_bytes)
                    } else {
                        0
                    }
                }
                DenseElems::PackedVal(p) => {
                    let tag = p.values[index as usize];
                    if let Some(cell) = tag.as_side_table() {
                        InterpreterCore::estimate_value_bytes(&p.overflow[cell as usize])
                    } else if tag.is_inline_str() {
                        tag.try_to_scalar_value()
                            .as_ref()
                            .map_or(0, InterpreterCore::estimate_value_bytes)
                    } else {
                        0
                    }
                }
                _ => 0,
            };
            bytes =
                bytes.saturating_add(super::estimate_index_property_entry_bytes(index, payload));
        }
        bytes
    }

    /// The caller has already routed exact-only keys to the separate
    /// projection which accounts for their additional ordering sidecars.
    /// Return the bytes to release and acquire before any heap mutation.
    pub(super) fn insert_delta(&self, key: &str, value: &Value) -> (u64, u64) {
        debug_assert!(!self.has_exact_only_keys());
        let index = canonical_array_index(key);
        let data = !matches!(value, Value::Accessor { .. });
        if data {
            if let Some(i) = index {
                let len = self.dense_elems_len();
                if i < len {
                    return self.dense_elems.overwrite_delta(i, value);
                }
                if i == len
                    && let Some(bytes) = self.dense_elems.predict_push_delta(value)
                {
                    return (0, bytes);
                }
            } else if let Some(slot) = self.ordinary_slot_of(key)
                && let Some(change) = self.ordinary_overwrite_delta(slot, value)
            {
                return change;
            } else if key == "length"
                && matches!(self.ordinary, OrdinaryProps::Empty)
                && matches!(value, Value::Int(n) if (0..=i64::from(i32::MAX)).contains(n))
            {
                return (0, 8);
            }
        }

        let entry = InterpreterCore::estimate_property_entry_bytes(key, value);
        let previous = self.get_value(key).as_ref().map_or(0, |old| {
            InterpreterCore::estimate_property_entry_bytes(key, old)
        });
        if data && index.is_none() {
            // A new name materializes just the ordinary keys. A packed
            // index vector, if any, stays packed.
            if self.is_shaped() {
                return (
                    self.ordinary_estimated_bytes(),
                    self.ordinary_map_bytes().saturating_add(entry),
                );
            }
            return (previous, entry);
        }
        // A gap, an accessor, or an append at the dense limit forces
        // both sets of keys into the ordered map.
        if self.is_fallback_only() {
            return (previous, entry);
        }
        (
            self.estimated_bytes(),
            self.fallback_bytes()
                .saturating_sub(previous)
                .saturating_add(entry),
        )
    }

    pub(super) fn truncation_release(&self, new_len: u32, deleted: &[String]) -> u64 {
        if !self.is_dense_sparse() {
            return self.dense_elems.truncation_release(new_len as usize);
        }
        InterpreterCore::saturating_sum(deleted.iter().filter_map(|key| {
            self.get(key)
                .map(|v| InterpreterCore::estimate_property_entry_bytes(key, v))
        }))
    }

    /// Removing the last packed element is a pop. An interior hole
    /// converts all remaining indices. A name converts only the shape.
    pub(super) fn remove_delta(&self, key: &str) -> Option<(u64, u64)> {
        debug_assert!(!self.has_exact_only_keys());
        let value = self.get_value(key)?;
        let removed = InterpreterCore::estimate_property_entry_bytes(key, &value);
        if let Some(index) = canonical_array_index(key) {
            if !self.is_dense_sparse() {
                if index + 1 == self.dense_elems_len() {
                    return Some((self.dense_elems.truncation_release(index as usize), 0));
                }
                return Some((
                    self.estimated_bytes(),
                    self.fallback_bytes().saturating_sub(removed),
                ));
            }
        } else if self.is_shaped() {
            return Some((
                self.ordinary_estimated_bytes(),
                self.ordinary_map_bytes().saturating_sub(removed),
            ));
        }
        Some((removed, 0))
    }

    /// Exact memory estimate of `dense_elems` only.
    #[inline]
    pub fn dense_elems_estimated_bytes(&self) -> u64 {
        self.dense_elems.estimated_bytes()
    }

    /// Visit every GC root stored in this carrier without materializing `DenseElems`
    /// or `ShapeSlots`. Skips `PackedSmi`/`PackedF64` arrays in O(1)!
    #[inline]
    pub fn visit_gc_roots_with<C>(
        &self,
        ctx: &mut C,
        mut visit_tagged: impl FnMut(&mut C, TaggedVal),
        mut visit_value: impl FnMut(&mut C, &Value),
    ) {
        self.dense_elems
            .visit_gc_roots_with(ctx, &mut visit_tagged, &mut visit_value);
        match &self.ordinary {
            OrdinaryProps::Empty => {}
            OrdinaryProps::ShapedInline { slots, .. } => {
                for &tv in slots.iter() {
                    visit_tagged(ctx, tv);
                }
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                for &tv in ov.slots.iter() {
                    if tv.as_side_table().is_none() {
                        visit_tagged(ctx, tv);
                    }
                }
                for val in ov.overflow.iter() {
                    if !matches!(val, Value::Undefined) {
                        visit_value(ctx, val);
                    }
                }
            }
            OrdinaryProps::Fallback(map) => {
                for val in map.all_data_values() {
                    visit_value(ctx, val);
                }
                for (_, prop) in map.baseline_symbol_properties() {
                    match prop {
                        BaselineSymbolProperty::Data(v) => visit_value(ctx, v),
                        BaselineSymbolProperty::Accessor { get, set } => {
                            if let Some(g) = get {
                                visit_value(ctx, g);
                            }
                            if let Some(s) = set {
                                visit_value(ctx, s);
                            }
                        }
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Zero-materialization hot read & write APIs
    // -----------------------------------------------------------------------

    #[inline]
    pub fn get_index_value(&self, index: u32) -> Option<Value> {
        if !self.dense_elems.is_sparse() {
            return self.dense_elems.get_value(index);
        }
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.get_index(index).cloned(),
            _ => None,
        }
    }

    #[inline(always)]
    pub fn get_index_tagged(&self, index: u32) -> Option<TaggedVal> {
        if !self.dense_elems.is_sparse() {
            return self.dense_elems.get_tagged(index);
        }
        None
    }

    /// Borrow the contiguous dense `i32` element slice when elements are
    /// `DenseElems::PackedSmi`. Callers must verify `shape_id != SHAPE_ID_UNVERIFIED`
    /// before reading elements directly.
    #[inline(always)]
    pub fn packed_smi_slice(&self) -> Option<&[i32]> {
        self.dense_elems.packed_smi_slice()
    }

    #[inline]
    pub fn get_ordinary_slot_value(&self, slot: usize) -> Option<Value> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { slots, .. } => slots
                .get(slot)
                .map(|&tv| tv.try_to_scalar_value().unwrap_or(Value::Undefined)),
            OrdinaryProps::ShapedOverflow(ov) => ov
                .slots
                .get(slot)
                .map(|&tv| decode_tagged_with_overflow(tv, &ov.overflow)),
            OrdinaryProps::Fallback(map) => map.get_ordinary_slot(slot).cloned(),
        }
    }

    /// Global IC hits usually read directly from an ordinary dictionary.
    /// Keep its live value borrowed until the register writer actually needs
    /// ownership. A shaped hit decodes just one slot, never the object's view.
    #[inline(always)]
    pub(super) fn read_ordinary_slot(&self, slot: usize) -> Option<Cow<'_, Value>> {
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.get_ordinary_slot(slot).map(Cow::Borrowed),
            _ => self.get_ordinary_slot_value(slot).map(Cow::Owned),
        }
    }

    /// Zero-branch 8-byte tagged read for shaped ordinary slots (returns `None`
    /// if the slot is in overflow or `Fallback`, letting caller fall back to
    /// `get_ordinary_slot_value`).
    #[inline(always)]
    pub fn get_ordinary_slot_tagged(&self, slot: usize) -> Option<TaggedVal> {
        match &self.ordinary {
            OrdinaryProps::ShapedInline { slots, .. } => slots.get(slot).copied(),
            OrdinaryProps::ShapedOverflow(ov) => {
                let tv = *ov.slots.get(slot)?;
                if tv.as_side_table().is_none() {
                    Some(tv)
                } else {
                    None
                }
            }
            OrdinaryProps::Empty | OrdinaryProps::Fallback(_) => None,
        }
    }

    /// Zero-materialization read of any well-formed string key (canonical index
    /// or ordinary property).
    #[inline]
    pub fn get_value(&self, key: &str) -> Option<Value> {
        if let Some(index) = canonical_array_index(key) {
            return self.get_index_value(index);
        }
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { shape, slots } => {
                let slot = shape.slot_of(key)?;
                slots
                    .get(slot)
                    .map(|&tv| tv.try_to_scalar_value().unwrap_or(Value::Undefined))
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                let slot = ov.shape.slot_of(key)?;
                ov.slots
                    .get(slot)
                    .map(|&tv| decode_tagged_with_overflow(tv, &ov.overflow))
            }
            OrdinaryProps::Fallback(map) => map.get(key).cloned(),
        }
    }

    /// Fetch one owned value without projecting the full object into a map.
    /// A lone surrogate has no UTF-8 property name. Preserve the original
    /// UTF-16 key for the exact-only entries in the fallback map.
    #[inline]
    pub(super) fn get_exact_value(&self, key: &JsString) -> Option<Value> {
        match key.as_str() {
            Some(name) => self.get_value(name),
            None => self.get_exact(key).cloned(),
        }
    }

    /// Fast zero-materialization check for an integer ordinary property (e.g. `"length"`).
    #[inline]
    pub fn get_ordinary_int(&self, key: &str) -> Option<i64> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { shape, slots } => {
                let slot = shape.slot_of(key)?;
                let tv = *slots.get(slot)?;
                if let Some(smi) = tv.as_smi() {
                    Some(i64::from(smi))
                } else if let Some(Value::Int(n)) = tv.try_to_scalar_value() {
                    Some(n)
                } else {
                    None
                }
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                let slot = ov.shape.slot_of(key)?;
                match decode_tagged_with_overflow(*ov.slots.get(slot)?, &ov.overflow) {
                    Value::Int(n) => Some(n),
                    _ => None,
                }
            }
            OrdinaryProps::Fallback(map) => match map.get(key) {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            },
        }
    }

    /// Fast zero-materialization read of an integer at a known ordinary slot (e.g. slot 0 = `"length"`).
    #[inline(always)]
    pub fn get_ordinary_slot_int(&self, slot: usize) -> Option<i64> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { slots, .. } => {
                let tv = *slots.get(slot)?;
                if let Some(smi) = tv.as_smi() {
                    Some(i64::from(smi))
                } else if let Some(Value::Int(n)) = tv.try_to_scalar_value() {
                    Some(n)
                } else {
                    None
                }
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                match decode_tagged_with_overflow(*ov.slots.get(slot)?, &ov.overflow) {
                    Value::Int(n) => Some(n),
                    _ => None,
                }
            }
            OrdinaryProps::Fallback(map) => match map.get_ordinary_slot(slot) {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            },
        }
    }

    /// Overwrite a known ordinary slot with an `i64` (e.g. updating array `"length"`
    /// at slot 0) without materializing or reallocating!
    #[inline]
    pub fn set_ordinary_slot_int(&mut self, slot: usize, value: i64) -> bool {
        self.invalidate_view();
        match &mut self.ordinary {
            OrdinaryProps::Empty => false,
            OrdinaryProps::ShapedInline { slots, .. } => {
                let Some(existing) = slots.get_mut(slot) else {
                    return false;
                };
                if let Some(tv) = try_encode_lossless_inline_tagged(&Value::Int(value)) {
                    *existing = tv;
                    true
                } else {
                    false
                }
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                let Some(existing) = ov.slots.get_mut(slot) else {
                    return false;
                };
                overwrite_tagged_in_overflow(
                    existing,
                    Value::Int(value),
                    &mut ov.overflow,
                    &mut ov.overflow_bytes,
                    &mut ov.live_overflow,
                )
                .is_ok()
            }
            OrdinaryProps::Fallback(map) => {
                if let Some(existing) = map.get_ordinary_slot_mut(slot) {
                    *existing = Value::Int(value);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Overwrite an existing ordinary property slot from a borrowed static `&Value`
    /// in place with zero dynamic memory delta.
    #[inline(always)]
    pub fn overwrite_ordinary_slot_static_ref(&mut self, slot: usize, value: &Value) -> bool {
        self.invalidate_view();
        match &mut self.ordinary {
            OrdinaryProps::ShapedInline { slots, .. } => {
                let Some(existing) = slots.get_mut(slot) else {
                    return false;
                };
                if let Some(tv) = try_encode_lossless_inline_tagged(value) {
                    *existing = tv;
                    true
                } else {
                    false
                }
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                let Some(existing) = ov.slots.get_mut(slot) else {
                    return false;
                };
                if existing.as_side_table().is_none()
                    && let Some(tv) = try_encode_lossless_inline_tagged(value)
                {
                    *existing = tv;
                    true
                } else {
                    false
                }
            }
            OrdinaryProps::Fallback(map) => map
                .get_ordinary_slot_mut(slot)
                .is_some_and(|existing| super::overwrite_static_slot_from_ref(existing, value)),
            OrdinaryProps::Empty => false,
        }
    }

    /// Project a data-slot overwrite without building a view, cloning
    /// the previous payload or losing its shape. Accessors need [[Set]].
    #[inline]
    pub(super) fn ordinary_overwrite_delta(
        &self,
        slot: usize,
        value: &Value,
    ) -> Option<(u64, u64)> {
        if matches!(value, Value::Accessor { .. }) {
            return None;
        }
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { slots, .. } => {
                slots.get(slot).map(|_| (0, overflow_charge(value)))
            }
            OrdinaryProps::ShapedOverflow(ov) => Some(tagged_overwrite_delta(
                *ov.slots.get(slot)?,
                ov.slots.len(),
                &ov.overflow,
                ov.live_overflow,
                value,
            )),
            OrdinaryProps::Fallback(map) => {
                let old = map.get_ordinary_slot(slot)?;
                if matches!(old, Value::Accessor { .. }) {
                    return None;
                }
                Some((
                    InterpreterCore::estimate_value_bytes(old),
                    InterpreterCore::estimate_value_bytes(value),
                ))
            }
        }
    }

    /// Overwrite an existing ordinary property slot with any non-accessor `Value`,
    /// preserving `ShapedInline` / `ShapedOverflow` (`8 B/prop`).
    #[inline]
    pub fn overwrite_ordinary_slot_value(
        &mut self,
        slot: usize,
        value: Value,
    ) -> Result<(), Value> {
        if matches!(value, Value::Accessor { .. }) {
            return Err(value);
        }
        self.invalidate_view();
        match &mut self.ordinary {
            OrdinaryProps::ShapedInline { shape, slots } => {
                if slot >= slots.len() {
                    return Err(value);
                }
                if let Some(tv) = try_encode_lossless_inline_tagged(&value) {
                    slots[slot] = tv;
                    return Ok(());
                }
                // Upgrade ShapedInline -> ShapedOverflow to hold the non-inline value
                // while keeping the shared ShapeDescriptor and 8B/prop slots!
                let mut overflow = OverflowValues::Empty;
                let mut overflow_bytes = 0u64;
                let mut live_overflow = 0usize;
                let tv = encode_tagged_into_overflow(
                    value,
                    &mut overflow,
                    &mut overflow_bytes,
                    &mut live_overflow,
                )?;
                let shape = Arc::clone(shape);
                let mut slots = std::mem::take(slots);
                slots[slot] = tv;
                self.ordinary = OrdinaryProps::ShapedOverflow(Box::new(ShapeSlotsOverflow {
                    shape,
                    slots,
                    overflow,
                    overflow_bytes,
                    live_overflow,
                }));
                Ok(())
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                let Some(existing) = ov.slots.get_mut(slot) else {
                    return Err(value);
                };
                let live = ov.live_overflow;
                overwrite_tagged_in_overflow(
                    existing,
                    value,
                    &mut ov.overflow,
                    &mut ov.overflow_bytes,
                    &mut ov.live_overflow,
                )?;
                if ov.live_overflow < live {
                    compact_overflow(
                        ov.slots.iter_mut(),
                        &mut ov.overflow,
                        &mut ov.overflow_bytes,
                        ov.live_overflow,
                    );
                }
                Ok(())
            }
            OrdinaryProps::Fallback(map) => {
                let Some(existing) = map.get_ordinary_slot_mut(slot) else {
                    return Err(value);
                };
                if matches!(existing, Value::Accessor { .. }) {
                    return Err(value);
                }
                *existing = value;
                Ok(())
            }
            OrdinaryProps::Empty => Err(value),
        }
    }

    /// Transition a shaped (or empty) object by appending one new property slot
    /// using an immutable shared `next_shape: Arc<ShapeDescriptor>` (`8 B/prop`!).
    /// Returns `Ok(slot_index)` on success or `Err(value)` if incompatible.
    #[inline]
    pub fn push_shaped_slot(
        &mut self,
        next_shape: Arc<ShapeDescriptor>,
        value: Value,
    ) -> Result<usize, Value> {
        if matches!(value, Value::Accessor { .. }) {
            return Err(value);
        }
        self.invalidate_view();
        match &mut self.ordinary {
            OrdinaryProps::Empty => {
                if next_shape.len() != 1 {
                    return Err(value);
                }
                if let Some(tv) = try_encode_lossless_inline_tagged(&value) {
                    self.ordinary = OrdinaryProps::ShapedInline {
                        shape: next_shape,
                        slots: ShapeWords::from_slice(&[tv]),
                    };
                    return Ok(0);
                }
                let mut overflow = OverflowValues::Empty;
                let mut overflow_bytes = 0u64;
                let mut live_overflow = 0usize;
                let tv = encode_tagged_into_overflow(
                    value,
                    &mut overflow,
                    &mut overflow_bytes,
                    &mut live_overflow,
                )?;
                self.ordinary = OrdinaryProps::ShapedOverflow(Box::new(ShapeSlotsOverflow {
                    shape: next_shape,
                    slots: ShapeWords::from_slice(&[tv]),
                    overflow,
                    overflow_bytes,
                    live_overflow,
                }));
                Ok(0)
            }
            OrdinaryProps::ShapedInline { shape, slots } => {
                if next_shape.len() != slots.len() + 1 {
                    return Err(value);
                }
                if let Some(tv) = try_encode_lossless_inline_tagged(&value) {
                    let slot = slots.len();
                    slots.push(tv);
                    *shape = next_shape;
                    return Ok(slot);
                }
                let mut overflow = OverflowValues::Empty;
                let mut overflow_bytes = 0u64;
                let mut live_overflow = 0usize;
                let tv = encode_tagged_into_overflow(
                    value,
                    &mut overflow,
                    &mut overflow_bytes,
                    &mut live_overflow,
                )?;
                let mut slots = std::mem::take(slots);
                let slot = slots.len();
                slots.push(tv);
                self.ordinary = OrdinaryProps::ShapedOverflow(Box::new(ShapeSlotsOverflow {
                    shape: next_shape,
                    slots,
                    overflow,
                    overflow_bytes,
                    live_overflow,
                }));
                Ok(slot)
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                if next_shape.len() != ov.slots.len() + 1 {
                    return Err(value);
                }
                let tv = encode_tagged_into_overflow(
                    value,
                    &mut ov.overflow,
                    &mut ov.overflow_bytes,
                    &mut ov.live_overflow,
                )?;
                let slot = ov.slots.len();
                ov.slots.push(tv);
                ov.shape = next_shape;
                Ok(slot)
            }
            OrdinaryProps::Fallback(_) => Err(value),
        }
    }

    /// Install the complete inline layout of a fresh object. The caller has
    /// already encoded both values losslessly and admitted the two slots.
    #[inline]
    pub(super) fn init_shaped_pair(
        &mut self,
        shape: Arc<ShapeDescriptor>,
        pair: [TaggedVal; 2],
    ) -> Result<usize, [TaggedVal; 2]> {
        self.init_shaped_inline(shape, &pair).map_err(|_| pair)
    }

    /// Publish all the admitted inline slots of a fresh object at once.
    /// Failure leaves the empty layout and its materialized view untouched.
    #[inline]
    pub(super) fn init_shaped_inline<'a>(
        &mut self,
        shape: Arc<ShapeDescriptor>,
        slots: &'a [TaggedVal],
    ) -> Result<usize, &'a [TaggedVal]> {
        if slots.is_empty()
            || shape.len() != slots.len()
            || !matches!(self.ordinary, OrdinaryProps::Empty)
            || !self.dense_elems.is_dense_empty()
        {
            return Err(slots);
        }
        self.invalidate_view();
        self.ordinary = OrdinaryProps::ShapedInline {
            shape,
            slots: ShapeWords::from_slice(slots),
        };
        Ok(slots.len() - 1)
    }

    /// Initialize `"length"` at slot 0 of an empty array using `next_shape`
    /// (or `static_array_length_descriptor()` if `None`).
    #[inline]
    pub fn init_array_length_shaped(
        &mut self,
        len: u32,
        shape: Option<Arc<ShapeDescriptor>>,
    ) -> usize {
        self.invalidate_view();
        if matches!(self.ordinary, OrdinaryProps::Empty) {
            let desc = shape.unwrap_or_else(|| Arc::clone(static_array_length_descriptor()));
            if desc.len() == 1
                && desc.key_at(0) == Some("length")
                && let Ok(smi) = i32::try_from(len)
            {
                self.ordinary = OrdinaryProps::ShapedInline {
                    shape: desc,
                    slots: ShapeWords::from_slice(&[TaggedVal::from_smi(smi)]),
                };
                return 0;
            }
        }
        self.ensure_ordinary_fallback_mut()
            .insert_new_ordinary_static_unchecked(static_length_key(), Value::Int(i64::from(len)))
    }

    /// Overwrite an existing dense element in place with zero memory delta
    /// (only succeeds if `value` fits the current `DenseElems` lattice variant).
    #[inline(always)]
    pub fn overwrite_dense_index_ref_same_kind(&mut self, index: u32, value: &Value) -> bool {
        if self.dense_elems.is_sparse() {
            return false;
        }
        self.invalidate_view();
        self.dense_elems
            .overwrite_existing_ref_same_kind(index, value)
    }

    /// Predict the exact memory delta of pushing `value` onto `dense_elems`
    /// (plus optional `"length"` slot initialization when `init_length` is true).
    #[inline]
    pub fn predict_dense_push_delta(&self, value: &Value, init_length: bool) -> Option<u64> {
        let elem_delta = self.dense_elems.predict_push_delta(value)?;
        let len_delta = if init_length && matches!(self.ordinary, OrdinaryProps::Empty) {
            8
        } else {
            0
        };
        Some(elem_delta.saturating_add(len_delta))
    }

    /// Cost of appending to a verified missing array index. Increasing
    /// `length` can leave the packed storage shorter than the logical
    /// array. A gap or a packed-limit crossing materializes every slot,
    /// so defer that conversion to the ordinary insert_delta projection.
    #[inline]
    pub(super) fn plain_array_append_delta(
        &self,
        index: u32,
        value: &Value,
        init_length: bool,
    ) -> Option<u64> {
        if init_length && !matches!(self.ordinary, OrdinaryProps::Empty) {
            return None;
        }
        if self.is_dense_sparse() {
            return (!init_length).then(|| {
                super::estimate_index_property_entry_bytes(
                    index,
                    InterpreterCore::estimate_value_bytes(value),
                )
            });
        }
        if index != self.dense_elems_len() {
            return None;
        }
        self.predict_dense_push_delta(value, init_length)
    }

    /// Append without widening or creating a side-table entry. The dense
    /// tail proves the index absent, including after a shift. Publish the
    /// element and the sole length slot only after checking the whole cost.
    #[inline]
    pub(super) fn append_packed_same_kind(
        &mut self,
        index: u32,
        value: &Value,
        available: u64,
    ) -> Option<u64> {
        let (length, elems) = self.packed_append_target(index)?;
        let delta = match (elems, value) {
            (DenseElems::PackedSmi(values, head), Value::Int(n))
                if available >= 4
                    && values.len().checked_sub(*head as usize) == Some(index as usize) =>
            {
                values.push(i32::try_from(*n).ok()?);
                4
            }
            (DenseElems::PackedVal(packed), value)
                if available >= 8 && packed.values.len() == index as usize =>
            {
                let tag = match value {
                    Value::Object(id) => TaggedVal::from_object_id(*id),
                    Value::Int(n) => TaggedVal::from_smi(i32::try_from(*n).ok()?),
                    _ => return None,
                };
                packed.values.push_back(tag);
                8
            }
            _ => return None,
        };
        *length = TaggedVal::from_smi((index + 1) as i32);
        self.invalidate_view();
        Some(delta)
    }

    /// Append the identities of a precharged run of fresh literal rows.
    /// A sparse receiver or a representation change needs scalar admission.
    pub(super) fn append_packed_objects(&mut self, index: u32, ids: Range<u32>) -> Option<u64> {
        let (length, elems) = self.packed_append_target(index)?;
        let after = elems.extend_object_ids(index, ids)?;
        *length = TaggedVal::from_smi(after as i32);
        self.invalidate_view();
        Some(u64::from(after - index) * size_of::<TaggedVal>() as u64)
    }

    /// A JSON array only receives its length property at the closing bracket.
    pub(super) fn append_json_objects(
        &mut self,
        index: u32,
        ids: Range<u32>,
    ) -> Option<(u64, u64)> {
        let before = self.dense_elems.estimated_bytes();
        let after = self.dense_elems.extend_object_ids(index, ids)?;
        self.invalidate_view();
        let delta = u64::from(after - index) * size_of::<TaggedVal>() as u64;
        Some((before, before.saturating_add(delta)))
    }

    #[inline]
    fn packed_append_target(&mut self, index: u32) -> Option<(&mut TaggedVal, &mut DenseElems)> {
        let OrdinaryProps::ShapedInline {
            shape,
            slots: ShapeWords::Inline { len: 1, tags },
        } = &mut self.ordinary
        else {
            return None;
        };
        // The IC deliberately excludes array length from generic data
        // stores. Heap::append_packed_array_element has already checked
        // the live dense shape, extensibility and absence of attribute or
        // label overrides. Here we update both element and length together.
        if index >= DENSE_INDEX_LIMIT
            || tags[0].as_smi() != Some(index as i32)
            || !shape.is_array
            || shape.is_frozen
            || shape.is_builtin_prototype
            || !shape.all_indices_writable
            || shape.len() != 1
            || shape.key_at(0) != Some("length")
        {
            return None;
        }
        Some((&mut tags[0], &mut self.dense_elems))
    }

    /// Publish an already admitted edit of a packed numeric array. All
    /// checks precede the first write. The retained interval addresses the
    /// original logical view, even when earlier shifts left a hidden prefix.
    /// A scatter replaces existing elements only. A queue edit can remove
    /// values at either end and append a suffix.
    pub(super) fn edit_packed_smi(
        &mut self,
        before: u32,
        retained: std::ops::Range<usize>,
        appended: &[i32],
        replacements: &[(u32, i32)],
    ) -> Option<u32> {
        let OrdinaryProps::ShapedInline {
            shape,
            slots: ShapeWords::Inline { len: 1, tags },
        } = &mut self.ordinary
        else {
            return None;
        };
        let DenseElems::PackedSmi(values, head) = &mut self.dense_elems else {
            return None;
        };
        let after = u32::try_from(retained.len().checked_add(appended.len())?).ok()?;
        if after > DENSE_INDEX_LIMIT
            || before > DENSE_INDEX_LIMIT
            || values.len().checked_sub(*head as usize) != Some(before as usize)
            || retained.start > retained.end
            || retained.end > before as usize
            || tags[0].as_smi() != Some(before as i32)
            || !shape.is_array
            || shape.is_frozen
            || shape.is_builtin_prototype
            || !shape.all_indices_writable
            || shape.len() != 1
            || shape.key_at(0) != Some("length")
            || (!replacements.is_empty()
                && (!appended.is_empty()
                    || retained != (0..before as usize)
                    || replacements.iter().any(|&(index, _)| index >= before)))
        {
            return None;
        }
        if replacements.is_empty() {
            values.truncate(*head as usize + retained.end);
            *head += retained.start as u32;
            values.extend_from_slice(appended);
            if retained != (0..before as usize) {
                trim_numeric_prefix(values, head);
            }
            tags[0] = TaggedVal::from_smi(after as i32);
        } else {
            for &(index, value) in replacements {
                values[*head as usize + index as usize] = value;
            }
        }
        self.invalidate_view();
        Some(after)
    }

    /// Construct both the dense values and the sole ordinary property of a
    /// fresh array. Use the same final width as sequential pushes, including
    /// a numeric prefix widened by the last element. No overflow or object
    /// reference is valid in a predicted run of JSON primitives.
    pub(super) fn from_short_json_array(
        values: &[TaggedVal],
        length_shape: Arc<ShapeDescriptor>,
    ) -> Option<Self> {
        let len = u32::try_from(values.len()).ok()?;
        if len == 0
            || len > DENSE_INDEX_LIMIT
            || length_shape.len() != 1
            || length_shape.key_at(0) != Some("length")
            || !length_shape.is_array
            || length_shape.is_frozen
            || length_shape.is_builtin_prototype
        {
            return None;
        }
        let mut properties = Self::new();
        if values.iter().all(|tag| tag.is_smi()) {
            let mut numbers = Vec::with_capacity(values.len());
            for tag in values {
                numbers.push(tag.as_smi()?);
            }
            properties.dense_elems = DenseElems::PackedSmi(numbers, 0);
        } else if values.iter().all(|tag| tag.is_smi() || tag.is_f64()) {
            let mut numbers = Vec::with_capacity(values.len());
            for tag in values {
                let number = tag.to_number_f64()?;
                if number.is_nan() || tag_packed_f64(number) != *tag {
                    return None;
                }
                numbers.push(number);
            }
            properties.dense_elems = DenseElems::PackedF64(numbers, 0);
        } else {
            for tag in values {
                if let Some(number) = tag.as_f64() {
                    if number.is_nan() || tag_packed_f64(number) != *tag {
                        return None;
                    }
                } else if !tag.is_smi()
                    && !tag.is_inline_str()
                    && !tag.is_null()
                    && tag.as_bool().is_none()
                {
                    return None;
                }
            }
            properties.install_json_tags(values);
        }
        properties.init_array_length_shaped(len, Some(length_shape));
        Some(properties)
    }

    /// Install a complete scalar array on a fresh, unpublished JSON object.
    /// Refuse before touching the view or storage if any word needs a
    /// different representation. No element can reference the side table.
    pub(super) fn init_inline_json_array(&mut self, values: &[TaggedVal]) -> Option<(u64, u64)> {
        if !matches!(self.dense_elems, DenseElems::Empty)
            || values.is_empty()
            || values.len() > DENSE_INDEX_LIMIT as usize
            || values
                .iter()
                .any(|tag| !tag.is_inline_str() && !tag.is_null() && tag.as_bool().is_none())
        {
            return None;
        }
        self.install_json_tags(values);
        Some((0, self.dense_elems.estimated_bytes()))
    }

    /// The caller has validated every tag and the empty destination.
    fn install_json_tags(&mut self, values: &[TaggedVal]) {
        self.invalidate_view();
        if values.len() <= INLINE_DENSE_WORDS {
            let mut tags = [TaggedVal::UNDEFINED; INLINE_DENSE_WORDS];
            tags[..values.len()].copy_from_slice(values);
            self.dense_elems = DenseElems::InlineVal {
                len: values.len() as u8,
                tags,
            };
        } else {
            self.dense_elems
                .tagged_deque()
                .values
                .extend(values.iter().copied());
        }
    }

    /// Append a nonnumeric JSON tag without converting it through a
    /// temporary Value. Numeric inputs retain the ordinary SMI/F64 path.
    /// Return the element storage sizes, leaving names and length alone.
    #[inline]
    pub(super) fn append_inline_json_tag(
        &mut self,
        index: u32,
        tag: TaggedVal,
    ) -> Option<(u64, u64)> {
        if tag.as_object_id().is_none()
            && !tag.is_inline_str()
            && !tag.is_null()
            && tag.as_bool().is_none()
        {
            return None;
        }
        let delta = self.dense_elems.predict_inline_json_push(index)?;
        let before = self.dense_elems.estimated_bytes();
        self.invalidate_view();
        self.dense_elems.push_inline_tag(tag);
        let after = before.saturating_add(delta);
        debug_assert_eq!(self.dense_elems.estimated_bytes(), after);
        Some((before, after))
    }

    /// Append or overwrite a dense array index directly in `DenseElems`,
    /// falling back to `Sparse` only for holes, out-of-range gaps, or accessors.
    #[inline]
    pub fn overwrite_dense_index_ref(&mut self, index: u32, value: &Value) -> bool {
        if self.dense_elems.is_sparse() {
            return false;
        }
        self.invalidate_view();
        self.dense_elems.overwrite_existing_ref(index, value)
    }

    /// Only the removed indices need label, attribute and for-in cleanup.
    /// The physical packed span stays authoritative after front shifts.
    pub(super) fn index_keys_from(&self, first: u32) -> Vec<String> {
        if self.is_dense_sparse() {
            self.view().index_keys_from(first)
        } else {
            (first..self.dense_elems_len())
                .map(|index| index.to_string())
                .collect()
        }
    }

    /// Truncate dense array elements to `new_len` (O(1) on `Packed*`).
    pub fn truncate_dense_indices(&mut self, new_len: u32) {
        self.invalidate_view();
        if !self.dense_elems.is_sparse() {
            self.dense_elems.truncate(new_len as usize);
        } else if let OrdinaryProps::Fallback(map) = &mut self.ordinary {
            map.truncate_index_keys(new_len);
        }
    }

    /// True when `dense_elems` is actively holding packed elements (not `Empty`
    /// and not downgraded to `Sparse`).
    #[inline]
    pub fn is_dense_elems_active(&self) -> bool {
        !self.dense_elems.is_sparse() && !self.dense_elems.is_dense_empty()
    }

    /// True when `dense_elems` has downgraded to `Sparse`.
    #[inline]
    pub fn is_dense_sparse(&self) -> bool {
        self.dense_elems.is_sparse()
    }

    /// Number of packed elements currently stored in `dense_elems` (0 when empty
    /// or downgraded to `Sparse`).
    #[inline]
    pub fn dense_elems_len(&self) -> u32 {
        self.dense_elems.dense_len() as u32
    }

    /// Zero-materialization visitor over ordinary (non-index) properties when
    /// stored in `Empty`/`ShapedInline`/`ShapedOverflow`. Returns `false` if
    /// `ordinary` is `Fallback`.
    #[inline]
    pub fn try_for_each_ordinary_entry(&self, mut f: impl FnMut(&str, Value)) -> bool {
        match &self.ordinary {
            OrdinaryProps::Empty => true,
            OrdinaryProps::ShapedInline { shape, slots } => {
                for (k, &tv) in shape.keys.iter().zip(slots.iter()) {
                    f(
                        k.as_str(),
                        tv.try_to_scalar_value().unwrap_or(Value::Undefined),
                    );
                }
                true
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                for (k, &tv) in ov.shape.keys.iter().zip(ov.slots.iter()) {
                    f(k.as_str(), decode_tagged_with_overflow(tv, &ov.overflow));
                }
                true
            }
            OrdinaryProps::Fallback(_) => false,
        }
    }

    /// Zero-materialization visitor over shaped ordinary properties in exact
    /// `DISC-013` insertion order. Returns `None` if this carrier has dense
    /// indices or uses `Fallback`; otherwise invokes `f(key, value)` until it
    /// returns `false` and returns `Some(all_ok)`.
    #[inline]
    pub fn try_for_each_shaped_entry(
        &self,
        mut f: impl FnMut(&str, Value) -> bool,
    ) -> Option<bool> {
        if !self.dense_elems.is_dense_empty() || self.dense_elems.is_sparse() {
            return None;
        }
        match &self.ordinary {
            OrdinaryProps::Empty => Some(true),
            OrdinaryProps::ShapedInline { shape, slots } => {
                for (k, &tv) in shape.keys.iter().zip(slots.iter()) {
                    let val = tv.try_to_scalar_value().unwrap_or(Value::Undefined);
                    if !f(k.as_str(), val) {
                        return Some(false);
                    }
                }
                Some(true)
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                for (k, &tv) in ov.shape.keys.iter().zip(ov.slots.iter()) {
                    let val = decode_tagged_with_overflow(tv, &ov.overflow);
                    if !f(k.as_str(), val) {
                        return Some(false);
                    }
                }
                Some(true)
            }
            OrdinaryProps::Fallback(_) => None,
        }
    }

    /// Iterate ordinary `(key, value)` entries in exact `DISC-013` insertion order
    /// without allocating a `materialized_view`.
    pub fn ordinary_entries_owned(&self) -> Vec<(String, Value)> {
        match &self.ordinary {
            OrdinaryProps::Empty => Vec::new(),
            OrdinaryProps::ShapedInline { shape, slots } => shape
                .keys
                .iter()
                .zip(slots.iter())
                .map(|(k, &tv)| {
                    (
                        k.as_str().to_string(),
                        tv.try_to_scalar_value().unwrap_or(Value::Undefined),
                    )
                })
                .collect(),
            OrdinaryProps::ShapedOverflow(ov) => ov
                .shape
                .keys
                .iter()
                .zip(ov.slots.iter())
                .map(|(k, &tv)| {
                    (
                        k.as_str().to_string(),
                        decode_tagged_with_overflow(tv, &ov.overflow),
                    )
                })
                .collect(),
            OrdinaryProps::Fallback(map) => map
                .iter()
                .filter(|(k, _)| canonical_array_index(k).is_none())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// Iterate ordinary slot metadata `(key, slot_index, is_accessor)` without
    /// allocating a `materialized_view` (used by `ShapeTable::intern_plain_object`).
    pub fn ordinary_slot_meta(&self) -> Vec<(&str, usize, bool)> {
        match &self.ordinary {
            OrdinaryProps::Empty => Vec::new(),
            OrdinaryProps::ShapedInline { shape, .. } => shape
                .keys
                .iter()
                .enumerate()
                .map(|(slot, k)| (k.as_str(), slot, false))
                .collect(),
            OrdinaryProps::ShapedOverflow(ov) => ov
                .shape
                .keys
                .iter()
                .enumerate()
                .map(|(slot, k)| (k.as_str(), slot, false))
                .collect(),
            OrdinaryProps::Fallback(map) => map
                .ordinary_slot_entries()
                .into_iter()
                .map(|(name, slot, val)| (name, slot, matches!(val, Value::Accessor { .. })))
                .collect(),
        }
    }

    // -----------------------------------------------------------------------
    // Full OrderedStringMap<Value> compatibility API
    // -----------------------------------------------------------------------

    #[inline]
    pub fn is_plain_empty(&self) -> bool {
        self.dense_elems.is_dense_empty()
            && match &self.ordinary {
                OrdinaryProps::Empty => true,
                OrdinaryProps::ShapedInline { slots, .. } => slots.is_empty(),
                OrdinaryProps::ShapedOverflow(ov) => ov.slots.is_empty(),
                OrdinaryProps::Fallback(map) => map.is_plain_empty(),
            }
    }

    #[inline]
    pub fn reserve_plain_keys(&mut self, capacity: usize) {
        self.invalidate_view();
        match &mut self.ordinary {
            OrdinaryProps::Empty => {
                if capacity > 0 {
                    self.ordinary = OrdinaryProps::Fallback(Box::new(
                        OrderedStringMap::with_ordinary_capacity(capacity),
                    ));
                }
            }
            OrdinaryProps::ShapedInline { slots, .. } => slots.reserve(capacity),
            OrdinaryProps::ShapedOverflow(ov) => ov.slots.reserve(capacity),
            OrdinaryProps::Fallback(map) => map.reserve_plain_keys(capacity),
        }
    }

    #[inline]
    pub fn has_exact_only_keys(&self) -> bool {
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.has_exact_only_keys(),
            _ => false,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        let ord = match &self.ordinary {
            OrdinaryProps::Empty => 0,
            OrdinaryProps::ShapedInline { slots, .. } => slots.len(),
            OrdinaryProps::ShapedOverflow(ov) => ov.slots.len(),
            OrdinaryProps::Fallback(map) => map.len(),
        };
        ord.saturating_add(self.dense_elems.dense_len())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn exact_len(&self) -> usize {
        let ord = match &self.ordinary {
            OrdinaryProps::Empty => 0,
            OrdinaryProps::ShapedInline { slots, .. } => slots.len(),
            OrdinaryProps::ShapedOverflow(ov) => ov.slots.len(),
            OrdinaryProps::Fallback(map) => map.exact_len(),
        };
        ord.saturating_add(self.dense_elems.dense_len())
    }

    #[inline]
    pub fn exact_is_empty(&self) -> bool {
        self.exact_len() == 0
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        if let Some(index) = canonical_array_index(key) {
            if !self.dense_elems.is_sparse() {
                return (index as usize) < self.dense_elems.dense_len();
            }
            return match &self.ordinary {
                OrdinaryProps::Fallback(map) => map.get_index(index).is_some(),
                _ => false,
            };
        }
        match &self.ordinary {
            OrdinaryProps::Empty => false,
            OrdinaryProps::ShapedInline { shape, .. } => shape.slot_of(key).is_some(),
            OrdinaryProps::ShapedOverflow(ov) => ov.shape.slot_of(key).is_some(),
            OrdinaryProps::Fallback(map) => map.contains_key(key),
        }
    }

    #[inline]
    pub fn contains_exact_key(&self, key: &JsString) -> bool {
        if let Some(s) = key.as_str() {
            return self.contains_key(s);
        }
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.contains_exact_key(key),
            _ => false,
        }
    }

    /// Only the fallback map can hold accessor descriptors. Installing one
    /// on a shaped slot or packed index promotes that storage before the
    /// write. A [[Set]] descriptor check never needs the old data payload.
    #[inline]
    pub(super) fn get_exact_accessor(&self, key: &JsString) -> Option<&Value> {
        let OrdinaryProps::Fallback(map) = &self.ordinary else {
            return None;
        };
        let value = map.get_exact(key)?;
        matches!(value, Value::Accessor { .. }).then_some(value)
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&Value> {
        if !self.contains_key(key) {
            return None;
        }
        self.view().get(key)
    }

    #[inline]
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        if !self.contains_key(key) {
            return None;
        }
        if canonical_array_index(key).is_some() {
            return self.materialize_all_to_fallback_mut().get_mut(key);
        }
        self.ensure_ordinary_fallback_mut().get_mut(key)
    }

    #[inline]
    pub fn get_exact(&self, key: &JsString) -> Option<&Value> {
        if let Some(s) = key.as_str() {
            return self.get(s);
        }
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.get_exact(key),
            _ => None,
        }
    }

    #[inline]
    pub fn get_index(&self, index: u32) -> Option<&Value> {
        if !self.dense_elems.is_sparse() {
            if (index as usize) >= self.dense_elems.dense_len() {
                return None;
            }
            return self.view().get_index(index);
        }
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.get_index(index),
            _ => None,
        }
    }

    #[inline]
    pub fn get_index_mut(&mut self, index: u32) -> Option<&mut Value> {
        if !self.dense_elems.is_sparse() && (index as usize) >= self.dense_elems.dense_len() {
            return None;
        }
        self.materialize_all_to_fallback_mut().get_index_mut(index)
    }

    #[inline]
    pub fn replace_index(&mut self, index: u32, value: Value) -> Result<Value, Value> {
        self.invalidate_view();
        if !self.dense_elems.is_sparse() {
            if (index as usize) < self.dense_elems.dense_len() {
                return match self.dense_elems.set_existing_value(index, value) {
                    Ok(prev) => Ok(prev),
                    Err(v) => self
                        .materialize_all_to_fallback_mut()
                        .replace_index(index, v),
                };
            }
            return Err(value);
        }
        self.ensure_ordinary_fallback_mut()
            .replace_index(index, value)
    }

    #[inline]
    pub fn insert_index(&mut self, index: u32, value: Value) -> Option<Value> {
        self.invalidate_view();
        if !self.dense_elems.is_sparse() {
            let idx = index as usize;
            let len = self.dense_elems.dense_len();
            if idx < len {
                return match self.dense_elems.set_existing_value(index, value) {
                    Ok(prev) => Some(prev),
                    Err(v) => self
                        .materialize_all_to_fallback_mut()
                        .insert_index(index, v),
                };
            }
            if idx == len {
                return match self.dense_elems.push_value(value) {
                    Ok(()) => None,
                    Err(v) => self
                        .materialize_all_to_fallback_mut()
                        .insert_index(index, v),
                };
            }
            // Gap > len: monotonically widen DenseElems -> Sparse!
            return self
                .materialize_all_to_fallback_mut()
                .insert_index(index, value);
        }
        self.ensure_ordinary_fallback_mut()
            .insert_index(index, value)
    }

    #[inline]
    pub fn remove_index(&mut self, index: u32) -> Option<Value> {
        self.invalidate_view();
        if !self.dense_elems.is_sparse() {
            let idx = index as usize;
            let len = self.dense_elems.dense_len();
            if idx >= len {
                return None;
            }
            if idx == len - 1 {
                return self.dense_elems.pop_value();
            }
            // Interior delete creates a hole -> monotonically widen DenseElems -> Sparse!
            return self.materialize_all_to_fallback_mut().remove_index(index);
        }
        match &mut self.ordinary {
            OrdinaryProps::Fallback(map) => map.remove_index(index),
            _ => None,
        }
    }

    #[inline]
    pub fn ordinary_slot_of(&self, key: &str) -> Option<usize> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { shape, .. } => shape.slot_of(key),
            OrdinaryProps::ShapedOverflow(ov) => ov.shape.slot_of(key),
            OrdinaryProps::Fallback(map) => map.ordinary_slot_of(key),
        }
    }

    #[inline]
    pub fn get_ordinary_slot(&self, slot: usize) -> Option<&Value> {
        if slot >= self.ordinary_len() {
            return None;
        }
        if let OrdinaryProps::Fallback(map) = &self.ordinary {
            return map.get_ordinary_slot(slot);
        }
        self.view().get_ordinary_slot(slot)
    }

    #[inline]
    pub fn get_ordinary_slot_mut(&mut self, slot: usize) -> Option<&mut Value> {
        if slot >= self.ordinary_len() {
            return None;
        }
        self.ensure_ordinary_fallback_mut()
            .get_ordinary_slot_mut(slot)
    }

    #[inline]
    pub fn ordinary_key_at_slot(&self, slot: usize) -> Option<&str> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { shape, .. } => shape.key_at(slot),
            OrdinaryProps::ShapedOverflow(ov) => ov.shape.key_at(slot),
            OrdinaryProps::Fallback(map) => map.ordinary_key_at_slot(slot),
        }
    }

    #[inline]
    pub fn ordinary_len(&self) -> usize {
        match &self.ordinary {
            OrdinaryProps::Empty => 0,
            OrdinaryProps::ShapedInline { slots, .. } => slots.len(),
            OrdinaryProps::ShapedOverflow(ov) => ov.slots.len(),
            OrdinaryProps::Fallback(map) => map.ordinary_len(),
        }
    }

    #[inline]
    pub fn ordinary_slot_entries(&self) -> Vec<(&str, usize, &Value)> {
        if let OrdinaryProps::Fallback(map) = &self.ordinary {
            return map.ordinary_slot_entries();
        }
        self.view().ordinary_slot_entries()
    }

    #[inline]
    pub fn has_index_keys(&self) -> bool {
        if !self.dense_elems.is_sparse() {
            return !self.dense_elems.is_dense_empty();
        }
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.has_index_keys(),
            _ => false,
        }
    }

    #[inline]
    pub fn probe_index_key(&self, range: Range<u32>, backwards: bool) -> (Option<u32>, usize) {
        if !self.dense_elems.is_sparse() {
            let len = self.dense_elems.dense_len() as u32;
            let hi = range.end.min(len);
            if range.start >= hi {
                return (None, 0);
            }
            return (Some(if backwards { hi - 1 } else { range.start }), 0);
        }
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.probe_index_key(range, backwards),
            _ => (None, 0),
        }
    }

    #[inline]
    pub fn index_values(&self) -> impl Iterator<Item = &Value> {
        self.view().index_values()
    }

    pub fn shift_dense_index_values(&mut self, len: u32) -> Option<Value> {
        self.invalidate_view();
        if !self.dense_elems.is_sparse() {
            if self.dense_elems.dense_len() != len as usize || len == 0 {
                return None;
            }
            return self.dense_elems.take_value(true);
        }
        self.ensure_ordinary_fallback_mut()
            .shift_dense_index_values(len)
    }

    pub fn unshift_dense_index_values(
        &mut self,
        len: u32,
        items: Vec<Value>,
    ) -> Result<(), Vec<Value>> {
        self.splice_dense_index_values(len, 0, 0, items).map(drop)
    }

    /// One edit of a proved dense data range. In packed storage the
    /// surviving tags widen at most once. In an ordered queue the changed
    /// key charges are exactly the keys gained or lost at the high end.
    pub(super) fn dense_splice_delta(
        &self,
        len: u32,
        start: u32,
        delete: u32,
        items: &[Value],
    ) -> Option<(u64, u64)> {
        let end = start.checked_add(delete)?;
        if end > len {
            return None;
        }
        let keep = len - delete;
        if !self.is_dense_sparse() {
            if self.dense_elems_len() != len {
                return None;
            }
            let added = self.dense_elems.predict_growth(keep as usize, items)?;
            let released = self.dense_elems.range_release(start as usize..end as usize);
            return Some((released, added));
        }
        let new_len = keep.checked_add(u32::try_from(items.len()).ok()?)?;
        let key = |i| super::estimate_index_property_entry_bytes(i, 0);
        let mut released = InterpreterCore::saturating_sum((new_len..len).map(key));
        for i in start..end {
            released =
                released.saturating_add(InterpreterCore::estimate_value_bytes(self.get_index(i)?));
        }
        let added = InterpreterCore::saturating_sum((len..new_len).map(key)).saturating_add(
            InterpreterCore::saturating_sum(
                items.iter().map(InterpreterCore::estimate_value_bytes),
            ),
        );
        Some((released, added))
    }

    pub fn splice_dense_index_values(
        &mut self,
        len: u32,
        start: u32,
        delete_count: u32,
        items: Vec<Value>,
    ) -> Result<Vec<Value>, Vec<Value>> {
        if self.is_dense_sparse() {
            return self
                .ensure_ordinary_fallback_mut()
                .splice_dense_index_values(len, start, delete_count, items);
        }
        if self.dense_elems_len() != len {
            return Err(items);
        }
        self.invalidate_view();
        self.dense_elems
            .splice_values(start as usize, delete_count as usize, items)
    }

    #[inline]
    pub fn insert_new_ordinary_unchecked(&mut self, key: String, value: Value) -> usize {
        self.ensure_ordinary_fallback_mut()
            .insert_new_ordinary_unchecked(key, value)
    }

    #[inline]
    pub fn insert_new_ordinary_shared_unchecked(
        &mut self,
        key: Arc<String>,
        value: Value,
    ) -> usize {
        self.ensure_ordinary_fallback_mut()
            .insert_new_ordinary_shared_unchecked(key, value)
    }

    #[inline]
    pub fn insert_new_ordinary_static_unchecked(
        &mut self,
        key: &'static String,
        value: Value,
    ) -> usize {
        self.invalidate_view();
        if key.as_str() == "length"
            && matches!(self.ordinary, OrdinaryProps::Empty)
            && let Value::Int(n) = value
            && let Ok(len_u32) = u32::try_from(n)
        {
            return self.init_array_length_shaped(len_u32, None);
        }
        self.ensure_ordinary_fallback_mut()
            .insert_new_ordinary_static_unchecked(key, value)
    }

    #[inline]
    pub fn insert(&mut self, key: String, value: Value) -> Option<Value> {
        self.invalidate_view();
        if matches!(value, Value::Accessor { .. }) {
            return self.materialize_all_to_fallback_mut().insert(key, value);
        }
        if let Some(index) = canonical_array_index(&key) {
            return self.insert_index(index, value);
        }
        // In-place overwrite on shaped objects preserves ShapeSlots!
        if let Some(slot) = self.ordinary_slot_of(&key) {
            let prev = self.get_ordinary_slot_value(slot);
            match self.overwrite_ordinary_slot_value(slot, value) {
                Ok(()) => return prev,
                Err(val) => return self.ensure_ordinary_fallback_mut().insert(key, val),
            }
        }
        if key == "length"
            && matches!(self.ordinary, OrdinaryProps::Empty)
            && let Value::Int(n) = value
            && let Ok(len_u32) = u32::try_from(n)
            && i32::try_from(len_u32).is_ok()
        {
            self.init_array_length_shaped(len_u32, None);
            return None;
        }
        self.ensure_ordinary_fallback_mut().insert(key, value)
    }

    #[inline]
    pub fn insert_exact(&mut self, key: JsString, value: Value) -> Option<Value> {
        if matches!(value, Value::Accessor { .. }) {
            return self
                .materialize_all_to_fallback_mut()
                .insert_exact(key, value);
        }
        if let Some(s) = key.as_str() {
            if let Some(index) = canonical_array_index(s) {
                return self.insert_index(index, value);
            }
            if let Some(slot) = self.ordinary_slot_of(s) {
                let prev = self.get_ordinary_slot_value(slot);
                match self.overwrite_ordinary_slot_value(slot, value) {
                    Ok(()) => return prev,
                    Err(val) => return self.ensure_ordinary_fallback_mut().insert_exact(key, val),
                }
            }
        }
        self.ensure_ordinary_fallback_mut().insert_exact(key, value)
    }

    #[inline]
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        self.invalidate_view();
        if let Some(index) = canonical_array_index(key) {
            return self.remove_index(index);
        }
        if !self.contains_key(key) {
            return None;
        }
        self.ensure_ordinary_fallback_mut().remove(key)
    }

    #[inline]
    pub fn remove_exact(&mut self, key: &JsString) -> Option<Value> {
        if let Some(s) = key.as_str() {
            return self.remove(s);
        }
        match &mut self.ordinary {
            OrdinaryProps::Fallback(map) => {
                self.materialized_view.take();
                map.remove_exact(key)
            }
            _ => None,
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.invalidate_view();
        self.ordinary = OrdinaryProps::Empty;
        self.dense_elems = DenseElems::Empty;
    }

    pub fn retain<F>(&mut self, keep: F)
    where
        F: FnMut(&String, &mut Value) -> bool,
    {
        self.materialize_all_to_fallback_mut().retain(keep);
    }

    #[inline]
    pub fn normalize_data_only_exact_sidecars(&mut self) -> bool {
        match &mut self.ordinary {
            OrdinaryProps::Fallback(map) => {
                self.materialized_view.take();
                map.normalize_data_only_exact_sidecars()
            }
            _ => false,
        }
    }

    pub fn exact_keys(&self) -> Vec<JsString> {
        let mut out = Vec::with_capacity(self.exact_len());
        if !self.dense_elems.is_sparse() {
            for i in 0..self.dense_elems.dense_len() {
                out.push(JsString::from(i.to_string()));
            }
        }
        match &self.ordinary {
            OrdinaryProps::Empty => {}
            OrdinaryProps::ShapedInline { shape, .. } => {
                for key in shape.keys.iter() {
                    out.push(JsString::from(key.as_str()));
                }
            }
            OrdinaryProps::ShapedOverflow(ov) => {
                for key in ov.shape.keys.iter() {
                    out.push(JsString::from(key.as_str()));
                }
            }
            OrdinaryProps::Fallback(map) => {
                out.extend(map.exact_keys());
            }
        }
        out
    }

    #[inline]
    pub fn exact_entries(&self) -> Vec<(JsString, &Value)> {
        self.view().exact_entries()
    }

    #[inline]
    pub fn all_data_values(&self) -> impl Iterator<Item = &Value> {
        self.view().all_data_values()
    }

    #[inline]
    pub fn well_formed_data_entries(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.view().well_formed_data_entries()
    }

    #[inline]
    pub fn exact_only_data_entries(&self) -> impl Iterator<Item = (&JsString, &Value)> {
        static EMPTY_MAP: OnceLock<OrderedStringMap<Value>> = OnceLock::new();
        let map = match &self.ordinary {
            OrdinaryProps::Fallback(m) => m.as_ref(),
            _ => EMPTY_MAP.get_or_init(OrderedStringMap::new),
        };
        map.exact_only_data_entries()
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.view().keys()
    }

    #[inline]
    pub fn insertion_key_at(&self, position: usize) -> Option<&String> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { shape, .. } => shape.key_string_at(position),
            OrdinaryProps::ShapedOverflow(ov) => ov.shape.key_string_at(position),
            OrdinaryProps::Fallback(map) => map.insertion_key_at(position),
        }
    }

    #[inline]
    pub fn insertion_key_position(&self, key: &str) -> Option<usize> {
        match &self.ordinary {
            OrdinaryProps::Empty => None,
            OrdinaryProps::ShapedInline { shape, .. } => shape.slot_of(key),
            OrdinaryProps::ShapedOverflow(ov) => ov.shape.slot_of(key),
            OrdinaryProps::Fallback(map) => map.insertion_key_position(key),
        }
    }

    #[inline]
    pub fn values(&self) -> impl Iterator<Item = &Value> {
        self.view().values()
    }

    #[inline]
    pub fn iter(&self) -> frankenengine_core::object_model::OrderedStringMapIter<'_, Value> {
        self.view().iter()
    }

    // Symbol property delegation (always stored in Fallback when present)
    #[inline]
    pub fn baseline_symbol_property(
        &self,
        symbol: CoreSymbolId,
    ) -> Option<&BaselineSymbolProperty<Value>> {
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.baseline_symbol_property(symbol),
            _ => None,
        }
    }

    #[inline]
    pub fn baseline_symbol_properties(
        &self,
    ) -> impl Iterator<Item = (CoreSymbolId, &BaselineSymbolProperty<Value>)> {
        static EMPTY_MAP: OnceLock<OrderedStringMap<Value>> = OnceLock::new();
        let map = match &self.ordinary {
            OrdinaryProps::Fallback(m) => m.as_ref(),
            _ => EMPTY_MAP.get_or_init(OrderedStringMap::new),
        };
        map.baseline_symbol_properties()
    }

    #[inline]
    pub fn baseline_symbol_key_order(&self) -> &[CoreSymbolId] {
        match &self.ordinary {
            OrdinaryProps::Fallback(map) => map.baseline_symbol_key_order(),
            _ => &[],
        }
    }

    #[inline]
    pub fn insert_baseline_symbol_property(
        &mut self,
        symbol: CoreSymbolId,
        property: BaselineSymbolProperty<Value>,
    ) -> Option<BaselineSymbolProperty<Value>> {
        self.ensure_ordinary_fallback_mut()
            .insert_baseline_symbol_property(symbol, property)
    }

    #[inline]
    pub fn remove_baseline_symbol_property(
        &mut self,
        symbol: CoreSymbolId,
    ) -> Option<BaselineSymbolProperty<Value>> {
        match &mut self.ordinary {
            OrdinaryProps::Fallback(map) => {
                self.materialized_view.take();
                map.remove_baseline_symbol_property(symbol)
            }
            _ => None,
        }
    }

    #[inline]
    pub fn restore_baseline_symbol_property(
        &mut self,
        symbol: CoreSymbolId,
        property: BaselineSymbolProperty<Value>,
        position: usize,
    ) {
        self.ensure_ordinary_fallback_mut()
            .restore_baseline_symbol_property(symbol, property, position);
    }
}

impl From<OrderedStringMap<Value>> for ObjectProperties {
    fn from(map: OrderedStringMap<Value>) -> Self {
        if map.is_plain_empty() {
            return Self::new();
        }
        if map.has_index_keys() {
            return Self {
                ordinary: OrdinaryProps::Fallback(Box::new(map)),
                dense_elems: DenseElems::Sparse,
                materialized_view: OnceLock::new(),
            };
        }
        Self {
            ordinary: OrdinaryProps::Fallback(Box::new(map)),
            dense_elems: DenseElems::Empty,
            materialized_view: OnceLock::new(),
        }
    }
}

impl<'a> IntoIterator for &'a ObjectProperties {
    type Item = (&'a String, &'a Value);
    type IntoIter = frankenengine_core::object_model::OrderedStringMapIter<'a, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for ObjectProperties {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len()
            || self.exact_len() != other.exact_len()
            || self.baseline_symbol_key_order() != other.baseline_symbol_key_order()
        {
            return false;
        }
        if self.is_plain_empty() && other.is_plain_empty() {
            return true;
        }
        // Fast path when both are purely dense numeric arrays of identical kind.
        let fast_indices_equal = match (&self.dense_elems, &other.dense_elems) {
            (DenseElems::PackedSmi(a, i), DenseElems::PackedSmi(b, j)) => {
                Some(a[*i as usize..] == b[*j as usize..])
            }
            (DenseElems::PackedF64(a, i), DenseElems::PackedF64(b, j)) => {
                let a = &a[*i as usize..];
                let b = &b[*j as usize..];
                Some(a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.to_bits() == y.to_bits()))
            }
            (DenseElems::Empty, DenseElems::Empty) => Some(true),
            _ => None,
        };
        if let Some(true) = fast_indices_equal
            && let (
                OrdinaryProps::ShapedInline {
                    shape: sa,
                    slots: va,
                },
                OrdinaryProps::ShapedInline {
                    shape: sb,
                    slots: vb,
                },
            ) = (&self.ordinary, &other.ordinary)
            && (Arc::ptr_eq(sa, sb) || sa.keys == sb.keys)
        {
            return va[..] == vb[..];
        }
        if let Some(false) = fast_indices_equal {
            return false;
        }
        // Representation-independent canonical comparison.
        self.view() == other.view()
    }
}

impl Eq for ObjectProperties {}

impl FromIterator<(String, Value)> for ObjectProperties {
    fn from_iter<T: IntoIterator<Item = (String, Value)>>(iter: T) -> Self {
        let mut props = Self::new();
        for (k, v) in iter {
            props.insert(k, v);
        }
        props
    }
}

impl Serialize for ObjectProperties {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.view().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ObjectProperties {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = OrderedStringMap::<Value>::deserialize(deserializer)?;
        Ok(Self::from(map))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_shape(keys: &[&str]) -> Arc<ShapeDescriptor> {
        let id = keys.len() as u32;
        ShapeDescriptor::new(
            id,
            (id > 1).then(|| id - 1),
            ShapeDescriptorFlags {
                is_array: false,
                is_frozen: false,
                is_builtin_prototype: false,
                all_indices_writable: true,
            },
            keys.iter().map(|k| Arc::new((*k).into())).collect(),
            vec![SHAPE_FLAG_DEFAULT_DATA; keys.len()],
        )
    }

    #[test]
    fn dictionary_slot_reads_borrow_and_static_writes_refresh_the_combined_view() {
        let text = Value::str("a string that cannot fit in a tagged word");
        let child = Value::Object(super::super::ObjectId(17));
        let mut props = ObjectProperties::with_ordinary_capacity(2);
        assert_eq!(props.insert("first".into(), Value::Int(7)), None);
        assert_eq!(props.insert("other".into(), text.clone()), None);
        assert_eq!(props.insert_index(0, Value::Int(23)), None);
        assert_eq!(props.view().get("first"), Some(&Value::Int(7)));
        assert!(props.is_materialized_view_cached());
        let OrdinaryProps::Fallback(map) = &props.ordinary else {
            panic!("expected dictionary properties");
        };
        for slot in 0..2 {
            let Some(Cow::Borrowed(live)) = props.read_ordinary_slot(slot) else {
                panic!("slot {slot} was copied");
            };
            assert!(std::ptr::eq(live, map.get_ordinary_slot(slot).unwrap()));
        }
        assert!(props.read_ordinary_slot(2).is_none());
        assert!(props.overwrite_ordinary_slot_static_ref(0, &child));
        assert!(!props.is_materialized_view_cached());
        assert_eq!(props.view().get("first"), Some(&child));
        assert_eq!(props.view().get("0"), Some(&Value::Int(23)));
        assert!(!props.overwrite_ordinary_slot_static_ref(1, &child));
        assert!(!props.overwrite_ordinary_slot_static_ref(0, &text));
        assert!(!props.overwrite_ordinary_slot_static_ref(2, &Value::Bool(true)));
        assert_eq!(props.read_ordinary_slot(0).as_deref(), Some(&child));
        assert_eq!(props.read_ordinary_slot(1).as_deref(), Some(&text));

        let shaped = ObjectProperties::from_shaped_batch(
            data_shape(&["first", "other"]),
            &[("first", child.clone()), ("other", text.clone())],
        )
        .unwrap();
        assert_eq!(shaped.read_ordinary_slot(0).as_deref(), Some(&child));
        assert_eq!(shaped.read_ordinary_slot(1).as_deref(), Some(&text));
        assert!(shaped.read_ordinary_slot(2).is_none());
        assert!(!shaped.is_materialized_view_cached());
    }

    #[test]
    fn shaped_slots_spill_once_and_keep_only_the_occupied_prefix_observable() {
        let keys = ["b", "a", "child", "d", "e", "f", "g", "h", "i", "j"];
        let values = [
            Value::Int(7),
            Value::Float(Float64::new(-0.0)),
            Value::Object(super::super::ObjectId(17)),
            Value::Bool(false),
            Value::Undefined,
            Value::Str("six123".into()),
            Value::Null,
            Value::Int(i64::from(u32::MAX)),
            Value::Float(Float64::new(1.25)),
            Value::Int(-9),
        ];
        let mut props = ObjectProperties::new();
        let mut tags = vec![];
        for (i, value) in values.iter().enumerate() {
            let shape = data_shape(&keys[..=i]);
            assert_eq!(
                props.push_shaped_slot(Arc::clone(&shape), value.clone()),
                Ok(i)
            );
            tags.push(try_encode_lossless_inline_tagged(value).unwrap());
            let mut batch = ObjectProperties::new();
            assert_eq!(batch.init_shaped_inline(shape, &tags), Ok(i));
            for obj in [&props, &batch] {
                let OrdinaryProps::ShapedInline { slots, .. } = &obj.ordinary else {
                    panic!("unexpected storage for slot {i}");
                };
                assert_eq!(matches!(slots, ShapeWords::Inline { .. }), i < 3);
                assert_eq!(obj.ordinary_estimated_bytes(), 8 * (i as u64 + 1));
                assert_eq!(obj.get_ordinary_slot_value(i + 1), None);
                for (j, expected) in values[..=i].iter().enumerate() {
                    assert_eq!(obj.get_ordinary_slot_value(j).as_ref(), Some(expected));
                }
                let mut roots = vec![];
                obj.visit_gc_roots_with(
                    &mut roots,
                    |v, tag| v.push(tag),
                    |_, _| panic!("unexpected overflow"),
                );
                assert_eq!(roots, tags);
                assert!(!obj.is_materialized_view_cached());
            }
            assert_eq!(props, batch);
            batch.reserve_plain_keys(16);
            assert!(matches!(
                batch.ordinary,
                OrdinaryProps::ShapedInline {
                    slots: ShapeWords::Grow(_),
                    ..
                }
            ));
            assert_eq!(props, batch);
            assert_eq!(props.estimated_bytes(), batch.estimated_bytes());
        }
    }

    #[test]
    fn shaped_slots_cover_array_length_overflow_mutation_and_dictionary_conversion() {
        let mut array = ObjectProperties::new();
        assert_eq!(array.init_array_length_shaped(2, None), 0);
        assert!(matches!(
            array.ordinary,
            OrdinaryProps::ShapedInline {
                slots: ShapeWords::Inline { len: 1, .. },
                ..
            }
        ));
        assert_eq!(array.get_ordinary_slot_value(0), Some(Value::Int(2)));

        let keys = ["z", "a", "k", "m"];
        let long = Value::Str("outside the tag".into());
        let child = Value::Object(super::super::ObjectId(42));
        let mut p = ObjectProperties::from_shaped_batch(
            data_shape(&keys[..2]),
            &[("z", child.clone()), ("a", Value::Int(7))],
        )
        .unwrap();
        let original = p.clone();
        assert_eq!(p.get("a"), Some(&Value::Int(7)));
        assert!(p.is_materialized_view_cached());
        p.overwrite_ordinary_slot_value(1, long.clone()).unwrap();
        assert!(!p.is_materialized_view_cached());
        assert_eq!(original.get_ordinary_slot_value(1), Some(Value::Int(7)));
        let direct = ObjectProperties::from_shaped_batch(
            data_shape(&keys[..2]),
            &[("z", child.clone()), ("a", long.clone())],
        )
        .unwrap();
        assert_eq!(p, direct);
        assert_eq!(
            p.push_shaped_slot(data_shape(&keys[..3]), Value::Bool(true)),
            Ok(2)
        );
        let OrdinaryProps::ShapedOverflow(ov) = &p.ordinary else {
            panic!("missing overflow")
        };
        assert!(matches!(ov.slots, ShapeWords::Inline { len: 3, .. }));
        assert_eq!(p.push_shaped_slot(data_shape(&keys), Value::Int(4)), Ok(3));
        let OrdinaryProps::ShapedOverflow(ov) = &p.ordinary else {
            panic!("lost overflow")
        };
        assert!(matches!(ov.slots, ShapeWords::Grow(_)));
        let mut visited = vec![];
        p.visit_gc_roots_with(
            &mut visited,
            |v, tag| v.push(tag.try_to_scalar_value().unwrap()),
            |v, value| v.push(value.clone()),
        );
        assert_eq!(
            visited,
            [child, Value::Bool(true), Value::Int(4), long.clone()]
        );
        assert_eq!(p.exact_keys(), keys.map(JsString::from));
        assert_eq!(
            p.ordinary_estimated_bytes(),
            4 * 8 + 32 + InterpreterCore::estimate_value_bytes(&long)
        );
        let wire = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<ObjectProperties>(&wire).unwrap(), p);
        assert_eq!(p.remove("a"), Some(long));
        assert_eq!(p.exact_keys(), ["z", "k", "m"].map(JsString::from));
        assert_eq!(p.get("k"), Some(&Value::Bool(true)));
        assert_eq!(p.get("a"), None);
    }

    #[test]
    fn dense_elems_inline_tags_retain_only_live_roots_and_spill_once() {
        use super::super::ObjectId;
        let a = Value::Object(ObjectId(17));
        let b = Value::Object(ObjectId(29));
        let roots = |dense: &DenseElems| {
            let mut ids = Vec::new();
            dense.visit_gc_roots_with(
                &mut ids,
                |ids, tag| ids.extend(tag.as_object_id()),
                |ids, value| {
                    if let Value::Object(id) = value {
                        ids.push(*id);
                    }
                },
            );
            ids
        };
        let mut dense = DenseElems::default();
        for (index, value) in [a.clone(), b.clone(), a.clone()].into_iter().enumerate() {
            assert_eq!(dense.predict_push_delta(&value), Some(8));
            dense.push_value(value.clone()).unwrap();
            assert!(matches!(dense, DenseElems::InlineVal { .. }));
            assert_eq!(dense.kind(), DenseElementKind::PackedVal);
            assert_eq!(dense.estimated_bytes(), 8 * (index as u64 + 1));
            assert_eq!(dense.get_value(index as u32), Some(value));
            assert_eq!(dense.get_tagged(index as u32 + 1), None);
        }
        assert_eq!(roots(&dense), [ObjectId(17), ObjectId(29), ObjectId(17)]);
        assert_eq!(dense.take_value(true), Some(a.clone()));
        assert_eq!(roots(&dense), [ObjectId(29), ObjectId(17)]);
        assert_eq!(dense.pop_value(), Some(a.clone()));
        assert_eq!(roots(&dense), [ObjectId(29)]);
        assert_eq!(dense.set_existing_value(0, a.clone()), Ok(b.clone()));
        assert!(dense.overwrite_existing_ref_same_kind(0, &b));
        assert!(!dense.overwrite_existing_ref(0, &Value::str("outside")));
        assert_eq!(roots(&dense), [ObjectId(29)]);
        dense.truncate(0);
        assert_eq!(dense.kind(), DenseElementKind::PackedVal);
        assert!(roots(&dense).is_empty());
        assert_eq!(dense.pop_value(), None);
        assert_eq!(dense.estimated_bytes(), 0);

        let zero = Value::Float(Float64::new(-0.0));
        let values = [Value::str("abcdef"), zero, a, b];
        for value in &values {
            dense.push_value(value.clone()).unwrap();
        }
        assert!(matches!(dense, DenseElems::PackedVal(_)));
        assert_eq!(dense.estimated_bytes(), 32);
        assert_eq!(roots(&dense), [ObjectId(17), ObjectId(29)]);
        let Some(Value::Float(n)) = dense.get_value(1) else {
            panic!("lost signed zero");
        };
        assert_eq!(n.0.to_bits(), (-0.0_f64).to_bits());
        assert_eq!(dense.drain_into_sparse(), values);
        assert!(dense.is_sparse());
        assert!(roots(&dense).is_empty());
    }

    #[test]
    fn dense_elems_inline_splice_and_overflow_match_vector_and_byte_deltas() {
        let original = [Value::str("q"), Value::Bool(true), Value::Null];
        let mut props = ObjectProperties::new();
        for (i, value) in original.iter().enumerate() {
            props.insert_index(i as u32, value.clone());
        }
        assert!(matches!(props.dense_elems, DenseElems::InlineVal { .. }));
        let old_bytes = props.estimated_bytes();
        for start in 0..=3_u32 {
            for delete in 0..=3 - start {
                for items in [
                    vec![],
                    vec![Value::Undefined],
                    vec![Value::Int(-123), Value::str("abc")],
                    vec![Value::str("a string stored out of line")],
                    vec![Value::Float(Float64::new(4_294_967_296.0))],
                ] {
                    let mut actual = props.clone();
                    let mut model = original.to_vec();
                    let expected: Vec<_> = model
                        .splice(start as usize..(start + delete) as usize, items.clone())
                        .collect();
                    let (released, added) =
                        actual.dense_splice_delta(3, start, delete, &items).unwrap();
                    assert_eq!(
                        actual.splice_dense_index_values(3, start, delete, items),
                        Ok(expected)
                    );
                    assert_eq!(actual.estimated_bytes(), old_bytes - released + added);
                    assert_eq!(actual.dense_elems_len() as usize, model.len());
                    assert_eq!(actual.dense_kind(), DenseElementKind::PackedVal);
                    let fallback = actual.fallback_bytes();
                    for (i, value) in model.iter().enumerate() {
                        assert_eq!(actual.get_index_value(i as u32).as_ref(), Some(value));
                    }
                    actual.materialize_all_to_fallback_mut();
                    assert_eq!(actual.estimated_bytes(), fallback);
                    for (i, value) in model.iter().enumerate() {
                        assert_eq!(actual.get_index(i as u32), Some(value));
                    }
                }
            }
        }

        let mut replaced = props.clone();
        let long = Value::str("1234567");
        let (old, new) = props.insert_delta("1", &long);
        assert_eq!(
            replaced.insert_index(1, long.clone()),
            Some(Value::Bool(true))
        );
        assert_eq!(replaced.estimated_bytes(), old_bytes - old + new);
        assert_eq!(replaced.get_index_value(1), Some(long));
        assert!(matches!(replaced.dense_elems, DenseElems::PackedVal(_)));
        let accessor = Value::Accessor {
            get: None,
            set: None,
        };
        assert!(
            props
                .dense_splice_delta(3, 0, 1, std::slice::from_ref(&accessor))
                .is_none()
        );
        assert!(props.dense_elems.set_existing_value(1, accessor).is_err());
        assert_eq!(props.dense_elems.drain_into_sparse(), original);
    }

    #[test]
    fn dense_elems_range_edits_match_vec_splice_across_widths_and_heads() {
        let minus_zero = Value::Float(Float64::new(-0.0));
        let mut props = ObjectProperties::new();
        let mut model = Vec::new();
        for i in 0..512_u32 {
            let items = vec![Value::Int(i64::from(i)), Value::Int(-i64::from(i))];
            let len = model.len() as u32;
            let before = props.estimated_bytes();
            let (old, next) = props.dense_splice_delta(len, 0, 0, &items).unwrap();
            props
                .unshift_dense_index_values(len, items.clone())
                .unwrap();
            model.splice(0..0, items);
            assert_eq!(props.estimated_bytes(), before - old + next);
            if i % 3 == 0 {
                assert_eq!(
                    props.shift_dense_index_values(len + 2),
                    Some(model.remove(0))
                );
            }
            assert!(matches!(&props.dense_elems,
                DenseElems::PackedSmi(values, head)
                    if (*head as usize) < model.len() && values.len() - *head as usize == model.len()
            ));
        }
        let mut seed = 113_u32;
        for step in 0..2048 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let len = model.len() as u32;
            let start = match step % 4 {
                0 => 0,
                1 => len,
                _ => seed % (len + 1),
            };
            let count = ((seed >> 7) % 7).min(len - start);
            let items: Vec<_> = (0..(seed >> 18) % 5)
                .map(|i| match step {
                    0..=127 => Value::Int(i64::from(i)),
                    128..=255 if i == 0 => minus_zero.clone(),
                    128..=255 => Value::Float(Float64::new(f64::from(i) + 0.25)),
                    _ if i == 0 => Value::Str("payload stored out of line".into()),
                    _ if i == 1 => Value::Object(super::super::ObjectId(step)),
                    _ => Value::Int(i64::from(seed)),
                })
                .collect();
            let before = props.estimated_bytes();
            let (old, next) = props.dense_splice_delta(len, start, count, &items).unwrap();
            let removed = props
                .splice_dense_index_values(len, start, count, items.clone())
                .unwrap();
            let expected: Vec<_> = model
                .splice(start as usize..(start + count) as usize, items)
                .collect();
            assert_eq!(removed, expected);
            assert_eq!(props.estimated_bytes(), before - old + next, "edit {step}");
            assert_eq!(props.dense_elems_len() as usize, model.len());
            assert!(!props.is_dense_sparse());
            assert!(!props.is_materialized_view_cached());
            for (i, expected) in model.iter().enumerate() {
                let actual = props.get_index_value(i as u32).unwrap();
                assert_eq!(&actual, expected, "edit {step} index {i}");
                if let Value::Float(n) = expected {
                    assert!(matches!(actual, Value::Float(v) if n.0.to_bits() == v.0.to_bits()));
                }
            }
        }
        let len = props.dense_elems_len();
        let bytes = props.estimated_bytes();
        for (start, count, value) in [
            (len + 1, 0, Value::Null),
            (len, 1, Value::Int(1)),
            (
                0,
                0,
                Value::Accessor {
                    get: None,
                    set: None,
                },
            ),
        ] {
            let items = vec![value];
            assert_eq!(props.dense_splice_delta(len, start, count, &items), None);
            assert_eq!(
                props.splice_dense_index_values(len, start, count, items.clone()),
                Err(items)
            );
            assert_eq!(props.estimated_bytes(), bytes);
            assert_eq!(props.dense_elems_len(), len);
        }
    }

    #[test]
    fn dense_elems_inline_text_charge_does_not_join_overflow_strings() {
        for (text, inline) in [
            ("", true),
            ("abc\0ef", true),
            ("1234567", false),
            ("é", false),
            ("🚀", false),
        ] {
            let value = Value::str(text);
            assert_eq!(try_encode_lossless_inline_tagged(&value).is_some(), inline);
        }
        let lone = Value::Str(JsString::from_code_units(&[0xd800]));
        assert!(try_encode_lossless_inline_tagged(&lone).is_none());
        for piece in ["a".repeat(1024), "é😀".repeat(300)] {
            let part = JsString::from(piece.as_str());
            let text = part.concat(&part);
            let value = Value::Str(text.clone());
            assert!(text.unjoined_concat_children().is_some());
            let bytes = InterpreterCore::estimate_value_bytes(&value);
            assert_eq!(shaped_entry_bytes(&value), 8 + 32 + bytes);
            assert!(try_encode_lossless_inline_tagged(&value).is_none());
            assert!(text.unjoined_concat_children().is_some());

            let mut props = ObjectProperties::new();
            let before = props.estimated_bytes();
            let expected = props.predict_dense_push_delta(&value, false).unwrap();
            props.insert_index(0, value);
            let after = props.estimated_bytes();
            assert_eq!(after, before + expected);
            let Some(Value::Str(stored)) = props.get_index(0) else {
                panic!("expected an overflow string");
            };
            assert!(stored.unjoined_concat_children().is_some());
            assert!(text.unjoined_concat_children().is_some());
            assert_eq!(stored.as_str().unwrap(), piece.repeat(2));
            assert_eq!(props.estimated_bytes(), after);
        }
    }

    #[test]
    fn dense_elems_short_json_arrays_reject_invalid_words_and_keep_numeric_widening() {
        let build = |values: &[TaggedVal]| {
            ObjectProperties::from_short_json_array(
                values,
                Arc::clone(static_array_length_descriptor()),
            )
        };
        let zero = TaggedVal::from_smi(0);
        let text = TaggedVal::from_inline_str("x").unwrap();
        assert!(build(&[]).is_none());
        for pair in [[text, zero], [zero, text]] {
            let props = build(&pair).unwrap();
            assert!(matches!(
                props.dense_elems,
                DenseElems::InlineVal { len: 2, .. }
            ));
            assert_eq!(props.dense_elems.estimated_bytes(), 16);
            assert_eq!(props.get_index_tagged(0), Some(pair[0]));
            assert_eq!(props.get_index_tagged(1), Some(pair[1]));
        }
        for pair in [
            [zero, TaggedVal::from_side_table(1)],
            [TaggedVal::UNDEFINED, zero],
            [text, TaggedVal::from_object_id(super::super::ObjectId(0))],
            [zero, TaggedVal::from_f64(1.0)],
            [TaggedVal::CANONICAL_NAN, text],
        ] {
            assert!(build(&pair).is_none());
        }
        assert!(
            ObjectProperties::from_short_json_array(&[zero], data_shape(&["length"])).is_none()
        );
        let mut props = build(&[zero, TaggedVal::from_smi(-9)]).unwrap();
        assert_eq!(props.dense_elems.estimated_bytes(), 8);
        assert_eq!(props.view().get("length"), Some(&Value::Int(2)));
        assert_eq!(
            props.insert_index(0, Value::Float(Float64::new(0.5))),
            Some(Value::Int(0))
        );
        assert_eq!(
            props.get_index_value(0),
            Some(Value::Float(Float64::new(0.5)))
        );
        assert_eq!(props.get_index_value(1), Some(Value::Int(-9)));
        assert_eq!(props.dense_elems.estimated_bytes(), 16);
    }

    #[test]
    fn dense_elems_json_batch_checks_all_words_before_changing_the_view() {
        let text = TaggedVal::from_inline_str("abcdef").unwrap();
        let mut props = ObjectProperties::new();
        let _ = props.view();
        assert_eq!(props.init_inline_json_array(&[]), None);
        for invalid in [
            TaggedVal::from_side_table(0),
            TaggedVal::UNDEFINED,
            TaggedVal::from_smi(42),
        ] {
            assert_eq!(props.init_inline_json_array(&[text, invalid]), None);
            assert_eq!(props.get_index_value(0), None);
            assert_eq!(props.dense_elems.estimated_bytes(), 0);
        }
        for len in 1..=8 {
            let mut props = props.clone();
            let mut expected = ObjectProperties::new();
            let tags = [text; 8];
            let _ = props.view();
            assert_eq!(
                props.init_inline_json_array(&tags[..len]),
                Some((0, 8 * len as u64))
            );
            for index in 0..len {
                expected.insert_index(index as u32, Value::str("abcdef"));
            }
            assert_eq!(props.view(), expected.view());
            assert_eq!(props.estimated_bytes(), expected.estimated_bytes());
            assert_eq!(props.init_inline_json_array(&[TaggedVal::NULL]), None);
            props.insert_index(len as u32, Value::str("longer string"));
            expected.insert_index(len as u32, Value::str("longer string"));
            assert_eq!(props.view(), expected.view());
            assert_eq!(props.estimated_bytes(), expected.estimated_bytes());
        }
        props.insert_index(7, Value::Bool(true));
        assert_eq!(props.init_inline_json_array(&[text]), None);
        assert_eq!(props.get_index_value(7), Some(Value::Bool(true)));
        assert_eq!(props.get_index_value(0), None);
    }

    #[test]
    fn dense_elems_inline_text_charge_matches_ordinary_storage_after_widening() {
        for prefix in [
            vec![],
            vec![Value::Int(17), Value::Int(3)],
            vec![Value::Float(Float64::new(-0.0)), Value::Int(7)],
            vec![Value::str("text in overflow"), Value::Bool(false)],
        ] {
            let mut props = ObjectProperties::new();
            for (index, value) in prefix.iter().enumerate() {
                props.insert_index(index as u32, value.clone());
            }
            let mut expected = props.clone();
            for (idx, text) in
                (prefix.len() as u32..).zip(["", "\0", "a", "123456", "\t\"\\", "end"])
            {
                let tag = TaggedVal::from_inline_str(text).unwrap();
                let start = expected.estimated_bytes();
                let charge = props.dense_elems.predict_inline_json_push(idx).unwrap();
                assert_eq!(
                    expected.predict_dense_push_delta(&Value::str(text), false),
                    Some(charge)
                );
                assert_eq!(props.append_inline_json_tag(idx + 1, tag), None);
                assert_eq!(
                    props.append_inline_json_tag(idx, TaggedVal::from_smi(4)),
                    None
                );
                assert_eq!(props.estimated_bytes(), start);
                let _ = props.view();
                expected.insert_index(idx, Value::str(text));
                let end = expected.estimated_bytes();
                assert_eq!(end - start, charge);
                assert_eq!(props.append_inline_json_tag(idx, tag), Some((start, end)));
                assert_eq!(props.estimated_bytes(), end);
                assert_eq!(props.view(), expected.view());
                assert_eq!(props.get_index_value(idx), Some(Value::str(text)));
            }
            assert_eq!(
                props
                    .dense_elems
                    .predict_inline_json_push(DENSE_INDEX_LIMIT),
                None
            );
        }
        let mut sparse = ObjectProperties::new();
        sparse.insert_index(7, Value::Int(1));
        let text = TaggedVal::from_inline_str("x").unwrap();
        assert_eq!(sparse.append_inline_json_tag(0, text), None);
        assert_eq!(sparse.get_index_value(7), Some(Value::Int(1)));
        assert_eq!(sparse.get_index_value(0), None);
    }

    #[test]
    fn dense_elems_packed_push_distinguishes_ic_length_from_read_only_length() {
        use super::super::{InterpreterConfig, PropertyAttributes, RuntimePropertyKey};

        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "packed-length");
        let shapes = (
            core.shape_table.empty_array_shape_id(),
            core.shape_table.dense_array_with_length_shape_id(),
        );
        let descriptor = core
            .shape_table
            .dense_array_with_length_descriptor()
            .unwrap();
        assert!(!descriptor.is_slot_writable(0));
        let heap = &mut core.heap.value;
        let id = heap.len();
        heap.push_plain_empty(None, None, true, shapes.0);
        heap.append_plain_dense_index_or_init(
            id,
            0,
            Value::Int(1),
            u64::MAX,
            Some(descriptor),
            shapes,
        )
        .unwrap();
        assert_eq!(
            heap.append_packed_array_element(id, 1, &Value::Int(2), 4, shapes.1),
            Some(4)
        );
        let obj = heap.get_mut(id).unwrap();
        assert_eq!(obj.properties.get_index_value(1), Some(Value::Int(2)));
        assert_eq!(obj.properties.get_ordinary_slot(0), Some(&Value::Int(2)));
        obj.property_attributes_mut().insert(
            RuntimePropertyKey::String("length".into()),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        );
        // Even a matching cached shape cannot override an explicit descriptor.
        heap.set_slot_shape_id(id, shapes.1);
        let before = heap.clone();
        assert_eq!(
            heap.append_packed_array_element(id, 2, &Value::Int(3), 4, shapes.1),
            None
        );
        assert!(*heap == before);
    }

    #[test]
    fn dense_elems_json_copy_rejects_external_edges_and_id_overflow() {
        use super::super::ObjectId;

        for prefix in [0, 7] {
            let mut props = ObjectProperties::new();
            for index in 0..prefix {
                props.insert_index(index, Value::str("overflow text"));
            }
            props.insert_index(prefix, Value::Object(ObjectId(41)));
            // Exercise the populated, materialized view too. The new one
            // must read its own slots after rebasing.
            let _ = props.view();
            assert!(props.copy_json_fields(40..41, 100).is_none());
            assert!(props.copy_json_fields(42..43, 100).is_none());
            assert!(props.copy_json_fields(40..42, u32::MAX).is_none());
            let copied = props.copy_json_fields(40..42, 100).unwrap();
            let key = prefix.to_string();
            assert_eq!(copied.view().get(&key), Some(&Value::Object(ObjectId(101))));
            assert_eq!(props.view().get(&key), Some(&Value::Object(ObjectId(41))));
            assert_eq!(copied.estimated_bytes(), props.estimated_bytes());
        }
    }

    #[test]
    fn dense_elems_json_object_tags_match_mixed_array_storage_and_refusals() {
        use super::super::ObjectId;

        for prefix in [
            vec![],
            vec![Value::Int(-3), Value::Int(7)],
            vec![Value::Float(Float64::new(-0.0))],
            vec![Value::str("a retained overflow string"), Value::Int(1)],
        ] {
            for first in [ObjectId(0), ObjectId(u32::MAX)] {
                let mut props = ObjectProperties::new();
                for (i, value) in prefix.iter().enumerate() {
                    props.insert_index(i as u32, value.clone());
                }
                let mut reference = props.clone();
                for (offset, (tag, value)) in [
                    (TaggedVal::from_object_id(first), Value::Object(first)),
                    (TaggedVal::NULL, Value::Null),
                    (TaggedVal::FALSE, Value::Bool(false)),
                    (TaggedVal::TRUE, Value::Bool(true)),
                    (
                        TaggedVal::from_object_id(ObjectId(73)),
                        Value::Object(ObjectId(73)),
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let index = (prefix.len() + offset) as u32;
                    let _ = props.view();
                    let before = reference.estimated_bytes();
                    for invalid in [
                        TaggedVal::UNDEFINED,
                        TaggedVal::from_smi(5),
                        TaggedVal::from_string_id(0),
                    ] {
                        assert_eq!(props.append_inline_json_tag(index, invalid), None);
                    }
                    assert_eq!(props.append_inline_json_tag(index + 1, tag), None);
                    assert_eq!(props.view(), reference.view());
                    let predicted = reference.predict_dense_push_delta(&value, false).unwrap();
                    reference.insert_index(index, value);
                    let after = reference.estimated_bytes();
                    assert_eq!(
                        props.append_inline_json_tag(index, tag),
                        Some((before, after))
                    );
                    assert_eq!(after, before + predicted);
                    assert_eq!(props.estimated_bytes(), after);
                    assert_eq!(props.view(), reference.view());
                }
            }
        }
    }

    #[test]
    fn dense_elems_preflight_matches_materialized_writes_and_deletes() {
        let inputs = [
            Value::Int(17),
            Value::Float(Float64::new(-0.0)),
            Value::Float(Float64::new(0.5)),
            Value::Int(i64::MAX),
            Value::Str("short".into()),
            Value::Str("not an inline string".into()),
            Value::Accessor {
                get: None,
                set: None,
            },
        ];
        let mut fixtures = vec![ObjectProperties::new()];
        for value in &inputs {
            let mut props = ObjectProperties::new();
            props.insert("length".into(), Value::Int(101));
            for i in 0..101 {
                props.insert_index(
                    i,
                    if i % 3 == 0 {
                        value.clone()
                    } else {
                        Value::Int(13)
                    },
                );
            }
            fixtures.push(props.clone());
            props.insert("extra".into(), Value::Str("named payload".into()));
            fixtures.push(props);
        }
        for props in fixtures {
            let start = props.estimated_bytes();
            let raw = props.to_ordered_string_map();
            assert_eq!(
                props.fallback_bytes(),
                InterpreterCore::estimate_raw_ordered_string_map_bytes(&raw)
            );
            for key in [
                "0",
                "1",
                "99",
                "100",
                "101",
                "104",
                "4294967295",
                "01",
                "length",
                "extra",
            ] {
                for value in &inputs {
                    let mut actual = props.clone();
                    let (released, acquired) = props.insert_delta(key, value);
                    actual.insert(key.to_string(), value.clone());
                    assert_eq!(
                        start - released + acquired,
                        actual.estimated_bytes(),
                        "insert {key} {value:?} in {:?}",
                        props.dense_kind()
                    );
                }
                let mut actual = props.clone();
                let delta = props.remove_delta(key);
                assert_eq!(actual.remove(key).is_some(), delta.is_some());
                let (released, acquired) = delta.unwrap_or_default();
                assert_eq!(
                    start - released + acquired,
                    actual.estimated_bytes(),
                    "delete {key} from {:?}",
                    props.dense_kind()
                );
            }
            for keep in [0, 1, 21, 64, 101, 110] {
                let mut actual = props.clone();
                let deleted: Vec<_> = (keep..101).map(|i| i.to_string()).collect();
                let released = props.truncation_release(keep, &deleted);
                actual.truncate_dense_indices(keep);
                assert_eq!(
                    start - released,
                    actual.estimated_bytes(),
                    "truncate {:?} to {keep}",
                    props.dense_kind()
                );
            }
            assert!(!props.is_materialized_view_cached());
        }
    }

    #[test]
    fn dense_elems_and_named_slots_preserve_first_overflow_through_growth() {
        let text = Value::Str(JsString::from_code_units(&[0x41, 0xD800, 0x42]));
        let second = Value::str("new payload");
        let mut props = ObjectProperties::new();
        assert_eq!(props.insert_index(0, text.clone()), None);
        assert_eq!(
            props.push_shaped_slot(data_shape(&["a"]), text.clone()),
            Ok(0)
        );
        let one = 8 + 32 + InterpreterCore::estimate_value_bytes(&text);
        assert_eq!(props.estimated_bytes(), 2 * one);
        let original = props.clone();
        let accessor = Value::Accessor {
            get: Some(Arc::new(Value::Function(7))),
            set: None,
        };
        assert_eq!(
            props.overwrite_ordinary_slot_value(0, accessor.clone()),
            Err(accessor)
        );
        assert_eq!(props, original);
        let roots = |p: &ObjectProperties| {
            let mut cells = Vec::new();
            p.visit_gc_roots_with(
                &mut cells,
                |_, _| panic!("unexpected inline tag"),
                |out, value| out.push(value.clone()),
            );
            cells
        };
        assert_eq!(roots(&props), [text.clone(), text.clone()]);
        let DenseElems::PackedVal(packed) = &props.dense_elems else {
            panic!("expected tagged array");
        };
        let OrdinaryProps::ShapedOverflow(named) = &props.ordinary else {
            panic!("expected tagged object");
        };
        assert!(matches!(&packed.overflow, OverflowValues::One(v) if v == &text));
        assert!(matches!(&named.overflow, OverflowValues::One(v) if v == &text));

        assert_eq!(props.insert_index(1, second.clone()), None);
        assert_eq!(
            props.push_shaped_slot(data_shape(&["a", "b"]), second.clone()),
            Ok(1)
        );
        let two = one + 8 + 32 + InterpreterCore::estimate_value_bytes(&second);
        assert_eq!(props.estimated_bytes(), 2 * two);
        assert_eq!(
            roots(&props),
            [text.clone(), second.clone(), text.clone(), second.clone()]
        );
        assert_eq!(props.get_index_value(0), Some(text.clone()));
        assert_eq!(props.get_ordinary_slot_value(1), Some(second));
        assert_eq!(roots(&original), [text.clone(), text]);
        let wire = serde_json::to_string(&props).unwrap();
        assert_eq!(
            serde_json::from_str::<ObjectProperties>(&wire).unwrap(),
            props
        );
    }

    #[test]
    fn dense_elems_and_named_slots_bound_retained_overflow_during_replacement() {
        let kept = Value::Str("the second slot stays out of line".into());
        let swapped = Value::Str("temporary payload in the first slot".into());
        let mut obj = ObjectProperties::new();
        for (i, value) in [Value::Null, kept.clone()].into_iter().enumerate() {
            let shape = ShapeDescriptor::new(
                (i + 1) as u32,
                (i != 0).then_some(1),
                ShapeDescriptorFlags {
                    is_array: false,
                    is_frozen: false,
                    is_builtin_prototype: false,
                    all_indices_writable: true,
                },
                ["x", "y"][..=i]
                    .iter()
                    .map(|k| Arc::new((*k).into()))
                    .collect(),
                vec![SHAPE_FLAG_DEFAULT_DATA; i + 1],
            );
            assert_eq!(obj.push_shaped_slot(shape, value.clone()), Ok(i));
            assert_eq!(obj.insert_index(i as u32, value), None);
        }
        let bytes = 16 + 32 + InterpreterCore::estimate_value_bytes(&kept);
        let mut prior = Value::Null;
        for i in 1..=1024 {
            obj.overwrite_ordinary_slot_value(0, swapped.clone())
                .unwrap();
            assert_eq!(obj.insert_index(0, swapped.clone()), Some(prior));
            prior = Value::Int(i);
            obj.overwrite_ordinary_slot_value(0, prior.clone()).unwrap();
            assert_eq!(obj.insert_index(0, prior.clone()), Some(swapped.clone()));
            let expected = bytes + 32 * (i as u64 % 2);
            assert_eq!(obj.ordinary_estimated_bytes(), expected);
            assert_eq!(obj.dense_elems_estimated_bytes(), expected);
            for (slot, expected) in [(0, &prior), (1, &kept)] {
                assert_eq!(obj.get_ordinary_slot_value(slot).as_ref(), Some(expected));
                assert_eq!(obj.get_index_value(slot as u32).as_ref(), Some(expected));
            }
        }
        assert!(obj.is_shaped());
        assert!(!obj.is_materialized_view_cached());
        // The last removal paid for compaction. Both surviving side-table
        // tags now refer to cell zero without a backing vector.
        let DenseElems::PackedVal(packed) = &obj.dense_elems else {
            panic!("lost packed array");
        };
        let OrdinaryProps::ShapedOverflow(named) = &obj.ordinary else {
            panic!("lost shaped record");
        };
        assert!(matches!(&packed.overflow, OverflowValues::One(v) if v == &kept));
        assert!(matches!(&named.overflow, OverflowValues::One(v) if v == &kept));
        assert_eq!(packed.values[1].as_side_table(), Some(0));
        assert_eq!(named.slots[1].as_side_table(), Some(0));
        obj.overwrite_ordinary_slot_value(1, Value::Bool(true))
            .unwrap();
        assert_eq!(obj.insert_index(1, Value::Undefined), Some(kept));
        assert_eq!(obj.estimated_bytes(), 32);
    }

    #[test]
    fn dense_elems_shift_preserves_indices_and_bounds_retained_storage() {
        const LEN: u32 = 131;
        for kind in [
            DenseElementKind::PackedSmi,
            DenseElementKind::PackedF64,
            DenseElementKind::PackedVal,
        ] {
            let element = |n: u32| match kind {
                DenseElementKind::PackedSmi => Value::Int(i64::from(n)),
                DenseElementKind::PackedF64 if n.is_multiple_of(9) => {
                    Value::Float(Float64::new(-0.0))
                }
                DenseElementKind::PackedF64 => Value::Float(Float64::new(f64::from(n) + 0.125)),
                _ if n.is_multiple_of(3) => Value::Object(super::super::ObjectId(n)),
                _ => Value::str(format!("a string in overflow {n}")),
            };
            let mut props = ObjectProperties::new();
            for n in 0..LEN {
                props.insert_index(n, element(n));
            }
            assert_eq!(props.shift_dense_index_values(LEN + 1), None);
            for n in 0..12 * LEN + 17 {
                assert_eq!(props.shift_dense_index_values(LEN), Some(element(n)));
                assert_eq!(props.insert_index(LEN - 1, element(n + LEN)), None);
                assert_eq!(props.dense_kind(), kind);
                assert_eq!(props.dense_elems_len(), LEN);
                for i in [0, 1, LEN / 2, LEN - 1] {
                    let expected = element(n + i + 1);
                    assert_eq!(props.get_index_value(i).as_ref(), Some(&expected));
                    if let Some(decoded) = props
                        .get_index_tagged(i)
                        .and_then(TaggedVal::try_to_scalar_value)
                    {
                        assert_eq!(decoded, expected);
                    }
                }
                assert_eq!(props.get_index_value(LEN), None);
                assert!(!props.is_materialized_view_cached());
                match &props.dense_elems {
                    DenseElems::PackedSmi(v, head) => {
                        assert!(v.len() < 2 * LEN as usize);
                        assert!(*head < LEN);
                        assert_eq!(props.dense_elems_estimated_bytes(), u64::from(LEN) * 4);
                    }
                    DenseElems::PackedF64(v, head) => {
                        assert!(v.len() < 2 * LEN as usize);
                        assert!(*head < LEN);
                        assert_eq!(props.dense_elems_estimated_bytes(), u64::from(LEN) * 8);
                    }
                    DenseElems::PackedVal(p) => {
                        assert!(p.overflow.len() <= 2 * LEN as usize);
                        let bytes: u64 = p
                            .overflow
                            .iter()
                            .map(|v| 32 + InterpreterCore::estimate_value_bytes(v))
                            .sum();
                        assert_eq!(p.overflow_bytes, bytes);
                        assert_eq!(
                            p.overflow
                                .iter()
                                .filter(|v| **v != Value::Undefined)
                                .count(),
                            p.live_overflow
                        );
                    }
                    _ => unreachable!(),
                }
            }
            let start = 12 * LEN + 17;
            let mut fresh = ObjectProperties::new();
            for n in 0..LEN {
                fresh.insert_index(n, element(start + n));
            }
            assert_eq!(props, fresh);
            assert_eq!(
                serde_json::to_vec(&props).unwrap(),
                serde_json::to_vec(&fresh).unwrap()
            );
            assert_eq!(props.remove_index(LEN - 1), Some(element(start + LEN - 1)));
            props.truncate_dense_indices(7);
            assert_eq!(props.dense_elems_len(), 7);
            assert_eq!(props.remove_index(3), Some(element(start + 3)));
            assert!(props.is_dense_sparse());
            for i in 0..7 {
                assert_eq!(
                    props.get_index_value(i),
                    (i != 3).then(|| element(start + i))
                );
            }
        }
    }

    #[test]
    fn dense_elems_offset_survives_writes_then_resets_on_widening() {
        let mut props = ObjectProperties::new();
        for i in 0..127 {
            props.insert_index(i, Value::Int(i64::from(i)));
        }
        for n in 0..29 {
            assert_eq!(
                props.shift_dense_index_values(127 - n),
                Some(Value::Int(i64::from(n)))
            );
        }
        assert!(props.overwrite_dense_index_ref_same_kind(0, &Value::Int(-3)));
        assert_eq!(props.insert_index(2, Value::Int(21)), Some(Value::Int(31)));
        let minus_zero = Value::Float(Float64::new(-0.0));
        assert_eq!(
            props.insert_index(3, minus_zero.clone()),
            Some(Value::Int(32))
        );
        assert_eq!(props.dense_kind(), DenseElementKind::PackedF64);
        assert_eq!(props.shift_dense_index_values(98), Some(Value::Int(-3)));
        assert!(props.overwrite_dense_index_ref(0, &Value::Float(Float64::new(0.25))));
        assert_eq!(
            props.insert_index(3, Value::Bool(true)),
            Some(Value::Int(33))
        );
        assert_eq!(props.dense_kind(), DenseElementKind::PackedVal);
        assert_eq!(
            props.get_index_value(0),
            Some(Value::Float(Float64::new(0.25)))
        );
        assert_eq!(props.get_index_value(1), Some(Value::Int(21)));
        assert_eq!(props.get_index_value(2), Some(minus_zero));
        assert_eq!(props.get_index_value(3), Some(Value::Bool(true)));
        assert_eq!(props.get_index_value(96), Some(Value::Int(126)));
        props.truncate_dense_indices(0);
        assert_eq!(props.dense_elems_estimated_bytes(), 0);
        assert_eq!(props.shift_dense_index_values(0), None);
    }

    #[test]
    fn dense_elems_short_numeric_prefix_widens_at_the_live_head() {
        use super::super::ObjectId;
        let id = ObjectId(17);
        for (prefix, delta) in [
            ([Value::Int(-4), Value::Int(i64::from(i32::MAX))], 16),
            ([Value::Int(7), Value::Float(Float64::new(-0.0))], 8),
            (
                [
                    Value::Float(Float64::new(0.25)),
                    Value::Int(MAX_SAFE_INTEGER),
                ],
                8,
            ),
        ] {
            let mut props = ObjectProperties::new();
            props.insert_index(0, Value::Int(99));
            props.insert_index(1, prefix[0].clone());
            props.insert_index(2, prefix[1].clone());
            assert_eq!(props.shift_dense_index_values(3), Some(Value::Int(99)));
            assert!(matches!(
                &props.dense_elems,
                DenseElems::PackedSmi(_, 1) | DenseElems::PackedF64(_, 1)
            ));
            let _ = props.view();
            let old = props.estimated_bytes();
            assert_eq!(old + delta, 24);
            assert_eq!(props.dense_elems.predict_inline_json_push(2), Some(delta));
            assert_eq!(
                props.append_inline_json_tag(2, TaggedVal::from_object_id(id)),
                Some((old, 24))
            );
            assert!(!props.is_materialized_view_cached());
            assert!(matches!(
                props.dense_elems,
                DenseElems::InlineVal { len: 3, .. }
            ));
            assert_eq!(props.get_index_value(2), Some(Value::Object(id)));
            let mut roots = vec![];
            props.dense_elems.visit_gc_roots_with(
                &mut roots,
                |roots, tag| roots.extend(tag.as_object_id()),
                |_, _| panic!("unneeded side table"),
            );
            assert_eq!(roots, [id]);
            assert_eq!(props.insert_index(3, Value::Bool(true)), None);
            assert!(matches!(props.dense_elems, DenseElems::PackedVal(_)));
            assert_eq!(props.estimated_bytes(), 32);
            for (i, original) in prefix.iter().enumerate() {
                let value = props.get_index_value(i as u32).unwrap();
                assert_eq!(&value, original);
                if let Value::Float(f) = original {
                    assert!(matches!(value, Value::Float(n) if n.0.to_bits() == f.0.to_bits()));
                }
            }
            assert_eq!(props.get_index_value(2), Some(Value::Object(id)));
            assert_eq!(props.get_index_value(3), Some(Value::Bool(true)));
        }
    }

    #[test]
    fn dense_elems_short_numeric_edits_keep_exact_variants_and_spill_only_when_needed() {
        let mut dense = DenseElems::Empty;
        dense.push_value(Value::Int(0)).unwrap();
        dense.push_value(Value::Int(-31)).unwrap();
        assert_eq!(dense.predict_push_delta(&Value::str("inline")), Some(16));
        dense.push_value(Value::str("inline")).unwrap();
        assert!(matches!(dense, DenseElems::InlineVal { len: 3, .. }));
        assert_eq!(dense.estimated_bytes(), 24);
        assert_eq!(dense.pop_value(), Some(Value::str("inline")));
        assert_eq!(dense.take_value(true), Some(Value::Int(0)));
        assert_eq!(dense.get_value(0), Some(Value::Int(-31)));
        assert_eq!(dense.kind(), DenseElementKind::PackedVal);

        let mut dense = DenseElems::Empty;
        dense.push_value(Value::Int(2)).unwrap();
        dense.push_value(Value::Int(8)).unwrap();
        let integral_float = Value::Float(Float64::new(1.0));
        assert_eq!(dense.overwrite_delta(1, &integral_float), (0, 8));
        assert_eq!(
            dense.set_existing_value(1, integral_float.clone()),
            Ok(Value::Int(8))
        );
        assert!(matches!(dense, DenseElems::InlineVal { len: 2, .. }));
        assert_eq!(dense.get_value(1), Some(integral_float));
        assert_eq!(dense.estimated_bytes(), 16);
        let long = Value::str("retained outside the tag");
        let expected = 16 + 32 + InterpreterCore::estimate_value_bytes(&long);
        assert_eq!(dense.set_existing_value(0, long.clone()), Ok(Value::Int(2)));
        assert!(matches!(dense, DenseElems::PackedVal(_)));
        assert_eq!(dense.estimated_bytes(), expected);
        assert_eq!(dense.get_value(0), Some(long));
        assert!(
            matches!(dense.get_value(1), Some(Value::Float(f)) if f.0.to_bits() == 1_f64.to_bits())
        );
    }

    #[test]
    fn dense_elems_short_numeric_splice_preserves_signed_zero_and_nan() {
        for (bits, inline) in [
            ((-0.0_f64).to_bits(), true),
            (CANONICAL_NAN_BITS, true),
            (CANONICAL_NAN_BITS | 23, false),
        ] {
            let mut props = ObjectProperties::new();
            props.insert_index(0, Value::Int(-1));
            props.insert_index(1, Value::Float(Float64(f64::from_bits(bits))));
            props.insert_index(2, Value::Int(7));
            let insert = vec![Value::Null];
            let before = props.estimated_bytes();
            let (old, next) = props.dense_splice_delta(3, 0, 1, &insert).unwrap();
            assert_eq!(
                props.splice_dense_index_values(3, 0, 1, insert).unwrap(),
                [Value::Int(-1)]
            );
            assert_eq!(props.estimated_bytes(), before - old + next);
            assert_eq!(
                matches!(props.dense_elems, DenseElems::InlineVal { .. }),
                inline
            );
            assert_eq!(props.get_index_value(0), Some(Value::Null));
            assert!(
                matches!(props.get_index_value(1), Some(Value::Float(n)) if n.0.to_bits() == bits)
            );
            assert_eq!(props.get_index_value(2), Some(Value::Int(7)));
        }
    }

    #[test]
    fn dense_elems_numeric_widening_preserves_the_original_value_and_bits() {
        let expected = [
            Value::Int(0),
            Value::Int(-1),
            Value::Int(i64::from(i32::MIN)),
            Value::Int(i64::from(i32::MAX)),
            Value::Float(Float64::new(-0.0)),
            Value::Float(Float64::new(0.125)),
            Value::Int(i64::from(i32::MAX) + 1),
            Value::Int(MIN_SAFE_INTEGER),
            Value::Int(MAX_SAFE_INTEGER),
            Value::Float(Float64::new(f64::INFINITY)),
        ];
        let mut elements = DenseElems::Empty;
        for value in &expected {
            elements.push_value(value.clone()).unwrap();
        }
        for kind in [DenseElementKind::PackedF64, DenseElementKind::PackedVal] {
            assert_eq!(elements.kind(), kind);
            for (index, original) in expected.iter().enumerate() {
                let tagged = elements.get_tagged(index as u32).unwrap();
                let decoded = tagged.try_to_scalar_value().unwrap();
                assert_eq!(elements.get_value(index as u32).as_ref(), Some(original));
                assert_eq!(&decoded, original);
                if let Value::Int(_) = original {
                    assert!(matches!(decoded, Value::Int(_)));
                } else if let Value::Float(value) = original {
                    assert!(
                        matches!(decoded, Value::Float(f) if f.0.to_bits() == value.0.to_bits())
                    );
                }
            }
            if kind == DenseElementKind::PackedF64 {
                elements.push_value(Value::Bool(true)).unwrap();
            }
        }
    }

    #[test]
    fn dense_elems_monotone_lattice_transitions_and_exact_neg_zero() {
        let mut elems = DenseElems::Empty;
        assert_eq!(elems.kind(), DenseElementKind::Empty);
        assert_eq!(elems.estimated_bytes(), 0);

        // Empty -> PackedSmi (4 B/elem)
        for i in 0..1024i64 {
            elems.push_value(Value::Int(i)).expect("push smi");
        }
        assert_eq!(elems.kind(), DenseElementKind::PackedSmi);
        assert_eq!(elems.dense_len(), 1024);
        assert_eq!(elems.estimated_bytes(), 1024 * 4);
        assert_eq!(elems.get_value(0), Some(Value::Int(0)));
        assert_eq!(elems.get_value(1023), Some(Value::Int(1023)));

        // -0.0 MUST widen PackedSmi -> PackedF64 and preserve negative zero sign bit
        elems
            .push_value(Value::Float(Float64::new(-0.0)))
            .expect("push -0.0");
        assert_eq!(elems.kind(), DenseElementKind::PackedF64);
        assert_eq!(elems.estimated_bytes(), 1025 * 8);
        match elems.get_value(1024) {
            Some(Value::Float(f)) => assert_eq!(f.0.to_bits(), (-0.0f64).to_bits()),
            other => panic!("expected Float(-0.0), got {other:?}"),
        }
        assert_eq!(elems.get_value(0), Some(Value::Int(0)));

        // Object handle widens PackedF64 -> PackedVal (8 B/elem, 0 overflow bytes)
        elems
            .push_value(Value::Object(super::super::ObjectId(7)))
            .expect("push object");
        assert_eq!(elems.kind(), DenseElementKind::PackedVal);
        assert_eq!(elems.estimated_bytes(), 1026 * 8);
        assert_eq!(
            elems.get_value(1025),
            Some(Value::Object(super::super::ObjectId(7)))
        );

        // Inline short string fits in 8-byte TaggedVal (0 overflow bytes)
        elems
            .push_value(Value::str("abc"))
            .expect("push inline short str");
        assert_eq!(elems.estimated_bytes(), 1027 * 8);
        assert_eq!(elems.get_value(1026), Some(Value::str("abc")));

        // Long string uses local overflow cleanly without widening to Sparse
        elems
            .push_value(Value::str("longer_than_six_bytes"))
            .expect("push overflow str");
        assert_eq!(elems.kind(), DenseElementKind::PackedVal);
        assert_eq!(
            elems.get_value(1027),
            Some(Value::str("longer_than_six_bytes"))
        );

        // Accessor rejects dense storage so caller widens to Sparse
        let acc = Value::Accessor {
            get: Some(Arc::new(Value::Function(1))),
            set: None,
        };
        assert!(elems.push_value(acc).is_err());

        // Truncate shrinks cleanly
        elems.truncate(10);
        assert_eq!(elems.dense_len(), 10);
        assert_eq!(elems.kind(), DenseElementKind::PackedVal);
        assert_eq!(elems.estimated_bytes(), 10 * 8);
    }

    #[test]
    fn object_properties_hole_delete_accessor_and_disc013_key_order() {
        let mut props = ObjectProperties::new();
        for i in 0..4 {
            assert_eq!(props.insert_index(i, Value::Int(i64::from(i * 10))), None);
        }
        assert_eq!(props.dense_kind(), DenseElementKind::PackedSmi);
        assert_eq!(props.estimated_bytes(), 16);

        // Tail pop keeps PackedSmi
        assert_eq!(props.remove_index(3), Some(Value::Int(30)));
        assert_eq!(props.dense_kind(), DenseElementKind::PackedSmi);
        assert_eq!(props.estimated_bytes(), 12);

        // Interior delete widens monotonically to Sparse leaving exact hole
        assert_eq!(props.remove_index(1), Some(Value::Int(10)));
        assert_eq!(props.dense_kind(), DenseElementKind::Sparse);
        assert_eq!(props.get_index_value(0), Some(Value::Int(0)));
        assert_eq!(props.get_index_value(1), None);
        assert_eq!(props.get_index_value(2), Some(Value::Int(20)));

        // Shaped object: 8 B/prop, DISC-013 order preserved across delete/re-add
        let mut obj = ObjectProperties::new();
        let plain_flags = ShapeDescriptorFlags {
            is_array: false,
            is_frozen: false,
            is_builtin_prototype: false,
            all_indices_writable: true,
        };
        let s1 = ShapeDescriptor::new(
            1,
            None,
            plain_flags,
            vec![Arc::new("b".into())],
            vec![SHAPE_FLAG_DEFAULT_DATA],
        );
        let s2 = ShapeDescriptor::new(
            2,
            Some(1),
            plain_flags,
            vec![Arc::new("b".into()), Arc::new("a".into())],
            vec![SHAPE_FLAG_DEFAULT_DATA, SHAPE_FLAG_DEFAULT_DATA],
        );
        assert_eq!(obj.push_shaped_slot(s1, Value::Int(1)), Ok(0));
        assert_eq!(obj.push_shaped_slot(s2, Value::Int(2)), Ok(1));
        assert_eq!(obj.estimated_bytes(), 16); // exact 8 B/prop!
        assert!(!obj.is_materialized_view_cached());
        assert_eq!(obj.insert_index(0, Value::Int(99)), None);
        assert_eq!(obj.estimated_bytes(), 20); // 16 + 4 B smi!

        // DISC-013 own-key order: ascending numeric index "0", then insertion order "b", "a"
        let keys: Vec<String> = obj
            .exact_keys()
            .into_iter()
            .map(|k| k.to_string())
            .collect();
        assert_eq!(keys, vec!["0", "b", "a"]);

        // Delete "b" and re-add "b" -> must move to end ("0", "a", "b")
        assert_eq!(obj.remove("b"), Some(Value::Int(1)));
        assert_eq!(obj.insert("b".into(), Value::Int(3)), None);
        let keys_after: Vec<String> = obj
            .exact_keys()
            .into_iter()
            .map(|k| k.to_string())
            .collect();
        assert_eq!(keys_after, vec!["0", "a", "b"]);
    }

    #[test]
    fn array_1m_packed_smi_fits_under_4_mib() {
        let mut props = ObjectProperties::new();
        for i in 0..1_000_000u32 {
            props.insert_index(i, Value::Int(i64::from(i)));
        }
        props.init_array_length_shaped(1_000_000, None);
        assert_eq!(props.dense_kind(), DenseElementKind::PackedSmi);
        assert!(!props.is_materialized_view_cached());
        // 1,000,000 * 4 bytes + 8 bytes length slot = 4,000,008 bytes (< 4 MiB!)
        assert_eq!(props.estimated_bytes(), 4_000_008);
        assert_eq!(props.get_index_value(999_999), Some(Value::Int(999_999)));
        assert_eq!(props.get_ordinary_int("length"), Some(1_000_000));
    }
}
