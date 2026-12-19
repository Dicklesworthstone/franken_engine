//! Safe-Rust 64-bit NaN-boxed `TaggedVal(u64)` and 1-bit-per-slot Public taint
//! bitset `RegisterTaintBitset` (`RC-1210-4A`, `bd-rc-2026-12-10-epic-jjbob.7`).
//!
//! Zero `unsafe` (`#![forbid(unsafe_code)]`). Because FrankenEngine stores heap
//! objects, strings, symbols, closures, and BigInts in typed arenas addressed by
//! 32-bit indices rather than raw pointers, every value fits in 8 bytes while
//! preserving deterministic cross-platform IEEE-754 canonical NaN encoding
//! (`0x7FF8_0000_0000_0000`).
//!
//! Bit layout of `TaggedVal(u64)`:
//! - `bits < 0xFFF8_0000_0000_0000`: IEEE-754 `f64` (all finite numbers,
//!   `+0.0`, `-0.0`, subnormals, `±inf`, and canonical `NaN = 0x7FF8_0000_0000_0000`).
//!   Every signaling or quiet NaN is canonicalized on construction so raw NaN
//!   payload bits never vary across x86_64/aarch64 or collide with tag prefixes.
//! - `0xFFF8_SSSS_PPPP_PPPP`: 16-bit subtag `SSSS` + 32-bit payload `PPPP_PPPP`:
//!   - `0x0000`: `Smi(i32)`
//!   - `0x0001`: Primitives (`0=Undefined`, `1=Null`, `2=Bool(false)`, `3=Bool(true)`, `4=Hole`)
//!   - `0x0002`: `ObjectId(u32)`
//!   - `0x0003`: `StringId(u32)`
//!   - `0x0004`: `SymbolId(u32)`
//!   - `0x0005`: `BigIntId(u32)`
//!   - `0x0006`: `Function(u32)`
//!   - `0x0007`: `Closure(u32)`
//!   - `0x0008`: `Iterator(u32)`
//!   - `0x0009`: `GeneratorFunction(u32)`
//!   - `0x000A`: `Generator(u32)`
//!   - `0x000B`: `AsyncFunction(u32)`
//!   - `0x000C`: `AsyncFunctionObject(u32)`
//!   - `0x000D`: `AsyncGeneratorFunction(u32)`
//!   - `0x000E`: `AsyncGeneratorObject(u32)`
//!   - `0x000F`: `Promise(u32)`
//!   - `0x0010`: `SideTable(u32)` (escape hatch for `BuiltinFunction`, `Accessor`, or non-canonical values)
//! - `0xFFF9_xxxx_xxxx_xxxx ..= 0xFFFF_xxxx_xxxx_xxxx`: `InlineShortStr([u8; 6], len)`
//!   for 0..=6 ASCII bytes (`len = ((bits >> 48) - 0xFFF9) as usize`), zero heap allocation.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::{Index, Range};
use std::sync::Arc;

use crate::ifc_artifacts::Label;
use crate::js_string::JsString;

use super::{
    Float64, InterpreterCore, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, ObjectId, SymbolId, Value,
};

/// Canonical IEEE-754 quiet NaN bit pattern used across all architectures so
/// cross-platform hashing and replay remain byte-identical.
pub const CANONICAL_NAN_BITS: u64 = 0x7FF8_0000_0000_0000;

/// Lowest bit pattern reserved for non-`f64` tagged values. Every valid
/// canonicalized `f64` (including `-0.0`, `-inf`, and `+canonical NaN`) satisfies
/// `bits < TAG_SPACE_START`, enabling a single-comparison `is_f64()` test.
const TAG_SPACE_START: u64 = 0xFFF8_0000_0000_0000;

/// Prefix for 16-bit subtag + 32-bit payload values (`0xFFF8_SSSS_PPPP_PPPP`).
const SUBTAG_PREFIX: u64 = 0xFFF8_0000_0000_0000;

/// Prefix for 0..=6 byte inline ASCII strings (`0xFFF9..=0xFFFF`).
const INLINE_STR_PREFIX_BASE: u64 = 0xFFF9;
const INLINE_STR_SPACE_START: u64 = INLINE_STR_PREFIX_BASE << 48;
const INLINE_STR_PAYLOAD: u64 = (1 << 48) - 1;

const SUBTAG_SMI: u64 = 0x0000;
const SUBTAG_PRIMITIVE: u64 = 0x0001;
const SUBTAG_OBJECT: u64 = 0x0002;
const SUBTAG_STRING: u64 = 0x0003;
const SUBTAG_SYMBOL: u64 = 0x0004;
const SUBTAG_BIGINT: u64 = 0x0005;
const SUBTAG_FUNCTION: u64 = 0x0006;
const SUBTAG_CLOSURE: u64 = 0x0007;
const SUBTAG_ITERATOR: u64 = 0x0008;
const SUBTAG_GENERATOR_FUNCTION: u64 = 0x0009;
const SUBTAG_GENERATOR: u64 = 0x000A;
const SUBTAG_ASYNC_FUNCTION: u64 = 0x000B;
const SUBTAG_ASYNC_FUNCTION_OBJECT: u64 = 0x000C;
const SUBTAG_ASYNC_GENERATOR_FUNCTION: u64 = 0x000D;
const SUBTAG_ASYNC_GENERATOR_OBJECT: u64 = 0x000E;
const SUBTAG_PROMISE: u64 = 0x000F;
const SUBTAG_SIDE_TABLE: u64 = 0x0010;

const PRIM_UNDEFINED: u32 = 0;
const PRIM_NULL: u32 = 1;
const PRIM_FALSE: u32 = 2;
const PRIM_TRUE: u32 = 3;
const PRIM_HOLE: u32 = 4;

#[inline(always)]
const fn pack_subtag(subtag: u64, payload: u32) -> u64 {
    SUBTAG_PREFIX | (subtag << 32) | (payload as u64)
}

/// Safe-Rust 8-byte NaN-boxed runtime value (`size_of::<TaggedVal>() == 8`).
///
/// Raw bits are internal execution state and must never be hashed directly into
/// serde/evidence transcripts without canonical [`Value`] projection.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaggedVal(u64);

const _: () = {
    assert!(std::mem::size_of::<TaggedVal>() == 8);
    assert!(std::mem::align_of::<TaggedVal>() == 8);
};

impl TaggedVal {
    pub const UNDEFINED: Self = Self(pack_subtag(SUBTAG_PRIMITIVE, PRIM_UNDEFINED));
    pub const NULL: Self = Self(pack_subtag(SUBTAG_PRIMITIVE, PRIM_NULL));
    pub const FALSE: Self = Self(pack_subtag(SUBTAG_PRIMITIVE, PRIM_FALSE));
    pub const TRUE: Self = Self(pack_subtag(SUBTAG_PRIMITIVE, PRIM_TRUE));
    pub const HOLE: Self = Self(pack_subtag(SUBTAG_PRIMITIVE, PRIM_HOLE));
    pub const CANONICAL_NAN: Self = Self(CANONICAL_NAN_BITS);

    /// Return the raw 64-bit encoding (for low-level diagnostics and unit tests).
    #[inline(always)]
    pub const fn to_bits(self) -> u64 {
        self.0
    }

    /// Encode any IEEE-754 `f64`, canonicalizing every NaN bit pattern to
    /// [`CANONICAL_NAN_BITS`] (`0x7FF8_0000_0000_0000`).
    #[inline(always)]
    pub fn from_f64(value: f64) -> Self {
        if value.is_nan() {
            Self(CANONICAL_NAN_BITS)
        } else {
            Self(value.to_bits())
        }
    }

    /// Returns `true` iff this value is stored in IEEE-754 `f64` form.
    #[inline(always)]
    pub const fn is_f64(self) -> bool {
        self.0 < TAG_SPACE_START
    }

    /// Decode an IEEE-754 `f64` value (returning `None` for non-float tags,
    /// including `Smi`).
    #[inline(always)]
    pub fn as_f64(self) -> Option<f64> {
        if self.is_f64() {
            Some(f64::from_bits(self.0))
        } else {
            None
        }
    }

    /// Encode an inline 32-bit signed small integer (`Smi`).
    #[inline(always)]
    pub const fn from_smi(value: i32) -> Self {
        Self(pack_subtag(SUBTAG_SMI, value as u32))
    }

    /// Returns `true` iff this value is an inline `Smi(i32)`.
    #[inline(always)]
    pub const fn is_smi(self) -> bool {
        (self.0 >> 32) == (SUBTAG_PREFIX >> 32) | SUBTAG_SMI
    }

    /// Decode an inline `Smi(i32)`.
    #[inline(always)]
    pub const fn as_smi(self) -> Option<i32> {
        if self.is_smi() {
            Some(self.0 as u32 as i32)
        } else {
            None
        }
    }

    /// Encode a JavaScript integer (`i64`) as `Smi(i32)` when in range,
    /// promoting out-of-range integers to exact IEEE-754 `f64`.
    #[inline(always)]
    pub fn from_js_int(value: i64) -> Self {
        if let Ok(smi) = i32::try_from(value) {
            Self::from_smi(smi)
        } else {
            Self::from_f64(value as f64)
        }
    }

    /// Normalize an IEEE-754 `f64` into canonical JS number representation:
    /// exact non-negative-zero `i32` integers become `Smi(i32)`, while `-0.0`,
    /// fractional numbers, `±inf`, canonical `NaN`, and integers outside `i32`
    /// stay `f64`.
    #[inline(always)]
    pub fn from_js_number(value: f64) -> Self {
        let bits = value.to_bits();
        if bits == 0 {
            return Self::from_smi(0);
        }
        if value.is_nan() {
            return Self::CANONICAL_NAN;
        }
        // Only finite non-zero values inside `[i32::MIN, i32::MAX]` can be Smi.
        if value >= f64::from(i32::MIN) && value <= f64::from(i32::MAX) {
            let smi = value as i32;
            if f64::from(smi) == value && bits != (-0.0f64).to_bits() {
                return Self::from_smi(smi);
            }
        }
        Self(bits)
    }

    /// Decode either `Smi(i32)` or `f64` as an `f64` number.
    #[inline(always)]
    pub fn to_number_f64(self) -> Option<f64> {
        if let Some(smi) = self.as_smi() {
            Some(f64::from(smi))
        } else {
            self.as_f64()
        }
    }

    #[inline(always)]
    pub const fn from_bool(value: bool) -> Self {
        if value { Self::TRUE } else { Self::FALSE }
    }

    #[inline(always)]
    pub const fn as_bool(self) -> Option<bool> {
        if self.0 == Self::TRUE.0 {
            Some(true)
        } else if self.0 == Self::FALSE.0 {
            Some(false)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn is_undefined(self) -> bool {
        self.0 == Self::UNDEFINED.0
    }

    #[inline(always)]
    pub const fn is_null(self) -> bool {
        self.0 == Self::NULL.0
    }

    #[inline(always)]
    pub const fn is_nullish(self) -> bool {
        self.0 == Self::UNDEFINED.0 || self.0 == Self::NULL.0
    }

    #[inline(always)]
    pub const fn is_hole(self) -> bool {
        self.0 == Self::HOLE.0
    }

    /// Encode a 0..=6 byte ASCII string inline without any heap/arena allocation.
    /// Returns `None` for strings longer than 6 bytes or containing non-ASCII bytes.
    #[inline]
    pub fn from_inline_str(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() > 6 || !bytes.is_ascii() {
            return None;
        }
        let mut payload = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            payload |= u64::from(b) << (i * 8);
        }
        Some(Self::inline_ascii(payload, bytes.len()))
    }

    #[inline]
    fn inline_ascii(payload: u64, len: usize) -> Self {
        debug_assert!(len <= 6 && payload >> (len * 8) == 0);
        Self(((INLINE_STR_PREFIX_BASE + len as u64) << 48) | payload)
    }

    /// Join an inline ASCII string and a signed integer in either operand
    /// order. Both inputs produce ASCII, so byte and UTF-16 limits coincide.
    /// Decline before the caller stages a field that needs a wider value.
    #[inline]
    pub(super) fn join_inline_i32(
        self,
        value: i32,
        text_first: bool,
        ceiling: usize,
    ) -> Option<Self> {
        if !self.is_inline_str() || !(-99_999..=999_999).contains(&value) {
            return None;
        }
        let text_len = ((self.0 >> 48) - INLINE_STR_PREFIX_BASE) as usize;
        let text = self.0 & INLINE_STR_PAYLOAD;
        // The first character occupies the low byte, even on big-endian
        // hosts. Prepend each earlier pair without a temporary string.
        let pair = |n| u64::from(u16::from_le_bytes(super::decimal_pair(n)));
        let mut magnitude = value.unsigned_abs();
        let mut digits = 0u64;
        let mut len = 0usize;
        while magnitude >= 100 {
            digits = (digits << 16) | pair(magnitude % 100);
            len += 2;
            magnitude /= 100;
        }
        if magnitude < 10 {
            digits = (digits << 8) | u64::from(b'0' + magnitude as u8);
            len += 1;
        } else {
            digits = (digits << 16) | pair(magnitude);
            len += 2;
        }
        if value < 0 {
            digits = (digits << 8) | u64::from(b'-');
            len += 1;
        }
        let total = text_len + len;
        if total > ceiling.min(6) {
            return None;
        }
        let payload = if text_first {
            text | (digits << (8 * text_len))
        } else {
            digits | (text << (8 * len))
        };
        Some(Self::inline_ascii(payload, total))
    }

    #[inline(always)]
    pub const fn is_inline_str(self) -> bool {
        self.0 >= INLINE_STR_SPACE_START
    }

    /// Decode an inline 0..=6 byte ASCII string into `([u8; 6], len)`.
    #[inline]
    pub const fn as_inline_str_bytes(self) -> Option<([u8; 6], usize)> {
        if !self.is_inline_str() {
            return None;
        }
        let len = ((self.0 >> 48) - INLINE_STR_PREFIX_BASE) as usize;
        let payload = self.0 & INLINE_STR_PAYLOAD;
        let bytes = [
            (payload & 0xFF) as u8,
            ((payload >> 8) & 0xFF) as u8,
            ((payload >> 16) & 0xFF) as u8,
            ((payload >> 24) & 0xFF) as u8,
            ((payload >> 32) & 0xFF) as u8,
            ((payload >> 40) & 0xFF) as u8,
        ];
        Some((bytes, len))
    }

    #[inline(always)]
    pub const fn from_object_id(id: ObjectId) -> Self {
        Self(pack_subtag(SUBTAG_OBJECT, id.0))
    }

    #[inline(always)]
    pub const fn as_object_id(self) -> Option<ObjectId> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_OBJECT) {
            Some(ObjectId(self.0 as u32))
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_string_id(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_STRING, id))
    }

    #[inline(always)]
    pub const fn as_string_id(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_STRING) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_symbol_id(id: SymbolId) -> Self {
        Self(pack_subtag(SUBTAG_SYMBOL, id.0))
    }

    #[inline(always)]
    pub const fn as_symbol_id(self) -> Option<SymbolId> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_SYMBOL) {
            Some(SymbolId(self.0 as u32))
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_bigint_id(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_BIGINT, id))
    }

    #[inline(always)]
    pub const fn as_bigint_id(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_BIGINT) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_function(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_FUNCTION, id))
    }

    #[inline(always)]
    pub const fn as_function(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_FUNCTION) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_closure(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_CLOSURE, id))
    }

    #[inline(always)]
    pub const fn as_closure(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_CLOSURE) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_iterator(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_ITERATOR, id))
    }

    #[inline(always)]
    pub const fn as_iterator(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_ITERATOR) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_generator_function(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_GENERATOR_FUNCTION, id))
    }

    #[inline(always)]
    pub const fn as_generator_function(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_GENERATOR_FUNCTION) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_generator(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_GENERATOR, id))
    }

    #[inline(always)]
    pub const fn as_generator(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_GENERATOR) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_async_function(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_ASYNC_FUNCTION, id))
    }

    #[inline(always)]
    pub const fn as_async_function(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_ASYNC_FUNCTION) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_async_function_object(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_ASYNC_FUNCTION_OBJECT, id))
    }

    #[inline(always)]
    pub const fn as_async_function_object(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_ASYNC_FUNCTION_OBJECT) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_async_generator_function(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_ASYNC_GENERATOR_FUNCTION, id))
    }

    #[inline(always)]
    pub const fn as_async_generator_function(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_ASYNC_GENERATOR_FUNCTION) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_async_generator_object(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_ASYNC_GENERATOR_OBJECT, id))
    }

    #[inline(always)]
    pub const fn as_async_generator_object(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_ASYNC_GENERATOR_OBJECT) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_promise(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_PROMISE, id))
    }

    #[inline(always)]
    pub const fn as_promise(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_PROMISE) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_side_table(id: u32) -> Self {
        Self(pack_subtag(SUBTAG_SIDE_TABLE, id))
    }

    #[inline(always)]
    pub const fn as_side_table(self) -> Option<u32> {
        if (self.0 >> 32) == ((SUBTAG_PREFIX >> 32) | SUBTAG_SIDE_TABLE) {
            Some(self.0 as u32)
        } else {
            None
        }
    }

    /// Zero-arena conversion from any static/zero-dynamic-byte scalar [`Value`]
    /// into an 8-byte `TaggedVal`. Returns `None` for heap-owned strings,
    /// BigInts, builtin function structs, accessors, or non-canonical NaN bits.
    #[inline(always)]
    pub fn try_from_scalar_value(value: &Value) -> Option<Self> {
        match *value {
            Value::Undefined => Some(Self::UNDEFINED),
            Value::Null => Some(Self::NULL),
            Value::Bool(b) => Some(Self::from_bool(b)),
            Value::Int(i) => {
                if let Ok(smi) = i32::try_from(i) {
                    Some(Self::from_smi(smi))
                } else if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                    Some(Self::from_f64(i as f64))
                } else {
                    None
                }
            }
            Value::Float(f) => {
                let raw = f.inner();
                // Refuse non-canonical NaN bit payloads on the fast lossless
                // scalar bridge so Tier-R exact Float64 NaN payload preservation
                // stays 100% bit-exact when tested.
                if raw.is_nan() && raw.to_bits() != CANONICAL_NAN_BITS {
                    return None;
                }
                Some(Self::from_f64(raw))
            }
            Value::Object(id) => Some(Self::from_object_id(id)),
            Value::Function(id) => Some(Self::from_function(id)),
            Value::Closure(id) => Some(Self::from_closure(id)),
            Value::Iterator(id) => Some(Self::from_iterator(id)),
            Value::GeneratorFunction(id) => Some(Self::from_generator_function(id)),
            Value::Generator(id) => Some(Self::from_generator(id)),
            Value::AsyncFunction(id) => Some(Self::from_async_function(id)),
            Value::AsyncFunctionObject(id) => Some(Self::from_async_function_object(id)),
            Value::AsyncGeneratorFunction(id) => Some(Self::from_async_generator_function(id)),
            Value::AsyncGeneratorObject(id) => Some(Self::from_async_generator_object(id)),
            Value::Promise(id) => Some(Self::from_promise(id)),
            Value::Symbol(id) => Some(Self::from_symbol_id(id)),
            Value::Str(_)
            | Value::BigInt(_)
            | Value::BuiltinFunction(_)
            | Value::Accessor { .. } => None,
        }
    }

    /// Zero-arena projection of a scalar `TaggedVal` back into canonical [`Value`].
    /// Returns `None` for arena-indexed strings/BigInts, side-table values, or `Hole`.
    #[inline(always)]
    pub fn try_to_scalar_value(self) -> Option<Value> {
        if self.is_f64() {
            let f = f64::from_bits(self.0);
            let abs_bits = self.0 & 0x7FFF_FFFF_FFFF_FFFF;
            // Safe integers outside `i32` (2^31 <= |v| < 2^53) stored as exact
            // IEEE-754 doubles project back to canonical `Value::Int(i64)`.
            if (0x41E0_0000_0000_0000..0x4340_0000_0000_0000).contains(&abs_bits) {
                let shift = (1023 + 52) - (abs_bits >> 52);
                let frac_mask = (1u64 << shift) - 1;
                if (abs_bits & frac_mask) == 0 {
                    let mantissa = (abs_bits & 0x000F_FFFF_FFFF_FFFF) | 0x0010_0000_0000_0000;
                    let mag = (mantissa >> shift) as i64;
                    let int = if (self.0 as i64) < 0 { -mag } else { mag };
                    if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&int) {
                        return Some(Value::Int(int));
                    }
                }
            }
            return Some(Value::Float(Float64::new(f)));
        }
        if self.is_inline_str() {
            let (bytes, len) = self.as_inline_str_bytes()?;
            let s = std::str::from_utf8(&bytes[..len]).ok()?;
            return Some(Value::str(s));
        }
        let subtag = (self.0 >> 32) & 0xFFFF;
        let payload = self.0 as u32;
        match subtag {
            SUBTAG_SMI => Some(Value::Int(i64::from(payload as i32))),
            SUBTAG_PRIMITIVE => match payload {
                PRIM_UNDEFINED => Some(Value::Undefined),
                PRIM_NULL => Some(Value::Null),
                PRIM_FALSE => Some(Value::Bool(false)),
                PRIM_TRUE => Some(Value::Bool(true)),
                _ => None,
            },
            SUBTAG_OBJECT => Some(Value::Object(ObjectId(payload))),
            SUBTAG_SYMBOL => Some(Value::Symbol(SymbolId(payload))),
            SUBTAG_FUNCTION => Some(Value::Function(payload)),
            SUBTAG_CLOSURE => Some(Value::Closure(payload)),
            SUBTAG_ITERATOR => Some(Value::Iterator(payload)),
            SUBTAG_GENERATOR_FUNCTION => Some(Value::GeneratorFunction(payload)),
            SUBTAG_GENERATOR => Some(Value::Generator(payload)),
            SUBTAG_ASYNC_FUNCTION => Some(Value::AsyncFunction(payload)),
            SUBTAG_ASYNC_FUNCTION_OBJECT => Some(Value::AsyncFunctionObject(payload)),
            SUBTAG_ASYNC_GENERATOR_FUNCTION => Some(Value::AsyncGeneratorFunction(payload)),
            SUBTAG_ASYNC_GENERATOR_OBJECT => Some(Value::AsyncGeneratorObject(payload)),
            SUBTAG_PROMISE => Some(Value::Promise(payload)),
            _ => None,
        }
    }

    /// Encode any [`Value`] into a `TaggedVal`, storing out-of-line strings,
    /// BigInts, and non-scalar values in `arena`.
    pub fn from_value(value: &Value, arena: &mut TaggedValArena) -> Self {
        if let Some(scalar) = Self::try_from_scalar_value(value) {
            return scalar;
        }
        match value {
            Value::Str(js) => {
                if let Some(s) = js.as_str()
                    && let Some(inline) = Self::from_inline_str(s)
                {
                    return inline;
                }
                let id = arena.intern_string(js.clone());
                Self::from_string_id(id)
            }
            Value::BigInt(digits) => {
                let id = arena.intern_bigint(Arc::clone(digits));
                Self::from_bigint_id(id)
            }
            Value::Float(f) => {
                // Canonicalizes non-canonical NaN bits on explicit `from_value`.
                Self::from_f64(f.inner())
            }
            other => {
                let id = arena.push_side_table(other.clone());
                Self::from_side_table(id)
            }
        }
    }

    /// Project any `TaggedVal` back into its canonical [`Value`] using `arena`.
    pub fn to_value(self, arena: &TaggedValArena) -> Option<Value> {
        if let Some(scalar) = self.try_to_scalar_value() {
            return Some(scalar);
        }
        if let Some(id) = self.as_string_id() {
            return arena.strings.get(id as usize).cloned().map(Value::Str);
        }
        if let Some(id) = self.as_bigint_id() {
            return arena.bigints.get(id as usize).cloned().map(Value::BigInt);
        }
        if let Some(id) = self.as_side_table() {
            return arena.side_table.get(id as usize).cloned();
        }
        None
    }

    /// Fast scalar truthiness matching `Value::is_truthy` for every non-string,
    /// non-BigInt scalar. Returns `None` for arena-indexed strings/BigInts or `Hole`.
    #[inline(always)]
    pub fn is_truthy_scalar(self) -> Option<bool> {
        if self.0 == Self::TRUE.0 {
            return Some(true);
        }
        if self.0 == Self::FALSE.0 || self.0 == Self::UNDEFINED.0 || self.0 == Self::NULL.0 {
            return Some(false);
        }
        if let Some(smi) = self.as_smi() {
            return Some(smi != 0);
        }
        if self.is_f64() {
            let f = f64::from_bits(self.0);
            return Some(f != 0.0 && !f.is_nan());
        }
        if self.is_inline_str() {
            let len = ((self.0 >> 48) - INLINE_STR_PREFIX_BASE) as usize;
            return Some(len != 0);
        }
        let subtag = (self.0 >> 32) & 0xFFFF;
        match subtag {
            SUBTAG_OBJECT
            | SUBTAG_SYMBOL
            | SUBTAG_FUNCTION
            | SUBTAG_CLOSURE
            | SUBTAG_ITERATOR
            | SUBTAG_GENERATOR_FUNCTION
            | SUBTAG_GENERATOR
            | SUBTAG_ASYNC_FUNCTION
            | SUBTAG_ASYNC_FUNCTION_OBJECT
            | SUBTAG_ASYNC_GENERATOR_FUNCTION
            | SUBTAG_ASYNC_GENERATOR_OBJECT
            | SUBTAG_PROMISE => Some(true),
            _ => None,
        }
    }

    /// Returns `true` for object-like JS values (objects, functions, closures).
    #[inline(always)]
    pub const fn is_object_like(self) -> bool {
        if self.is_f64() || self.is_inline_str() {
            return false;
        }
        let subtag = (self.0 >> 32) & 0xFFFF;
        matches!(subtag, SUBTAG_OBJECT | SUBTAG_FUNCTION | SUBTAG_CLOSURE)
    }

    /// Fast `i32` / `f64` numeric addition returning `None` if either operand is
    /// non-numeric or the result is NaN (letting Tier-R handle NaN payload bits).
    #[inline(always)]
    pub fn fast_num_add(self, rhs: Self) -> Option<Self> {
        if let (Some(a), Some(b)) = (self.as_smi(), rhs.as_smi()) {
            return Some(match a.checked_add(b) {
                Some(sum) => Self::from_smi(sum),
                None => Self::from_f64(f64::from(a) + f64::from(b)),
            });
        }
        let a = self.to_number_f64()?;
        let b = rhs.to_number_f64()?;
        let res = a + b;
        if res.is_nan() {
            return None;
        }
        Some(Self::from_js_number(res))
    }

    /// Fast `i32` / `f64` numeric subtraction returning `None` if non-numeric or NaN.
    #[inline(always)]
    pub fn fast_num_sub(self, rhs: Self) -> Option<Self> {
        if let (Some(a), Some(b)) = (self.as_smi(), rhs.as_smi()) {
            return Some(match a.checked_sub(b) {
                Some(diff) => Self::from_smi(diff),
                None => Self::from_f64(f64::from(a) - f64::from(b)),
            });
        }
        let a = self.to_number_f64()?;
        let b = rhs.to_number_f64()?;
        let res = a - b;
        if res.is_nan() {
            return None;
        }
        Some(Self::from_js_number(res))
    }

    /// Fast `i32` / `f64` numeric multiplication returning `None` if non-numeric or NaN.
    #[inline(always)]
    pub fn fast_num_mul(self, rhs: Self) -> Option<Self> {
        if let (Some(a), Some(b)) = (self.as_smi(), rhs.as_smi()) {
            if (a == 0 && b < 0) || (b == 0 && a < 0) {
                return Some(Self::from_f64(-0.0));
            }
            return Some(match a.checked_mul(b) {
                Some(prod) => Self::from_smi(prod),
                None => Self::from_js_number(f64::from(a) * f64::from(b)),
            });
        }
        let a = self.to_number_f64()?;
        let b = rhs.to_number_f64()?;
        let res = a * b;
        if res.is_nan() {
            return None;
        }
        Some(Self::from_js_number(res))
    }
}

impl Default for TaggedVal {
    #[inline(always)]
    fn default() -> Self {
        Self::UNDEFINED
    }
}

impl fmt::Debug for TaggedVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_f64() {
            write!(f, "TaggedVal::F64({:?})", f64::from_bits(self.0))
        } else if let Some(smi) = self.as_smi() {
            write!(f, "TaggedVal::Smi({smi})")
        } else if self.is_undefined() {
            f.write_str("TaggedVal::Undefined")
        } else if self.is_null() {
            f.write_str("TaggedVal::Null")
        } else if let Some(b) = self.as_bool() {
            write!(f, "TaggedVal::Bool({b})")
        } else if self.is_hole() {
            f.write_str("TaggedVal::Hole")
        } else if let Some((bytes, len)) = self.as_inline_str_bytes() {
            let text = std::str::from_utf8(&bytes[..len]).unwrap_or("<invalid>");
            write!(f, "TaggedVal::InlineStr({text:?})")
        } else {
            write!(
                f,
                "TaggedVal(subtag={:#06x}, payload={})",
                (self.0 >> 32) & 0xFFFF,
                self.0 as u32
            )
        }
    }
}

/// Typed arena backing out-of-line `TaggedVal` payloads (non-inline strings,
/// BigInts, and rare side-table values such as `BuiltinFunction` / `Accessor`).
#[derive(Debug, Default, Clone)]
pub struct TaggedValArena {
    strings: Vec<JsString>,
    bigints: Vec<Arc<str>>,
    side_table: Vec<Value>,
}

impl TaggedValArena {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern_string(&mut self, value: JsString) -> u32 {
        let id = u32::try_from(self.strings.len()).expect("TaggedValArena string overflow");
        self.strings.push(value);
        id
    }

    pub fn intern_bigint(&mut self, value: Arc<str>) -> u32 {
        let id = u32::try_from(self.bigints.len()).expect("TaggedValArena bigint overflow");
        self.bigints.push(value);
        id
    }

    pub fn push_side_table(&mut self, value: Value) -> u32 {
        let id = u32::try_from(self.side_table.len()).expect("TaggedValArena side_table overflow");
        self.side_table.push(value);
        id
    }

    pub fn get_string(&self, id: u32) -> Option<&JsString> {
        self.strings.get(id as usize)
    }

    pub fn get_bigint(&self, id: u32) -> Option<&Arc<str>> {
        self.bigints.get(id as usize)
    }

    pub fn get_side_table(&self, id: u32) -> Option<&Value> {
        self.side_table.get(id as usize)
    }

    pub fn clear(&mut self) {
        self.strings.clear();
        self.bigints.clear();
        self.side_table.clear();
    }
}

// ---------------------------------------------------------------------------
// 1-Bit-Per-Slot Public Taint Bitset (`RegisterTaintBitset`)
// ---------------------------------------------------------------------------

static PUBLIC_LABEL: Label = Label::Public;
static BUILTIN_TAINTS: [Label; 4] = [
    Label::Internal,
    Label::Confidential,
    Label::Secret,
    Label::TopSecret,
];

/// Packed 1-bit-per-register Public taint bitset (`RC-1210-4A`).
///
/// - Bit `0` at `taint_words[idx >> 6] & (1 << (idx & 63))` means `Label::Public`.
/// - At a set bit, a custom label takes priority over the two-bit built-in
///   code. Custom labels keep their full name and level even at level zero.
/// - The code is irrelevant at a clear bit. Reusing the slot always sets
///   both bits before exposing a built-in label. Code zero is Internal,
///   so a file containing only Public and Internal needs no code storage.
/// - Replaces `Vec<Label>` (32–40 B/slot) with **1 bit/slot** (256x smaller) on
///   Public compute frames, enabling O(1) word-level frame range checks and
///   zero-clone `resize`/`clear_range` operations while preserving exact dynamic
///   IFC semantics across deep recursion, unwinding, generators, and async frames.
#[derive(Clone, Default)]
pub struct RegisterTaintBitset {
    len: usize,
    taint_words: Vec<u64>,
    tainted: usize,
    codes: Vec<u64>,
    custom: BTreeMap<usize, Label>,
}

impl RegisterTaintBitset {
    /// Allocate a `len`-slot bitset initialized to all `Label::Public`.
    #[inline]
    pub fn new(len: usize) -> Self {
        Self {
            len,
            taint_words: vec![0u64; len.div_ceil(64)],
            ..Self::default()
        }
    }

    /// Build a bitset from a legacy dense `Vec<Label>`.
    pub fn from_vec(labels: Vec<Label>) -> Self {
        let len = labels.len();
        let mut bitset = Self::new(len);
        for (idx, label) in labels.into_iter().enumerate() {
            if !matches!(&label, Label::Public) {
                bitset.set(idx, label);
            }
        }
        bitset
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Raw packed 64-slot taint words (`0` = Public, `1` = tainted).
    #[inline(always)]
    pub fn taint_words(&self) -> &[u64] {
        &self.taint_words
    }

    /// Number of currently non-Public register slots.
    #[inline(always)]
    pub fn tainted_count(&self) -> usize {
        self.tainted
    }

    /// `true` iff every slot in `0..self.len` has `Label::Public` (O(1)).
    #[inline(always)]
    pub fn is_all_public(&self) -> bool {
        self.tainted == 0
    }

    /// `true` iff slot `idx` is in bounds and holds `Label::Public`.
    #[inline(always)]
    pub fn is_public(&self, idx: usize) -> bool {
        idx < self.len && ((self.taint_words[idx >> 6] >> (idx & 63)) & 1) == 0
    }

    /// Only a custom label can own dynamically charged bytes.
    #[inline]
    pub(super) fn is_static(&self, idx: usize) -> bool {
        idx < self.len && (self.custom.is_empty() || !self.custom.contains_key(&idx))
    }

    /// Word-level O(range / 64) check: `true` iff every slot in `range` is `Label::Public`.
    #[inline]
    pub fn is_range_public(&self, range: Range<usize>) -> bool {
        if self.is_all_public() {
            return true;
        }
        let start = range.start.min(self.len);
        let end = range.end.min(self.len);
        if start >= end {
            return true;
        }
        let first_word = start >> 6;
        let last_word = (end - 1) >> 6;
        let start_mask = !0u64 << (start & 63);
        let end_bit = end & 63;
        let end_mask = if end_bit == 0 {
            !0u64
        } else {
            (1u64 << end_bit) - 1
        };
        if first_word == last_word {
            return (self.taint_words[first_word] & start_mask & end_mask) == 0;
        }
        if (self.taint_words[first_word] & start_mask) != 0 {
            return false;
        }
        for &word in &self.taint_words[first_word + 1..last_word] {
            if word != 0 {
                return false;
            }
        }
        (self.taint_words[last_word] & end_mask) == 0
    }

    /// Borrow the label at `idx`, returning `None` if `idx >= self.len`.
    #[inline(always)]
    pub fn get(&self, idx: usize) -> Option<&Label> {
        if idx >= self.len {
            return None;
        }
        if ((self.taint_words[idx >> 6] >> (idx & 63)) & 1) == 0 {
            Some(&PUBLIC_LABEL)
        } else {
            Some(self.tainted_label(idx))
        }
    }

    #[inline]
    fn builtin_label(&self, idx: usize) -> &'static Label {
        let word = self.codes.get(idx >> 5).copied().unwrap_or(0);
        &BUILTIN_TAINTS[((word >> ((idx & 31) * 2)) & 3) as usize]
    }

    #[inline]
    fn tainted_label(&self, idx: usize) -> &Label {
        if !self.custom.is_empty()
            && let Some(label) = self.custom.get(&idx)
        {
            return label;
        }
        self.builtin_label(idx)
    }

    /// Replace the label at `idx` (must be `< self.len`), returning the previous label.
    #[inline]
    pub fn set(&mut self, idx: usize, label: Label) -> Label {
        assert!(
            idx < self.len,
            "register label index {idx} out of bounds (len {})",
            self.len
        );
        let word_idx = idx >> 6;
        let bit = 1u64 << (idx & 63);
        let was_tainted = (self.taint_words[word_idx] & bit) != 0;
        let previous = if !was_tainted {
            Label::Public
        } else if !self.custom.is_empty()
            && let Some(old) = self.custom.remove(&idx)
        {
            old
        } else {
            self.builtin_label(idx).clone()
        };
        if matches!(label, Label::Public) {
            if was_tainted {
                self.taint_words[word_idx] &= !bit;
                self.tainted -= 1;
            }
            return previous;
        }
        if !was_tainted {
            self.taint_words[word_idx] |= bit;
            self.tainted += 1;
        }
        let code = match label {
            Label::Public => unreachable!(),
            Label::Internal => 0,
            Label::Confidential => 1,
            Label::Secret => 2,
            Label::TopSecret => 3,
            Label::Custom { .. } => {
                self.custom.insert(idx, label);
                return previous;
            }
        };
        let index = idx >> 5;
        if index >= self.codes.len() {
            if code == 0 {
                return previous;
            }
            self.codes.resize(index + 1, 0);
        }
        let shift = (idx & 31) * 2;
        self.codes[index] = (self.codes[index] & !(3 << shift)) | (code << shift);
        previous
    }

    /// Grow or shrink the logical length; new slots default to `Label::Public`.
    #[inline]
    pub fn resize_public(&mut self, new_len: usize) {
        if new_len < self.len {
            self.truncate(new_len);
            return;
        }
        let needed_words = new_len.div_ceil(64);
        if needed_words > self.taint_words.len() {
            self.taint_words.resize(needed_words, 0u64);
        }
        self.len = new_len;
    }

    /// `Vec::resize`-compatible grow/shrink; `Label::Public` takes the O(words)
    /// zero-allocation bitset path.
    #[inline]
    pub fn resize(&mut self, new_len: usize, fill: Label) {
        let old_len = self.len;
        self.resize_public(new_len);
        if new_len > old_len && !matches!(&fill, Label::Public) {
            for idx in old_len..new_len {
                self.set(idx, fill.clone());
            }
        }
    }

    /// Range-checked dynamic label bytes (`Some(bytes)` when `start <= end <= len`).
    pub fn checked_range_memory_bytes(&self, range: Range<usize>) -> Option<u64> {
        if range.start > range.end || range.end > self.len {
            return None;
        }
        Some(self.range_memory_bytes(range))
    }

    /// Truncate to `new_len`, clearing any tainted entries at `idx >= new_len`.
    pub fn truncate(&mut self, new_len: usize) {
        if new_len >= self.len {
            return;
        }
        self.clear_range_returning_released_bytes(new_len..self.len);
        self.taint_words.truncate(new_len.div_ceil(64));
        self.codes.truncate(new_len.div_ceil(32));
        self.len = new_len;
    }

    /// Clear all slots and set length to `0`.
    pub fn clear(&mut self) {
        self.len = 0;
        self.taint_words.clear();
        self.tainted = 0;
        self.codes.clear();
        self.custom.clear();
    }

    /// Clear every slot in `range` back to `Label::Public`, returning the exact
    /// dynamic label bytes released (`O(range / 64)` when Public; touches only set bits).
    pub fn clear_range_returning_released_bytes(&mut self, range: Range<usize>) -> u64 {
        if self.is_all_public() {
            return 0;
        }
        let start = range.start.min(self.len);
        let end = range.end.min(self.len);
        if start >= end {
            return 0;
        }
        let first_word = start >> 6;
        let last_word = (end - 1) >> 6;
        let start_mask = !0u64 << (start & 63);
        let end_bit = end & 63;
        let end_mask = if end_bit == 0 {
            !0u64
        } else {
            (1u64 << end_bit) - 1
        };
        let mut released = 0u64;
        for word_idx in first_word..=last_word {
            let mut mask = !0u64;
            if word_idx == first_word {
                mask &= start_mask;
            }
            if word_idx == last_word {
                mask &= end_mask;
            }
            let mut bits = self.taint_words[word_idx] & mask;
            if bits == 0 {
                continue;
            }
            self.taint_words[word_idx] &= !bits;
            self.tainted -= bits.count_ones() as usize;
            if self.custom.is_empty() {
                continue;
            }
            let base = word_idx << 6;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if let Some(prev) = self.custom.remove(&(base + tz)) {
                    released =
                        released.saturating_add(InterpreterCore::estimate_label_bytes(&prev));
                }
            }
        }
        released
    }

    /// Compute the exact dynamic label bytes owned by slots in `range` (`O(tainted)`).
    pub fn range_memory_bytes(&self, range: Range<usize>) -> u64 {
        if self.custom.is_empty() {
            return 0;
        }
        let start = range.start.min(self.len);
        let end = range.end.min(self.len);
        if start >= end {
            return 0;
        }
        let mut total = 0u64;
        for (_, label) in self.custom.range(start..end) {
            total = total.saturating_add(InterpreterCore::estimate_label_bytes(label));
        }
        total
    }

    /// Compute the exact dynamic label bytes across all slots (`O(tainted)`, O(1) when Public).
    #[inline]
    pub fn total_memory_bytes(&self) -> u64 {
        if self.custom.is_empty() {
            return 0;
        }
        let mut total = 0u64;
        for label in self.custom.values() {
            total = total.saturating_add(InterpreterCore::estimate_label_bytes(label));
        }
        total
    }

    /// Highest index `< end` whose label is non-Public, plus 1 (or `start` if all Public).
    pub fn last_non_public_end(&self, start: usize, end: usize) -> usize {
        if self.is_all_public() {
            return start;
        }
        let end = end.min(self.len);
        if start >= end {
            return start;
        }
        let last = (end - 1) >> 6;
        let mut mask = u64::MAX >> (63 - ((end - 1) & 63));
        for word in (start >> 6..=last).rev() {
            let bits = self.taint_words[word] & mask;
            if bits != 0 {
                return start.max((word << 6) + 64 - bits.leading_zeros() as usize);
            }
            mask = u64::MAX;
        }
        start
    }

    fn set_bits(word: usize, mut bits: u64) -> impl Iterator<Item = usize> {
        std::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let index = (word << 6) + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            Some(index)
        })
    }

    fn entries(&self) -> impl Iterator<Item = (usize, &Label)> {
        self.taint_words
            .iter()
            .enumerate()
            .flat_map(|(word, &bits)| Self::set_bits(word, bits))
            .map(|idx| (idx, self.tainted_label(idx)))
    }

    /// Materialize `range` into a dense `Vec<Label>` (used only on cold suspend/snapshot paths).
    pub fn to_vec_range(&self, range: Range<usize>) -> Vec<Label> {
        let start = range.start.min(self.len);
        let end = range.end.min(self.len);
        let mut out = vec![Label::Public; end.saturating_sub(start)];
        if !self.is_all_public() && start < end {
            for word in start >> 6..end.div_ceil(64) {
                for idx in Self::set_bits(word, self.taint_words[word]) {
                    if (start..end).contains(&idx) {
                        out[idx - start] = self.tainted_label(idx).clone();
                    }
                }
            }
        }
        out
    }

    /// Materialize the full label file into a dense `Vec<Label>`.
    pub fn to_vec(&self) -> Vec<Label> {
        self.to_vec_range(0..self.len)
    }

    /// Move out the prefix `0..prefix_len` as a dense `Vec<Label>` while clearing
    /// those slots in place back to `Label::Public`.
    pub fn take_prefix_as_vec(&mut self, prefix_len: usize) -> Vec<Label> {
        let end = prefix_len.min(self.len);
        let mut out = vec![Label::Public; end];
        if self.is_all_public() || end == 0 {
            return out;
        }
        for word in 0..end.div_ceil(64) {
            for idx in Self::set_bits(word, self.taint_words[word]) {
                if idx < end {
                    out[idx] = self.set(idx, Label::Public);
                }
            }
        }
        out
    }
}

impl Index<usize> for RegisterTaintBitset {
    type Output = Label;

    #[inline(always)]
    fn index(&self, idx: usize) -> &Self::Output {
        self.get(idx).unwrap_or_else(|| {
            panic!(
                "register label index {idx} out of bounds (len {})",
                self.len
            )
        })
    }
}

impl PartialEq for RegisterTaintBitset {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && self.tainted == other.tainted
            && (self.is_all_public() || self.entries().eq(other.entries()))
    }
}

impl Eq for RegisterTaintBitset {}

impl PartialEq<Vec<Label>> for RegisterTaintBitset {
    fn eq(&self, other: &Vec<Label>) -> bool {
        if self.len != other.len() {
            return false;
        }
        for (idx, rhs) in other.iter().enumerate() {
            if self.get(idx) != Some(rhs) {
                return false;
            }
        }
        true
    }
}

impl fmt::Debug for RegisterTaintBitset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterTaintBitset")
            .field("len", &self.len)
            .field("non_public", &self.entries().collect::<BTreeMap<_, _>>())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline_interpreter::{BuiltinFunction, BuiltinFunctionKind};

    #[test]
    fn tagged_val_size_is_exact_8_bytes() {
        assert_eq!(std::mem::size_of::<TaggedVal>(), 8);
        assert_eq!(std::mem::align_of::<TaggedVal>(), 8);
    }

    #[test]
    fn tagged_val_ieee754_and_canonical_nan_roundtrip() {
        let mut arena = TaggedValArena::new();

        // +0.0 and -0.0 preserve exact sign bits.
        let pos_zero = TaggedVal::from_f64(0.0);
        let neg_zero = TaggedVal::from_f64(-0.0);
        assert!(pos_zero.is_f64());
        assert!(neg_zero.is_f64());
        assert_eq!(pos_zero.as_f64().unwrap().to_bits(), 0x0000_0000_0000_0000);
        assert_eq!(neg_zero.as_f64().unwrap().to_bits(), 0x8000_0000_0000_0000);
        assert_ne!(pos_zero, neg_zero);

        // Subnormals, finite values, and ±Infinity roundtrip bit-exact.
        let cases: &[f64] = &[
            f64::from_bits(1),                     // smallest positive subnormal
            f64::from_bits(0x8000_0000_0000_0001), // smallest negative subnormal
            f64::MIN_POSITIVE / 2.0,
            f64::MIN_POSITIVE,
            -f64::MIN_POSITIVE,
            f64::MAX,
            f64::MIN,
            std::f64::consts::PI,
            -std::f64::consts::E,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ];
        for &n in cases {
            let tv = TaggedVal::from_f64(n);
            assert!(tv.is_f64(), "expected is_f64 for {n:?}");
            assert_eq!(tv.as_f64().unwrap().to_bits(), n.to_bits());
            let projected = tv.to_value(&arena).expect("project f64");
            assert_eq!(projected, Value::Float(Float64::new(n)));
        }

        // Every signaling and quiet NaN canonicalizes to 0x7FF8_0000_0000_0000.
        let nan_patterns: &[u64] = &[
            0x7FF0_0000_0000_0001, // positive sNaN
            0x7FF7_FFFF_FFFF_FFFF, // max positive sNaN
            0x7FF8_0000_0000_0000, // canonical qNaN
            0x7FF8_0000_0000_0001, // positive qNaN with payload
            0x7FFF_FFFF_FFFF_FFFF, // max positive qNaN
            0xFFF0_0000_0000_0001, // negative sNaN
            0xFFF8_0000_0000_0000, // negative qNaN (collides with TAG_SPACE_START if uncanonicalized!)
            0xFFF8_0000_0000_0042, // negative qNaN overlapping Smi
            0xFFFF_FFFF_FFFF_FFFF, // all-ones negative qNaN overlapping InlineStr
        ];
        for &bits in nan_patterns {
            let f = f64::from_bits(bits);
            assert!(f.is_nan());
            let tv = TaggedVal::from_f64(f);
            assert!(tv.is_f64());
            assert_eq!(tv.to_bits(), CANONICAL_NAN_BITS);
            assert!(!tv.is_smi());
            assert!(!tv.is_inline_str());
            let from_val = TaggedVal::from_value(&Value::Float(Float64::new(f)), &mut arena);
            assert_eq!(from_val.to_bits(), CANONICAL_NAN_BITS);
        }
    }

    #[test]
    fn tagged_val_smi_and_overflow_promotion_roundtrip() {
        let arena = TaggedValArena::new();
        for &n in &[i32::MIN, -1024, -1, 0, 1, 42, 317_811, i32::MAX] {
            let tv = TaggedVal::from_js_int(i64::from(n));
            assert!(tv.is_smi());
            assert_eq!(tv.as_smi(), Some(n));
            assert_eq!(tv.to_value(&arena), Some(Value::Int(i64::from(n))));
        }

        // Smi overflow promotes to exact f64 and projects back to canonical Value::Int.
        for &big in &[
            i64::from(i32::MAX) + 1,
            i64::from(i32::MIN) - 1,
            5_000_000_000i64,
            -5_000_000_000i64,
            MAX_SAFE_INTEGER,
            MIN_SAFE_INTEGER,
        ] {
            let tv = TaggedVal::from_js_int(big);
            assert!(!tv.is_smi());
            assert!(tv.is_f64());
            assert_eq!(tv.as_f64(), Some(big as f64));
            assert_eq!(tv.to_value(&arena), Some(Value::Int(big)));
        }

        // Arithmetic overflow promotes Smi -> f64 cleanly.
        let sum = TaggedVal::from_smi(i32::MAX)
            .fast_num_add(TaggedVal::from_smi(1))
            .expect("smi overflow add");
        assert!(sum.is_f64());
        assert_eq!(
            sum.to_value(&arena),
            Some(Value::Int(i64::from(i32::MAX) + 1))
        );
    }

    #[test]
    fn tagged_val_inline_decimal_join_matches_scalar_bytes_and_limits() {
        for value in [
            i32::MIN,
            -100_000,
            -99_999,
            -10_001,
            -10_000,
            -999,
            -100,
            -99,
            -10,
            -9,
            -1,
            0,
            1,
            9,
            10,
            99,
            100,
            101,
            999,
            1_000,
            1_009,
            9_999,
            10_000,
            10_101,
            99_999,
            100_000,
            100_007,
            999_999,
            1_000_000,
            i32::MAX,
        ] {
            for text in ["", "a", "\0!", "xyz", "0123", "x\0y!z", "abcdef"] {
                let tag = TaggedVal::from_inline_str(text).unwrap();
                for (first, expected) in [
                    (true, format!("{text}{value}")),
                    (false, format!("{value}{text}")),
                ] {
                    for ceiling in 0..=7 {
                        let scalar = TaggedVal::from_inline_str(&expected)
                            .filter(|_| expected.len() <= ceiling);
                        assert_eq!(
                            tag.join_inline_i32(value, first, ceiling),
                            scalar,
                            "text={text:?} value={value} first={first} ceiling={ceiling}"
                        );
                    }
                }
            }
        }
        assert_eq!(TaggedVal::from_smi(4).join_inline_i32(2, true, 6), None);
    }

    #[test]
    fn tagged_val_inline_short_str_and_arena_fallback() {
        let mut arena = TaggedValArena::new();
        for s in ["", "a", "ab", "abc", "abcd", "abcde", "abcdef", "length"] {
            let tv = TaggedVal::from_inline_str(s).expect("0..=6 ASCII fits inline");
            assert!(tv.is_inline_str());
            assert!(!tv.is_f64());
            let (bytes, len) = tv.as_inline_str_bytes().unwrap();
            assert_eq!(&bytes[..len], s.as_bytes());
            let from_val = TaggedVal::from_value(&Value::str(s), &mut arena);
            assert_eq!(from_val, tv);
            assert_eq!(from_val.to_value(&arena), Some(Value::str(s)));
        }
        // Inline strings must allocate zero arena entries.
        assert!(arena.strings.is_empty());

        // 7-byte ASCII and non-ASCII UTF-8 fall back to StringId in arena.
        for s in ["abcdefg", "café", "🚀", "long_property_name_1234"] {
            assert!(TaggedVal::from_inline_str(s).is_none());
            let tv = TaggedVal::from_value(&Value::str(s), &mut arena);
            assert!(tv.as_string_id().is_some());
            assert_eq!(tv.to_value(&arena), Some(Value::str(s)));
        }
        assert_eq!(arena.strings.len(), 4);
    }

    #[test]
    fn tagged_val_all_arena_id_and_primitive_variants_roundtrip() {
        let mut arena = TaggedValArena::new();
        assert!(TaggedVal::HOLE.is_hole());
        assert!(TaggedVal::HOLE.to_value(&arena).is_none());

        let variants: Vec<Value> = vec![
            Value::Undefined,
            Value::Null,
            Value::Bool(false),
            Value::Bool(true),
            Value::Int(-7),
            Value::Float(Float64::new(3.25)),
            Value::BigInt(Arc::from("999999999999999999999999999999")),
            Value::Object(ObjectId(123)),
            Value::Symbol(SymbolId(456)),
            Value::Function(7),
            Value::Closure(8),
            Value::Iterator(9),
            Value::GeneratorFunction(10),
            Value::Generator(11),
            Value::AsyncFunction(12),
            Value::AsyncFunctionObject(13),
            Value::AsyncGeneratorFunction(14),
            Value::AsyncGeneratorObject(15),
            Value::Promise(16),
            Value::BuiltinFunction(BuiltinFunction {
                kind: BuiltinFunctionKind::ConsoleLog,
                module_specifier: Default::default(),
                iterator_handle: None,
                bound_object: None,
            }),
            Value::Accessor {
                get: Some(Arc::new(Value::Function(1))),
                set: None,
            },
        ];
        for v in variants {
            let tv = TaggedVal::from_value(&v, &mut arena);
            assert_eq!(tv.to_value(&arena), Some(v));
        }
    }

    #[test]
    fn register_taint_bitset_matches_dense_labels_after_reuse_and_suspend() {
        let labels = [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
            Label::TopSecret,
            Label::Custom {
                name: "public-level".into(),
                level: 0,
            },
            Label::Custom {
                name: "audit".into(),
                level: 3,
            },
            Label::Custom {
                name: "different".into(),
                level: 3,
            },
        ];
        let bytes = |values: &[Label]| {
            values
                .iter()
                .map(InterpreterCore::estimate_label_bytes)
                .sum::<u64>()
        };
        let mut packed = RegisterTaintBitset::new(257);
        let mut dense = vec![Label::Public; 257];
        for i in [0, 31, 32, 63, 64, 95, 96, 127, 128, 255, 256] {
            packed.set(i, Label::Internal);
            dense[i] = Label::Internal;
        }
        assert!(packed.codes.is_empty() && packed.custom.is_empty());
        let mut seed = 0x43f5_029a_u32;
        for step in 0..2048 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let a = (seed as usize) % dense.len();
            let b = (seed >> 16) as usize % (dense.len() + 1);
            let range = a.min(b)..a.max(b);
            let label = labels[(seed >> 11) as usize % labels.len()].clone();
            match step % 23 {
                7 => {
                    assert_eq!(
                        packed.clear_range_returning_released_bytes(range.clone()),
                        bytes(&dense[range.clone()])
                    );
                    dense[range.clone()].fill(Label::Public);
                }
                13 => {
                    let end = a + 1;
                    assert_eq!(packed.take_prefix_as_vec(end), dense[..end]);
                    dense[..end].fill(Label::Public);
                }
                18 => {
                    let size = (seed >> 16) as usize % 257 + 1;
                    packed.resize(size, label.clone());
                    dense.resize(size, label);
                }
                22 => {
                    packed.truncate(a);
                    dense.truncate(a);
                    packed.resize_public(257);
                    dense.resize(257, Label::Public);
                }
                _ => assert_eq!(
                    packed.set(a, label.clone()),
                    std::mem::replace(&mut dense[a], label)
                ),
            }
            assert_eq!(packed.to_vec(), dense, "step {step}");
            assert_eq!(packed, RegisterTaintBitset::from_vec(dense.clone()));
            let count = dense
                .iter()
                .filter(|label| **label != Label::Public)
                .count();
            assert_eq!(packed.tainted_count(), count);
            assert_eq!(packed.is_all_public(), count == 0);
            assert_eq!(packed.total_memory_bytes(), bytes(&dense));
            let lo = range.start.min(dense.len());
            let hi = range.end.min(dense.len());
            let values = &dense[lo..hi];
            assert_eq!(packed.to_vec_range(range.clone()), values);
            assert_eq!(packed.range_memory_bytes(range.clone()), bytes(values));
            assert_eq!(
                packed.last_non_public_end(lo, hi),
                values
                    .iter()
                    .rposition(|label| *label != Label::Public)
                    .map_or(lo, |offset| lo + offset + 1)
            );
            assert_eq!(
                packed.is_range_public(lo..hi),
                values.iter().all(|label| *label == Label::Public)
            );
            assert!(!packed.is_static(dense.len()));
            for (idx, label) in dense.iter().enumerate() {
                assert_eq!(
                    packed.is_static(idx),
                    !matches!(label, Label::Custom { .. })
                );
            }
        }
        packed.clear();
        packed.resize_public(65);
        assert_eq!(packed, RegisterTaintBitset::new(65));
    }

    #[test]
    fn register_taint_bitset_context_writes_preserve_labels_and_exact_charges() {
        use crate::baseline_interpreter::{InterpreterConfig, InterpreterError};
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_registers = 129;
        let mut core = InterpreterCore::new(config, "packed-labels");
        let labels = [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
            Label::TopSecret,
            Label::Custom {
                name: "custom".into(),
                level: 3,
            },
            Label::Custom {
                name: "upper".repeat(12),
                level: 8,
            },
        ];
        for context in &labels {
            core.active_inline_callback_context_label = Some(context.clone());
            core.sync_estimated_memory_bytes().unwrap();
            for (i, input) in labels.iter().enumerate() {
                let expected = context.max(input);
                let epoch = core.seed_epoch;
                core.write_reg_with_label(64, Value::Int(i as i64), input.clone())
                    .unwrap();
                assert_eq!(core.register_labels.get(64), Some(expected));
                assert_eq!(core.seed_epoch, epoch.wrapping_add(1));
                assert_eq!(
                    core.register_labels_memory_bytes(),
                    InterpreterCore::estimate_label_bytes(expected)
                );
                let cached = core.estimated_memory_bytes();
                core.sync_estimated_memory_bytes().unwrap();
                assert_eq!(cached, core.estimated_memory_bytes());
            }
        }

        core.active_inline_callback_context_label = None;
        core.write_reg_with_label(64, Value::Int(7), Label::Secret)
            .unwrap();
        let custom = labels.last().unwrap().clone();
        core.active_inline_callback_context_label = Some(custom.clone());
        core.sync_estimated_memory_bytes().unwrap();
        let before = core.estimated_memory_bytes();
        let charge = InterpreterCore::estimate_label_bytes(&custom);
        core.config.max_total_memory_bytes = before + charge - 1;
        assert!(matches!(
            core.write_reg_with_label(64, Value::Int(8), Label::Internal),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.registers[64], Value::Int(7));
        assert_eq!(core.register_labels[64], Label::Secret);
        assert_eq!(core.estimated_memory_bytes(), before);
        core.config.max_total_memory_bytes += 1;
        core.write_reg_with_label(64, Value::Int(8), Label::Internal)
            .unwrap();
        assert_eq!(core.register_labels[64], custom);
        assert_eq!(core.estimated_memory_bytes(), before + charge);
    }

    #[test]
    fn register_taint_bitset_word_boundaries_and_clearing() {
        let mut bs = RegisterTaintBitset::new(200);
        assert!(bs.is_all_public());
        assert!(bs.is_range_public(0..200));
        assert_eq!(bs.taint_words().len(), 4);

        // Set labels on word boundaries (0, 63, 64, 127, 128, 199).
        assert_eq!(bs.set(63, Label::Internal), Label::Public);
        assert_eq!(bs.set(64, Label::Secret), Label::Public);
        assert_eq!(
            bs.set(
                128,
                Label::Custom {
                    name: "pii_token".to_string(),
                    level: 4,
                }
            ),
            Label::Public
        );
        assert!(!bs.is_all_public());
        assert_eq!(bs.tainted_count(), 3);
        assert!(bs.is_range_public(0..63));
        assert!(!bs.is_range_public(0..64));
        assert!(!bs.is_range_public(63..65));
        assert!(bs.is_range_public(65..128));
        assert!(!bs.is_range_public(128..129));
        assert!(bs.is_range_public(129..200));
        assert_eq!(bs[63], Label::Internal);
        assert_eq!(bs[64], Label::Secret);
        assert_eq!(bs[65], Label::Public);
        assert!(bs.total_memory_bytes() > 0);

        // Clear range [60..130) releases all 3 tainted labels in O(words).
        let released = bs.clear_range_returning_released_bytes(60..130);
        assert!(released > 0);
        assert!(bs.is_all_public());
        assert_eq!(bs.total_memory_bytes(), 0);
        assert!(bs.is_range_public(0..200));
        assert_eq!(bs.taint_words(), &[0, 0, 0, 0]);

        // Truncation removes trailing tainted bits cleanly.
        bs.set(190, Label::TopSecret);
        assert!(!bs.is_all_public());
        bs.truncate(128);
        assert!(bs.is_all_public());
        assert_eq!(bs.len(), 128);
        assert_eq!(bs.get(128), None);
    }
}
