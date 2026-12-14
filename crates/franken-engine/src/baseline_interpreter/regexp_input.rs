//! Lossless input for the two native RegExp matchers (bd-9vouw.458, bd-ufeaw).
//!
//! Without `u`/`v`, ECMAScript matches UTF-16 code units. Rust `char` cannot
//! represent surrogate units, so map those 2,048 units to private-use scalar
//! values. Every other unit keeps its scalar value. This is injective: an
//! actual supplementary private-use character is itself encoded as two
//! surrogate units, never as one of the reserved scalars. Patterns use the
//! same mapping. ASCII and BMP text without lone surrogates is borrowed.
//!
//! With `u`/`v`, well-formed text is borrowed directly as UTF-8. Text that
//! holds one or more lone surrogates is encoded as WTF-8 bytes (each unpaired
//! surrogate `0xD800..=0xDFFF` becomes `0xED 0xA0..=0xBF 0x80..=0xBF`, which
//! is disjoint from every valid UTF-8 sequence and has the exact same byte
//! length as the `U+FFFD` lossy projection), so `regex::bytes` matches every
//! code point and Unicode property escape without aliasing `U+FFFD` or
//! `U+F0000`.
//!
//! Encoded text never escapes to JavaScript. Capture values are decoded and
//! offsets are converted to UTF-16 before publication.

use std::borrow::Cow;
use std::cell::Cell;
use std::rc::Rc;

use super::{
    Captures, CompiledRegExp, InterpreterCore, InterpreterError, JsString,
    MEMORY_ESTIMATE_STRING_BASE_BYTES,
};

const SURROGATE_BASE: u32 = 0xF0000;

/// Independent stack owners share one live-byte ledger. A nested execution
/// may resynchronize the core's retained estimate but cannot erase these
/// reservations; each owner releases exactly its own charge on every exit.
struct RegExpTemporaryCharge {
    ledger: Rc<Cell<u64>>,
    bytes: u64,
}

impl Drop for RegExpTemporaryCharge {
    fn drop(&mut self) {
        let previous = self.ledger.get();
        debug_assert!(previous >= self.bytes, "RegExp temporary charge underflow");
        self.ledger.set(previous.saturating_sub(self.bytes));
    }
}

pub(super) fn encode_code_unit(unit: u16) -> char {
    let value = u32::from(unit);
    char::from_u32(if (0xD800..=0xDFFF).contains(&value) {
        SURROGATE_BASE + value - 0xD800
    } else {
        value
    })
    .expect("a UTF-16 unit maps to a valid scalar")
}

fn decode_code_unit(character: char) -> u16 {
    let value = u32::from(character);
    if (SURROGATE_BASE..SURROGATE_BASE + 0x800).contains(&value) {
        (value - SURROGATE_BASE + 0xD800) as u16
    } else {
        // Non-Unicode matching text contains only BMP scalars and the
        // encoded surrogate interval.
        u16::try_from(value).expect("encoded RegExp code unit")
    }
}

#[inline]
pub(super) fn wtf8_char_byte_len(lead: u8) -> usize {
    if lead < 0x80 {
        1
    } else if lead < 0xE0 {
        2
    } else if lead < 0xF0 {
        3
    } else {
        4
    }
}

/// Next character boundary in UTF-8 or WTF-8 bytes after `at` (or `at + 1` at
/// or past the end of `bytes`, matching `AdvanceStringIndex`).
#[inline]
pub(super) fn next_code_point_byte_offset(bytes: &[u8], at: usize) -> usize {
    match bytes.get(at) {
        Some(&lead) => at + wtf8_char_byte_len(lead),
        None => at + 1,
    }
}

pub(super) fn decode_wtf8_code_point(bytes: &[u8], at: usize) -> (u32, usize) {
    let b0 = bytes[at];
    if b0 < 0x80 {
        (u32::from(b0), 1)
    } else if b0 < 0xE0 {
        let b1 = bytes[at + 1];
        (((u32::from(b0 & 0x1F)) << 6) | u32::from(b1 & 0x3F), 2)
    } else if b0 < 0xF0 {
        let b1 = bytes[at + 1];
        let b2 = bytes[at + 2];
        (
            ((u32::from(b0 & 0x0F)) << 12) | ((u32::from(b1 & 0x3F)) << 6) | u32::from(b2 & 0x3F),
            3,
        )
    } else {
        let b1 = bytes[at + 1];
        let b2 = bytes[at + 2];
        let b3 = bytes[at + 3];
        (
            ((u32::from(b0 & 0x07)) << 18)
                | ((u32::from(b1 & 0x3F)) << 12)
                | ((u32::from(b2 & 0x3F)) << 6)
                | u32::from(b3 & 0x3F),
            4,
        )
    }
}

enum RegExpCarrier<'a> {
    Borrowed {
        subject: &'a JsString,
        /// Previous (UTF-16, byte) boundary for an exec continuation on
        /// an exact-unit string, which has no sparse projection index.
        checkpoint: Option<(usize, usize)>,
    },
    Encoded(String),
    Wtf8(Vec<u8>),
}

pub(super) struct RegExpInput<'a> {
    carrier: RegExpCarrier<'a>,
    full_unicode: bool,
    ascii: bool,
    // Fields drop in declaration order: release the charge after the carrier.
    temporary_charge: Option<RegExpTemporaryCharge>,
}

impl<'a> RegExpInput<'a> {
    pub(super) fn needs_encoding(input: &JsString, full_unicode: bool) -> bool {
        !input.is_well_formed() || (!full_unicode && input.has_supplementary_code_point())
    }

    fn required_bytes(input: &JsString, full_unicode: bool) -> u64 {
        if !Self::needs_encoding(input, full_unicode) {
            return 0;
        }
        if full_unicode {
            // Each unpaired surrogate encodes to 3 WTF-8 bytes, identical to
            // the 3-byte U+FFFD in `as_utf8_projection()`, so exact WTF-8 byte
            // length equals `input.len()` in O(1).
            return input.len() as u64;
        }
        input.encode_utf16().fold(0u64, |bytes, unit| {
            bytes.saturating_add(encode_code_unit(unit).len_utf8() as u64)
        })
    }

    pub(super) fn encode_wtf8(input: &JsString) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for decoded in char::decode_utf16(input.encode_utf16()) {
            match decoded {
                Ok(character) => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(character.encode_utf8(&mut buf).as_bytes());
                }
                Err(error) => {
                    let unit = error.unpaired_surrogate();
                    out.push(0xED);
                    out.push(0x80 | (((unit >> 6) & 0x3F) as u8));
                    out.push(0x80 | ((unit & 0x3F) as u8));
                }
            }
        }
        debug_assert_eq!(out.len(), input.len());
        out
    }

    #[cfg(test)]
    pub(super) fn new(input: &'a JsString, full_unicode: bool) -> Self {
        Self::from_size(
            input,
            full_unicode,
            Self::required_bytes(input, full_unicode),
        )
    }

    fn from_size(input: &'a JsString, full_unicode: bool, bytes: u64) -> Self {
        let carrier = if bytes == 0 {
            RegExpCarrier::Borrowed {
                subject: input,
                checkpoint: None,
            }
        } else if full_unicode {
            RegExpCarrier::Wtf8(Self::encode_wtf8(input))
        } else {
            RegExpCarrier::Encoded(Self::encode_units(input, bytes))
        };
        Self {
            carrier,
            full_unicode,
            ascii: input.is_ascii(),
            temporary_charge: None,
        }
    }

    fn encode_units(input: &JsString, bytes: u64) -> String {
        let capacity =
            usize::try_from(bytes).expect("an admitted string's encoded length fits usize");
        let mut text = String::with_capacity(capacity);
        text.extend(input.encode_utf16().map(encode_code_unit));
        text
    }

    pub(super) fn encode(input: &JsString, full_unicode: bool) -> Cow<'_, str> {
        if !full_unicode {
            let bytes = Self::required_bytes(input, false);
            if bytes != 0 {
                return Cow::Owned(Self::encode_units(input, bytes));
            }
        }
        Cow::Borrowed(input.as_utf8_projection())
    }

    #[cfg(test)]
    pub(super) fn is_wtf8(&self) -> bool {
        matches!(self.carrier, RegExpCarrier::Wtf8(_))
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        match &self.carrier {
            RegExpCarrier::Borrowed { subject, .. } => subject.as_utf8_projection().as_bytes(),
            RegExpCarrier::Encoded(text) => text.as_bytes(),
            RegExpCarrier::Wtf8(bytes) => bytes.as_slice(),
        }
    }

    pub(super) fn byte_len(&self) -> usize {
        self.as_bytes().len()
    }

    pub(super) fn utf8_text(&self) -> Option<&str> {
        match &self.carrier {
            RegExpCarrier::Borrowed { subject, .. } => Some(subject.as_utf8_projection()),
            RegExpCarrier::Encoded(text) => Some(text),
            RegExpCarrier::Wtf8(_) => None,
        }
    }

    pub(super) fn text(&self) -> &str {
        self.utf8_text()
            .expect("WTF-8 RegExpInput must be matched through byte-aware APIs")
    }

    pub(super) fn retained_bytes(&self) -> u64 {
        match &self.carrier {
            RegExpCarrier::Borrowed { .. } => 0,
            RegExpCarrier::Encoded(text) => text.capacity() as u64,
            RegExpCarrier::Wtf8(bytes) => bytes.capacity() as u64,
        }
    }

    pub(super) fn unit_index(&self, byte: usize) -> usize {
        if self.ascii {
            byte
        } else if let RegExpCarrier::Borrowed {
            subject,
            checkpoint: Some((unit, offset)),
        } = &self.carrier
            && byte >= *offset
        {
            unit + subject.as_utf8_projection()[*offset..byte]
                .encode_utf16()
                .count()
        } else if let RegExpCarrier::Borrowed { subject, .. } = &self.carrier
            && let Some(unit) = subject.utf16_offset_for_byte(byte)
        {
            unit
        } else {
            self.unit_length_bytes(&self.as_bytes()[..byte])
        }
    }

    pub(super) fn unit_length_bytes(&self, bytes: &[u8]) -> usize {
        if self.full_unicode || matches!(self.carrier, RegExpCarrier::Borrowed { .. }) {
            bytes.iter().fold(0usize, |units, &byte| {
                units + usize::from(byte & 0xC0 != 0x80) + usize::from(byte >= 0xF0)
            })
        } else {
            bytes.iter().filter(|&&byte| byte & 0xC0 != 0x80).count()
        }
    }

    pub(super) fn byte_index(&self, index: usize) -> usize {
        let bytes = self.as_bytes();
        if self.ascii {
            return index.min(bytes.len());
        }
        if let RegExpCarrier::Borrowed {
            subject,
            checkpoint,
        } = &self.carrier
        {
            if let Some((unit, byte)) = checkpoint
                && *unit == index
            {
                return *byte;
            }
            return subject.utf8_byte_offset(index);
        }
        let mut units = 0usize;
        let mut offset = 0usize;
        while offset < bytes.len() {
            let lead = bytes[offset];
            let byte_width = wtf8_char_byte_len(lead);
            let width = if self.full_unicode && lead >= 0xF0 {
                2
            } else {
                1
            };
            // RegExpBuiltinExec maps lastIndex to the character obtained
            // from that UTF-16 code unit. In Unicode mode both halves of a
            // surrogate pair name the same character: an interior offset
            // must start at its leading byte, not skip to the next scalar.
            // Lone surrogates (3-byte WTF-8) and non-Unicode encoded units
            // each occupy one code unit.
            if index < units + width {
                return offset;
            }
            units += width;
            offset += byte_width;
        }
        bytes.len()
    }

    pub(super) fn unit_spans(&self, spans: &Captures) -> Captures {
        spans
            .iter()
            .map(|span| span.map(|(from, to)| (self.unit_index(from), self.unit_index(to))))
            .collect()
    }
}

/// Replacement text in matcher coordinates (UTF-8 or WTF-8 bytes), with the
/// guest-visible UTF-8 projection length tracked incrementally. Encoded halves
/// may join across appends, so charging the carrier's bytes would reject valid
/// strings near their limit and repeatedly decoding the output would be
/// quadratic.
pub(super) struct RegExpOutput {
    bytes: Vec<u8>,
    utf8_len: usize,
    pending_high: bool,
    full_unicode: bool,
    temporary_charge: Option<RegExpTemporaryCharge>,
}

impl RegExpOutput {
    pub(super) fn new(capacity: usize, full_unicode: bool) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            utf8_len: 0,
            pending_high: false,
            full_unicode,
            temporary_charge: None,
        }
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[cfg(test)]
    pub(super) fn text(&self) -> &str {
        std::str::from_utf8(&self.bytes)
            .expect("UTF-8 RegExpOutput must not contain raw WTF-8 surrogates")
    }

    fn projected_append_bytes(&self, bytes: &[u8], max: usize) -> Result<(usize, bool), usize> {
        let mut length = self.utf8_len;
        let mut pending_high = self.pending_high;
        if bytes.is_ascii() {
            length = length.saturating_add(bytes.len());
            if !bytes.is_empty() {
                pending_high = false;
            }
        } else if self.full_unicode {
            let mut offset = 0usize;
            while offset < bytes.len() {
                let (cp, width) = decode_wtf8_code_point(bytes, offset);
                length =
                    length.saturating_add(if (0xDC00..=0xDFFF).contains(&cp) && pending_high {
                        1 // The previously charged three-byte lone high becomes a four-byte pair.
                    } else {
                        width
                    });
                pending_high = (0xD800..=0xDBFF).contains(&cp);
                offset += width;
            }
        } else {
            let text = std::str::from_utf8(bytes)
                .expect("non-Unicode RegExpOutput carrier is valid UTF-8");
            for character in text.chars() {
                let value = u32::from(character);
                let unit = if (SURROGATE_BASE..SURROGATE_BASE + 0x800).contains(&value) {
                    value - SURROGATE_BASE + 0xD800
                } else {
                    value
                };
                length =
                    length.saturating_add(if (0xDC00..=0xDFFF).contains(&unit) && pending_high {
                        1 // The previously charged three-byte lone high becomes a four-byte pair.
                    } else if (0xD800..=0xDFFF).contains(&unit) {
                        3
                    } else {
                        character.len_utf8()
                    });
                pending_high = (0xD800..=0xDBFF).contains(&unit);
            }
        }
        if length > max {
            return Err(length);
        }
        Ok((length, pending_high))
    }

    #[cfg(test)]
    pub(super) fn push(&mut self, text: &str, max: usize) -> Result<(), usize> {
        let (length, pending_high) = self.projected_append_bytes(text.as_bytes(), max)?;
        self.bytes.extend_from_slice(text.as_bytes());
        self.utf8_len = length;
        self.pending_high = pending_high;
        Ok(())
    }
}

/// A literal embedded in a pattern has different quoting rules from
/// RegExp.prototype.source. In particular identity escapes are invalid for
/// many ASCII punctuators in Unicode mode.
enum LiteralEscape {
    Plain(char),
    Slash(char),
    Hex(u16),
}

impl LiteralEscape {
    fn classify(code: Result<char, std::char::DecodeUtf16Error>, first: bool) -> Self {
        let c = match code {
            Ok(c) => c,
            Err(lone) => return Self::Hex(lone.unpaired_surrogate()),
        };
        match c {
            '^' | '$' | '\\' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
            | '/' => Self::Slash(c),
            '\t' => Self::Slash('t'),
            '\n' => Self::Slash('n'),
            '\u{000b}' => Self::Slash('v'),
            '\u{000c}' => Self::Slash('f'),
            '\r' => Self::Slash('r'),
            // After the syntax characters above, every ASCII punctuation
            // character except underscore is an OtherPunctuator.
            _ if (first && c.is_ascii_alphanumeric())
                || (c != '_' && c.is_ascii_punctuation())
                || super::primitive_conversion::is_js_whitespace(c) =>
            {
                Self::Hex(c as u16)
            }
            _ => Self::Plain(c),
        }
    }

    fn byte_len(&self) -> usize {
        match self {
            Self::Plain(c) => c.len_utf8(),
            Self::Slash(_) => 2,
            Self::Hex(0..=0xff) => 4,
            Self::Hex(_) => 6,
        }
    }

    fn append(self, out: &mut String) {
        match self {
            Self::Plain(c) => out.push(c),
            Self::Slash(c) => {
                out.push('\\');
                out.push(c);
            }
            Self::Hex(unit) => {
                const DIGITS: &[u8; 16] = b"0123456789abcdef";
                let digit = |n: u16| char::from(DIGITS[usize::from(n & 15)]);
                if unit <= 0xff {
                    out.push_str("\\x");
                } else {
                    out.push_str("\\u");
                    out.push(digit(unit >> 12));
                    out.push(digit(unit >> 8));
                }
                out.push(digit(unit >> 4));
                out.push(digit(unit));
            }
        }
    }
}

impl InterpreterCore {
    fn walk_regexp_literal(
        &mut self,
        text: &JsString,
        mut visit: impl FnMut(LiteralEscape),
    ) -> Result<(), InterpreterError> {
        let step = |(index, point): (usize, _)| {
            if index.is_multiple_of(64) {
                self.json_charge_work()?;
            }
            visit(LiteralEscape::classify(point, index == 0));
            Ok(())
        };
        if text.concat_parts().nodes == 0
            && let Some(s) = text.as_str()
        {
            s.chars().map(Ok).enumerate().try_for_each(step)
        } else {
            // Avoid joining a rope or substituting U+FFFD for lone units.
            char::decode_utf16(text.encode_utf16())
                .enumerate()
                .try_for_each(step)
        }
    }

    pub(super) fn regexp_escape_literal(
        &mut self,
        text: JsString,
    ) -> Result<JsString, InterpreterError> {
        // Every substitution increases the projected byte length. An equal
        // length therefore means the original string can be shared directly.
        let mut bytes = 0usize;
        self.walk_regexp_literal(&text, |part| bytes = bytes.saturating_add(part.byte_len()))?;
        self.check_string_limit(bytes)?;
        if bytes == text.len() {
            return Ok(text);
        }
        // The temporary and the final Arc<str> coexist during publication.
        let mut charge = self.reserve_regexp_temporary(bytes as u64)?;
        let mut out = String::with_capacity(bytes);
        self.reconcile_regexp_capacity(&mut charge, out.capacity() as u64)?;
        self.check_temporary_memory_budget(
            MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_add(bytes as u64),
        )?;
        self.walk_regexp_literal(&text, |part| part.append(&mut out))?;
        debug_assert_eq!(out.len(), bytes);
        Ok(JsString::from(out))
    }

    /// Decode a matched byte span `(from, to)` from `input`, sharing `subject`
    /// directly when the span covers the whole subject (avoiding full-string
    /// decode and temporary-budget overhead on full-subject matches such as
    /// `/^[\s\S]+$/u` or `/^\P{Script=Lao}+$/u`, bd-ufeaw).
    pub(super) fn decode_regexp_span(
        &self,
        subject: &JsString,
        input: &RegExpInput<'_>,
        from: usize,
        to: usize,
    ) -> Result<JsString, InterpreterError> {
        if from == 0 && to == input.byte_len() {
            return Ok(subject.clone());
        }
        self.decode_regexp_bytes(input, &input.as_bytes()[from..to])
    }

    /// Decode matcher bytes (either UTF-8/encoded-UTF-16 or Unicode WTF-8)
    /// into a `JsString`, admitting any synchronous conversion peak first.
    pub(super) fn decode_regexp_bytes(
        &self,
        input: &RegExpInput<'_>,
        bytes: &[u8],
    ) -> Result<JsString, InterpreterError> {
        if !input.full_unicode {
            let text = std::str::from_utf8(bytes)
                .expect("non-Unicode RegExp carrier bytes are valid UTF-8");
            return self.decode_regexp_text(input, text);
        }
        if let Ok(valid) = std::str::from_utf8(bytes) {
            return Ok(JsString::from(valid));
        }
        // WTF-8 slice containing >= 1 lone surrogate. Count exact UTF-16 units
        // and decoded projection bytes (accounting for any healed adjacent
        // high+low surrogate pair from replacement splicing).
        let mut unit_count = 0usize;
        let mut projection_bytes = 0u64;
        let mut pending_high = false;
        let mut exact_units = false;
        let mut offset = 0usize;
        while offset < bytes.len() {
            let (cp, width) = decode_wtf8_code_point(bytes, offset);
            unit_count += if cp > 0xFFFF { 2 } else { 1 };
            if (0xDC00..=0xDFFF).contains(&cp) && pending_high {
                projection_bytes = projection_bytes.saturating_add(1);
                pending_high = false;
            } else {
                if pending_high {
                    exact_units = true;
                }
                if (0xDC00..=0xDFFF).contains(&cp) {
                    exact_units = true;
                }
                projection_bytes = projection_bytes.saturating_add(width as u64);
                pending_high = (0xD800..=0xDBFF).contains(&cp);
            }
            offset += width;
        }
        if pending_high {
            exact_units = true;
        }
        let unit_bytes = (unit_count as u64).saturating_mul(2);
        let conversion_bytes = projection_bytes
            .saturating_mul(2)
            .max(8)
            .saturating_add(MEMORY_ESTIMATE_STRING_BASE_BYTES)
            .saturating_add(projection_bytes)
            .saturating_add(if exact_units {
                MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_add(unit_bytes)
            } else {
                0
            });
        self.check_temporary_memory_budget(unit_bytes.saturating_add(conversion_bytes))?;
        let mut units = Vec::with_capacity(unit_count);
        let actual_unit_bytes = (units.capacity() as u64).saturating_mul(2);
        if actual_unit_bytes != unit_bytes {
            self.check_temporary_memory_budget(actual_unit_bytes.saturating_add(conversion_bytes))?;
        }
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let (cp, width) = decode_wtf8_code_point(bytes, cursor);
            if cp <= 0xFFFF {
                units.push(cp as u16);
            } else {
                let adj = cp - 0x10000;
                units.push(0xD800 + (adj >> 10) as u16);
                units.push(0xDC00 + (adj & 0x3FF) as u16);
            }
            cursor += width;
        }
        Ok(JsString::from_code_units(&units))
    }

    /// Decode matcher units only after admitting their synchronous conversion
    /// peak. The input/output carrier reservations are still live here, and a
    /// single encoded surrogate makes the entire text need a UTF-16 scratch
    /// vector. Ordinary borrowed text keeps its existing direct Arc path.
    pub(super) fn decode_regexp_text(
        &self,
        input: &RegExpInput<'_>,
        text: &str,
    ) -> Result<JsString, InterpreterError> {
        if input.full_unicode || !text.bytes().any(|byte| byte >= 0xF0) {
            return Ok(JsString::from(text));
        }
        let unit_count = text.chars().count();
        let unit_bytes = (unit_count as u64).saturating_mul(2);
        let mut projection_bytes = 0u64;
        let mut exact_units = false;
        for decoded in char::decode_utf16(text.chars().map(decode_code_unit)) {
            let character = decoded.unwrap_or_else(|_| {
                exact_units = true;
                char::REPLACEMENT_CHARACTER
            });
            projection_bytes = projection_bytes.saturating_add(character.len_utf8() as u64);
        }
        // The canonical constructor builds a growable UTF-8 String before
        // its Arc. Twice the projection covers String capacity growth; the
        // Arc allowance also covers the old buffer during reallocation.
        // Include the exact-unit Arc conservatively even though it is made
        // after the UTF-8 scratch has gone away. No guest code runs during
        // this conversion, so the preflight needs no persistent ledger owner.
        let conversion_bytes = projection_bytes
            .saturating_mul(2)
            .max(8)
            .saturating_add(MEMORY_ESTIMATE_STRING_BASE_BYTES)
            .saturating_add(projection_bytes)
            .saturating_add(if exact_units {
                MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_add(unit_bytes)
            } else {
                0
            });
        self.check_temporary_memory_budget(unit_bytes.saturating_add(conversion_bytes))?;
        let mut units = Vec::with_capacity(unit_count);
        let actual_unit_bytes = (units.capacity() as u64).saturating_mul(2);
        if actual_unit_bytes != unit_bytes {
            self.check_temporary_memory_budget(actual_unit_bytes.saturating_add(conversion_bytes))?;
        }
        units.extend(text.chars().map(decode_code_unit));
        Ok(JsString::from_code_units(&units))
    }

    fn reserve_regexp_temporary(
        &self,
        bytes: u64,
    ) -> Result<Option<RegExpTemporaryCharge>, InterpreterError> {
        if bytes == 0 {
            return Ok(None);
        }
        self.check_temporary_memory_budget(bytes)?;
        let total = self
            .regexp_temporary_bytes
            .get()
            .checked_add(bytes)
            .expect("admitted RegExp temporary total fits u64");
        self.regexp_temporary_bytes.set(total);
        Ok(Some(RegExpTemporaryCharge {
            ledger: Rc::clone(&self.regexp_temporary_bytes),
            bytes,
        }))
    }

    fn reconcile_regexp_capacity(
        &self,
        charge: &mut Option<RegExpTemporaryCharge>,
        actual: u64,
    ) -> Result<(), InterpreterError> {
        let reserved = charge.as_ref().map_or(0, |charge| charge.bytes);
        if actual == reserved {
            return Ok(());
        }
        if actual > reserved {
            // Buffer guarantees at least the requested capacity. Account for
            // an allocator that exposes extra capacity before publishing it.
            let extra = actual - reserved;
            self.check_temporary_memory_budget(extra)?;
            self.regexp_temporary_bytes.set(
                self.regexp_temporary_bytes
                    .get()
                    .checked_add(extra)
                    .expect("admitted RegExp capacity fits u64"),
            );
        } else {
            self.regexp_temporary_bytes.set(
                self.regexp_temporary_bytes
                    .get()
                    .saturating_sub(reserved - actual),
            );
        }
        if let Some(charge) = charge {
            charge.bytes = actual;
        } else if actual > 0 {
            *charge = Some(RegExpTemporaryCharge {
                ledger: Rc::clone(&self.regexp_temporary_bytes),
                bytes: actual,
            });
        }
        Ok(())
    }

    pub(super) fn prepare_regexp_output(
        &self,
        capacity: usize,
        full_unicode: bool,
    ) -> Result<RegExpOutput, InterpreterError> {
        let mut charge = self.reserve_regexp_temporary(capacity as u64)?;
        let mut output = RegExpOutput::new(capacity, full_unicode);
        self.reconcile_regexp_capacity(&mut charge, output.bytes.capacity() as u64)?;
        output.temporary_charge = charge;
        Ok(output)
    }

    #[cfg(test)]
    pub(super) fn append_regexp_output(
        &self,
        output: &mut RegExpOutput,
        text: &str,
    ) -> Result<(), InterpreterError> {
        self.append_regexp_output_bytes(output, text.as_bytes())
    }

    pub(super) fn append_regexp_output_bytes(
        &self,
        output: &mut RegExpOutput,
        bytes: &[u8],
    ) -> Result<(), InterpreterError> {
        let (length, pending_high) = output
            .projected_append_bytes(bytes, self.config.max_string_size)
            .map_err(|length| InterpreterError::StringLimitExceeded {
                length,
                max: self.config.max_string_size,
            })?;
        let required = output
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        if required > output.bytes.capacity() {
            // Grow geometrically when headroom permits. The old buffer stays
            // live during the copy, so admit the whole replacement, not only
            // the capacity difference. Exact growth is a bounded fallback.
            let geometric = output.bytes.capacity().saturating_mul(2).max(required);
            let capacity = if self.check_temporary_memory_budget(geometric as u64).is_ok() {
                geometric
            } else {
                required
            };
            let mut charge = self.reserve_regexp_temporary(capacity as u64)?;
            let mut replacement = Vec::with_capacity(capacity);
            self.reconcile_regexp_capacity(&mut charge, replacement.capacity() as u64)?;
            replacement.extend_from_slice(&output.bytes);
            let previous = std::mem::replace(&mut output.bytes, replacement);
            drop(previous);
            output.temporary_charge = charge;
        }
        output.bytes.extend_from_slice(bytes);
        output.utf8_len = length;
        output.pending_high = pending_high;
        Ok(())
    }

    /// Exec only decodes captured spans. A verified ASCII-only automaton
    /// never reads a surrogate as part of a match, even if a non-Unicode
    /// lastIndex selects the second half of a pair. Split and replacement
    /// can return unmatched text and must keep their lossless carrier.
    pub(super) fn prepare_regexp_exec_input<'a>(
        &self,
        regex: &CompiledRegExp,
        subject: &'a JsString,
        start: usize,
        full_unicode: bool,
    ) -> Result<RegExpInput<'a>, InterpreterError> {
        if RegExpInput::needs_encoding(subject, full_unicode)
            && regex.permits_ascii_exec_projection()
        {
            let checkpoint = self
                .previous_projected_byte_end(subject, start)
                .map(|byte| (start, byte));
            return Ok(RegExpInput {
                carrier: RegExpCarrier::Borrowed {
                    subject,
                    checkpoint,
                },
                full_unicode,
                ascii: false,
                temporary_charge: None,
            });
        }
        self.prepare_regexp_input(subject, full_unicode)
    }

    pub(super) fn prepare_regexp_input<'a>(
        &self,
        input: &'a JsString,
        full_unicode: bool,
    ) -> Result<RegExpInput<'a>, InterpreterError> {
        let bytes = RegExpInput::required_bytes(input, full_unicode);
        let mut charge = self.reserve_regexp_temporary(bytes)?;
        let mut prepared = RegExpInput::from_size(input, full_unicode, bytes);
        self.reconcile_regexp_capacity(&mut charge, prepared.retained_bytes())?;
        prepared.temporary_charge = charge;
        Ok(prepared)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{InterpreterConfig, RuntimeCapability};
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
        InterpreterCore::new(config, "regexp-temporary-reservations")
    }

    #[test]
    fn regexp_escape_preserves_code_points_and_distinguishes_lone_units() {
        let mut core = core();
        for (text, expected) in [
            ("", ""),
            ("7ab9", r"\x37ab9"),
            ("a1_é", r"\x611_é"),
            (" a.b/c,d-e", r"\x20a\.b\/c\x2cd\x2de"),
            (
                "\0\u{0008}\t\n\u{000b}\u{000c}\r",
                "\0\u{0008}\\t\\n\\v\\f\\r",
            ),
            (
                "é$\u{00a0}\u{0085}\u{feff}\u{2028}\u{3000}",
                "é\\$\\xa0\u{0085}\\ufeff\\u2028\\u3000",
            ),
            (
                "[]\\^{}|+*<>=:&@!%~'\"",
                r"\[\]\\\^\{\}\|\+\*\x3c\x3e\x3d\x3a\x26\x40\x21\x25\x7e\x27\x22",
            ),
            ("💛\u{fffd}", "💛\u{fffd}"),
        ] {
            assert_eq!(
                core.regexp_escape_literal(JsString::from(text))
                    .unwrap()
                    .as_str(),
                Some(expected)
            );
        }
        let units = [0xd800, 0x5a, 0xdfff, 0xd83d, 0xdc9b];
        assert_eq!(
            core.regexp_escape_literal(JsString::from_code_units(&units))
                .unwrap()
                .as_str(),
            Some(r"\ud800Z\udfff💛")
        );
        // Feed every code unit in order. The adjacent high and low units at
        // the DBFF/DC00 boundary form a pair. This fingerprint comes from
        // RegExp.escape in Node 26.15.0 followed by the same UTF-16 fold.
        let units: Vec<_> = (0..=u16::MAX).collect();
        let escaped = core
            .regexp_escape_literal(JsString::from_code_units(&units))
            .unwrap();
        assert_eq!(escaped.utf16_len(), 75_930);
        let fingerprint = escaped.encode_utf16().fold(0_i32, |acc, unit| {
            acc.wrapping_mul(31).wrapping_add(i32::from(unit))
        });
        assert_eq!(fingerprint, -1_155_266_452);
    }

    #[test]
    fn regexp_escape_budgets_the_projected_output_and_both_linear_passes() {
        use super::super::CancellationToken;
        let mut core = core();
        let text = JsString::from("-".repeat(65));
        core.config.instruction_budget = 3;
        assert!(matches!(
            core.regexp_escape_literal(text.clone()),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.instructions_executed, 3);
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
        core.config.instruction_budget = 1024;
        core.config.max_string_size = 259;
        assert!(matches!(
            core.regexp_escape_literal(text.clone()),
            Err(InterpreterError::StringLimitExceeded {
                length: 260,
                max: 259
            })
        ));
        core.config.max_string_size = 260;
        let before = core.estimated_memory_bytes();
        let peak = before + 2 * 260 + MEMORY_ESTIMATE_STRING_BASE_BYTES;
        core.config.max_total_memory_bytes = peak - 1;
        assert!(matches!(
            core.regexp_escape_literal(text.clone()),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
        core.config.max_total_memory_bytes = peak;
        let start = core.instructions_executed;
        let output = core.regexp_escape_literal(text.clone()).unwrap();
        assert_eq!(core.instructions_executed - start, 4);
        assert_eq!(output, JsString::from(r"\x2d".repeat(65)));
        assert_eq!(core.estimated_memory_bytes(), before);
        core.config.max_total_memory_bytes = before;
        let plain = JsString::from("_".repeat(65));
        let ptr = plain.as_utf8_projection().as_ptr();
        let shared = core.regexp_escape_literal(plain).unwrap();
        assert_eq!(shared.as_utf8_projection().as_ptr(), ptr);
        let token = CancellationToken::new();
        token.cancel();
        core.config.cancellation_token = Some(token);
        assert!(matches!(
            core.regexp_escape_literal(text),
            Err(InterpreterError::Cancelled)
        ));
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
    }

    #[test]
    fn borrowed_matcher_boundaries_round_trip_in_both_directions_at_zero_budget() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before;
        for (subject, full_unicode) in [
            (JsString::from("aβ字".repeat(600)), false),
            (
                JsString::from(format!("{}😀{}", "a".repeat(63), "é😀".repeat(500))),
                true,
            ),
        ] {
            let input = core.prepare_regexp_input(&subject, full_unicode).unwrap();
            assert_eq!(input.retained_bytes(), 0);
            assert_eq!(input.text().as_ptr(), subject.as_utf8_projection().as_ptr());
            let mut offsets = Vec::new();
            for (byte, ch) in input.text().char_indices() {
                let expected = offsets.len();
                offsets.extend(std::iter::repeat_n((byte, expected), ch.len_utf16()));
            }
            offsets.push((input.byte_len(), subject.utf16_len()));
            for (unit, &(byte, expected)) in offsets.iter().enumerate().rev() {
                assert_eq!(input.byte_index(unit), byte);
                assert_eq!(input.unit_index(byte), expected);
                assert_eq!(input.unit_length_bytes(&input.as_bytes()[..byte]), expected);
            }
            assert_eq!(core.estimated_memory_bytes(), before);
        }
    }

    #[test]
    fn exec_projection_matches_encoded_captures_at_every_utf16_start() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before;
        // Include both halves of a pair, actual U+FFFD and U+F0000, and
        // lone halves on either side of an otherwise matching run.
        let mut units: Vec<_> = "😀a1 \u{fffd}b é\u{f0000}a99".encode_utf16().collect();
        let well_formed = JsString::from_code_units(&units);
        units.extend([0xd800, 97, 49, 0xdc00, 98, 0xdfff]);
        let exact = JsString::from_code_units(&units);
        for (subject, flags) in [(&well_formed, "dg"), (&exact, "dg"), (&exact, "dgu")] {
            let unicode = flags.contains('u');
            let encoded = RegExpInput::new(subject, unicode);
            assert_ne!(encoded.retained_bytes(), 0);
            for pattern in [r"a(\d+)", r"(?<first>[a-z])([0-9]*)", r"(a|b)(1)?", "b"] {
                let regex = core.compile_regexp_pattern(pattern, flags).unwrap();
                for start in 0..=subject.utf16_len() {
                    let input = core
                        .prepare_regexp_exec_input(&regex, subject, start, unicode)
                        .unwrap();
                    assert_eq!(input.retained_bytes(), 0, "/{pattern}/{flags}");
                    assert_eq!(
                        input.unit_length_bytes(input.as_bytes()),
                        subject.utf16_len()
                    );
                    for sticky in [false, true] {
                        let captures = |source: &RegExpInput<'_>| {
                            regex
                                .captures_at_input(
                                    subject,
                                    source,
                                    source.byte_index(start),
                                    sticky,
                                )
                                .unwrap()
                                .map(|spans| {
                                    let values = spans
                                        .iter()
                                        .map(|span| {
                                            span.map(|(from, to)| {
                                                core.decode_regexp_span(subject, source, from, to)
                                                    .unwrap()
                                            })
                                        })
                                        .collect::<Vec<_>>();
                                    (source.unit_spans(&spans), values)
                                })
                        };
                        assert_eq!(
                            captures(&input),
                            captures(&encoded),
                            "/{pattern}/{flags} start={start} sticky={sticky}"
                        );
                    }
                }
            }
        }
        assert_eq!(core.estimated_memory_bytes(), before);
    }

    #[test]
    fn exec_projection_excludes_surrogate_sensitive_and_empty_patterns() {
        let mut core = core();
        let exact = JsString::from_code_units(&[0xd800, 97, 0xdc00]);
        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
        for (pattern, flags) in [
            ("", "g"),
            ("a*", "gu"),
            ("a|", "g"),
            ("^a", "gu"),
            (r"\ba", "g"),
            ("[^a]", "g"),
            (".", "su"),
            ("a", "ig"),
            (r"\p{Surrogate}|a", "gu"),
            (r"\uD800|a", "gu"),
            (r"\uDC00", "g"),
            ("\u{fffd}", "gu"),
            ("(?<=.)a", "u"),
        ] {
            let regex = core.compile_regexp_pattern(pattern, flags).unwrap();
            assert!(!regex.permits_ascii_exec_projection(), "/{pattern}/{flags}");
            assert!(matches!(
                core.prepare_regexp_exec_input(&regex, &exact, 0, flags.contains('u')),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
        }
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
    }

    #[test]
    fn exec_continuation_reuses_only_the_recorded_subject_and_boundary() {
        use super::super::{Label, Value};
        let mut core = core();
        let subject = JsString::from_code_units(&[0xd800, 97, 0xd83d, 0xde00, 97, 0xdc00]);
        let other = JsString::from_code_units(&[98, 97, 0xd800, 97, 0xdc00]);
        let re = core.compile_regexp_pattern("(a)", "dgu").unwrap();
        let generation = core.legacy_regexp_generation;
        let (_, end) = core
            .regexp_exec_at(&re, &subject, 0, false, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(end, 2);
        core.label_legacy_regexp_match(generation, &Label::Secret);
        assert_eq!(
            core.previous_projected_byte_end(&subject.clone(), end),
            Some(4)
        );
        assert_eq!(core.previous_projected_byte_end(&other, end), None);
        assert_eq!(core.previous_projected_byte_end(&subject, 1), None);
        assert_eq!(
            core.legacy_regexp_static_value("rightContext").unwrap(),
            Value::Str(JsString::from_code_units(&[0xd83d, 0xde00, 97, 0xdc00]))
        );
        assert_eq!(core.legacy_regexp_read_label, Some(Label::Secret));
        let resumed = core
            .prepare_regexp_exec_input(&re, &subject, end, true)
            .unwrap();
        assert_eq!(resumed.byte_index(end), 4);
        assert_eq!(resumed.unit_index(8), 4);
        assert_eq!(resumed.unit_index(3), 1);
        assert!(
            core.regexp_exec_at(&re, &subject, end, true, true, true)
                .unwrap()
                .is_none()
        );
        assert_eq!(core.previous_projected_byte_end(&subject, end), Some(4));
        let (_, next) = core
            .regexp_exec_at(&re, &subject, end, false, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(next, 5);
        assert_eq!(core.previous_projected_byte_end(&subject, next), Some(9));
        assert_eq!(
            core.legacy_regexp_static_value("$1").unwrap(),
            Value::str("a")
        );
        assert_eq!(
            core.legacy_regexp_static_value("leftContext").unwrap(),
            Value::Str(JsString::from_code_units(&[0xd800, 97, 0xd83d, 0xde00]))
        );
        core.record_legacy_regexp_single_span(JsString::from("a"), (0, 1), None);
        assert_eq!(core.previous_projected_byte_end(&subject, next), None);
    }

    #[test]
    fn encoded_matcher_coordinates_do_not_alias_the_subject_index() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        let subject = JsString::from("é😀".repeat(600));
        let bytes = 600 * (2 + 4 + 4);
        core.config.max_total_memory_bytes = before + bytes - 1;
        assert!(matches!(
            core.prepare_regexp_input(&subject, false),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.estimated_memory_bytes(), before);
        core.config.max_total_memory_bytes = before + bytes;
        let input = core.prepare_regexp_input(&subject, false).unwrap();
        assert_eq!(input.retained_bytes(), bytes);
        assert_eq!(input.byte_index(1799), 5996);
        assert_eq!(input.unit_index(5996), 1799);
        drop(input);
        assert_eq!(core.estimated_memory_bytes(), before);
    }

    #[test]
    fn input_reservations_survive_nested_admission_and_resynchronization() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        let subject = JsString::from("😀");
        core.config.max_total_memory_bytes = before + 7;
        assert!(matches!(
            core.prepare_regexp_input(&subject, false),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.regexp_temporary_bytes.get(), 0);

        core.config.max_total_memory_bytes = before + 16;
        let outer = core.prepare_regexp_input(&subject, false).unwrap();
        assert_eq!(core.estimated_memory_bytes(), before + 8);
        {
            let inner = core.prepare_regexp_input(&subject, false).unwrap();
            assert_eq!(core.estimated_memory_bytes(), before + 16);
            assert!(matches!(
                core.prepare_regexp_input(&subject, false),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert!(matches!(
                core.alloc_object_with_prototype(None),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            core.sync_estimated_memory_bytes().unwrap();
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            assert_eq!(inner.retained_bytes(), 8);
        }
        assert_eq!(core.estimated_memory_bytes(), before + 8);
        drop(outer);
        assert_eq!(core.estimated_memory_bytes(), before);
        let borrowed = core.prepare_regexp_input(&subject, true).unwrap();
        assert_eq!(borrowed.retained_bytes(), 0);
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
        core.config.max_total_memory_bytes = u64::MAX;
        core.alloc_object_with_prototype(None).unwrap();
    }

    #[test]
    fn replacement_capacity_growth_is_admitted_before_mutation_and_released() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + 4;
        let mut output = core.prepare_regexp_output(2, false).unwrap();
        core.append_regexp_output(&mut output, "ab").unwrap();
        assert_eq!(core.estimated_memory_bytes(), before + 2);
        // The old two-byte buffer and the new three-byte minimum overlap.
        assert!(matches!(
            core.append_regexp_output(&mut output, "c"),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(output.text(), "ab");
        assert_eq!(core.estimated_memory_bytes(), before + 2);
        core.config.max_total_memory_bytes = before + 5;
        core.append_regexp_output(&mut output, "c").unwrap();
        assert_eq!(output.text(), "abc");
        assert_eq!(core.estimated_memory_bytes(), before + 3);

        let subject = JsString::from("😀");
        core.config.max_total_memory_bytes = before + 11;
        let nested = core.prepare_regexp_input(&subject, false).unwrap();
        assert!(matches!(
            core.append_regexp_output(&mut output, "d"),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(output.text(), "abc");
        drop(nested);
        core.append_regexp_output(&mut output, "d").unwrap();
        assert_eq!(output.text(), "abcd");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        drop(output);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
    }

    #[test]
    fn encoded_decode_peak_is_admitted_while_input_and_output_remain_live() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        let subject = JsString::from_code_units(&[b'a' as u16, 0xD83D, 0xDE00, 0xD800]);
        let input = core.prepare_regexp_input(&subject, false).unwrap();
        let mut output = core
            .prepare_regexp_output(input.text().len(), false)
            .unwrap();
        core.append_regexp_output(&mut output, input.text())
            .unwrap();
        let carriers = core.estimated_memory_bytes();
        let reservations = core.regexp_temporary_bytes.get();

        // Eight bytes admit the four-unit scratch alone, but not its live
        // UTF-8 conversion and exact-unit backing. Both existing carriers
        // must stay charged while the result is materialized.
        core.config.max_total_memory_bytes = carriers + 8;
        assert!(matches!(
            core.decode_regexp_text(&input, output.text()),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(output.text(), input.text());
        assert_eq!(core.estimated_memory_bytes(), carriers);
        assert_eq!(core.regexp_temporary_bytes.get(), reservations);

        // Ordinary text still uses the preexisting direct Arc path, even
        // when its surrounding input required a surrogate carrier.
        assert_eq!(core.decode_regexp_text(&input, "a").unwrap(), "a");
        core.config.max_total_memory_bytes = u64::MAX;
        assert_eq!(
            core.decode_regexp_text(&input, output.text()).unwrap(),
            subject
        );
        assert_eq!(core.regexp_temporary_bytes.get(), reservations);
        drop(output);
        drop(input);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
    }

    #[test]
    fn all_units_round_trip_without_private_use_collisions() {
        let units: Vec<u16> = (0..=u16::MAX).collect();
        let input = JsString::from_code_units(&units);
        let encoded = RegExpInput::new(&input, false);
        assert_eq!(encoded.text().chars().count(), units.len());
        assert_eq!(
            core().decode_regexp_text(&encoded, encoded.text()).unwrap(),
            input
        );
        assert_eq!(encoded.unit_index(encoded.text().len()), units.len());
    }

    #[test]
    fn unicode_input_is_borrowed_and_non_unicode_boundaries_are_exact() {
        let input = JsString::from("a😀\u{F0000}b");
        let encoded = RegExpInput::new(&input, false);
        let scalar = RegExpInput::new(&input, true);
        assert!(matches!(scalar.carrier, RegExpCarrier::Borrowed { .. }));
        for index in 0..=input.utf16_len() {
            assert_eq!(encoded.unit_index(encoded.byte_index(index)), index);
        }
        assert_eq!(
            core()
                .decode_regexp_text(
                    &encoded,
                    &encoded.text()[encoded.byte_index(2)..encoded.byte_index(3)],
                )
                .unwrap(),
            JsString::from_code_units(&[0xDE00])
        );
        for text in ["", "ascii", "é日本\u{E000}"] {
            let text = JsString::from(text);
            assert!(matches!(
                RegExpInput::new(&text, false).carrier,
                RegExpCarrier::Borrowed { .. }
            ));
        }
    }

    #[test]
    fn unicode_lone_surrogates_round_trip_through_wtf8_with_exact_budget_bd_ufeaw() {
        let mut core = core();
        let before = core.estimated_memory_bytes();
        // Mix ASCII, BMP, supplementary pair (U+1F600), lone high (0xD800),
        // lone low (0xDFFF), U+FFFD, and PUA U+F0000.
        let subject = JsString::from_code_units(&[
            b'a' as u16,
            0x00E9,
            0xD83D,
            0xDE00,
            0xD800,
            0xDFFF,
            0xFFFD,
            0xDB80,
            0xDC00,
        ]);
        // Notice 0xD800 followed by 0xDFFF heals into a supplementary pair!
        // Keep them separated by 'x' so both remain genuinely unpaired.
        assert!(subject.is_well_formed());
        let subject = JsString::from_code_units(&[
            b'a' as u16,
            0xD800,
            b'x' as u16,
            0xDFFF,
            0xD83D,
            0xDE00,
            0xFFFD,
        ]);
        assert!(!subject.is_well_formed());
        let input = core.prepare_regexp_input(&subject, true).unwrap();
        assert!(input.is_wtf8());
        assert_eq!(input.byte_len(), subject.len());
        assert!(core.regexp_temporary_bytes.get() >= subject.len() as u64);
        assert_eq!(input.unit_index(input.byte_len()), subject.utf16_len());
        // Full-span decode shares subject with zero extra temporary budget.
        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
        assert_eq!(
            core.decode_regexp_span(&subject, &input, 0, input.byte_len())
                .unwrap(),
            subject
        );
        // Sub-span decode recovers exact lone surrogates and U+FFFD distinctly.
        core.config.max_total_memory_bytes = u64::MAX;
        let lone_high_start = input.byte_index(1);
        let lone_high_end = input.byte_index(2);
        assert_eq!(
            core.decode_regexp_bytes(&input, &input.as_bytes()[lone_high_start..lone_high_end])
                .unwrap(),
            JsString::from_code_units(&[0xD800])
        );
        let fffd_start = input.byte_index(6);
        let fffd_end = input.byte_index(7);
        assert_eq!(
            core.decode_regexp_bytes(&input, &input.as_bytes()[fffd_start..fffd_end])
                .unwrap(),
            JsString::from("\u{FFFD}")
        );
        drop(input);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.regexp_temporary_bytes.get(), 0);
    }

    #[test]
    fn unicode_start_offsets_select_the_character_containing_the_code_unit() {
        let text = JsString::from("a😀\u{10000}b");
        let unicode = RegExpInput::new(&text, true);
        let expected_bytes = [0, 1, 1, 5, 5, 9, 10];
        let expected_units = [0, 1, 1, 3, 3, 5, 6];
        for (index, (&byte, &unit)) in expected_bytes.iter().zip(&expected_units).enumerate() {
            assert_eq!(unicode.byte_index(index), byte, "start code unit {index}");
            assert_eq!(unicode.unit_index(byte), unit, "match code unit {index}");
        }
        assert_eq!(unicode.byte_index(usize::MAX), text.len());

        // Without u/v, even the trailing half remains independently addressable.
        let code_units = RegExpInput::new(&text, false);
        for index in 0..=text.utf16_len() {
            assert_eq!(code_units.unit_index(code_units.byte_index(index)), index);
        }
        let empty = JsString::from("");
        assert_eq!(RegExpInput::new(&empty, true).byte_index(0), 0);
    }

    #[test]
    fn replacement_limits_charge_decoded_text_and_healed_boundaries() {
        let high = encode_code_unit(0xD83D).to_string();
        let low = encode_code_unit(0xDE00).to_string();
        let mut output = RegExpOutput::new(0, false);
        output.push(&high, 4).unwrap();
        assert_eq!(output.utf8_len, 3);
        output.push("", 4).unwrap();
        output.push(&low, 4).unwrap();
        assert_eq!(output.utf8_len, 4);
        assert_eq!(output.push("a", 4), Err(5));
        assert_eq!(output.utf8_len, 4);
        let subject = JsString::from("");
        assert_eq!(
            core()
                .decode_regexp_text(&RegExpInput::new(&subject, false), output.text())
                .unwrap(),
            JsString::from("😀")
        );
    }
}
