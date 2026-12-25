//! ECMAScript RegExp pattern syntax rewritten for the `regex` crate.
//!
//! The interpreter matches RegExps with the `regex` crate, whose syntax
//! differs from ECMAScript's in places where the construct itself is
//! supported. [`js_pattern_to_rust`] rewrites those places so that a pattern
//! valid in JavaScript compiles to the same language:
//!
//! - Character classes are parsed into atoms and ranges and re-emitted with
//!   every atom as `\x{..}`. So `[` inside a class is a literal (a nested
//!   class in `regex`), `&&`, `--` and `~~` are literals (set operators in
//!   `regex`), and `[\d-x]` is `\d`, `-` and `x` (Annex B).
//! - `[]` never matches and `[^]` matches any character.
//! - `\d`, `\w` and `\s` are ASCII digits, ASCII word characters and the
//!   ECMAScript WhiteSpace/LineTerminator set, not their Unicode versions.
//! - `.` excludes `\r`, U+2028 and U+2029 as well as `\n`, unless the `s`
//!   flag is set.
//! - `\cX`, `\0`, `[\b]`, class octal escapes and `\u{..}` (with `u` only).
//! - Annex B literals: a `{` that starts no quantifier, and identity escapes
//!   such as `\a`, `\z` or `\<` (a bell, an end anchor and a word boundary
//!   in `regex`).
//! - Without `u`/`v`, each pattern atom matches one UTF-16 code unit.
//!   Surrogate units use the same injective scalar encoding as
//!   `regexp_input`, so a dot, class or escaped half consumes exactly one
//!   unit. A quantifier after a literal supplementary character applies to
//!   its low half. Unicode capture names remain Unicode identifiers.
//! - An unpaired surrogate written into the pattern itself arrives as its
//!   escape ([`pattern_text`]).
//! - With `u`/`v`, a `\uHHHH` high/low pair is the supplementary character
//!   it encodes. The existing scalar matcher cannot match a lone surrogate.
//!
//! Constructs `regex` does not support at all (look-around,
//! backreferences) are left as they are: `regex` rejects such a pattern and
//! `compile_regexp_pattern` runs it on the backtracking matcher
//! (`regexp_backtrack`) instead.

use std::borrow::Cow;

use super::JsString;
use super::regexp_input::encode_code_unit;

mod emoji_sequences;
pub(super) use emoji_sequences::{Families, MAX_WIDTH as MAX_EMOJI_WIDTH};
mod unicode_property;
pub(super) use unicode_property::{UnicodeProperty, unicode_case_equivalents};

/// ECMAScript WhiteSpace and LineTerminator code points (ES2020 11.2, 11.3),
/// as the body of a character class.
const JS_SPACE_CLASS_BODY: &str = r"\t\n\x0B\x0C\r \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}";
const DIGIT_CLASS_BODY: &str = "0-9";
const WORD_CLASS_BODY: &str = "0-9A-Za-z_";
/// `.` without the `s` flag: anything but a LineTerminator.
const JS_DOT: &str = r"[^\n\r\x{2028}\x{2029}]";
const NEVER: &str = r"[^\s\S]";
const ANY: &str = r"[\s\S]";
const HIGH_SURROGATES: (u32, u32) = (0xD800, 0xDBFF);
const LOW_SURROGATES: (u32, u32) = (0xDC00, 0xDFFF);

/// The text a RegExp with `flags` keeps and compiles for `pattern`. Rust text
/// holds no unpaired surrogate and the UTF-8 projection has U+FFFD in its
/// place, which matches something else, so each becomes the escape for the
/// same code unit: `[\ud800-\udbff]` built from characters instead of escapes
/// is how XML name patterns are often written. `source` reads the escape back,
/// as it does for a line terminator.
pub(super) fn pattern_text(pattern: &JsString, flags: &str) -> String {
    if let Some(text) = pattern.as_str() {
        return text.to_string();
    }
    let unicode = flags.contains(['u', 'v']);
    let mut text = String::with_capacity(pattern.len() + 16);
    // After a backslash that escapes the next character.
    let mut escaped = false;
    for unit in char::decode_utf16(pattern.encode_utf16()) {
        match unit {
            Ok(character) => {
                escaped = character == '\\' && !escaped;
                text.push(character);
                continue;
            }
            // `\` before it is a SyntaxError with `u`, which no escape of the
            // surrogate would be.
            Err(_) if unicode && escaped => text.push(char::REPLACEMENT_CHARACTER),
            Err(lone) => {
                if !escaped {
                    text.push('\\');
                }
                let unit = lone.unpaired_surrogate();
                // Braces keep it from pairing with an escape beside it.
                text.push_str(&if unicode {
                    format!("u{{{unit:x}}}")
                } else {
                    format!("u{unit:04x}")
                });
            }
        }
        escaped = false;
    }
    text
}

/// Rewrite a JavaScript pattern with `flags` into `regex` syntax. Patterns
/// with nothing to rewrite are returned as they are.
pub(super) fn js_pattern_to_rust<'a>(pattern: &'a str, flags: &str) -> Cow<'a, str> {
    js_pattern_to_rust_with_mode(pattern, flags, false)
}

/// Rewrite a Unicode (`u`/`v`) JavaScript pattern into `regex::bytes` syntax
/// over WTF-8 bytes so unpaired UTF-16 surrogates (`0xD800..=0xDFFF`, encoded
/// as `0xED 0xA0..=0xBF 0x80..=0xBF`) match with exact ECMAScript code-point
/// and Unicode property semantics instead of the lossy `U+FFFD` projection
/// (bd-ufeaw).
pub(super) fn js_pattern_to_rust_wtf8<'a>(pattern: &'a str, flags: &str) -> Cow<'a, str> {
    js_pattern_to_rust_with_mode(pattern, flags, true)
}

fn js_pattern_to_rust_with_mode<'a>(pattern: &'a str, flags: &str, wtf8: bool) -> Cow<'a, str> {
    let dot_all = flags.contains('s');
    let unicode = flags.contains('u') || flags.contains('v');
    let ignore_case = flags.contains('i');
    // A 4-byte UTF-8 sequence is a supplementary character, which without
    // `u` is a surrogate pair whose low half a quantifier binds to
    // (bd-9vouw.156): `/^😀?$/` has nothing else to rewrite. In WTF-8 mode,
    // `.` must also be rewritten even when `dot_all` is set so lone surrogates
    // match alongside valid UTF-8 scalars.
    if !pattern.bytes().any(|byte| {
        matches!(byte, b'\\' | b'[' | b'{')
            || (byte == b'.' && (!dot_all || wtf8))
            || (byte >= 0xF0 && !unicode)
            || (byte >= 0x80 && unicode && ignore_case)
    }) && !pattern.contains("(?")
    {
        return Cow::Borrowed(pattern);
    }
    let chars: Vec<char> = pattern.chars().collect();
    let named_groups = chars
        .windows(4)
        .any(|w| w[0] == '(' && w[1] == '?' && w[2] == '<' && !matches!(w[3], '=' | '!'));
    let mut translator = Translator {
        chars,
        index: 0,
        out: String::with_capacity(pattern.len() + 16),
        unicode,
        unicode_sets: flags.contains('v'),
        dot_all,
        ignore_case,
        property_classes: Default::default(),
        named_groups,
        wtf8: wtf8 && unicode,
    };
    translator.pattern();
    Cow::Owned(translator.out)
}

/// Sorted, merged inclusive ranges of UTF-16 surrogate code points
/// (`0xD800..=0xDFFF`) matched by a `u`/`v` character class or escape in
/// WTF-8 byte mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SurrogateSet {
    ranges: Vec<(u16, u16)>,
}

impl SurrogateSet {
    const MIN: u16 = 0xD800;
    const MAX: u16 = 0xDFFF;

    fn empty() -> Self {
        Self { ranges: Vec::new() }
    }

    fn all() -> Self {
        Self {
            ranges: vec![(Self::MIN, Self::MAX)],
        }
    }

    fn single(code_point: u32) -> Self {
        let mut set = Self::empty();
        set.insert_range(code_point, code_point);
        set
    }

    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn insert_range(&mut self, first: u32, last: u32) {
        let start = first.max(u32::from(Self::MIN));
        let end = last.min(u32::from(Self::MAX));
        if start > end {
            return;
        }
        self.ranges.push((start as u16, end as u16));
        self.normalize();
    }

    fn normalize(&mut self) {
        if self.ranges.len() <= 1 {
            return;
        }
        self.ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(self.ranges.len());
        for (start, end) in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
                continue;
            }
            merged.push((start, end));
        }
        self.ranges = merged;
    }

    fn union(&self, other: &Self) -> Self {
        let mut out = Self {
            ranges: Vec::with_capacity(self.ranges.len() + other.ranges.len()),
        };
        out.ranges.extend_from_slice(&self.ranges);
        out.ranges.extend_from_slice(&other.ranges);
        out.normalize();
        out
    }

    fn complement(&self) -> Self {
        let mut out = Vec::new();
        let mut cursor = u32::from(Self::MIN);
        for &(start, end) in &self.ranges {
            let start = u32::from(start);
            let end = u32::from(end);
            if cursor < start {
                out.push((cursor as u16, (start - 1) as u16));
            }
            cursor = end + 1;
        }
        if cursor <= u32::from(Self::MAX) {
            out.push((cursor as u16, Self::MAX));
        }
        Self { ranges: out }
    }

    fn intersect(&self, other: &Self) -> Self {
        let mut out = Vec::new();
        let (mut i, mut j) = (0usize, 0usize);
        while i < self.ranges.len() && j < other.ranges.len() {
            let (a0, a1) = self.ranges[i];
            let (b0, b1) = other.ranges[j];
            let lo = a0.max(b0);
            let hi = a1.min(b1);
            if lo <= hi {
                out.push((lo, hi));
            }
            if a1 < b1 {
                i += 1;
            } else {
                j += 1;
            }
        }
        Self { ranges: out }
    }

    fn subtract(&self, other: &Self) -> Self {
        self.intersect(&other.complement())
    }

    /// Render this surrogate set as a single grouped `regex::bytes` atom over
    /// 3-byte WTF-8 sequences (`0xED 0xA0..=0xBF 0x80..=0xBF`), immune to
    /// outer `i` and `u` flags.
    fn to_wtf8_regex(&self) -> Option<String> {
        if self.ranges.is_empty() {
            return None;
        }
        let mut branches = Vec::new();
        for &(lo, hi) in &self.ranges {
            let b1_lo = 0x80u8 | (((lo >> 6) & 0x3F) as u8);
            let b2_lo = 0x80u8 | ((lo & 0x3F) as u8);
            let b1_hi = 0x80u8 | (((hi >> 6) & 0x3F) as u8);
            let b2_hi = 0x80u8 | ((hi & 0x3F) as u8);
            if b1_lo == b1_hi {
                branches.push(format!(
                    r"\xED\x{b1_lo:02X}{}",
                    wtf8_byte_range(b2_lo, b2_hi)
                ));
                continue;
            }
            let mut mid_lo = b1_lo;
            if b2_lo > 0x80 {
                branches.push(format!(
                    r"\xED\x{b1_lo:02X}{}",
                    wtf8_byte_range(b2_lo, 0xBF)
                ));
                mid_lo += 1;
            }
            let mut mid_hi = b1_hi;
            let mut tail = None;
            if b2_hi < 0xBF {
                tail = Some(format!(
                    r"\xED\x{b1_hi:02X}{}",
                    wtf8_byte_range(0x80, b2_hi)
                ));
                mid_hi -= 1;
            }
            if mid_lo <= mid_hi {
                branches.push(format!(
                    r"\xED{}[\x80-\xBF]",
                    wtf8_byte_range(mid_lo, mid_hi)
                ));
            }
            if let Some(tail) = tail {
                branches.push(tail);
            }
        }
        Some(format!("(?-iu:{})", branches.join("|")))
    }
}

fn wtf8_byte_range(lo: u8, hi: u8) -> String {
    if lo == hi {
        format!(r"\x{lo:02X}")
    } else {
        format!(r"[\x{lo:02X}-\x{hi:02X}]")
    }
}

fn combine_scalar_and_surrogates(scalar: Option<&str>, surrogates: &SurrogateSet) -> String {
    match (scalar, surrogates.to_wtf8_regex()) {
        (Some(scalar), Some(surr)) => format!("(?:{scalar}|{surr})"),
        (Some(scalar), None) => scalar.to_string(),
        (None, Some(surr)) => surr,
        (None, None) => NEVER.to_string(),
    }
}

/// One element of a character class.
enum ClassAtom {
    /// A code unit (without `u`) or code point (with `u`).
    Char(u32),
    /// A predefined set, already rendered as scalar class-body text, paired
    /// with the surrogates it matches in WTF-8 mode.
    Set(String, SurrogateSet),
    /// An unescaped `-`, which may form a range.
    Dash,
}

struct Translator {
    chars: Vec<char>,
    index: usize,
    out: String,
    unicode: bool,
    unicode_sets: bool,
    dot_all: bool,
    ignore_case: bool,
    property_classes: std::collections::BTreeMap<(String, bool), (String, SurrogateSet)>,
    named_groups: bool,
    wtf8: bool,
}

impl Translator {
    fn for_unicode_set(chars: Vec<char>, ignore_case: bool) -> Self {
        Self {
            chars,
            index: 0,
            out: String::new(),
            unicode: true,
            unicode_sets: true,
            dot_all: false,
            ignore_case,
            property_classes: Default::default(),
            named_groups: false,
            wtf8: true,
        }
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.index + offset).copied()
    }

    fn property_class(&mut self, text: String) -> (String, SurrogateSet) {
        let ignore_case = self.ignore_case;
        let fold_first = self.unicode_sets && ignore_case;
        self.property_classes
            .entry((text, ignore_case))
            .or_insert_with_key(|(text, _)| {
                let Some(property) = UnicodeProperty::parse(text, fold_first) else {
                    // Invalid names are diagnosed before translation. String
                    // properties have their own evaluator in v mode.
                    return (text.clone(), SurrogateSet::empty());
                };
                let surrogates = if property.contains(0xd800) {
                    SurrogateSet::all()
                } else {
                    SurrogateSet::empty()
                };
                (property.scalar_class(text, ignore_case), surrogates)
            })
            .clone()
    }

    fn pattern(&mut self) {
        let mut outer_flags = Vec::new();
        while let Some(c) = self.peek(0) {
            match c {
                '\\' if self.peek(1).is_some() => self.atom_escape(),
                '[' => self.class(),
                '(' if self.peek(1) == Some('?')
                    && matches!(self.peek(2), Some('i' | 's' | 'm' | '-'))
                    && let Ok((modifiers, end)) =
                        parse_group_modifiers(&self.chars, self.index + 2) =>
                {
                    outer_flags.push((self.dot_all, self.ignore_case));
                    self.dot_all = modifiers.dot_all.unwrap_or(self.dot_all);
                    self.ignore_case = modifiers.ignore_case.unwrap_or(self.ignore_case);
                    // JS permits an empty list after the minus. Rust's
                    // flag syntax requires that redundant minus omitted.
                    let stop = end - 1 - usize::from(self.chars[end - 2] == '-');
                    self.out.extend(&self.chars[self.index..stop]);
                    self.out.push(':');
                    self.index = end;
                }
                '(' if self.peek(1) == Some('?')
                    && self.peek(2) == Some('<')
                    && self.peek(3).is_some_and(|c| !matches!(c, '=' | '!')) =>
                {
                    // RegExpIdentifierName is Unicode even without `u`.
                    // Do not encode a supplementary letter in a name as
                    // two pattern atoms. Escaped names remain for the
                    // backtracking parser when `regex` does not admit them.
                    outer_flags.push((self.dot_all, self.ignore_case));
                    self.copy_group_name();
                }
                '(' => {
                    outer_flags.push((self.dot_all, self.ignore_case));
                    self.out.push('(');
                    self.index += 1;
                }
                ')' => {
                    if let Some(outer) = outer_flags.pop() {
                        (self.dot_all, self.ignore_case) = outer;
                    }
                    self.out.push(')');
                    self.index += 1;
                }
                '{' if !self.is_braced_quantifier() => {
                    self.out.push_str(r"\{");
                    self.index += 1;
                }
                '.' if !self.dot_all || self.wtf8 => {
                    let scalar = if self.dot_all { ANY } else { JS_DOT };
                    if self.wtf8 {
                        self.out.push_str(&combine_scalar_and_surrogates(
                            Some(scalar),
                            &SurrogateSet::all(),
                        ));
                    } else {
                        self.out.push_str(scalar);
                    }
                    self.index += 1;
                }
                _ if !self.unicode && u32::from(c) > 0xFFFF => {
                    // Leave the following quantifier in the token stream:
                    // it binds to the emitted low unit, not the pair.
                    self.push_code_point_units(c);
                    self.index += 1;
                }
                _ if self.unicode && self.ignore_case && !c.is_ascii() => {
                    push_folded_atom(&mut self.out, u32::from(c));
                    self.index += 1;
                }
                _ => {
                    self.out.push(c);
                    self.index += 1;
                }
            }
        }
    }

    fn push_code_point_units(&mut self, character: char) {
        for &unit in character.encode_utf16(&mut [0; 2]).iter() {
            push_char(&mut self.out, u32::from(encode_code_unit(unit)));
        }
    }

    /// Copy a capture name or named backreference through its closing `>`.
    fn copy_group_name(&mut self) {
        while let Some(character) = self.peek(0) {
            self.out.push(character);
            self.index += 1;
            if character == '>' {
                break;
            }
        }
    }

    /// Whether the `{` at the cursor begins a `{n}`, `{n,}` or `{n,m}`
    /// quantifier. Any other `{` is a literal (Annex B).
    fn is_braced_quantifier(&self) -> bool {
        let digits_from = |mut at: usize| {
            let start = at;
            while self.chars.get(at).is_some_and(char::is_ascii_digit) {
                at += 1;
            }
            (at > start, at)
        };
        let (has_min, mut cursor) = digits_from(self.index + 1);
        if !has_min {
            return false;
        }
        if self.chars.get(cursor) == Some(&',') {
            cursor = digits_from(cursor + 1).1;
        }
        self.chars.get(cursor) == Some(&'}')
    }

    /// `\uHHHH` at `self.index + offset` (pointing at the backslash).
    fn code_unit_escape_at(&self, offset: usize) -> Option<u32> {
        if self.peek(offset) != Some('\\') || self.peek(offset + 1) != Some('u') {
            return None;
        }
        hex_value(&self.chars, self.index + offset + 2, 4)
    }

    /// An escape outside a class; the cursor is on the backslash.
    fn atom_escape(&mut self) {
        let escaped = self.chars[self.index + 1];
        if let Some((body, negated)) = class_escape_body(escaped) {
            if negated && self.wtf8 {
                let scalar = format!("[^{body}]");
                self.out.push_str(&combine_scalar_and_surrogates(
                    Some(&scalar),
                    &SurrogateSet::all(),
                ));
            } else {
                self.out.push_str(if negated { "[^" } else { "[" });
                self.out.push_str(body);
                self.out.push(']');
            }
            self.index += 2;
            return;
        }
        match escaped {
            'u' => self.atom_unicode_escape(),
            'c' if self.peek(2).is_some_and(|c| c.is_ascii_alphabetic()) => {
                push_char(&mut self.out, u32::from(self.chars[self.index + 2]) % 32);
                self.index += 3;
            }
            // `\c` without a control letter is a backslash and `c`.
            'c' => {
                self.out.push_str(r"\\");
                self.index += 1;
            }
            '0' if !self.peek(2).is_some_and(|c| c.is_ascii_digit()) => {
                push_char(&mut self.out, 0);
                self.index += 2;
            }
            'x' => match hex_value(&self.chars, self.index + 2, 2) {
                Some(value) => {
                    push_char(&mut self.out, value);
                    self.index += 4;
                }
                None => {
                    self.out.push('x');
                    self.index += 2;
                }
            },
            'k' if !self.unicode && !self.named_groups => {
                self.out.push('k');
                self.index += 2;
            }
            'k' if self.peek(2) == Some('<') => self.copy_group_name(),
            'p' | 'P' if !self.unicode => {
                self.out.push(escaped);
                self.index += 2;
            }
            // Read a complete escape, including its property name.
            'p' | 'P' => {
                let end = self.chars[self.index..]
                    .iter()
                    .position(|&c| c == '}')
                    .map_or(self.index + 2, |close| self.index + close + 1);
                let text: String = self.chars[self.index..end].iter().collect();
                let string_property = (self.unicode_sets && escaped == 'p')
                    .then(|| text.get(3..text.len().saturating_sub(1)))
                    .flatten()
                    .and_then(Families::named);
                if let Some(property) = string_property {
                    self.emit_class_set(property.class());
                } else {
                    let (class, surrogates) = self.property_class(text);
                    if self.wtf8 {
                        let scalar = (class != NEVER).then_some(class.as_str());
                        self.out
                            .push_str(&combine_scalar_and_surrogates(scalar, &surrogates));
                    } else {
                        self.out.push_str(&class);
                    }
                }
                self.index = end;
            }
            // ASCII word boundaries, as `\w` is ASCII.
            'b' | 'B' => {
                self.out.push_str(if escaped == 'b' {
                    r"(?-u:\b)"
                } else {
                    r"(?-u:\B)"
                });
                self.index += 2;
            }
            other if !self.unicode && u32::from(other) > 0xFFFF => {
                self.push_code_point_units(other);
                self.index += 2;
            }
            other => {
                push_identity_escape(&mut self.out, other);
                self.index += 2;
            }
        }
    }

    /// `\u` outside a class.
    fn push_unicode_atom(&mut self, value: u32) {
        if self.ignore_case {
            push_folded_atom(&mut self.out, value);
        } else {
            push_char(&mut self.out, value);
        }
    }

    fn atom_unicode_escape(&mut self) {
        if let Some(unit) = self.code_unit_escape_at(0) {
            self.index += 6;
            if !self.unicode {
                push_char(&mut self.out, u32::from(encode_code_unit(unit as u16)));
                return;
            }
            if !is_surrogate(unit) {
                self.push_unicode_atom(unit);
                return;
            }
            if is_in(unit, HIGH_SURROGATES)
                && let Some(low) = self.code_unit_escape_at(0)
                && is_in(low, LOW_SURROGATES)
            {
                self.index += 6;
                self.push_unicode_atom(combine(unit, low));
                return;
            }
            if self.wtf8 {
                self.out.push_str(
                    &SurrogateSet::single(unit)
                        .to_wtf8_regex()
                        .expect("surrogate unit encodes to WTF-8"),
                );
            } else {
                self.out.push_str(NEVER);
            }
            return;
        }
        if self.unicode
            && self.peek(2) == Some('{')
            && let Some(close) = self.chars[self.index + 3..].iter().position(|&c| c == '}')
            && let Some(value) = hex_value(&self.chars, self.index + 3, close)
        {
            if is_surrogate(value) {
                if self.wtf8 {
                    self.out.push_str(
                        &SurrogateSet::single(value)
                            .to_wtf8_regex()
                            .expect("surrogate code point encodes to WTF-8"),
                    );
                } else {
                    self.out.push_str(NEVER);
                }
            } else {
                self.push_unicode_atom(value);
            }
            self.index += 4 + close;
            return;
        }
        self.out.push('u');
        self.index += 2;
    }

    /// A character class; the cursor is on the `[`.
    fn class(&mut self) {
        match (self.peek(1), self.peek(2)) {
            (Some(']'), _) => {
                self.out.push_str(NEVER);
                self.index += 2;
                return;
            }
            (Some('^'), Some(']')) => {
                if self.wtf8 {
                    self.out.push_str(&combine_scalar_and_surrogates(
                        Some(ANY),
                        &SurrogateSet::all(),
                    ));
                } else {
                    self.out.push_str(ANY);
                }
                self.index += 3;
                return;
            }
            _ => {}
        }
        if self.unicode_sets {
            self.unicode_sets_class();
            return;
        }
        self.index += 1;
        let negated = self.peek(0) == Some('^');
        if negated {
            self.index += 1;
        }
        let mut atoms = Vec::new();
        loop {
            let Some(c) = self.peek(0) else {
                // Unterminated: keep it unterminated so the build reports it.
                self.out.push('[');
                return;
            };
            match c {
                ']' => {
                    self.index += 1;
                    break;
                }
                '-' => {
                    atoms.push(ClassAtom::Dash);
                    self.index += 1;
                }
                '\\' if self.peek(1).is_some() => match self.class_escape() {
                    ClassAtom::Char(value) if !self.unicode && value > 0xFFFF => {
                        let (high, low) = split(value);
                        atoms.push(ClassAtom::Char(high));
                        atoms.push(ClassAtom::Char(low));
                    }
                    atom => atoms.push(atom),
                },
                _ => {
                    self.index += 1;
                    let code_point = u32::from(c);
                    if !self.unicode && code_point > 0xFFFF {
                        let (high, low) = split(code_point);
                        atoms.push(ClassAtom::Char(high));
                        atoms.push(ClassAtom::Char(low));
                    } else {
                        atoms.push(ClassAtom::Char(code_point));
                    }
                }
            }
        }
        // A `-` between two characters makes a range; either end may be a
        // `-` itself (`[+--]`). Next to a set it is a literal.
        let as_char = |atom: &ClassAtom| match atom {
            ClassAtom::Char(value) => Some(*value),
            ClassAtom::Dash => Some(u32::from('-')),
            ClassAtom::Set(_, _) => None,
        };
        let mut body = String::new();
        let mut surrogates = SurrogateSet::empty();
        let mut position = 0;
        while position < atoms.len() {
            let atom = &atoms[position];
            if let (Some(first), Some(ClassAtom::Dash), Some(Some(last))) = (
                as_char(atom),
                atoms.get(position + 1),
                atoms.get(position + 2).map(as_char),
            ) {
                self.push_class_range(&mut body, &mut surrogates, first, last);
                position += 3;
                continue;
            }
            match (atom, as_char(atom)) {
                (ClassAtom::Set(text, set_surrogates), _) => {
                    if !self.wtf8 || text != NEVER {
                        body.push_str(text);
                    }
                    if self.wtf8 && !set_surrogates.is_empty() {
                        surrogates = surrogates.union(set_surrogates);
                    }
                }
                (_, Some(value)) => {
                    self.push_class_range(&mut body, &mut surrogates, value, value);
                }
                (_, None) => {}
            }
            position += 1;
        }
        if self.wtf8 {
            if negated {
                let negated_surrogates = surrogates.complement();
                let scalar = if body.is_empty() {
                    ANY.to_string()
                } else {
                    format!("[^{body}]")
                };
                self.out.push_str(&combine_scalar_and_surrogates(
                    Some(&scalar),
                    &negated_surrogates,
                ));
            } else {
                let scalar = (!body.is_empty()).then(|| format!("[{body}]"));
                self.out.push_str(&combine_scalar_and_surrogates(
                    scalar.as_deref(),
                    &surrogates,
                ));
            }
            return;
        }
        self.out.push('[');
        if negated {
            self.out.push('^');
        }
        // Every atom was a surrogate that matches nothing.
        self.out
            .push_str(if body.is_empty() { NEVER } else { &body });
        self.out.push(']');
    }

    fn push_class_range(
        &self,
        body: &mut String,
        surrogates: &mut SurrogateSet,
        first: u32,
        last: u32,
    ) {
        if first > last {
            // A SyntaxError in JavaScript; keep it an error here.
            push_range(body, first, last);
        } else if self.unicode {
            push_scalar_range(body, first, last);
            if self.ignore_case {
                push_additional_folds(body, first, last);
            }
            if self.wtf8 {
                surrogates.insert_range(first, last);
            }
        } else {
            push_non_unicode_range(body, first, last);
        }
    }

    /// An escape inside a class; the cursor is on the backslash.
    fn class_escape(&mut self) -> ClassAtom {
        let escaped = self.chars[self.index + 1];
        self.index += 2;
        if let Some((body, negated)) = class_escape_body(escaped) {
            return ClassAtom::Set(
                if negated {
                    format!("[^{body}]")
                } else {
                    body.to_string()
                },
                if negated {
                    SurrogateSet::all()
                } else {
                    SurrogateSet::empty()
                },
            );
        }
        match escaped {
            'b' => ClassAtom::Char(8),
            'f' => ClassAtom::Char(0x0C),
            'n' => ClassAtom::Char(0x0A),
            'r' => ClassAtom::Char(0x0D),
            't' => ClassAtom::Char(0x09),
            'v' => ClassAtom::Char(0x0B),
            // Annex B ClassControlLetter includes digits and `_`.
            'c' if self
                .peek(0)
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                self.index += 1;
                ClassAtom::Char(u32::from(self.chars[self.index - 1]) % 32)
            }
            // `\c` without a control letter is a backslash; `c` follows.
            'c' => {
                self.index -= 1;
                ClassAtom::Char(u32::from('\\'))
            }
            '0'..='7' if !self.unicode || escaped == '0' => {
                self.index -= 1;
                ClassAtom::Char(self.legacy_octal())
            }
            'x' => match hex_value(&self.chars, self.index, 2) {
                Some(value) => {
                    self.index += 2;
                    ClassAtom::Char(value)
                }
                None => ClassAtom::Char(u32::from('x')),
            },
            'u' => {
                self.index -= 2;
                if let Some(unit) = self.code_unit_escape_at(0) {
                    self.index += 6;
                    if self.unicode
                        && is_in(unit, HIGH_SURROGATES)
                        && let Some(low) = self.code_unit_escape_at(0)
                        && is_in(low, LOW_SURROGATES)
                    {
                        self.index += 6;
                        return ClassAtom::Char(combine(unit, low));
                    }
                    return ClassAtom::Char(unit);
                }
                if self.unicode
                    && self.peek(2) == Some('{')
                    && let Some(close) = self.chars[self.index + 3..].iter().position(|&c| c == '}')
                    && let Some(value) = hex_value(&self.chars, self.index + 3, close)
                {
                    self.index += 4 + close;
                    return ClassAtom::Char(value);
                }
                self.index += 2;
                ClassAtom::Char(u32::from('u'))
            }
            'p' | 'P' if self.unicode => {
                let close = self.chars[self.index..].iter().position(|&c| c == '}');
                let end = close.map_or(self.index, |close| self.index + close + 1);
                let text: String = self.chars[self.index - 2..end].iter().collect();
                self.index = end;
                let (class, surrogates) = self.property_class(text);
                ClassAtom::Set(class, surrogates)
            }
            other => ClassAtom::Char(u32::from(other)),
        }
    }

    /// Annex B LegacyOctalEscapeSequence; the cursor is on the first digit.
    fn legacy_octal(&mut self) -> u32 {
        let digit = |at: usize| self.chars.get(at).and_then(|c| c.to_digit(8));
        let first = digit(self.index).unwrap_or(0);
        self.index += 1;
        let Some(second) = digit(self.index) else {
            return first;
        };
        self.index += 1;
        if first <= 3
            && let Some(third) = digit(self.index)
        {
            self.index += 1;
            return first * 64 + second * 8 + third;
        }
        first * 8 + second
    }

    /// A class under the `v` flag, whose nested classes and `&&`/`--`
    /// operators `regex` shares. Only escapes are rewritten. A class with
    /// strings (`\q{..}`, `\p{Emoji_Keycap_Sequence}`) is evaluated instead
    /// (bd-9vouw.355).
    fn unicode_sets_class(&mut self) {
        let start = self.index;
        if self.wtf8 || self.ignore_case || self.class_has_strings() {
            if let Some(value) = self.class_set_value(0) {
                self.emit_class_set(value);
                return;
            }
            self.index = start;
        }
        let mut depth = 0usize;
        while let Some(c) = self.peek(0) {
            match c {
                '[' => {
                    depth += 1;
                    self.out.push('[');
                    self.index += 1;
                }
                ']' => {
                    self.out.push(']');
                    self.index += 1;
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                '\\' if self.peek(1).is_some() => match self.class_escape() {
                    ClassAtom::Char(value) => {
                        if is_surrogate(value) {
                            self.out.push_str(NEVER);
                        } else {
                            push_char(&mut self.out, value);
                        }
                    }
                    ClassAtom::Set(text, _) => {
                        let nested = text.starts_with('[') || text.starts_with('\\');
                        if !nested {
                            self.out.push('[');
                        }
                        self.out.push_str(&text);
                        if !nested {
                            self.out.push(']');
                        }
                    }
                    ClassAtom::Dash => self.out.push('-'),
                },
                _ => {
                    self.out.push(c);
                    self.index += 1;
                }
            }
        }
    }

    /// String disjunctions and finite properties need class set algebra.
    fn class_has_strings(&self) -> bool {
        let end = self.index + class_len(&self.chars, self.index, true);
        let mut index = self.index;
        while index + 1 < end {
            if self.chars[index] == '\\' {
                let rest = &self.chars[index + 1..end];
                if rest.starts_with(&['q', '{']) {
                    return true;
                } else if rest.starts_with(&['p', '{']) {
                    let body: String = rest[2..].iter().take_while(|&&c| c != '}').collect();
                    if Families::named(&body).is_some() {
                        return true;
                    }
                }
                index += 2;
            } else {
                index += 1;
            }
        }
        false
    }

    /// ES2024 22.2.2 ClassSetExpression with strings: a union, an
    /// intersection chain (`&&`) or a subtraction chain (`--`) of operands.
    /// The cursor is on `[`; `None` (the caller rewinds) for a form this
    /// evaluator leaves to the pass-through, such as a negated class holding
    /// strings, an early error (MayContainStrings).
    fn class_set_value(&mut self, depth: usize) -> Option<ClassSetValue> {
        if depth >= super::regexp_backtrack::MAX_GROUP_NESTING {
            // Fall back to the iterative class translator.
            return None;
        }
        self.index += 1;
        let negated = self.peek(0) == Some('^');
        if negated {
            self.index += 1;
        }
        let mut value = if self.peek(0) == Some(']') {
            ClassSetValue::empty()
        } else {
            let mut value = self.class_set_union_item(depth)?;
            let operator = match (self.peek(0), self.peek(1)) {
                (Some('&'), Some('&')) => "&&",
                (Some('-'), Some('-')) => "--",
                _ => "",
            };
            // Each operand is already bracketed. Emit a single chain
            // instead of copying and nesting the entire prefix per item.
            if self.peek(0) != Some(']') {
                let mut expression = String::from("[");
                expression.push_str(&value.chars);
                while self.peek(0).is_some_and(|c| c != ']') {
                    let mut other = if operator.is_empty() {
                        self.class_set_union_item(depth)?
                    } else {
                        if !self.chars[self.index..].starts_with(if operator == "&&" {
                            &['&', '&']
                        } else {
                            &['-', '-']
                        }) {
                            return None;
                        }
                        self.index += 2;
                        self.class_set_operand(depth)?
                    };
                    expression.push_str(operator);
                    expression.push_str(&other.chars);
                    // Complete properties are disjoint families. An explicit
                    // string could belong to any family, so in that case use
                    // the same folded word representation for both operands.
                    if !value.strings.is_empty() || !other.strings.is_empty() {
                        value.expand_emoji(self.ignore_case);
                        other.expand_emoji(self.ignore_case);
                    }
                    value.emoji.combine(other.emoji, operator);
                    match operator {
                        "&&" => {
                            value.surrogates = value.surrogates.intersect(&other.surrogates);
                            value
                                .strings
                                .retain(|string| other.strings.contains(string));
                        }
                        "--" => {
                            value.surrogates = value.surrogates.subtract(&other.surrogates);
                            value
                                .strings
                                .retain(|string| !other.strings.contains(string));
                        }
                        _ => {
                            value.surrogates = value.surrogates.union(&other.surrogates);
                            value.strings.extend(other.strings);
                        }
                    }
                }
                expression.push(']');
                value.chars = expression;
            }
            value
        };
        if self.peek(0) != Some(']') {
            return None;
        }
        self.index += 1;
        if negated {
            if !value.strings.is_empty() || !value.emoji.is_empty() {
                return None;
            }
            value.chars = if value.chars == NEVER {
                ANY.to_string()
            } else {
                format!("[^{}]", value.chars)
            };
            value.surrogates = value.surrogates.complement();
        }
        Some(value)
    }

    /// A ClassUnion item: a ClassSetRange (`a-z`) or a ClassSetOperand.
    fn class_set_union_item(&mut self, depth: usize) -> Option<ClassSetValue> {
        let start = self.index;
        let first = self.class_set_character();
        if let Some(first) = first
            && self.peek(0) == Some('-')
            && self.peek(1) != Some('-')
        {
            self.index += 1;
            let last = self.class_set_character()?;
            if last < first {
                return None;
            }
            let mut chars = String::new();
            push_scalar_range(&mut chars, first, last);
            if self.ignore_case {
                push_additional_folds(&mut chars, first, last);
            }
            let mut value = if chars.is_empty() {
                ClassSetValue::empty()
            } else {
                ClassSetValue::chars(format!("[{chars}]"))
            };
            if self.wtf8 {
                value.surrogates.insert_range(first, last);
            }
            return Some(value);
        }
        self.index = start;
        self.class_set_operand(depth)
    }

    /// A ClassSetCharacter at the cursor (a literal or a character escape),
    /// consumed; `None` (the cursor unchanged) for anything else.
    fn class_set_character(&mut self) -> Option<u32> {
        let c = self.peek(0)?;
        match c {
            '[' | ']' | '{' | '}' | '(' | ')' | '/' | '|' | '-' => None,
            '&' if self.peek(1) == Some('&') => None,
            '\\' => {
                let escaped = self.peek(1)?;
                if escaped == 'q'
                    || class_escape_body(escaped).is_some()
                    || matches!(escaped, 'p' | 'P')
                {
                    return None;
                }
                match self.class_escape() {
                    ClassAtom::Char(value) => Some(value),
                    _ => None,
                }
            }
            _ => {
                self.index += 1;
                Some(u32::from(c))
            }
        }
    }

    /// A ClassSetOperand: a nested class, a `\q{..}` string disjunction, a
    /// class escape or property escape, or a single character.
    fn class_set_operand(&mut self, depth: usize) -> Option<ClassSetValue> {
        match (self.peek(0)?, self.peek(1)) {
            ('[', _) => self.class_set_value(depth + 1),
            ('\\', Some('q')) if self.peek(2) == Some('{') => {
                self.index += 3;
                let mut value = ClassSetValue::chars(String::from("["));
                let mut current = Vec::new();
                loop {
                    match self.peek(0)? {
                        '}' => {
                            self.index += 1;
                            value.add_string(current, self.ignore_case);
                            if value.chars.len() == 1 {
                                value.chars = NEVER.to_string();
                            } else {
                                value.chars.push(']');
                            }
                            return Some(value);
                        }
                        '|' => {
                            self.index += 1;
                            value.add_string(std::mem::take(&mut current), self.ignore_case);
                        }
                        _ => current.push(self.class_set_character()?),
                    }
                }
            }
            ('\\', Some(escaped))
                if class_escape_body(escaped).is_some() || matches!(escaped, 'p' | 'P') =>
            {
                if escaped == 'p' && self.peek(2) == Some('{') {
                    let body: String = self.chars[self.index + 3..]
                        .iter()
                        .take_while(|&&c| c != '}')
                        .collect();
                    if let Some(property) = Families::named(&body)
                        && self.peek(body.len() + 3) == Some('}')
                    {
                        self.index += body.len() + 4;
                        return Some(property.class());
                    }
                }
                match self.class_escape() {
                    ClassAtom::Set(text, surrogates) => {
                        let chars = if text == NEVER {
                            NEVER.to_string()
                        } else if text.starts_with('[') {
                            text
                        } else {
                            format!("[{text}]")
                        };
                        Some(ClassSetValue {
                            chars,
                            surrogates: if self.wtf8 {
                                surrogates
                            } else {
                                SurrogateSet::empty()
                            },
                            emoji: Families::default(),
                            strings: std::collections::BTreeSet::new(),
                        })
                    }
                    _ => None,
                }
            }
            _ => {
                let value = self.class_set_character()?;
                if is_surrogate(value) {
                    let mut set = ClassSetValue::empty();
                    if self.wtf8 {
                        set.surrogates.insert_range(value, value);
                    }
                    Some(set)
                } else {
                    let mut chars = String::from("[");
                    push_char(&mut chars, value);
                    if self.ignore_case {
                        push_additional_folds(&mut chars, value, value);
                    }
                    chars.push(']');
                    Some(ClassSetValue::chars(chars))
                }
            }
        }
    }

    /// A class with strings as a `regex` group: the strings of two or more
    /// characters, longest first (ES2024 22.2.2.7 CompileAtom tries a
    /// class's strings by descending length), then its characters, then the
    /// empty string if it holds one.
    fn emit_class_set(&mut self, value: ClassSetValue) {
        if !value.emoji.is_empty() {
            debug_assert!(value.strings.is_empty());
            self.out.push_str("(?:");
            self.out.push_str(value.emoji.alternatives());
            if value.chars != NEVER {
                self.out.push('|');
                self.out.push_str(&value.chars);
            }
            if self.wtf8
                && let Some(surr) = value.surrogates.to_wtf8_regex()
            {
                self.out.push('|');
                self.out.push_str(&surr);
            }
            self.out.push(')');
            return;
        }
        if value.strings.is_empty() && (!self.wtf8 || value.surrogates.is_empty()) {
            self.out.push_str(&value.chars);
            return;
        }
        let mut strings: Vec<&Vec<u32>> = value.strings.iter().collect();
        strings.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let mut alternatives: Vec<String> = Vec::new();
        let mut empty = false;
        for string in strings {
            if string.is_empty() {
                empty = true;
                continue;
            }
            if !self.wtf8 && string.iter().any(|&unit| is_surrogate(unit)) {
                continue;
            }
            let mut text = String::new();
            for &unit in string {
                if is_surrogate(unit) {
                    text.push_str(
                        &SurrogateSet::single(unit)
                            .to_wtf8_regex()
                            .expect("surrogate unit encodes to WTF-8"),
                    );
                } else if self.ignore_case {
                    push_folded_atom(&mut text, unit);
                } else {
                    push_char(&mut text, unit);
                }
            }
            alternatives.push(text);
        }
        if value.chars != NEVER {
            alternatives.push(value.chars);
        }
        if self.wtf8
            && let Some(surr) = value.surrogates.to_wtf8_regex()
        {
            alternatives.push(surr);
        }
        if empty {
            alternatives.push(String::new());
        }
        if alternatives.is_empty() {
            self.out.push_str(NEVER);
        } else {
            // A quantifier must bind to the entire string even when a
            // subtraction or intersection left just one alternative.
            self.out.push_str("(?:");
            self.out.push_str(&alternatives.join("|"));
            self.out.push(')');
        }
    }
}

/// The value of a `v` class with strings (bd-9vouw.355): its single
/// characters as a bracketed `regex` class (NEVER when it has none) and its
/// strings of any other length (the empty string included) as code point
/// sequences. Unions, intersections and differences of the characters are
/// `regex`'s own class set operations; those of the strings are computed
/// here, a string of two or more characters never being a character.
struct ClassSetValue {
    chars: String,
    surrogates: SurrogateSet,
    emoji: Families,
    strings: std::collections::BTreeSet<Vec<u32>>,
}

impl ClassSetValue {
    fn empty() -> Self {
        Self::chars(NEVER.to_string())
    }

    fn chars(chars: String) -> Self {
        Self {
            chars,
            surrogates: SurrogateSet::empty(),
            emoji: Families::default(),
            strings: std::collections::BTreeSet::new(),
        }
    }

    /// A `\q{..}` alternative: a single character joins the characters.
    fn add_string(&mut self, mut string: Vec<u32>, ignore_case: bool) {
        if let [unit] = string.as_slice() {
            if is_surrogate(*unit) {
                self.surrogates.insert_range(*unit, *unit);
            } else {
                push_char(&mut self.chars, *unit);
                if ignore_case {
                    push_additional_folds(&mut self.chars, *unit, *unit);
                }
            }
        } else {
            if ignore_case {
                let mapper = icu_casemap::CaseMapper::new();
                for unit in &mut string {
                    if let Some(c) = char::from_u32(*unit) {
                        *unit = u32::from(mapper.simple_fold(c));
                    }
                }
            }
            self.strings.insert(string);
        }
    }
}

/// The class body for `\d`/`\w`/`\s` and their negations.
fn class_escape_body(escaped: char) -> Option<(&'static str, bool)> {
    let body = match escaped.to_ascii_lowercase() {
        'd' => DIGIT_CLASS_BODY,
        'w' => WORD_CLASS_BODY,
        's' => JS_SPACE_CLASS_BODY,
        _ => return None,
    };
    Some((body, escaped.is_ascii_uppercase()))
}

/// An escape outside a class that `regex` shares with JavaScript, or one
/// that stands for the character itself.
fn push_identity_escape(out: &mut String, escaped: char) {
    // Control escapes mean the same in both dialects. Backreferences (a
    // digit or `\k`) stay, and fail to compile as before.
    if "fnrtvk".contains(escaped) || escaped.is_ascii_digit() {
        out.push('\\');
        out.push(escaped);
    } else {
        // Syntax characters, and Annex B identity escapes: `\a` is `a` where
        // `regex` reads a bell, `\z` an end anchor and `\<` a word boundary.
        push_char(out, u32::from(escaped));
    }
}

/// Fixed-width and braced escapes share the same code point limit.
/// A braced escape may have arbitrarily many leading zeroes.
pub(super) fn hex_value(chars: &[char], index: usize, count: usize) -> Option<u32> {
    let digits = chars.get(index..index + count)?;
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |value, c| {
        // The previous prefix is at most 0x10_FFFF, so the shift fits.
        let value = (value << 4) | c.to_digit(16)?;
        (value <= 0x10_FFFF).then_some(value)
    })
}

fn is_in(unit: u32, (first, last): (u32, u32)) -> bool {
    (first..=last).contains(&unit)
}

fn is_surrogate(unit: u32) -> bool {
    (0xD800..=0xDFFF).contains(&unit)
}

fn combine(high: u32, low: u32) -> u32 {
    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
}

fn split(code_point: u32) -> (u32, u32) {
    let offset = code_point - 0x10000;
    (0xD800 + (offset >> 10), 0xDC00 + (offset & 0x3FF))
}

fn push_char(out: &mut String, code_point: u32) {
    use std::fmt::Write as _;
    let _ = write!(out, r"\x{{{code_point:X}}}");
}

fn push_folded_atom(out: &mut String, point: u32) {
    let folds = unicode_property::additional_folds(point, point);
    if folds.is_empty() {
        push_char(out, point);
    } else {
        out.push('[');
        push_char(out, point);
        for &(_, other) in folds {
            push_char(out, other);
        }
        out.push(']');
    }
}

fn push_additional_folds(out: &mut String, first: u32, last: u32) {
    for &(_, other) in unicode_property::additional_folds(first, last) {
        if !(first..=last).contains(&other) {
            push_char(out, other);
        }
    }
}

fn push_range(out: &mut String, first: u32, last: u32) {
    push_char(out, first);
    if last != first {
        out.push('-');
        push_char(out, last);
    }
}

/// A code point range, leaving out the surrogates no UTF-8 string holds.
fn push_scalar_range(out: &mut String, first: u32, last: u32) {
    if first < 0xD800 {
        push_range(out, first, last.min(0xD7FF));
    }
    if last > 0xDFFF {
        push_range(out, first.max(0xE000), last);
    }
}

/// A code unit range without `u`, split only around the encoded surrogate
/// interval. Each class member still consumes one input code unit.
fn push_non_unicode_range(out: &mut String, first: u32, last: u32) {
    push_scalar_range(out, first, last);
    let start = first.max(0xD800);
    let end = last.min(0xDFFF);
    if start <= end {
        push_range(
            out,
            u32::from(encode_code_unit(start as u16)),
            u32::from(encode_code_unit(end as u16)),
        );
    }
}

// ---------------------------------------------------------------------------
// Unicode property escapes (ES2024 22.2.2.9 UnicodeMatchProperty,
// UnicodeMatchPropertyValue). In a u- or v-mode pattern `\p{..}` and `\P{..}`
// take exactly these spellings: case-sensitive, no spaces, no `Is`/`In`
// prefixes, no other properties. The `regex` crate matches property names
// loosely (UTS #18), so `\p{greek}`, `\p{ Lu }` and `\p{Block=Basic_Latin}`
// were accepted. Keep the ECMAScript spellings from the Unicode 17
// PropertyAliases and PropertyValueAliases tables. ICU also knows ISO
// script codes that do not name a Unicode Script property value.
// ---------------------------------------------------------------------------
/// Binary properties and General_Category values usable alone (`\p{Alpha}`,
/// `\p{Lu}`).
const LONE_PROPERTY_NAMES: &[&str] = &[
    "AHex",
    "ASCII",
    "ASCII_Hex_Digit",
    "Alpha",
    "Alphabetic",
    "Any",
    "Assigned",
    "Bidi_C",
    "Bidi_Control",
    "Bidi_M",
    "Bidi_Mirrored",
    "C",
    "CI",
    "CWCF",
    "CWCM",
    "CWKCF",
    "CWL",
    "CWT",
    "CWU",
    "Case_Ignorable",
    "Cased",
    "Cased_Letter",
    "Cc",
    "Cf",
    "Changes_When_Casefolded",
    "Changes_When_Casemapped",
    "Changes_When_Lowercased",
    "Changes_When_NFKC_Casefolded",
    "Changes_When_Titlecased",
    "Changes_When_Uppercased",
    "Close_Punctuation",
    "Cn",
    "Co",
    "Combining_Mark",
    "Connector_Punctuation",
    "Control",
    "Cs",
    "Currency_Symbol",
    "DI",
    "Dash",
    "Dash_Punctuation",
    "Decimal_Number",
    "Default_Ignorable_Code_Point",
    "Dep",
    "Deprecated",
    "Dia",
    "Diacritic",
    "EBase",
    "EComp",
    "EMod",
    "EPres",
    "Emoji",
    "Emoji_Component",
    "Emoji_Modifier",
    "Emoji_Modifier_Base",
    "Emoji_Presentation",
    "Enclosing_Mark",
    "Ext",
    "ExtPict",
    "Extended_Pictographic",
    "Extender",
    "Final_Punctuation",
    "Format",
    "Gr_Base",
    "Gr_Ext",
    "Grapheme_Base",
    "Grapheme_Extend",
    "Hex",
    "Hex_Digit",
    "IDC",
    "IDS",
    "IDSB",
    "IDST",
    "IDS_Binary_Operator",
    "IDS_Trinary_Operator",
    "ID_Continue",
    "ID_Start",
    "Ideo",
    "Ideographic",
    "Initial_Punctuation",
    "Join_C",
    "Join_Control",
    "L",
    "LC",
    "LOE",
    "Letter",
    "Letter_Number",
    "Line_Separator",
    "Ll",
    "Lm",
    "Lo",
    "Logical_Order_Exception",
    "Lower",
    "Lowercase",
    "Lowercase_Letter",
    "Lt",
    "Lu",
    "M",
    "Mark",
    "Math",
    "Math_Symbol",
    "Mc",
    "Me",
    "Mn",
    "Modifier_Letter",
    "Modifier_Symbol",
    "N",
    "NChar",
    "Nd",
    "Nl",
    "No",
    "Noncharacter_Code_Point",
    "Nonspacing_Mark",
    "Number",
    "Open_Punctuation",
    "Other",
    "Other_Letter",
    "Other_Number",
    "Other_Punctuation",
    "Other_Symbol",
    "P",
    "Paragraph_Separator",
    "Pat_Syn",
    "Pat_WS",
    "Pattern_Syntax",
    "Pattern_White_Space",
    "Pc",
    "Pd",
    "Pe",
    "Pf",
    "Pi",
    "Po",
    "Private_Use",
    "Ps",
    "Punctuation",
    "QMark",
    "Quotation_Mark",
    "RI",
    "Radical",
    "Regional_Indicator",
    "S",
    "SD",
    "STerm",
    "Sc",
    "Sentence_Terminal",
    "Separator",
    "Sk",
    "Sm",
    "So",
    "Soft_Dotted",
    "Space_Separator",
    "Spacing_Mark",
    "Surrogate",
    "Symbol",
    "Term",
    "Terminal_Punctuation",
    "Titlecase_Letter",
    "UIdeo",
    "Unassigned",
    "Unified_Ideograph",
    "Upper",
    "Uppercase",
    "Uppercase_Letter",
    "VS",
    "Variation_Selector",
    "WSpace",
    "White_Space",
    "XIDC",
    "XIDS",
    "XID_Continue",
    "XID_Start",
    "Z",
    "Zl",
    "Zp",
    "Zs",
    "cntrl",
    "digit",
    "punct",
    "space",
];
/// Properties of strings: `\p{RGI_Emoji}` with the v flag, never negated.
const STRING_PROPERTY_NAMES: &[&str] = &[
    "Basic_Emoji",
    "Emoji_Keycap_Sequence",
    "RGI_Emoji",
    "RGI_Emoji_Flag_Sequence",
    "RGI_Emoji_Modifier_Sequence",
    "RGI_Emoji_Tag_Sequence",
    "RGI_Emoji_ZWJ_Sequence",
];
/// `General_Category=` / `gc=` values.
const GENERAL_CATEGORY_VALUES: &[&str] = &[
    "C",
    "Cased_Letter",
    "Cc",
    "Cf",
    "Close_Punctuation",
    "Cn",
    "Co",
    "Combining_Mark",
    "Connector_Punctuation",
    "Control",
    "Cs",
    "Currency_Symbol",
    "Dash_Punctuation",
    "Decimal_Number",
    "Enclosing_Mark",
    "Final_Punctuation",
    "Format",
    "Initial_Punctuation",
    "L",
    "LC",
    "Letter",
    "Letter_Number",
    "Line_Separator",
    "Ll",
    "Lm",
    "Lo",
    "Lowercase_Letter",
    "Lt",
    "Lu",
    "M",
    "Mark",
    "Math_Symbol",
    "Mc",
    "Me",
    "Mn",
    "Modifier_Letter",
    "Modifier_Symbol",
    "N",
    "Nd",
    "Nl",
    "No",
    "Nonspacing_Mark",
    "Number",
    "Open_Punctuation",
    "Other",
    "Other_Letter",
    "Other_Number",
    "Other_Punctuation",
    "Other_Symbol",
    "P",
    "Paragraph_Separator",
    "Pc",
    "Pd",
    "Pe",
    "Pf",
    "Pi",
    "Po",
    "Private_Use",
    "Ps",
    "Punctuation",
    "S",
    "Sc",
    "Separator",
    "Sk",
    "Sm",
    "So",
    "Space_Separator",
    "Spacing_Mark",
    "Surrogate",
    "Symbol",
    "Titlecase_Letter",
    "Unassigned",
    "Uppercase_Letter",
    "Z",
    "Zl",
    "Zp",
    "Zs",
    "cntrl",
    "digit",
    "punct",
];
/// `Script=` / `sc=` / `Script_Extensions=` / `scx=` values.
const SCRIPT_VALUES: &[&str] = &[
    "Adlam",
    "Adlm",
    "Aghb",
    "Ahom",
    "Anatolian_Hieroglyphs",
    "Arab",
    "Arabic",
    "Armenian",
    "Armi",
    "Armn",
    "Avestan",
    "Avst",
    "Bali",
    "Balinese",
    "Bamu",
    "Bamum",
    "Bass",
    "Bassa_Vah",
    "Batak",
    "Batk",
    "Beng",
    "Bengali",
    "Berf",
    "Beria_Erfe",
    "Bhaiksuki",
    "Bhks",
    "Bopo",
    "Bopomofo",
    "Brah",
    "Brahmi",
    "Brai",
    "Braille",
    "Bugi",
    "Buginese",
    "Buhd",
    "Buhid",
    "Cakm",
    "Canadian_Aboriginal",
    "Cans",
    "Cari",
    "Carian",
    "Caucasian_Albanian",
    "Chakma",
    "Cham",
    "Cher",
    "Cherokee",
    "Chorasmian",
    "Chrs",
    "Common",
    "Copt",
    "Coptic",
    "Cpmn",
    "Cprt",
    "Cuneiform",
    "Cypriot",
    "Cypro_Minoan",
    "Cyrillic",
    "Cyrl",
    "Deseret",
    "Deva",
    "Devanagari",
    "Diak",
    "Dives_Akuru",
    "Dogr",
    "Dogra",
    "Dsrt",
    "Dupl",
    "Duployan",
    "Egyp",
    "Egyptian_Hieroglyphs",
    "Elba",
    "Elbasan",
    "Elym",
    "Elymaic",
    "Ethi",
    "Ethiopic",
    "Gara",
    "Garay",
    "Geor",
    "Georgian",
    "Glag",
    "Glagolitic",
    "Gong",
    "Gonm",
    "Goth",
    "Gothic",
    "Gran",
    "Grantha",
    "Greek",
    "Grek",
    "Gujarati",
    "Gujr",
    "Gukh",
    "Gunjala_Gondi",
    "Gurmukhi",
    "Guru",
    "Gurung_Khema",
    "Han",
    "Hang",
    "Hangul",
    "Hani",
    "Hanifi_Rohingya",
    "Hano",
    "Hanunoo",
    "Hatr",
    "Hatran",
    "Hebr",
    "Hebrew",
    "Hira",
    "Hiragana",
    "Hluw",
    "Hmng",
    "Hmnp",
    "Hung",
    "Imperial_Aramaic",
    "Inherited",
    "Inscriptional_Pahlavi",
    "Inscriptional_Parthian",
    "Ital",
    "Java",
    "Javanese",
    "Kaithi",
    "Kali",
    "Kana",
    "Kannada",
    "Katakana",
    "Kawi",
    "Kayah_Li",
    "Khar",
    "Kharoshthi",
    "Khitan_Small_Script",
    "Khmer",
    "Khmr",
    "Khoj",
    "Khojki",
    "Khudawadi",
    "Kirat_Rai",
    "Kits",
    "Knda",
    "Krai",
    "Kthi",
    "Lana",
    "Lao",
    "Laoo",
    "Latin",
    "Latn",
    "Lepc",
    "Lepcha",
    "Limb",
    "Limbu",
    "Lina",
    "Linb",
    "Linear_A",
    "Linear_B",
    "Lisu",
    "Lyci",
    "Lycian",
    "Lydi",
    "Lydian",
    "Mahajani",
    "Mahj",
    "Maka",
    "Makasar",
    "Malayalam",
    "Mand",
    "Mandaic",
    "Mani",
    "Manichaean",
    "Marc",
    "Marchen",
    "Masaram_Gondi",
    "Medefaidrin",
    "Medf",
    "Meetei_Mayek",
    "Mend",
    "Mende_Kikakui",
    "Merc",
    "Mero",
    "Meroitic_Cursive",
    "Meroitic_Hieroglyphs",
    "Miao",
    "Mlym",
    "Modi",
    "Mong",
    "Mongolian",
    "Mro",
    "Mroo",
    "Mtei",
    "Mult",
    "Multani",
    "Myanmar",
    "Mymr",
    "Nabataean",
    "Nag_Mundari",
    "Nagm",
    "Nand",
    "Nandinagari",
    "Narb",
    "Nbat",
    "New_Tai_Lue",
    "Newa",
    "Nko",
    "Nkoo",
    "Nshu",
    "Nushu",
    "Nyiakeng_Puachue_Hmong",
    "Ogam",
    "Ogham",
    "Ol_Chiki",
    "Ol_Onal",
    "Olck",
    "Old_Hungarian",
    "Old_Italic",
    "Old_North_Arabian",
    "Old_Permic",
    "Old_Persian",
    "Old_Sogdian",
    "Old_South_Arabian",
    "Old_Turkic",
    "Old_Uyghur",
    "Onao",
    "Oriya",
    "Orkh",
    "Orya",
    "Osage",
    "Osge",
    "Osma",
    "Osmanya",
    "Ougr",
    "Pahawh_Hmong",
    "Palm",
    "Palmyrene",
    "Pau_Cin_Hau",
    "Pauc",
    "Perm",
    "Phag",
    "Phags_Pa",
    "Phli",
    "Phlp",
    "Phnx",
    "Phoenician",
    "Plrd",
    "Prti",
    "Psalter_Pahlavi",
    "Qaac",
    "Qaai",
    "Rejang",
    "Rjng",
    "Rohg",
    "Runic",
    "Runr",
    "Samaritan",
    "Samr",
    "Sarb",
    "Saur",
    "Saurashtra",
    "Sgnw",
    "Sharada",
    "Shavian",
    "Shaw",
    "Shrd",
    "Sidd",
    "Siddham",
    "Sidetic",
    "Sidt",
    "SignWriting",
    "Sind",
    "Sinh",
    "Sinhala",
    "Sogd",
    "Sogdian",
    "Sogo",
    "Sora",
    "Sora_Sompeng",
    "Soyo",
    "Soyombo",
    "Sund",
    "Sundanese",
    "Sunu",
    "Sunuwar",
    "Sylo",
    "Syloti_Nagri",
    "Syrc",
    "Syriac",
    "Tagalog",
    "Tagb",
    "Tagbanwa",
    "Tai_Le",
    "Tai_Tham",
    "Tai_Viet",
    "Tai_Yo",
    "Takr",
    "Takri",
    "Tale",
    "Talu",
    "Tamil",
    "Taml",
    "Tang",
    "Tangsa",
    "Tangut",
    "Tavt",
    "Tayo",
    "Telu",
    "Telugu",
    "Tfng",
    "Tglg",
    "Thaa",
    "Thaana",
    "Thai",
    "Tibetan",
    "Tibt",
    "Tifinagh",
    "Tirh",
    "Tirhuta",
    "Tnsa",
    "Todhri",
    "Todr",
    "Tolong_Siki",
    "Tols",
    "Toto",
    "Tulu_Tigalari",
    "Tutg",
    "Ugar",
    "Ugaritic",
    "Unknown",
    "Vai",
    "Vaii",
    "Vith",
    "Vithkuqi",
    "Wancho",
    "Wara",
    "Warang_Citi",
    "Wcho",
    "Xpeo",
    "Xsux",
    "Yezi",
    "Yezidi",
    "Yi",
    "Yiii",
    "Zanabazar_Square",
    "Zanb",
    "Zinh",
    "Zyyy",
    "Zzzz",
];

/// The SyntaxError message of the first invalid `\p{..}` or `\P{..}` in a u-
/// or v-mode `pattern`, or `None` (also for patterns without either flag,
/// where `\p` is an identity escape).
/// Most Unicode property escapes (`\p{..}`/`\P{..}`) one pattern may hold
/// (franken_engine#2). Each expands to a large code-point set in either
/// RegExp route, so their number, not only the pattern length, bounds the
/// memory a single pattern can claim.
pub(super) const MAX_PROPERTY_ESCAPES: usize = 1024;

/// The SyntaxError message of a pattern over [`MAX_PROPERTY_ESCAPES`].
pub(super) const TOO_MANY_PROPERTY_ESCAPES: &str = "Too many Unicode property escapes";

/// Upper bound on the property escapes in `pattern` (a `\p{`/`\P{` that is
/// itself escaped is counted too, which only errs on the strict side).
/// ES2020 21.2.1: a Term is an Atom with at most one Quantifier (a prefix
/// and an optional lazy `?`), so a quantifier right after another has
/// nothing to repeat: `a**`, `a+?+`, `x{1}{1,}`. The `regex` crate reads
/// those as nested repetitions. Escapes (a `\u{...}` code point in `u`/`v`
/// mode as a whole), classes (nested in `v` mode) and the `?` opening a
/// group's `(?:`, `(?=`, `(?<name>` are skipped.
pub(super) fn has_nested_quantifier(pattern: &str, flags: &str) -> bool {
    let unicode = flags.contains('u') || flags.contains('v');
    let unicode_sets = flags.contains('v');
    let chars: Vec<char> = pattern.chars().collect();
    let digits_from = |from: usize| {
        chars[from.min(chars.len())..]
            .iter()
            .take_while(|ch| ch.is_ascii_digit())
            .count()
    };
    let braced_len = |at: usize| {
        let min_digits = digits_from(at + 1);
        if min_digits == 0 {
            return None;
        }
        let mut cursor = at + 1 + min_digits;
        if chars.get(cursor) == Some(&',') {
            cursor += 1 + digits_from(cursor + 1);
        }
        (chars.get(cursor) == Some(&'}')).then_some(cursor + 1 - at)
    };
    let mut index = 0;
    let mut after_quantifier = false;
    while let Some(&ch) = chars.get(index) {
        let quantifier_len = match ch {
            '*' | '+' | '?' => Some(1),
            '{' => braced_len(index),
            _ => None,
        };
        if let Some(length) = quantifier_len {
            if after_quantifier {
                return true;
            }
            index += length;
            if chars.get(index) == Some(&'?') {
                index += 1;
            }
            after_quantifier = true;
            continue;
        }
        after_quantifier = false;
        index += match ch {
            '\\' if unicode
                && chars.get(index + 1) == Some(&'u')
                && chars.get(index + 2) == Some(&'{') =>
            {
                chars[index + 3..]
                    .iter()
                    .position(|&close| close == '}')
                    .map_or(chars.len() - index, |close| close + 4)
            }
            '\\' => 2,
            '[' => class_len(&chars, index, unicode_sets),
            '(' if chars.get(index + 1) == Some(&'?') => 2,
            _ => 1,
        };
    }
    false
}

/// The length of the class opening at `start`, to its closing `]` (classes
/// nest in `v` mode), or to the end of an unterminated one.
fn class_len(chars: &[char], start: usize, unicode_sets: bool) -> usize {
    let mut depth = 0usize;
    let mut index = start;
    while let Some(&ch) = chars.get(index) {
        match ch {
            '\\' => {
                index += 2;
                continue;
            }
            '[' if depth == 0 || unicode_sets => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1 - start;
                }
            }
            _ => {}
        }
        index += 1;
    }
    chars.len() - start
}

pub(super) fn property_escape_count(pattern: &str) -> usize {
    pattern.matches("\\p{").count() + pattern.matches("\\P{").count()
}

/// Early errors of a `u` or `v` pattern that Annex B relaxes without them
/// (ES2020 22.2.1, B.1.4): outside a class, a `{` that starts no quantifier
/// `{n}` / `{n,}` / `{n,m}` and a lone `}` or `]`; an escape outside the
/// `u` grammar (`unicode_escape`); and with `u`, a class range with a class
/// escape (`\d`, `\p{..}`, ...) at either end. Both RegExp routes accept
/// these as literals, so `/x{/u`, `/a]/u`, `/[\d-z]/u` and `/\a/u`
/// compiled (bd-9vouw.401). `None` leaves the pattern to the other checks.
pub(super) fn unicode_mode_syntax_error(pattern: &str, unicode_sets: bool) -> Option<&'static str> {
    let chars: Vec<char> = pattern.chars().collect();
    let len = chars.len();
    let groups = capture_group_count(&chars);
    // One class atom at `index` with `u`: its end and whether it is a class
    // escape, which cannot end a range.
    let class_atom = |index: usize| -> Result<(usize, bool), &'static str> {
        if chars[index] != '\\' {
            return Ok((index + 1, false));
        }
        let end = unicode_escape(&chars, index, true, groups)?;
        let is_class = matches!(
            chars.get(index + 1),
            Some('d' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P')
        );
        Ok((end, is_class))
    };
    let mut index = 0;
    while let Some(&c) = chars.get(index) {
        match c {
            '\\' => match unicode_escape(&chars, index, false, groups) {
                Ok(end) => index = end,
                Err(message) => return Some(message),
            },
            '[' if unicode_sets => {
                // `v` classes nest; their own check is unicode_sets_class_error.
                let mut depth = 0usize;
                while let Some(&c) = chars.get(index) {
                    match c {
                        '\\' => index += 1,
                        '[' => depth += 1,
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                index += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    index += 1;
                }
            }
            '[' => {
                index += 1;
                if chars.get(index) == Some(&'^') {
                    index += 1;
                }
                while index < len && chars[index] != ']' {
                    let (end, is_class) = match class_atom(index) {
                        Ok(atom) => atom,
                        Err(message) => return Some(message),
                    };
                    if chars.get(end) == Some(&'-') && end + 1 < len && chars[end + 1] != ']' {
                        let (range_end, range_is_class) = match class_atom(end + 1) {
                            Ok(atom) => atom,
                            Err(message) => return Some(message),
                        };
                        if is_class || range_is_class {
                            return Some("Invalid character class");
                        }
                        index = range_end;
                    } else {
                        index = end;
                    }
                }
                index += 1;
            }
            '{' => {
                let digits = |from: usize| {
                    chars[from.min(len)..]
                        .iter()
                        .take_while(|c| c.is_ascii_digit())
                        .count()
                };
                let lower = digits(index + 1);
                let mut end = index + 1 + lower;
                if lower > 0 && chars.get(end) == Some(&',') {
                    end += 1 + digits(end + 1);
                }
                if lower == 0 || chars.get(end) != Some(&'}') {
                    return Some("Incomplete quantifier");
                }
                index = end + 1;
            }
            '}' | ']' => return Some("Lone quantifier brackets"),
            _ => index += 1,
        }
    }
    None
}

/// The number of capturing groups: `(` not followed by `?`, and `(?<name>`.
fn capture_group_count(chars: &[char]) -> usize {
    let mut count = 0;
    let mut index = 0;
    let mut in_class = false;
    while let Some(&c) = chars.get(index) {
        if c == '\\' {
            index += 2;
            continue;
        }
        if in_class {
            in_class = c != ']';
        } else if c == '[' {
            in_class = true;
        } else if c == '('
            && (chars.get(index + 1) != Some(&'?')
                || (chars.get(index + 2) == Some(&'<')
                    && chars
                        .get(index + 3)
                        .is_some_and(|c| !matches!(c, '=' | '!'))))
        {
            count += 1;
        }
        index += 1;
    }
    count
}

/// The escape at `chars[index]` (a backslash) under `u` (ES2020 22.2.1
/// AtomEscape and ClassEscape with [U]): the index past it, or its early
/// error. Letters are only the grammar's escapes; `\c` needs an ASCII
/// letter, `\x` two hex digits, `\u` four or a braced code point,
/// `\k<..>` a name (not in a class), `\0` no digit after it, `\1`.. a group
/// that exists (not in a class); any other escaped character is a
/// SyntaxCharacter or `/` (or `-` in a class).
fn unicode_escape(
    chars: &[char],
    index: usize,
    in_class: bool,
    groups: usize,
) -> Result<usize, &'static str> {
    let Some(&escaped) = chars.get(index + 1) else {
        return Err("\\ at end of pattern");
    };
    let next = index + 2;
    // A `\k` or `\p` that ends the pattern has no `open + 1`.
    let closing = |open: usize, closer: char| {
        chars
            .get(open + 1..)?
            .iter()
            .position(|&c| c == closer)
            .map(|offset| open + 1 + offset)
    };
    let hex = |from: usize, count: usize| {
        chars
            .get(from..from + count)
            .is_some_and(|digits| digits.iter().all(char::is_ascii_hexdigit))
    };
    match escaped {
        'f' | 'n' | 'r' | 't' | 'v' | 'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'b' => Ok(next),
        'B' if in_class => Err("Invalid class escape"),
        'B' => Ok(next),
        'c' if chars.get(next).is_some_and(char::is_ascii_alphabetic) => Ok(next + 1),
        'c' => Err("Invalid unicode escape"),
        'k' if in_class => Err("Invalid escape"),
        'k' => match (chars.get(next), closing(next, '>')) {
            (Some('<'), Some(close)) if close > next + 1 => Ok(close + 1),
            _ => Err("Invalid named reference"),
        },
        'p' | 'P' => match (chars.get(next), closing(next, '}')) {
            (Some('{'), Some(close)) => Ok(close + 1),
            _ => Err("Invalid property name"),
        },
        'u' if chars.get(next) == Some(&'{') => {
            let close = closing(next, '}').ok_or("Invalid Unicode escape")?;
            hex_value(chars, next + 1, close - next - 1)
                .map(|_| close + 1)
                .ok_or("Invalid Unicode escape")
        }
        'u' if hex(next, 4) => Ok(next + 4),
        'u' => Err("Invalid Unicode escape"),
        'x' if hex(next, 2) => Ok(next + 2),
        'x' => Err("Invalid escape"),
        '0' if chars.get(next).is_some_and(char::is_ascii_digit) => Err("Invalid decimal escape"),
        '0' => Ok(next),
        '1'..='9' if in_class => Err("Invalid class escape"),
        '1'..='9' => {
            let end = next
                + chars[next..]
                    .iter()
                    .take_while(|c| c.is_ascii_digit())
                    .count();
            let number: String = chars[index + 1..end].iter().collect();
            match number.parse::<usize>() {
                Ok(group) if group <= groups => Ok(end),
                _ => Err("Invalid escape"),
            }
        }
        c if c.is_ascii_alphanumeric() => Err("Invalid escape"),
        c if "^$\\.*+?()[]{}|/".contains(c) || (in_class && c == '-') => Ok(next),
        _ => Err("Invalid escape"),
    }
}

/// Validate before either matcher simplifies the operands. MayContainStrings
/// depends on the grammar even when the resulting set would be empty.
pub(super) fn unicode_sets_class_error(pattern: &str) -> Option<&'static str> {
    if !pattern.as_bytes().contains(&b'[') {
        return None;
    }
    let mut parser = Translator::for_unicode_set(pattern.chars().collect(), false);
    while let Some(c) = parser.peek(0) {
        match c {
            '\\' => parser.index += 2,
            '[' => {
                if let Err(message) = parser.check_class_set() {
                    return Some(message);
                }
            }
            _ => parser.index += 1,
        }
    }
    None
}

const INVALID_SET_CHARACTER: &str = "Invalid character in character class";
const INVALID_SET_OPERATION: &str = "Invalid set operation in character class";

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetForm {
    Empty,
    Single,
    Union,
    Intersection,
    Subtraction,
}

struct CheckedSet {
    form: SetForm,
    negated: bool,
    strings: bool,
}

impl CheckedSet {
    fn add(&mut self, strings: bool) {
        match self.form {
            SetForm::Empty => {
                self.form = SetForm::Single;
                self.strings = strings;
            }
            SetForm::Single | SetForm::Union => {
                self.form = SetForm::Union;
                self.strings |= strings;
            }
            SetForm::Intersection => self.strings &= strings,
            // Only the left operand can contribute strings.
            SetForm::Subtraction => {}
        }
    }
}

impl Translator {
    fn start_checked_set(&mut self) -> CheckedSet {
        self.index += 1;
        let negated = self.peek(0) == Some('^');
        self.index += usize::from(negated);
        CheckedSet {
            form: SetForm::Empty,
            negated,
            strings: false,
        }
    }

    /// One frame per bracket pair keeps the native stack bounded. A range
    /// makes the expression a union, even if it is the only term.
    fn check_class_set(&mut self) -> Result<(), &'static str> {
        let mut parents: Vec<CheckedSet> = Vec::new();
        let mut set = self.start_checked_set();
        loop {
            if self.peek(0).ok_or("Unterminated character class")? == ']' {
                self.index += 1;
                if set.negated && set.strings {
                    return Err("Negated character class may contain strings");
                }
                let Some(mut parent) = parents.pop() else {
                    return Ok(());
                };
                parent.add(set.strings);
                set = parent;
                continue;
            }
            if set.form != SetForm::Empty {
                let op = match (self.peek(0), self.peek(1)) {
                    (Some('&'), Some('&')) if self.peek(2) == Some('&') => {
                        return Err(INVALID_SET_OPERATION);
                    }
                    (Some('&'), Some('&')) => SetForm::Intersection,
                    (Some('-'), Some('-')) => SetForm::Subtraction,
                    _ => SetForm::Union,
                };
                if set.form != SetForm::Single && set.form != op {
                    return Err(INVALID_SET_OPERATION);
                }
                if op != SetForm::Union {
                    set.form = op;
                    self.index += 2;
                }
            }
            match (self.peek(0), self.peek(1)) {
                (Some('['), _) => {
                    parents.push(set);
                    set = self.start_checked_set();
                }
                (Some('\\'), Some('q')) if self.peek(2) == Some('{') => {
                    set.add(self.check_class_strings()?);
                }
                (Some('\\'), Some(escape @ ('p' | 'P'))) => {
                    let end = unicode_escape(&self.chars, self.index, true, 0)?;
                    let body: String = self.chars[self.index + 3..end - 1].iter().collect();
                    let strings = Families::named(&body).is_some();
                    if strings && escape == 'P' {
                        return Err("Invalid property name");
                    }
                    set.add(strings);
                    self.index = end;
                }
                (Some('\\'), Some(escape)) if class_escape_body(escape).is_some() => {
                    self.index += 2;
                    set.add(false);
                }
                _ => {
                    let first = self.checked_set_character()?;
                    set.add(false);
                    if self.peek(0) == Some('-') && self.peek(1) != Some('-') {
                        if matches!(set.form, SetForm::Intersection | SetForm::Subtraction) {
                            return Err(INVALID_SET_OPERATION);
                        }
                        self.index += 1;
                        if self.checked_set_character()? < first {
                            return Err("Range out of order in character class");
                        }
                        set.form = SetForm::Union;
                    }
                }
            }
        }
    }

    /// Each alternative must contain exactly one ClassSetCharacter to be
    /// safe under negation. An empty alternative counts as a string.
    fn check_class_strings(&mut self) -> Result<bool, &'static str> {
        self.index += 3;
        let mut length = 0usize;
        let mut strings = false;
        loop {
            match self.peek(0) {
                Some(c @ ('|' | '}')) => {
                    self.index += 1;
                    strings |= length != 1;
                    if c == '}' {
                        return Ok(strings);
                    }
                    length = 0;
                }
                _ => {
                    self.checked_set_character()?;
                    length += 1;
                }
            }
        }
    }

    fn checked_set_character(&mut self) -> Result<u32, &'static str> {
        const RESERVED: &str = "&!#%,:;<=>@`~";
        const DOUBLE: &str = "&!#$%*+,.:;<=>?@^`~";
        let c = self.peek(0).ok_or("Unterminated character class")?;
        if c == '\\' {
            if !self.peek(1).is_some_and(|escape| RESERVED.contains(escape)) {
                unicode_escape(&self.chars, self.index, true, 0)?;
            }
        } else if self.peek(1) == Some(c) && DOUBLE.contains(c) {
            return Err(INVALID_SET_OPERATION);
        }
        self.class_set_character().ok_or(INVALID_SET_CHARACTER)
    }
}

/// An omitted flag inherits the enclosing mode. A flag after the minus
/// explicitly disables it, even when enabled at the top level.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct GroupModifiers {
    pub ignore_case: Option<bool>,
    pub multiline: Option<bool>,
    pub dot_all: Option<bool>,
}

/// Read from just after `(?` to just after the colon. The early-error
/// checker and native compiler must accept exactly the same flag grammar.
pub(super) fn parse_group_modifiers(
    chars: &[char],
    mut cursor: usize,
) -> Result<(GroupModifiers, usize), &'static str> {
    let mut flags = GroupModifiers::default();
    let mut enable = true;
    loop {
        let slot = match chars.get(cursor) {
            Some('i') => &mut flags.ignore_case,
            Some('m') => &mut flags.multiline,
            Some('s') => &mut flags.dot_all,
            Some('-') if enable => {
                enable = false;
                cursor += 1;
                continue;
            }
            // `(?i-:...)` is valid. `(?-:...)` is not.
            Some(':') if flags != GroupModifiers::default() => return Ok((flags, cursor + 1)),
            _ => return Err("Invalid group"),
        };
        if slot.replace(enable).is_some() {
            return Err("Repeated flag in modifiers");
        }
        cursor += 1;
    }
}

/// The early error of a group that opens with `(?` (ES2025 22.2.1): after
/// `(?` comes `:`, `=`, `!`, `<=`, `<!` or a `<name>`, or modifiers
/// `(?ims-ims:` whose letters are only `i`, `m` and `s`, none twice, with a
/// `-` that has a letter on at least one side. `regex` reads `(?ms-i)`,
/// `(?-s)` and `(?u:a)` as its own flag groups, so those compiled. `None`
/// when every such group is well formed.
pub(super) fn group_modifier_error(pattern: &str, unicode_sets: bool) -> Option<&'static str> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut index = 0;
    while let Some(&c) = chars.get(index) {
        match c {
            '\\' => index += 2,
            '[' => index += class_len(&chars, index, unicode_sets),
            '(' if chars.get(index + 1) == Some(&'?') => {
                let cursor = index + 2;
                if matches!(chars.get(cursor), Some(':' | '=' | '!' | '<')) {
                    index = cursor + 1;
                    continue;
                }
                index = match parse_group_modifiers(&chars, cursor) {
                    Ok((_, end)) => end,
                    Err(message) => return Some(message),
                };
            }
            _ => index += 1,
        }
    }
    None
}

pub(super) fn unicode_property_escape_error(pattern: &str, flags: &str) -> Option<&'static str> {
    let unicode_sets = flags.contains('v');
    if !unicode_sets && !flags.contains('u') {
        return None;
    }
    if property_escape_count(pattern) > MAX_PROPERTY_ESCAPES {
        return Some(TOO_MANY_PROPERTY_ESCAPES);
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '\\' {
            index += 1;
            continue;
        }
        let Some(&escaped) = chars.get(index + 1) else {
            break;
        };
        if escaped != 'p' && escaped != 'P' {
            index += 2;
            continue;
        }
        if chars.get(index + 2) != Some(&'{') {
            return Some("Invalid property name");
        }
        let Some(length) = chars[index + 3..].iter().position(|&c| c == '}') else {
            return Some("Invalid property name");
        };
        let body: String = chars[index + 3..index + 3 + length].iter().collect();
        if !valid_property_escape(&body, escaped == 'P', unicode_sets) {
            return Some("Invalid property name");
        }
        index += 4 + length;
    }
    None
}

/// The same set evaluation feeds both the automaton and the lookaround VM.
/// Keep lone surrogate membership separate until after scalar set algebra.
pub(super) struct VmClassSet {
    pub ranges: Vec<(u32, u32)>,
    pub emoji: Families,
    pub strings: std::collections::BTreeSet<Vec<u32>>,
}

impl VmClassSet {
    pub(super) fn property(name: &str) -> Option<Self> {
        let emoji = Families::named(name)?;
        Some(Self {
            ranges: emoji.scalar_ranges().to_vec(),
            emoji,
            strings: Default::default(),
        })
    }

    /// Leave scalar-only flat classes on the VM's direct predicate path.
    pub(super) fn parse(
        chars: &[char],
        ignore_case: bool,
    ) -> Result<Option<(Self, usize)>, String> {
        let len = class_len(chars, 0, true);
        let input = &chars[..len];
        if !input
            .windows(2)
            .any(|pair| matches!(pair, [_, '['] | ['-', '-'] | ['&', '&'] | ['\\', 'q' | 'p']))
        {
            return Ok(None);
        }
        let mut translator = Translator::for_unicode_set(input.to_vec(), ignore_case);
        if !translator.class_has_strings()
            && !input
                .windows(2)
                .any(|pair| matches!(pair, [_, '['] | ['-', '-'] | ['&', '&']))
        {
            return Ok(None);
        }
        let value = translator
            .class_set_value(0)
            .filter(|_| translator.index == len)
            .and_then(|value| Self::from_value(value, ignore_case))
            .ok_or("Invalid Unicode set")?;
        Ok(Some((value, len)))
    }

    fn from_value(value: ClassSetValue, ignore_case: bool) -> Option<Self> {
        use regex_syntax::hir::{Class, HirKind};

        let mut ranges: Vec<_> = value
            .surrogates
            .ranges
            .into_iter()
            .map(|(lo, hi)| (u32::from(lo), u32::from(hi)))
            .collect();
        if value.chars != NEVER {
            // Only our own rendered one-code-point class reaches this parser.
            // A singleton can simplify to a literal and an empty set to a
            // byte class with no ranges.
            let hir = regex_syntax::ParserBuilder::new()
                .case_insensitive(ignore_case)
                .build()
                .parse(&value.chars)
                .ok()?;
            match hir.kind() {
                HirKind::Class(Class::Unicode(class)) => ranges.extend(
                    class
                        .ranges()
                        .iter()
                        .map(|r| (u32::from(r.start()), u32::from(r.end()))),
                ),
                HirKind::Class(Class::Bytes(class)) if class.ranges().is_empty() => {}
                HirKind::Literal(literal) => {
                    let mut chars = std::str::from_utf8(&literal.0).ok()?.chars();
                    let point = u32::from(chars.next()?);
                    if chars.next().is_some() {
                        return None;
                    }
                    ranges.push((point, point));
                }
                _ => return None,
            }
        }
        Some(Self {
            ranges,
            emoji: value.emoji,
            strings: value.strings,
        })
    }
}

fn valid_property_escape(body: &str, negated: bool, unicode_sets: bool) -> bool {
    match body.split_once('=') {
        Some(("General_Category" | "gc", value)) => {
            GENERAL_CATEGORY_VALUES.binary_search(&value).is_ok()
        }
        Some(("Script" | "sc" | "Script_Extensions" | "scx", value)) => {
            SCRIPT_VALUES.binary_search(&value).is_ok()
        }
        Some(_) => false,
        None => {
            LONE_PROPERTY_NAMES.binary_search(&body).is_ok()
                || (unicode_sets && !negated && STRING_PROPERTY_NAMES.binary_search(&body).is_ok())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::regexp_input::RegExpInput;
    use super::super::{InterpreterConfig, InterpreterCore};
    use super::{
        GENERAL_CATEGORY_VALUES, LONE_PROPERTY_NAMES, SCRIPT_VALUES, STRING_PROPERTY_NAMES,
        group_modifier_error, has_nested_quantifier, js_pattern_to_rust, js_pattern_to_rust_wtf8,
        unicode_mode_syntax_error, unicode_property_escape_error, unicode_sets_class_error,
    };
    use crate::js_string::JsString;
    use regex::{Regex, RegexBuilder};

    /// bd-9vouw.401: with `u`, a `{` that starts no quantifier, a lone `}` or
    /// `]`, and a class range with a class escape at either end are
    /// SyntaxErrors. Verdicts are Node v22.2.0's `new RegExp(pattern, "u")`.
    #[test]
    fn unicode_mode_lone_braces_and_class_escape_ranges_bd_9vouw_401() {
        for pattern in [
            r#"x{"#,
            r#"a{1"#,
            r#"a{1,"#,
            r#"a{,1}"#,
            r#"}"#,
            r#"a}"#,
            r#"]"#,
            r#"a]"#,
            r#"[]]"#,
            r#"{"#,
            r#"[\d-z]"#,
            r#"[a-\d]"#,
            r#"[\w-a]"#,
            r#"[\s-\d]"#,
            r#"[\p{Hex}-\uFFFF]"#,
            r#"[\uFFFF-\p{Hex}]"#,
            r#"[--\p{Hex}]"#,
            r#"[\p{Hex}--]"#,
            r#"[\P{L}-a]"#,
            r#"\\p{Script=Latin}"#,
        ] {
            assert!(
                unicode_mode_syntax_error(pattern, false).is_some(),
                "{pattern}"
            );
        }
        for pattern in [
            r#"a{1}"#,
            r#"a{1,2}"#,
            r#"a{1,}"#,
            r#"x{0}"#,
            r#"[a-z]"#,
            r#"[\u{1F600}-\u{1F64F}]"#,
            r#"\p{L}+"#,
            r#"\u{1F600}"#,
            r#"(?<n>a)\k<n>"#,
            r#"[-a]"#,
            r#"[a-]"#,
            r#"[\w-]"#,
            r#"[-\w]"#,
            r#"[\-a]"#,
            r#"\{"#,
            r#"\}"#,
            r#"\]"#,
            r#"[\p{L}]"#,
            r#"[{}]"#,
            r#"[^-\d]"#,
            r#"[\d-]"#,
            r#"(\})"#,
            r#"[\]]"#,
        ] {
            assert_eq!(unicode_mode_syntax_error(pattern, false), None, "{pattern}");
        }
    }

    /// bd-9vouw.401: with `u` only these ASCII punctuation characters may follow
    /// a backslash, outside and inside a class (Node v22.2.0's `new
    /// RegExp(pattern, "u")` over every non-alphanumeric ASCII character);
    /// every other one is an invalid IdentityEscape.
    #[test]
    fn unicode_mode_identity_escapes_bd_9vouw_401() {
        const ATOM_ESCAPES: &str = r#"$()*+./?[\]^{|}"#;
        const CLASS_ESCAPES: &str = r#"$()*+-./?[\]^{|}"#;
        for c in (0u8..0x80)
            .map(char::from)
            .filter(|c| !c.is_ascii_alphanumeric())
        {
            let atom = format!("\\{c}");
            let class = format!("[\\{c}]");
            assert_eq!(
                unicode_mode_syntax_error(&atom, false).is_none(),
                ATOM_ESCAPES.contains(c),
                "{atom:?}"
            );
            assert_eq!(
                unicode_mode_syntax_error(&class, false).is_none(),
                CLASS_ESCAPES.contains(c),
                "{class:?}"
            );
        }
    }

    /// bd-9vouw.401: escapes under `u` (AtomEscape and ClassEscape [U]): letters
    /// only as the grammar's escapes, `\c`/`\x`/`\u` complete, `\0` without a
    /// digit after it, `\1`.. only for a group that exists and never in a
    /// class. Verdicts are Node v22.2.0's `new RegExp(pattern, "u")`; the
    /// existence of a `\k<name>` group is left to the other checks.
    #[test]
    fn unicode_mode_escapes_bd_9vouw_401() {
        for pattern in [
            r#"\!"#,
            r#"[\!]"#,
            r#"\""#,
            r#"[\"]"#,
            r#"\#"#,
            r#"[\#]"#,
            r#"\%"#,
            r#"[\%]"#,
            r#"\&"#,
            r#"[\&]"#,
            r#"\'"#,
            r#"[\']"#,
            r#"\,"#,
            r#"[\,]"#,
            r#"\-"#,
            r#"\1"#,
            r#"[\1]"#,
            r#"\2"#,
            r#"[\2]"#,
            r#"\3"#,
            r#"[\3]"#,
            r#"\4"#,
            r#"[\4]"#,
            r#"\5"#,
            r#"[\5]"#,
            r#"\6"#,
            r#"[\6]"#,
            r#"\7"#,
            r#"[\7]"#,
            r#"\8"#,
            r#"[\8]"#,
            r#"\9"#,
            r#"[\9]"#,
            r#"\:"#,
            r#"[\:]"#,
            r#"\;"#,
            r#"[\;]"#,
            r#"\<"#,
            r#"[\<]"#,
            r#"\="#,
            r#"[\=]"#,
            r#"\>"#,
            r#"[\>]"#,
            r#"\@"#,
            r#"[\@]"#,
            r#"\A"#,
            r#"[\A]"#,
            r#"[\B]"#,
            r#"\C"#,
            r#"[\C]"#,
            r#"\E"#,
            r#"[\E]"#,
            r#"\F"#,
            r#"[\F]"#,
            r#"\G"#,
            r#"[\G]"#,
            r#"\H"#,
            r#"[\H]"#,
            r#"\I"#,
            r#"[\I]"#,
            r#"\J"#,
            r#"[\J]"#,
            r#"\K"#,
            r#"[\K]"#,
            r#"\L"#,
            r#"[\L]"#,
            r#"\M"#,
            r#"[\M]"#,
            r#"\N"#,
            r#"[\N]"#,
            r#"\O"#,
            r#"[\O]"#,
            r#"\P"#,
            r#"[\P]"#,
            r#"\Q"#,
            r#"[\Q]"#,
            r#"\R"#,
            r#"[\R]"#,
            r#"\T"#,
            r#"[\T]"#,
            r#"\U"#,
            r#"[\U]"#,
            r#"\V"#,
            r#"[\V]"#,
            r#"\X"#,
            r#"[\X]"#,
            r#"\Y"#,
            r#"[\Y]"#,
            r#"\Z"#,
            r#"[\Z]"#,
            r#"\_"#,
            r#"[\_]"#,
            r#"\`"#,
            r#"[\`]"#,
            r#"\a"#,
            r#"[\a]"#,
            r#"\c"#,
            r#"[\c]"#,
            r#"\e"#,
            r#"[\e]"#,
            r#"\g"#,
            r#"[\g]"#,
            r#"\h"#,
            r#"[\h]"#,
            r#"\i"#,
            r#"[\i]"#,
            r#"\j"#,
            r#"[\j]"#,
            r#"\k"#,
            r#"[\k]"#,
            r#"\l"#,
            r#"[\l]"#,
            r#"\m"#,
            r#"[\m]"#,
            r#"\o"#,
            r#"[\o]"#,
            r#"\p"#,
            r#"[\p]"#,
            r#"\q"#,
            r#"[\q]"#,
            r#"\u"#,
            r#"[\u]"#,
            r#"\x"#,
            r#"[\x]"#,
            r#"\y"#,
            r#"[\y]"#,
            r#"\z"#,
            r#"[\z]"#,
            r#"\~"#,
            r#"[\~]"#,
            r#"\c"#,
            r#"\c1"#,
            r#"\k"#,
            r#"[\k]"#,
            r#"\p"#,
            r#"\u"#,
            r#"\u12"#,
            r#"\u{110000}"#,
            r#"\u{}"#,
            r#"\x"#,
            r#"\x4"#,
            r#"\00"#,
            r#"\01"#,
            r#"\1"#,
            r#"(a)\2"#,
            r#"[\1]"#,
            r#"(?:a)\1"#,
            r#"(?=a)\1"#,
            r#"[(]\1"#,
            r#"\(\1"#,
            r#"[\B]"#,
            r#"(a)\10"#,
        ] {
            assert!(
                unicode_mode_syntax_error(pattern, false).is_some(),
                "{pattern}"
            );
        }
        for pattern in [
            r#"\$"#,
            r#"[\$]"#,
            r#"\("#,
            r#"[\(]"#,
            r#"\)"#,
            r#"[\)]"#,
            r#"\*"#,
            r#"[\*]"#,
            r#"\+"#,
            r#"[\+]"#,
            r#"[\-]"#,
            r#"\."#,
            r#"[\.]"#,
            r#"\/"#,
            r#"[\/]"#,
            r#"\0"#,
            r#"[\0]"#,
            r#"\?"#,
            r#"[\?]"#,
            r#"\B"#,
            r#"\D"#,
            r#"[\D]"#,
            r#"\S"#,
            r#"[\S]"#,
            r#"\W"#,
            r#"[\W]"#,
            r#"\["#,
            r#"[\[]"#,
            r#"\\"#,
            r#"[\\]"#,
            r#"\]"#,
            r#"[\]]"#,
            r#"\^"#,
            r#"[\^]"#,
            r#"\b"#,
            r#"[\b]"#,
            r#"\d"#,
            r#"[\d]"#,
            r#"\f"#,
            r#"[\f]"#,
            r#"\n"#,
            r#"[\n]"#,
            r#"\r"#,
            r#"[\r]"#,
            r#"\s"#,
            r#"[\s]"#,
            r#"\t"#,
            r#"[\t]"#,
            r#"\v"#,
            r#"[\v]"#,
            r#"\w"#,
            r#"[\w]"#,
            r#"\{"#,
            r#"[\{]"#,
            r#"\|"#,
            r#"[\|]"#,
            r#"\}"#,
            r#"[\}]"#,
            r#"\cA"#,
            r#"[\cA]"#,
            r#"(?<a>x)\k<a>"#,
            r#"\p{L}"#,
            r#"\u1234"#,
            r#"\u{1F600}"#,
            r#"\x41"#,
            r#"\0"#,
            r#"[\0]"#,
            r#"(a)\1"#,
            r#"(a)(b)\2"#,
            r#"(?<n>a)\1"#,
            r#"[\b]"#,
            r#"\b"#,
            r#"\B"#,
            r#"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\10"#,
        ] {
            assert_eq!(unicode_mode_syntax_error(pattern, false), None, "{pattern}");
        }
    }

    /// bd-9vouw.400: a `v` class may not hold an unescaped syntax character,
    /// a reserved double punctuator, a dangling `-` or an `&&` without both
    /// operands. Verdicts are Node v22.2.0's `new RegExp(pattern, "v")`.
    #[test]
    fn unicode_sets_class_syntax_errors_bd_9vouw_400() {
        for pattern in [
            r#"[(]"#,
            r#"[)]"#,
            r#"[[]"#,
            r#"[{]"#,
            r#"[}]"#,
            r#"[/]"#,
            r#"[-]"#,
            r#"[|]"#,
            r#"[&&]"#,
            r#"[!!]"#,
            r#"[##]"#,
            r#"[$$]"#,
            r#"[%%]"#,
            r#"[**]"#,
            r#"[++]"#,
            r#"[,,]"#,
            r#"[..]"#,
            r#"[::]"#,
            r#"[;;]"#,
            r#"[<<]"#,
            r#"[==]"#,
            r#"[>>]"#,
            r#"[??]"#,
            r#"[@@]"#,
            r#"[``]"#,
            r#"[~~]"#,
            r#"[^^^]"#,
            r#"[_^^]"#,
            r#"[a&&&b]"#,
            r#"[a-]"#,
            r#"[&&a]"#,
        ] {
            assert!(unicode_sets_class_error(pattern).is_some(), "{pattern}");
        }
        for pattern in [
            r#"[a-z]"#,
            r#"[\[-a]"#,
            r#"[\p{L}--\p{Lu}]"#,
            r#"[[a-z]&&[aeiou]]"#,
            r#"[\q{abc|d}]"#,
            r#"[^^]"#,
            r#"[^\d]"#,
            r#"[\-]"#,
            r#"[a--b]"#,
            r#"x{2}"#,
            r#"[\(\)\{\}\/\|]"#,
            r#"[a!b]"#,
            r#"[\!!]"#,
            r#"(a|b)[c]"#,
        ] {
            assert_eq!(unicode_sets_class_error(pattern), None, "{pattern}");
        }
    }

    #[test]
    fn unicode_set_grammar_checks_operands_before_evaluating_strings() {
        for invalid in [
            r"[--a]",
            r"[a--]",
            r"[a---b]",
            r"[a--b&&c]",
            r"[a&&b--c]",
            r"[a&&bc]",
            r"[ab--cd]",
            r"[a-z--[aeiou]]",
            r"[a&&b-z]",
            r"[a-\d]",
            r"[\d-a]",
            r"[b-a]",
            r"[a-\q{c}]",
            r"[[a]-z]",
            r"[\q{a}--]",
            r"[\q{a|\d}]",
            r"[\q{\p{Lu}}]",
            r"[\q{!!}]",
            r"[\q{\]}",
            r"[\q{\a}]",
            r"[\_]",
            r"[^\q{}]",
            r"[^\q{|a}]",
            r"[^\q{a|}]",
            r"[^\q{\}|\{a}]",
            r"[^\q{ab}&&\q{cd}]",
            r"[^\q{ab}&&[\q{cd}]]",
            r"[^\q{ab}--\q{ab}]",
            r"[^\p{RGI_Emoji}--\p{RGI_Emoji}]",
            r"[[^\q{ab}]&&a]",
            r"[^\q{\u{d83d}\u{de00}}]",
            r"[^\q{\uD800\u0000}]",
        ] {
            assert!(unicode_sets_class_error(invalid).is_some(), "{invalid}");
        }
        for valid in [
            r"[]",
            r"[^]",
            r"[[a-z]--[aeiou]]",
            r"[a&&\q{aa}]",
            r"[\q{a\|b|🌍|\u{1f601}}]",
            r"[\q{\}|\{}]",
            r"[\q{\\}]",
            r"[\q{&|a}]",
            r"[\q{a\u{7d}}]",
            r"[^\q{\u{1F600}}]",
            r"[^\q{\uD83D\uDE00}]",
            r"[^\q{\x61|\n|\|}]",
            r"[^\q{ab}&&[a]]",
            r"[^\q{a}--\q{abc}]",
            r"[^\q{ab}&&\p{Script=Greek}]",
            r"[^a--\p{RGI_Emoji}]",
            r"[^\p{RGI_Emoji}&&\p{Emoji}]",
            r"[^\p{RGI_Emoji}&&a&&\q{a|ef}]",
            r"[^[^a]--[\q{ab}]]",
            r"[^[\q{abc}&&[^\d]]]",
            r"[^\q{\cA|\0|\!}]",
        ] {
            assert_eq!(unicode_sets_class_error(valid), None, "{valid}");
        }
        let nested = |inner: &str| format!("{}{}{}", "[".repeat(4096), inner, "]".repeat(4096));
        assert_eq!(unicode_sets_class_error(&nested(r"\q{ab}")), None);
        assert!(unicode_sets_class_error(&nested(r"[^\q{ab}]")).is_some());
    }

    #[test]
    fn unicode_escape_checks_value_independently_of_leading_zeroes() {
        for (text, expected) in [
            ("", None),
            ("00", Some(0)),
            ("00000001F600", Some(0x1f600)),
            ("0000010FFFF", Some(0x10ffff)),
            ("0000110000", None),
            ("00000000000000000000000000ff", Some(255)),
            ("000+ff", None),
        ] {
            let chars: Vec<_> = text.chars().collect();
            assert_eq!(super::hex_value(&chars, 0, chars.len()), expected);
            assert_eq!(
                unicode_mode_syntax_error(&format!("\\u{{{text}}}"), false).is_none(),
                expected.is_some()
            );
        }
    }

    /// bd-9vouw.337: a quantifier right after another is a SyntaxError;
    /// one quantifier with its lazy `?` is not. Verdicts are Node v22.2.0's
    /// `new RegExp(pattern, flags)`.
    #[test]
    fn a_quantifier_after_a_quantifier_has_nothing_to_repeat() {
        for (pattern, flags) in [
            ("a**", ""),
            ("a+++", ""),
            ("a????", ""),
            ("x{1}{1,}", ""),
            ("x{0,1}{1,}", ""),
            ("a*??", ""),
            ("a+?+", ""),
            ("a{1}??", ""),
            ("a{1,}?{2}", ""),
            ("(a)?*", ""),
            ("a*{1}", ""),
            ("[a-z]+*", ""),
            (".**", ""),
            (r"\d{2}{3}", "u"),
            (r"\u{10}*", ""),
            (r"\\**", ""),
            ("[^]**", ""),
        ] {
            assert!(has_nested_quantifier(pattern, flags), "/{pattern}/{flags}");
        }
        for (pattern, flags) in [
            (r"\u{10}*", "u"),
            (r"\u{1F600}*", "u"),
            ("[*]*", ""),
            ("a{,5}*", ""),
            ("(?:a)*?", ""),
            ("a*?", ""),
            ("a{1}?", ""),
            ("(?=a)*", ""),
            ("[[a]--[b]]*", "v"),
            (r"\p{L}*", "u"),
            ("a{1}{", ""),
            ("a{1}{x}", ""),
            ("(?<n>a)*", ""),
            (r"[\]]*", ""),
            (r"[\]*]", ""),
            (r"a\*\*", ""),
            (r"\x2a*", ""),
            ("(?:a|b)+?", ""),
            ("(?<=a)b*", ""),
        ] {
            assert!(!has_nested_quantifier(pattern, flags), "/{pattern}/{flags}");
        }
    }

    #[test]
    fn emoji_sequences_match_the_unicode_17_lists_in_both_carriers() {
        use regex_syntax::hir::{Class, HirKind};
        use sha2::{Digest, Sha256};
        use std::collections::BTreeSet;

        // Independent source digests from Unicode's emoji-sequences.txt and
        // emoji-zwj-sequences.txt. Expand each range, sort by code point,
        // and hash the UTF-8 members with an LF after each one.
        let lists = [
            (
                "Basic_Emoji",
                1400,
                "08e4f9e1f9774bf6b4f85bd9d6b33654db78f00a44d42f60f19a69a00238e9fc",
            ),
            (
                "Emoji_Keycap_Sequence",
                12,
                "c27066a886d846db0cc459653a1bc86f3d24c5cebcb4da8cf5955792ec643ff9",
            ),
            (
                "RGI_Emoji",
                3953,
                "4de53e20835fbddbbd367f83c0bc9f558f190e571b0db7e7c1b46009898744b5",
            ),
            (
                "RGI_Emoji_Flag_Sequence",
                259,
                "5c338ce1d85df55185ef3d5a47b4a50777effe15d7b115299e614ac719194d28",
            ),
            (
                "RGI_Emoji_Modifier_Sequence",
                665,
                "ddf00b9c84f22559e15700df5e79149e5f221eebf214722b9c9e6f029ceab827",
            ),
            (
                "RGI_Emoji_Tag_Sequence",
                3,
                "4da35614ceb1cd9c073dd04b619102c5c08220cc5e861f0d728621d93351c5fe",
            ),
            (
                "RGI_Emoji_ZWJ_Sequence",
                1614,
                "eb82d45bf61f031a63be2b1075e698b72b5d59d1b8e1c38dbac49cf73f4aea92",
            ),
        ];
        assert_eq!(
            lists.map(|(name, _, _)| name).as_slice(),
            STRING_PROPERTY_NAMES
        );
        for (name, count, sha) in lists {
            let mut value = super::Families::named(name).unwrap().class();
            value.expand_emoji(false);
            let mut members = BTreeSet::new();
            for word in value.strings {
                let word: String = word
                    .into_iter()
                    .map(|p| char::from_u32(p).unwrap())
                    .collect();
                assert!(members.insert(word));
            }
            if value.chars != super::NEVER {
                let hir = regex_syntax::Parser::new().parse(&value.chars).unwrap();
                let class = match hir.kind() {
                    HirKind::Class(Class::Unicode(class)) => Some(class),
                    _ => None,
                }
                .expect("expected an emoji scalar class");
                for range in class.ranges() {
                    for c in range.start()..=range.end() {
                        assert!(members.insert(c.to_string()));
                    }
                }
            }
            assert_eq!(members.len(), count, "{name}");
            let pattern = format!(r"^\p{{{name}}}$");
            let scalar = rust_with(&pattern, "v");
            let bytes = wtf8_regex(&format!(r"^[\p{{{name}}}]$"), "v");
            let mut digest = Sha256::new();
            for member in members {
                digest.update(member.as_bytes());
                digest.update(b"\n");
                assert!(scalar.is_match(&member), "{name} {member:?}");
                assert!(bytes.is_match(member.as_bytes()), "{name} {member:?}");
            }
            assert_eq!(hex::encode(digest.finalize()), sha, "{name}");
            for bad in ["🇦🇦", "😀‍😀", "😀️", "a", "", "👍🏿🏿"] {
                assert!(!scalar.is_match(bad), "{name} {bad:?}");
                assert!(!bytes.is_match(bad.as_bytes()), "{name} {bad:?}");
            }
        }
    }

    /// bd-9vouw.247: properties of strings with `v`; the expected values
    /// are Node v22.2.0's.
    #[test]
    fn rgi_emoji_properties_of_strings_match_whole_sequences() {
        let rgi = rust_with(r"^\p{RGI_Emoji}$", "v");
        for (text, expected) in [
            ("\u{1F44D}\u{1F3FD}", true),
            ("\u{1F1FA}\u{1F1F8}", true),
            ("\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}", true),
            ("1\u{FE0F}\u{20E3}", true),
            ("\u{1F600}", true),
            ("\u{A9}\u{FE0F}", true),
            ("a", false),
            ("\u{A9}", false),
            ("\u{1F1FA}", false),
            (
                "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
                true,
            ),
            ("\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}", true),
            ("\u{1F3FD}", true),
            ("#\u{FE0F}\u{20E3}", true),
            ("\u{1F600}\u{FE0F}", false),
            ("x\u{1F44D}", false),
        ] {
            assert_eq!(rgi.is_match(text), expected, "{text:?}");
        }
        let any = rust_with(r"\p{RGI_Emoji}", "v");
        assert_eq!(
            any.replace_all("a\u{1F44D}\u{1F3FD}b\u{1F600}", "[E]"),
            "a[E]b[E]"
        );
        assert!(!rust_with(r"^\p{Basic_Emoji}$", "v").is_match("\u{1F44D}\u{1F3FD}"));
        assert!(rust_with(r"^\p{Emoji_Keycap_Sequence}$", "v").is_match("#\u{FE0F}\u{20E3}"));
        assert!(unicode_property_escape_error(r"^\p{RGI_Emoji}$", "v").is_none());
    }

    /// bd-9vouw.355: `v` classes with strings follow the set operations; the
    /// expected values are Node v22.2.0's.
    #[test]
    fn unicode_sets_classes_with_strings_follow_set_operations() {
        let keycap9 = "9\u{FE0F}\u{20E3}";
        for (pattern, text, expected) in [
            (r"^[[0-9]--\q{0|2|4|9️⃣}]+$", "9", true),
            (r"^[[0-9]--\q{0|2|4|9️⃣}]+$", "0", false),
            (r"^[\q{0|2|4|9️⃣}--\d]+$", keycap9, true),
            (r"^[\q{0|2|4|9️⃣}--\d]+$", "2", false),
            (r"^[\d--\p{Emoji_Keycap_Sequence}]+$", "5", true),
            (r"^[\p{Emoji_Keycap_Sequence}--\d]+$", keycap9, true),
            (r"^[\p{Emoji_Keycap_Sequence}&&\q{9️⃣}]$", keycap9, true),
            (
                r"^[\p{Emoji_Keycap_Sequence}&&\q{9️⃣}]$",
                "#\u{FE0F}\u{20E3}",
                false,
            ),
            (
                r"^[_\p{Emoji_Keycap_Sequence}]+$",
                "_#\u{FE0F}\u{20E3}_",
                true,
            ),
            (r"^[\q{abc|a|}]$", "", true),
            (r"^[\q{abc|a|}]+$", "abca", true),
            (r"^[\q{abc|ab}]$", "abc", true),
            (r"^[a-c\q{xy}]+$", "bxyc", true),
            (r"^[[a-z]--[aeiou]]+$", "bcd", true),
        ] {
            assert_eq!(
                rust_with(pattern, "v").is_match(text),
                expected,
                "{pattern} on {text:?}"
            );
        }
        let longest_first = rust_with(r"[\q{abc|a}\p{Emoji_Keycap_Sequence}]", "v");
        let found: Vec<&str> = longest_first
            .find_iter("abc9\u{FE0F}\u{20E3}")
            .map(|found| found.as_str())
            .collect();
        assert_eq!(found, ["abc", keycap9]);
    }

    /// Basic_Emoji is a set of single code points and two-code-point emoji
    /// presentation sequences. Set operations compare complete sequences,
    /// not their prefixes (ES2024 22.2.2.9). Expectations checked with Node
    /// v24.22.3, including the scalar/variation-selector distinction.
    #[test]
    fn unicode_sets_basic_emoji_preserves_string_set_operations_bd_ufeaw() {
        for (pattern, text, expected) in [
            (r"^[\p{Basic_Emoji}]$", "😀", true),
            (r"^[\p{Basic_Emoji}]$", "©\u{FE0F}", true),
            (r"^[\p{Basic_Emoji}]$", "©", false),
            (r"^[\p{Basic_Emoji}]$", "9\u{FE0F}\u{20E3}", false),
            (r"^[\p{Basic_Emoji}]$", "\u{1F1FA}", false),
            (r"^[\p{Basic_Emoji}]$", "\u{1F1FA}\u{1F1F8}", false),
            (r"^[\p{Basic_Emoji}&&\q{©️|x}]$", "©\u{FE0F}", true),
            (r"^[\p{Basic_Emoji}&&\q{©️|x}]$", "x", false),
            (r"^[\p{Basic_Emoji}--\q{©️}]$", "©\u{FE0F}", false),
            (r"^[\p{Basic_Emoji}--\q{©️}]$", "®\u{FE0F}", true),
            (r"^[\p{Basic_Emoji}--\q{©}]$", "©\u{FE0F}", true),
            (r"^[\q{©️|©}--\p{Basic_Emoji}]$", "©", true),
            (r"^[\q{©️|©}--\p{Basic_Emoji}]$", "©\u{FE0F}", false),
            (r"^[\p{Basic_Emoji}&&\p{Emoji}]$", "😀", true),
            (r"^[\p{Basic_Emoji}&&\p{Emoji}]$", "©\u{FE0F}", false),
            (
                r"^[\p{Basic_Emoji}\p{Emoji_Keycap_Sequence}]$",
                "9\u{FE0F}\u{20E3}",
                true,
            ),
            (
                r"^[\p{Basic_Emoji}&&\p{Emoji_Keycap_Sequence}]$",
                "9\u{FE0F}\u{20E3}",
                false,
            ),
        ] {
            assert_eq!(
                rust_with(pattern, "v").is_match(text),
                expected,
                "{pattern} on {text:?}"
            );
        }

        let longest_first = rust_with(r"[\p{Basic_Emoji}\q{©|©️x}]", "v");
        let found: Vec<&str> = longest_first
            .find_iter("©️x©️©😀")
            .map(|found| found.as_str())
            .collect();
        assert_eq!(found, ["©️x", "©️", "©", "😀"]);
    }

    #[test]
    fn property_name_tables_are_sorted_for_binary_search() {
        for table in [
            LONE_PROPERTY_NAMES,
            STRING_PROPERTY_NAMES,
            GENERAL_CATEGORY_VALUES,
            SCRIPT_VALUES,
        ] {
            assert!(table.windows(2).all(|pair| pair[0] < pair[1]));
        }
        assert_eq!(
            unicode_property_escape_error(r"\p{Script=Greek}\P{Lu}", "u"),
            None
        );
        assert!(unicode_property_escape_error(r"\p{Greek}", "u").is_some());
        assert_eq!(unicode_property_escape_error(r"\p{Greek}", ""), None);
    }

    #[test]
    fn every_accepted_scalar_property_resolves_and_rejects_non_unicode_aliases() {
        for (prefix, table) in [
            ("", LONE_PROPERTY_NAMES),
            ("gc=", GENERAL_CATEGORY_VALUES),
            ("sc=", SCRIPT_VALUES),
            ("scx=", SCRIPT_VALUES),
        ] {
            for name in table {
                let positive = format!(r"\p{{{prefix}{name}}}");
                let negative = format!(r"\P{{{prefix}{name}}}");
                let included = super::UnicodeProperty::parse(&positive, false)
                    .unwrap_or_else(|| panic!("no property data for {positive}"));
                let excluded = super::UnicodeProperty::parse(&negative, false)
                    .unwrap_or_else(|| panic!("no property data for {negative}"));
                for point in [0x41, 0x300, 0xd800, 0xdfff, 0x16ea0, 0x10ffff] {
                    assert_ne!(
                        included.contains(point),
                        excluded.contains(point),
                        "{positive}"
                    );
                }
            }
        }
        for name in ["Hans", "Hant", "Hrkt", "Beria Erfe", "todhri", "GARA"] {
            let escape = format!(r"\p{{Script={name}}}");
            assert!(
                unicode_property_escape_error(&escape, "u").is_some(),
                "{name}"
            );
            assert!(super::UnicodeProperty::parse(&escape, false).is_none());
        }
    }

    #[test]
    fn unicode_properties_match_new_scripts_and_shared_script_extensions() {
        // Independent UCD examples for Unicode 16 and 17. Probe script,
        // aliases, the default script, and two different VM encodings.
        for (name, alias, ch) in [
            ("Beria_Erfe", "Berf", '\u{16ea0}'),
            ("Garay", "Gara", '\u{10d40}'),
            ("Gurung_Khema", "Gukh", '\u{16100}'),
            ("Kirat_Rai", "Krai", '\u{16d40}'),
            ("Ol_Onal", "Onao", '\u{1e5d0}'),
            ("Sidetic", "Sidt", '\u{10940}'),
            ("Sunuwar", "Sunu", '\u{11bc0}'),
            ("Tai_Yo", "Tayo", '\u{1e6c0}'),
            ("Todhri", "Todr", '\u{105c0}'),
            ("Tolong_Siki", "Tols", '\u{11db0}'),
            ("Tulu_Tigalari", "Tutg", '\u{1138e}'),
        ] {
            let pattern = format!(r"^[\p{{Script={name}}}&&\p{{scx={alias}}}]$");
            let regex = rust_with(&pattern, "v");
            assert!(regex.is_match(&ch.to_string()), "{name}");
            assert!(!regex.is_match("x"));
            let pattern = format!(r"^\p{{sc={alias}}}\p{{Script_Extensions=Unknown}}$");
            let mut units = ch.encode_utf16(&mut [0; 2]).to_vec();
            units.push(0xdfff);
            assert!(
                wtf8_regex(&pattern, "u").is_match(&wtf8_bytes(&units)),
                "{alias}"
            );
            assert!(!rust_with(&pattern, "u").is_match(&format!("{ch}{ch}")));
        }
        assert!(rust_with(r"^\p{sc=Common}\p{scx=Katakana}$", "u").is_match("ーー"));
        assert!(rust_with(r"^\p{scx=Latin}$", "u").is_match("\u{301}"));
        assert!(
            rust_with(r"^\p{CWKCF}\p{Changes_When_NFKC_Casefolded}\P{CWKCF}$", "u")
                .is_match("A\u{a0}a")
        );
        assert!(
            rust_with(r"^\p{gc=Lu}\p{Ll}\p{Assigned}\P{sc=Unknown}$", "u")
                .is_match("\u{16ea0}\u{16ebb}\u{10940}\u{1e6c0}")
        );
    }

    #[test]
    fn property_complement_order_and_new_simple_folds_follow_effective_flags() {
        let upper = "\u{16ea0}";
        let lower = "\u{16ebb}";
        for (pattern, flags, input, expected) in [
            (upper, "iu", lower, true),
            (lower, "iv", upper, true),
            (r"^\u{16EA0}$", "iu", lower, true),
            (r"^\uD81B\uDEA0$", "iu", lower, true),
            (r"^[\u{16EA0}-\u{16EB8}]$", "iv", lower, true),
            (r"^[^\u{16EA0}-\u{16EB8}]$", "iu", lower, false),
            (r"^\p{Lu}$", "iu", lower, true),
            (r"^\P{Lu}$", "iu", upper, true),
            (r"^\P{Lu}$", "iv", lower, false),
            (r"^\P{Lu}$", "iv", "K", false),
            (r"^\P{Lu}$", "iu", "K", true),
            (r"^(?i:\p{Lu})\p{Lu}$", "v", "aA", true),
            (r"^(?i:\p{Lu})\p{Lu}$", "v", "aa", false),
            (r"^[\q{Ab|Cd}&&\q{aB}]$", "iv", "AB", true),
            (r"^[\q{aB|cd}--\q{AB}]$", "iv", "ab", false),
            (r"^[\p{L}--\p{ASCII}--\p{sc=Latin}]$", "iv", "β", true),
            (r"^[\p{L}--\p{ASCII}--\p{sc=Latin}]$", "iv", "Å", false),
        ] {
            assert_eq!(
                rust_with(pattern, flags).is_match(input),
                expected,
                "/{pattern}/{flags}"
            );
            assert_eq!(
                wtf8_regex(pattern, flags).is_match(input.as_bytes()),
                expected,
                "byte /{pattern}/{flags}"
            );
        }
    }

    #[test]
    fn long_unicode_set_unions_have_bounded_expression_depth() {
        let text = "a".repeat(1024);
        let pattern = format!(r"^[{text}\q{{x|xy}}]$");
        for input in ["A", "x", "XY"] {
            assert!(rust_with(&pattern, "iv").is_match(input));
            assert!(wtf8_regex(&pattern, "iv").is_match(input.as_bytes()));
        }
        assert!(!rust_with(&pattern, "iv").is_match("z"));
    }

    /// Built as the interpreter's `regexp_builder` builds it.
    fn rust_with(pattern: &str, flags: &str) -> Regex {
        RegexBuilder::new(&js_pattern_to_rust(pattern, flags))
            .case_insensitive(flags.contains('i'))
            .multi_line(flags.contains('m'))
            .dot_matches_new_line(flags.contains('s'))
            .unicode(true)
            .build()
            .unwrap_or_else(|error| panic!("`{pattern}` did not translate: {error}"))
    }

    struct CodeUnitRegex(Regex);

    impl CodeUnitRegex {
        fn is_match(&self, text: &str) -> bool {
            self.is_match_string(&JsString::from(text))
        }

        fn is_match_string(&self, text: &JsString) -> bool {
            self.0.is_match(RegExpInput::new(text, false).text())
        }
    }

    fn rust(pattern: &str) -> CodeUnitRegex {
        CodeUnitRegex(rust_with(pattern, ""))
    }

    /// A high surrogate before a class of several low ranges (regexpu-core's
    /// astral set without `u`) stays a compact sequence of unit atoms
    /// (bd-9vouw.183, bd-9vouw.458).
    #[test]
    fn high_surrogate_with_a_multi_range_low_class_is_compact() {
        let pattern = r"^\uD835[\uDC00-\uDC19\uDC34-\uDC4D\uDC56]$";
        let translated = js_pattern_to_rust(pattern, "");
        assert!(translated.len() < 80, "{translated}");
        let regex = rust(pattern);
        for (text, expected) in [
            ("\u{1D400}", true),
            ("\u{1D419}", true),
            ("\u{1D41A}", false),
            ("\u{1D434}", true),
            ("\u{1D456}", true),
            ("\u{1D457}", false),
            ("a", false),
        ] {
            assert_eq!(regex.is_match(text), expected, "{text:?}");
        }
    }

    #[test]
    fn patterns_without_rewrites_are_borrowed() {
        assert!(matches!(
            js_pattern_to_rust("ab+c|d*", ""),
            std::borrow::Cow::Borrowed("ab+c|d*")
        ));
        assert!(matches!(
            js_pattern_to_rust("a.b", "s"),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn brackets_and_set_operators_inside_classes_are_literals() {
        // lodash's reRegExpChar.
        let re = rust(r"[\\^$.*+?()[\]{}|]");
        for c in [
            "\\", "^", "$", ".", "*", "+", "?", "(", ")", "[", "]", "{", "}", "|",
        ] {
            assert!(re.is_match(c), "{c}");
        }
        assert!(!re.is_match("a"));
        assert!(rust("^[a&&b~~c-]+$").is_match("a&b~c-"));
        assert!(rust("^[--]+$").is_match("-"));
        assert!(
            rust("^[+--]+$").is_match("+,-"),
            "`+--` is the range + to -"
        );
    }

    #[test]
    fn empty_and_negated_empty_classes() {
        assert!(!rust("a[]").is_match("a"));
        assert!(rust("a[^]b").is_match("a\nb"));
    }

    #[test]
    fn class_escapes_have_javascript_meaning() {
        assert!(rust(r"^\d$").is_match("7"));
        assert!(
            !rust(r"^\d$").is_match("٣"),
            "Arabic-Indic digit is not \\d"
        );
        assert!(!rust(r"^\w$").is_match("é"), "é is not \\w");
        assert!(rust(r"^\w+$").is_match("a_Z9"));
        assert!(rust(r"^\s$").is_match("\u{FEFF}"));
        assert!(
            !rust(r"^\s$").is_match("\u{85}"),
            "NEL is not \\s in JavaScript"
        );
        assert!(rust(r"^[\d\w]+$").is_match("a1_"));
        assert!(rust(r"^\D\W\S$").is_match("a é"));
        assert!(rust(r"^[\d-z]+$").is_match("1-z"), "\\d- is no range");
        assert!(rust(r"^[\w-.]+$").is_match("a-."));
        assert!(rust(r"^[\w-a]+$").is_match("_-a"));
        assert!(rust(r"^[a-b-c]+$").is_match("ab-c"));
        assert!(rust(r"^[-a]+$").is_match("-a") && rust(r"^[a-]+$").is_match("a-"));
        assert!(rust(r"^[\W\d]+$").is_match("é1"), "é is \\W in JavaScript");
        assert!(!rust(r"^[\S]$").is_match("\u{FEFF}"));
    }

    #[test]
    fn dot_excludes_every_line_terminator() {
        for terminator in ["\n", "\r", "\u{2028}", "\u{2029}"] {
            assert!(!rust("^.$").is_match(terminator));
            assert!(rust_with("^.$", "s").is_match(terminator));
        }
        assert!(rust("^.$").is_match("a"));
    }

    #[test]
    fn control_nul_octal_and_backspace_escapes() {
        assert!(rust(r"^\cJ$").is_match("\n"));
        assert!(rust(r"^\c1$").is_match("\\c1"));
        assert!(rust(r"^\0$").is_match("\0"));
        assert!(rust(r"^[\b]$").is_match("\u{8}"));
        assert!(rust(r"^[\01]$").is_match("\u{1}"));
        assert!(rust(r"^[\c1]$").is_match("\u{11}"));
        assert!(rust(r"^[\c_]$").is_match("\u{1F}"));
        assert!(rust(r"^[\c]+$").is_match("\\c"));
        assert!(rust(r"^[\B]$").is_match("B"));
    }

    #[test]
    fn annex_b_literals() {
        assert!(rust("^a{$").is_match("a{"));
        assert!(rust("^a{b}$").is_match("a{b}"));
        assert!(rust("^x{1,$").is_match("x{1,"));
        assert!(rust("^{}$").is_match("{}"));
        assert!(
            rust("^a{2}b{1,}c{0,1}$").is_match("aabbc"),
            "quantifiers stay"
        );
        assert!(rust(r"^\a\e\z\<\>$").is_match("aez<>"));
        assert!(rust(r"^\xG\u$").is_match("xGu"));
        assert!(rust(r"^\k\p$").is_match("kp"));
        // `\b` is an ASCII boundary: é is no word character.
        assert!(rust(r"a\b").is_match("aé") && !rust(r"a\B").is_match("aé"));
        assert!(rust(r"é\b").is_match("éa"));
        assert!(rust(r"^\u{41}$").is_match(&"u".repeat(41)), "no `u` flag");
    }

    #[test]
    fn unicode_escapes_and_surrogates() {
        assert!(rust(r"^\u00e9$").is_match("é"));
        assert!(rust_with(r"^\u{1F600}$", "u").is_match("😀"));
        assert!(rust_with(r"^\p{L}$", "u").is_match("é"));
        assert!(rust(r"^\uD83D\uDE00$").is_match("😀"));
        assert!(rust(r"^[\uD800-\uDBFF][\uDC00-\uDFFF]$").is_match("😀"));
        assert!(!rust(r"^[\uD800-\uDBFF][\uDC00-\uDFFF]$").is_match("ab"));
        // lodash's reHasUnicode shape and its emoji-modifier range.
        let has_unicode = rust(r"[\u200d\ud800-\udfff\u0300-\u036f\ufe20-\ufe2f]");
        assert!(has_unicode.is_match("x😀"));
        assert!(!has_unicode.is_match("Foo Bar"));
        assert!(rust(r"^\ud83c[\udffb-\udfff]$").is_match("\u{1F3FB}"));
        assert!(!rust(r"^\ud83c[\udffb-\udfff]$").is_match("\u{1F3FA}"));
        assert!(rust(r"^[^\ud800-\udfff]$").is_match("a"));
        assert!(!rust(r"^[^\ud800-\udfff]$").is_match("😀"));
        assert!(rust(r"\ud83d").is_match("😀"));
        assert!(rust(r"\ude00").is_match("😀"));
        assert!(!rust(r"\ude00").is_match("😁"));
        assert!(rust(r"[\u0000-\udfff]").is_match("😀"));
    }

    /// html-entities' `[\uD800-\uDBFF][\uDC00-\uDFFF]?` matched the empty
    /// string everywhere: the `?` on the low half applied to the whole
    /// character the pair was rewritten as (bd-9vouw.156).
    #[test]
    fn quantified_low_half_of_a_pair_repeats_only_that_unit() {
        let idiom = r"[\uD800-\uDBFF][\uDC00-\uDFFF]";
        for quantifier in ["", "?", "*", "+", "{1}", "{0,3}", "{1,}?", "??"] {
            let whole = rust(&format!("^{idiom}{quantifier}$"));
            assert!(whole.is_match("😀"), "{quantifier}");
            assert!(!whole.is_match(""), "{quantifier} matched the empty string");
            assert!(!whole.is_match("é"), "{quantifier}");
            assert!(
                !rust(&format!("{idiom}{quantifier}")).is_match("abc é"),
                "{quantifier}"
            );
        }
        assert!(!rust(&format!("^{idiom}{{0}}$")).is_match("😀"));
        assert!(
            rust(&format!("^{idiom}{{0}}$")).is_match_string(&JsString::from_code_units(&[0xD83D]))
        );
        assert!(!rust(&format!("{idiom}{{2}}")).is_match("😀😀"));
        assert!(
            rust(&format!("^{idiom}{{2}}$"))
                .is_match_string(&JsString::from_code_units(&[0xD83D, 0xDE00, 0xDE00]))
        );
        assert!(rust(r"^😀?$").is_match("😀"));
        assert!(!rust(r"^😀?$").is_match(""));
        assert!(rust(r"^\ud83c[\udffb-\udfff]*$").is_match("\u{1F3FC}"));
        assert!(!rust(r"^\ud83c[\udffb-\udfff]*$").is_match(""));
        assert!(!rust(r"\ud83c[\udffb-\udfff]{2}").is_match("\u{1F3FC}\u{1F3FC}"));
        // A group around the pair is quantified as a whole, and with `u` the
        // pair is one code point the quantifier applies to.
        assert!(rust(r"^(?:😀)?$").is_match(""));
        assert!(rust_with(r"^😀?$", "u").is_match(""));
    }

    #[test]
    fn non_unicode_atoms_and_ranges_match_exact_code_units() {
        let pair = JsString::from("😀");
        let high = JsString::from_code_units(&[0xD83D]);
        let low = JsString::from_code_units(&[0xDE00]);
        assert!(!rust("^.$").is_match_string(&pair));
        assert!(rust("^..$").is_match_string(&pair));
        assert!(rust("^.$").is_match_string(&high));
        assert!(rust("^.$").is_match_string(&low));
        for pattern in [r"^\uD83D$", r"^[\uD800-\uDBFF]$", "^[😀]$", r"^[\😀]$"] {
            assert!(rust(pattern).is_match_string(&high), "{pattern}");
            assert!(!rust(pattern).is_match_string(&pair), "{pattern}");
        }
        for unit in [0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000] {
            assert!(
                rust(r"^[\uD7FF-\uE000]$").is_match_string(&JsString::from_code_units(&[unit])),
                "{unit:X}"
            );
        }
        assert!(!rust(r"^[^\u0000-\uFFFF]$").is_match_string(&high));
        assert!(rust("^\u{F0000}$").is_match("\u{F0000}"));
        assert!(!rust("^\u{F0000}$").is_match_string(&JsString::from_code_units(&[0xD800])));
    }

    #[test]
    fn non_unicode_literal_quantifiers_and_capture_names_keep_their_domains() {
        let high = JsString::from_code_units(&[0xD83D]);
        for pattern in ["^😀{0}$", r"^\😀{0}$", r"^\uD83D\uDE00{0}$"] {
            assert!(rust(pattern).is_match_string(&high), "{pattern}");
            assert!(!rust(pattern).is_match("😀"), "{pattern}");
        }
        let pattern = "(?<𝒜>.)(?<tail>.)";
        let translated = js_pattern_to_rust(pattern, "");
        assert!(translated.contains("(?<𝒜>"));
        let text = JsString::from("😀");
        let input = RegExpInput::new(&text, false);
        let regex = rust_with(pattern, "");
        let captures = regex.captures(input.text()).expect("two UTF-16 units");
        let core =
            InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "regexp-syntax-units");
        assert_eq!(
            core.decode_regexp_text(&input, captures.name("𝒜").expect("Unicode name").as_str())
                .expect("capture decoding within budget"),
            high
        );
        assert_eq!(
            core.decode_regexp_text(&input, captures.name("tail").expect("low unit").as_str())
                .expect("capture decoding within budget"),
            JsString::from_code_units(&[0xDE00])
        );
    }

    /// ohm-js compiles `\p{Cs}` for every General_Category value when it
    /// loads, and the `regex` crate has no surrogate category, so ohm failed
    /// with "Invalid property name". Strings here hold no lone surrogate, so
    /// `\p{Cs}` matches nothing and `\P{Cs}` any character, inside and
    /// outside classes. No-claim: Node matches `\p{Cs}` against a lone
    /// surrogate (`/\p{Cs}/u.test("\uD800")` is true); this engine cannot.
    #[test]
    fn surrogate_category_escapes_compile_and_match_no_character() {
        for name in ["Cs", "Surrogate", "gc=Cs", "General_Category=Surrogate"] {
            let escape = format!(r"\p{{{name}}}");
            assert!(!rust_with(&escape, "u").is_match("a😀\u{FFFF}\n"), "{name}");
            assert!(
                rust_with(&format!(r"^\P{{{name}}}+$"), "u").is_match("a😀\n"),
                "{name}"
            );
            assert!(
                rust_with(&format!(r"^[{escape}b]$"), "u").is_match("b"),
                "{name}"
            );
            assert!(
                !rust_with(&format!(r"^[{escape}b]$"), "u").is_match("a"),
                "{name}"
            );
            assert!(
                !rust_with(&format!(r"^[^\P{{{name}}}]$"), "u").is_match("a"),
                "{name}"
            );
        }
        assert_eq!(
            unicode_property_escape_error(r"\p{Cs}\P{Surrogate}", "u"),
            None
        );
        assert!(rust_with(r"^\p{Lu}\p{Cs}?$", "u").is_match("A"));
    }

    #[test]
    fn lone_surrogates_match_nothing_with_the_u_flag() {
        assert!(!rust_with(r"\ud83d", "u").is_match("😀"));
        assert!(!rust_with(r"[\u0000-\udfff]", "u").is_match("😀"));
        assert!(!rust_with(r"^[\u0000-\udfff]$", "u").is_match("\u{FFFF}"));
        assert!(rust_with(r"^[^\ud800-\udfff]$", "u").is_match("😀"));
        assert!(rust_with(r"^[\uD83D\uDE00]$", "u").is_match("😀"));
    }

    /// bd-9vouw.406: `(?` groups. The verdicts are Bun 1.4.2's
    /// (`Function("/" + pattern + "/" + flags)`), which implements ES2025
    /// modifiers; Node v22.2.0 predates them and rejects all of these.
    #[test]
    fn group_modifiers_bd_9vouw_406() {
        for (pattern, unicode_sets) in [
            ("(?i:a)", false),
            ("(?-i:a)", false),
            ("(?im-s:a)", false),
            ("(?i-ms:a)", false),
            ("(?:a)", false),
            ("(?i:a(?m:b))", false),
            ("[(?ms)]", false),
            ("(?<n>a)", false),
            ("(?<=a)b", false),
            ("(?<!a)b", false),
            ("(?i:a)", true),
            (r"a\(?b", false),
        ] {
            assert_eq!(
                group_modifier_error(pattern, unicode_sets),
                None,
                "{pattern}"
            );
        }
        for pattern in [
            "(?ms-i)", "(?-s)", "(?-u:a)", "(?u:a)", "(?ii:a)", "(?i-i:a)", "(?-:a)",
        ] {
            assert!(group_modifier_error(pattern, false).is_some(), "{pattern}");
        }
    }

    fn wtf8_bytes(units: &[u16]) -> Vec<u8> {
        let mut out = Vec::new();
        for decoded in char::decode_utf16(units.iter().copied()) {
            match decoded {
                Ok(ch) => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                Err(err) => {
                    let unit = err.unpaired_surrogate();
                    out.push(0xED);
                    out.push(0x80 | (((unit >> 6) & 0x3F) as u8));
                    out.push(0x80 | ((unit & 0x3F) as u8));
                }
            }
        }
        out
    }

    fn wtf8_regex(pattern: &str, flags: &str) -> regex::bytes::Regex {
        let translated = js_pattern_to_rust_wtf8(pattern, flags);
        regex::bytes::RegexBuilder::new(&translated)
            .case_insensitive(flags.contains('i'))
            .multi_line(flags.contains('m'))
            .dot_matches_new_line(flags.contains('s'))
            .unicode(true)
            .build()
            .unwrap_or_else(|err| panic!("WTF-8 pattern {pattern:?} -> {translated:?}: {err}"))
    }

    /// bd-ufeaw: Unicode (`u`/`v`) patterns compiled for WTF-8 bytes match lone
    /// surrogates with exact ECMAScript property, range, and literal semantics
    /// (verified against Node v26.3.0), never aliasing `U+FFFD` or `U+F0000`.
    #[test]
    fn wtf8_unicode_patterns_match_lone_surrogates_and_properties_bd_ufeaw() {
        let lone_high = wtf8_bytes(&[0xD800]);
        let lone_low = wtf8_bytes(&[0xDFFF]);
        let pair_astral = wtf8_bytes(&[0xD800, 0xDC00]); // U+10000
        let fffd = wtf8_bytes(&[0xFFFD]);
        let pua = "\u{F0000}".as_bytes().to_vec();

        // Property escapes whose surrogate membership differs from U+FFFD.
        for (pattern, flags, subject, expected) in [
            (r"^\p{Cs}$", "u", &lone_high, true),
            (r"^\p{Cs}$", "u", &lone_low, true),
            (r"^\p{Cs}$", "u", &pair_astral, false),
            (r"^\p{Cs}$", "u", &fffd, false),
            (r"^\p{Cs}$", "u", &pua, false),
            (r"^\P{Cs}$", "u", &lone_high, false),
            (r"^\P{Cs}$", "u", &fffd, true),
            (r"^\p{Assigned}$", "u", &lone_high, true),
            (r"^\P{Assigned}$", "u", &lone_high, false),
            (r"^\p{C}$", "u", &lone_high, true),
            (r"^\p{Other}$", "u", &lone_low, true),
            (r"^\p{General_Category=Other}$", "u", &fffd, false),
            (r"^\p{Script=Unknown}$", "u", &lone_high, true),
            (r"^\p{Script=Unknown}$", "u", &fffd, false),
            (r"^\p{Script=Common}$", "u", &lone_high, false),
            (r"^\p{Script=Common}$", "u", &fffd, true),
            (r"^\P{Script=Common}$", "u", &lone_high, true),
            (r"^\P{Script=Common}$", "u", &fffd, false),
            (r"^\P{Script=Lao}$", "u", &lone_high, true),
            (r"^\P{Script_Extensions=Common}$", "u", &lone_high, true),
            (r"^\p{So}$", "u", &lone_high, false),
            (r"^\p{So}$", "u", &fffd, true),
            (r"^\P{So}$", "u", &lone_high, true),
            (r"^\p{Gr_Base}$", "u", &lone_high, false),
            (r"^\P{Gr_Base}$", "u", &lone_high, true),
            // Literals, ranges, negations, dot, and shorthands.
            (r"^\u{D800}$", "u", &lone_high, true),
            (r"^\u{D800}$", "u", &pair_astral, false),
            (r"^\uD800$", "u", &lone_high, true),
            (r"^\uD800$", "u", &pair_astral, false),
            (r"^\u{FFFD}$", "u", &lone_high, false),
            (r"^\u{FFFD}$", "u", &fffd, true),
            (r"^[\uD800-\uDFFF]$", "u", &lone_high, true),
            (r"^[\uD800-\uDFFF]$", "u", &pair_astral, false),
            (r"^[^\uD800-\uDFFF]$", "u", &lone_high, false),
            (r"^[^\uD800-\uDFFF]$", "u", &pair_astral, true),
            (r"^[^\uD800]$", "u", &lone_high, false),
            (r"^[^\uD800]$", "u", &lone_low, true),
            (r"^.$", "u", &lone_high, true),
            (r"^.$", "us", &lone_high, true),
            (r"^[\s\S]$", "u", &lone_high, true),
            (r"^\S$", "u", &lone_high, true),
            (r"^\D$", "u", &lone_high, true),
            (r"^\W$", "u", &lone_high, true),
            (r"^\s$", "u", &lone_high, false),
            (r"^\p{Cs}$", "ui", &lone_high, true),
            // Unicode sets (`v`) classes, subtraction, intersection, negation.
            (r"^[\p{Cs}]$", "v", &lone_high, true),
            (r"^[\P{Script=Common}]$", "v", &lone_high, true),
            (r"^[\p{Any}--\p{Cs}]$", "v", &lone_high, false),
            (r"^[\p{Any}--\p{Cs}]$", "v", &fffd, true),
            (r"^[\p{C}&&\p{Script=Unknown}]$", "v", &lone_high, true),
            (r"^[^\p{Cs}]$", "v", &lone_high, false),
            (r"^[^\p{Cs}]$", "v", &fffd, true),
        ] {
            let re = wtf8_regex(pattern, flags);
            assert_eq!(
                re.is_match(subject),
                expected,
                "pattern=/{pattern}/{flags} subject={subject:02X?}"
            );
        }
    }

    /// A string-valued class operand must not discard the other operand's
    /// surrogate ranges, or alias lone surrogates with U+FFFD or private-use
    /// scalars when evaluating a Unicode-set union, intersection, or subtraction.
    #[test]
    fn unicode_sets_basic_emoji_preserves_wtf8_surrogate_algebra_bd_ufeaw() {
        let subjects = [
            wtf8_bytes(&[0xD800]),
            wtf8_bytes(&[0xDFFF]),
            wtf8_bytes(&[0xD800, 0xDC00]),
            "😀".as_bytes().to_vec(),
            "©️".as_bytes().to_vec(),
            "9️⃣".as_bytes().to_vec(),
            "\u{FFFD}".as_bytes().to_vec(),
            "\u{F0000}".as_bytes().to_vec(),
        ];
        for (pattern, expected) in [
            (
                r"^[\p{Basic_Emoji}\uD800]$",
                [true, false, false, true, true, false, false, false],
            ),
            (
                r"^[[\p{Basic_Emoji}\p{Cs}]&&\p{Cs}]$",
                [true, true, false, false, false, false, false, false],
            ),
            (
                r"^[[\p{Basic_Emoji}\p{Cs}]--\p{Basic_Emoji}]$",
                [true, true, false, false, false, false, false, false],
            ),
            (
                r"^[[\p{Basic_Emoji}\p{Cs}]--\p{Cs}]$",
                [false, false, false, true, true, false, false, false],
            ),
            (
                r"^[\p{Basic_Emoji}\p{Emoji_Keycap_Sequence}\uD800-\uDFFF]$",
                [true, true, false, true, true, true, false, false],
            ),
            (
                r"^[[\p{Basic_Emoji}\uD800-\uDFFF]--[\uD800-\uDBFF]]$",
                [false, true, false, true, true, false, false, false],
            ),
        ] {
            for flags in ["v", "vi"] {
                let re = wtf8_regex(pattern, flags);
                for (subject, expected) in subjects.iter().zip(expected) {
                    assert_eq!(
                        re.is_match(subject),
                        expected,
                        "/{pattern}/{flags} on {subject:02X?}"
                    );
                }
            }
        }
    }
}
