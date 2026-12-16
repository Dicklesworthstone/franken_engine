//! Backtracking matcher for ECMAScript RegExps (ES2020 21.2.2).
//!
//! The `regex` crate runs most patterns (through `regexp_syntax`), but it
//! has no look-around and no backreferences. This matcher runs the patterns
//! it cannot, with ES2020 semantics for the constructs they need:
//! look-ahead and look-behind (the latter matched right to left), numbered
//! and named backreferences, captures cleared at each repetition, and the
//! rule that an optional iteration may not match the empty string.
//!
//! Matching is over Unicode code points, including lone surrogates, in `u`/`v`
//! mode and the lossless
//! UTF-16 unit encoding from `regexp_input` otherwise, just like the `regex`
//! path. Every
//! match attempt runs under a step budget that depends only on the pattern
//! and the input length, so a catastrophic pattern ends with
//! [`BacktrackError::StepBudget`] instead of running without bound.
//!
//! Resource bounds (franken_engine#2), each failing with an error rather
//! than a native stack overflow or an unbounded allocation:
//!
//! - Pattern size: a pattern longer than [`MAX_PATTERN_LEN`] bytes is "Regular
//!   expression too large" before either parser (this module's or the
//!   `regex` crate's) materializes it, so parse-time memory is bounded by a
//!   constant factor of that cap whatever the guest string limits allow.
//! - Parsing: group nesting (capturing, non-capturing and look-around) is at
//!   most [`MAX_GROUP_NESTING`] deep. The parser, the compiler and the
//!   pattern tree's drop all recurse once per nesting level, so this one
//!   bound keeps all three on a small, fixed native stack. A deeper pattern
//!   is a SyntaxError message ("Regular expression too deeply nested"),
//!   both for literals (early error) and for `new RegExp`.
//! - Work: one search takes at most [`STEP_BUDGET_BASE`] plus
//!   [`STEP_BUDGET_PER_CHAR`] per input character steps, and a global
//!   operation ([`CompiledRegExp::all_captures`]) shares ONE such budget
//!   across all of its searches instead of granting it to every match.
//! - Memory: a global operation charges the capture vectors it retains to a
//!   [`RetentionBudget`] (the guest's remaining memory headroom, capped at
//!   [`MAX_GLOBAL_MATCH_RETAINED_BYTES`]) and stops with
//!   [`GlobalMatchError::Retention`] when the next match would exceed it.

use std::rc::Rc;
use std::sync::OnceLock;

use regex::Regex;

use super::InterpreterError;
use super::JsString;
use super::regexp_input::{
    RegExpInput, decode_wtf8_code_point, encode_code_unit, next_code_point_byte_offset,
};
use super::regexp_syntax::{
    Families, GroupModifiers, UnicodeProperty, VmClassSet, hex_value, parse_group_modifiers,
    unicode_case_equivalents,
};

mod execution;
use execution::Run;

/// Steps every search may take, plus [`STEP_BUDGET_PER_CHAR`] per input
/// character.
const STEP_BUDGET_BASE: u64 = 10_000_000;
const STEP_BUDGET_PER_CHAR: u64 = 1_000;
/// Instructions a compiled pattern may hold (counted repetition expands).
const MAX_PROGRAM_LEN: usize = 1 << 16;
/// A repetition count above this runs as a counted loop instead of being
/// unrolled: `(...){0,999}` over a group unrolled past MAX_PROGRAM_LEN.
const MAX_UNROLLED_REPEAT: u32 = 16;
const HIGH_SURROGATES: (u32, u32) = (0xD800, 0xDBFF);
const LOW_SURROGATES: (u32, u32) = (0xDC00, 0xDFFF);
/// Deepest group nesting the parser accepts (franken_engine#2). Real
/// patterns nest a handful of levels; the `regex` crate's own default nest
/// limit is 250, so every pattern the automaton route accepts below that
/// depth still runs there, and only patterns neither route can take reach
/// this bound.
pub(super) const MAX_GROUP_NESTING: usize = 128;
/// Longest pattern (in bytes) either RegExp route will parse: 1 MiB, the
/// same as the script source limit, so no pattern a program could have
/// written as a literal is refused.
pub(super) const MAX_PATTERN_LEN: usize = 1 << 20;
/// The SyntaxError message of a pattern over [`MAX_PATTERN_LEN`].
pub(super) const PATTERN_TOO_LARGE: &str = "Regular expression too large";
/// Absolute ceiling on the native bytes one global RegExp operation may
/// retain before its results reach the guest heap, whatever the guest's own
/// memory limit (512 MiB, the throughput profile's guest memory limit).
pub(super) const MAX_GLOBAL_MATCH_RETAINED_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BacktrackError {
    /// The search took more steps than its budget.
    StepBudget,
}

/// Native bytes a RegExp operation may still retain for results it has not
/// handed to the guest heap yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RetentionBudget {
    used: u64,
    limit: u64,
}

impl RetentionBudget {
    /// A budget of `headroom` bytes, never more than
    /// [`MAX_GLOBAL_MATCH_RETAINED_BYTES`].
    pub(super) fn new(headroom: u64) -> Self {
        Self {
            used: 0,
            limit: headroom.min(MAX_GLOBAL_MATCH_RETAINED_BYTES),
        }
    }

    /// Bytes charged so far.
    #[cfg(test)]
    pub(super) fn used(&self) -> u64 {
        self.used
    }

    /// Charge `bytes`, or report the total that would exceed the limit.
    pub(super) fn charge(&mut self, bytes: u64) -> Result<(), GlobalMatchError> {
        let requested = self.used.saturating_add(bytes);
        if requested > self.limit {
            return Err(GlobalMatchError::Retention {
                requested_bytes: requested,
            });
        }
        self.used = requested;
        Ok(())
    }

    /// Return `bytes` charged earlier (a retained value was shrunk).
    pub(super) fn release(&mut self, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
    }

    /// Native bytes a retained capture vector of `slots` spans holds.
    pub(super) fn captures_bytes(slots: usize) -> u64 {
        let header = std::mem::size_of::<Captures>();
        let slot = std::mem::size_of::<Option<(usize, usize)>>();
        u64::try_from(header.saturating_add(slots.saturating_mul(slot))).unwrap_or(u64::MAX)
    }
}

/// Why a global RegExp operation stopped.
#[derive(Debug)]
pub(super) enum GlobalMatchError {
    /// A search error (the shared step budget ran out).
    Interpreter(InterpreterError),
    /// Retaining the next result would exceed the [`RetentionBudget`].
    Retention { requested_bytes: u64 },
}

/// Which capture spans [`CompiledRegExp::all_captures`] keeps per match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CaptureRetention {
    /// Every group of every match (replace and split splice groups in).
    AllGroups,
    /// Only the whole-match span, except that the last match keeps every
    /// group (String.prototype.match with `g` reads group 0 only, and the
    /// legacy `RegExp.$n` statics read the last match).
    WholeMatchExceptLast,
}

/// Scalars covered by one compact byte-coordinate checkpoint.
///
/// A u64 stores 32 two-bit UTF-8 widths; one u32 checkpoint records the
/// byte offset at the start of that block. This keeps conversion work bounded
/// while using 12 bytes per 32 scalars instead of four bytes per scalar.
const OFFSET_BLOCK_SCALARS: usize = 32;

/// Byte coordinates for decoded RegExp input.
///
/// ASCII needs no table. Ordinary non-ASCII input stores one u32 checkpoint
/// and one packed u64 width word per 32 scalars. Exceptionally large inputs
/// retain the exact usize table. Matching code sees only the conversion
/// methods below, so this changes storage width, not semantics.
enum ByteOffsets {
    Identity,
    Compact {
        checkpoints: Vec<u32>,
        widths: Vec<u64>,
        byte_len: u32,
    },
    Usize(Vec<usize>),
}

/// One ECMAScript code point, including the surrogate interval excluded by
/// Rust's `char`. This has the same storage width as a scalar and never aliases
/// a lone surrogate with a replacement character or a private-use scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CodePoint(u32);

impl From<char> for CodePoint {
    fn from(value: char) -> Self {
        Self(u32::from(value))
    }
}

impl PartialEq<char> for CodePoint {
    fn eq(&self, other: &char) -> bool {
        self.0 == u32::from(*other)
    }
}

/// The characters of a haystack and their byte offsets, prepared once per
/// operation so repeated searches (global match, replace, split) stay linear.
pub(super) struct PreparedInput {
    chars: Vec<CodePoint>,
    byte_offsets: ByteOffsets,
}

impl PreparedInput {
    pub(super) fn new(text: &str) -> Self {
        if text.is_ascii() {
            return Self {
                chars: text
                    .bytes()
                    .map(|byte| CodePoint(u32::from(byte)))
                    .collect(),
                byte_offsets: ByteOffsets::Identity,
            };
        }
        Self::from_code_points(
            text.chars().count(),
            text.len(),
            text.char_indices()
                .map(|(offset, c)| (offset, CodePoint::from(c), c.len_utf8())),
        )
    }

    /// Decode the exact carrier used by both native matchers. A lone surrogate
    /// occupies one code point and three WTF-8 bytes, while a valid pair remains
    /// one supplementary code point and four bytes.
    fn from_input(input: &RegExpInput<'_>) -> Self {
        if let Some(text) = input.utf8_text() {
            return Self::new(text);
        }
        let bytes = input.as_bytes();
        let count = bytes.iter().filter(|&&byte| byte & 0xC0 != 0x80).count();
        let mut offset = 0;
        let points = std::iter::from_fn(|| {
            if offset == bytes.len() {
                return None;
            }
            let (point, width) = decode_wtf8_code_point(bytes, offset);
            let current = offset;
            offset += width;
            Some((current, CodePoint(point), width))
        });
        Self::from_code_points(count, bytes.len(), points)
    }

    fn from_code_points(
        count: usize,
        byte_len: usize,
        points: impl Iterator<Item = (usize, CodePoint, usize)>,
    ) -> Self {
        // Reserve by code point count, retaining neither surrogate side tables
        // nor the up-to-fourfold capacity of a byte-count reservation.
        let mut chars = Vec::with_capacity(count);
        if let Ok(byte_len) = u32::try_from(byte_len) {
            let blocks = count.div_ceil(OFFSET_BLOCK_SCALARS);
            let mut checkpoints = Vec::with_capacity(blocks);
            let mut widths = Vec::with_capacity(blocks);
            let mut width_word = 0_u64;
            for (index, (offset, c, width)) in points.enumerate() {
                if index % OFFSET_BLOCK_SCALARS == 0 {
                    checkpoints.push(
                        u32::try_from(offset)
                            .expect("offset is bounded by the admitted text length"),
                    );
                    width_word = 0;
                }
                chars.push(c);
                let lane = index % OFFSET_BLOCK_SCALARS;
                let encoded_width = u64::from(width as u8 - 1);
                width_word |= encoded_width << (2 * lane);
                if lane + 1 == OFFSET_BLOCK_SCALARS {
                    widths.push(width_word);
                }
            }
            if !count.is_multiple_of(OFFSET_BLOCK_SCALARS) {
                widths.push(width_word);
            }
            Self {
                chars,
                byte_offsets: ByteOffsets::Compact {
                    checkpoints,
                    widths,
                    byte_len,
                },
            }
        } else {
            let mut byte_offsets = Vec::with_capacity(count + 1);
            for (offset, c, _) in points {
                chars.push(c);
                byte_offsets.push(offset);
            }
            byte_offsets.push(byte_len);
            Self {
                chars,
                byte_offsets: ByteOffsets::Usize(byte_offsets),
            }
        }
    }

    pub(super) fn char_len(&self) -> usize {
        self.chars.len()
    }

    /// The character index at `byte` (the next character boundary).
    pub(super) fn char_index_at_byte(&self, byte: usize) -> usize {
        match &self.byte_offsets {
            ByteOffsets::Identity => {
                // A start beyond EOF must stay beyond EOF, not become a valid
                // empty match at the end. Match the dense table's partition point.
                byte.min(self.chars.len().saturating_add(1))
            }
            ByteOffsets::Compact {
                checkpoints,
                widths,
                byte_len,
            } => {
                let total = usize::try_from(*byte_len).unwrap_or(usize::MAX);
                if byte > total {
                    return self.chars.len().saturating_add(1);
                }
                if byte == total {
                    return self.chars.len();
                }
                let byte = u32::try_from(byte).expect("byte below compact total fits u32");
                let block = checkpoints
                    .partition_point(|&offset| offset <= byte)
                    .saturating_sub(1);
                let mut character = block * OFFSET_BLOCK_SCALARS;
                let limit = (character + OFFSET_BLOCK_SCALARS).min(self.chars.len());
                let mut current = usize::try_from(checkpoints[block]).unwrap_or(usize::MAX);
                let word = widths[block];
                while character < limit {
                    if current >= usize::try_from(byte).unwrap_or(usize::MAX) {
                        return character;
                    }
                    let lane = character % OFFSET_BLOCK_SCALARS;
                    current += 1 + ((word >> (2 * lane)) & 3) as usize;
                    character += 1;
                    if current >= usize::try_from(byte).unwrap_or(usize::MAX) {
                        return character;
                    }
                }
                character
            }
            ByteOffsets::Usize(offsets) => offsets.partition_point(|&offset| offset < byte),
        }
    }

    pub(super) fn byte_offset(&self, char_index: usize) -> usize {
        let index = char_index.min(self.chars.len());
        match &self.byte_offsets {
            ByteOffsets::Identity => index,
            ByteOffsets::Compact {
                checkpoints,
                widths,
                byte_len,
            } => {
                if index == self.chars.len() {
                    return usize::try_from(*byte_len).unwrap_or(usize::MAX);
                }
                let block = index / OFFSET_BLOCK_SCALARS;
                let within = index % OFFSET_BLOCK_SCALARS;
                let mut offset = usize::try_from(checkpoints[block]).unwrap_or(usize::MAX);
                let word = widths[block];
                for lane in 0..within {
                    offset += 1 + ((word >> (2 * lane)) & 3) as usize;
                }
                offset
            }
            ByteOffsets::Usize(offsets) => offsets[index],
        }
    }
}

/// A compiled pattern.
pub(super) struct BacktrackRegExp {
    program: Vec<Inst>,
    classes: Vec<CharClass>,
    /// Capture groups including group 0.
    group_count: usize,
    group_names: Vec<Option<String>>,
    registers: usize,
    ignore_case: bool,
    multiline: bool,
    dot_all: bool,
    unicode: bool,
}

/// Capture spans in byte offsets; index 0 is the whole match.
pub(super) type Captures = Vec<Option<(usize, usize)>>;

impl BacktrackRegExp {
    /// Compile `pattern` with `flags`, or return the SyntaxError message.
    pub(super) fn new(pattern: &str, flags: &str) -> Result<Self, String> {
        if pattern.len() > MAX_PATTERN_LEN {
            return Err(PATTERN_TOO_LARGE.to_string());
        }
        let mut parser = Parser::new(pattern, flags);
        let root = parser.pattern()?;
        Self::compile(&root, parser, flags)
    }

    fn compile(root: &Node, parser: Parser, flags: &str) -> Result<Self, String> {
        let mut compiler = Compiler {
            program: Vec::new(),
            registers: 0,
            modifiers: GroupModifiers::default(),
        };
        compiler.push(Inst::Save(0));
        compiler.emit(root, false)?;
        compiler.push(Inst::Save(1));
        compiler.push(Inst::Match);
        Ok(Self {
            program: compiler.program,
            classes: parser.classes,
            group_count: parser.group_total + 1,
            group_names: parser.names,
            registers: compiler.registers,
            ignore_case: flags.contains('i'),
            multiline: flags.contains('m'),
            dot_all: flags.contains('s'),
            unicode: parser.unicode,
        })
    }

    /// The SyntaxError message this module's parser gives `pattern` under
    /// `flags`, or `None` when it parses. Parse only: a valid pattern can
    /// still be too large to compile. The parser is lenient in some `u`-mode
    /// corners, so `None` does not prove validity.
    pub(super) fn syntax_error(pattern: &str, flags: &str) -> Option<String> {
        if pattern.len() > MAX_PATTERN_LEN {
            return Some(PATTERN_TOO_LARGE.to_string());
        }
        Parser::new(pattern, flags).pattern().err()
    }

    /// When a pattern needs the ECMAScript matcher even if the automaton
    /// accepts its syntax (bd-9vouw.367, bd-9vouw.524).
    /// - one name can refer to several captures in disjoint alternatives;
    /// - local modifiers change JS dot, word, anchor and case-folding rules
    ///   within just one disjunction, including in lookbehind and backreferences;
    /// - a quantified atom that may iterate more than once and holds a
    ///   capturing group of its own: RepeatMatcher clears those captures at
    ///   every iteration (ES2020 21.2.2.5.1 step 4), the automaton keeps an
    ///   earlier iteration's (`/((a)|(b))+/.exec("ab")[2]` is undefined, not
    ///   "a");
    /// - a quantified atom that can match the empty string: an iteration
    ///   that matches empty fails (step 2.b), so the matcher backtracks into
    ///   other alternatives (`/(a?b??)*/.exec("ab")` matches "ab", not "a").
    ///
    /// A pattern this parser rejects is left to the automaton.
    pub(super) fn preferred(pattern: &str, flags: &str) -> Option<Self> {
        if pattern.len() > MAX_PATTERN_LEN {
            return None;
        }
        let mut parser = Parser::new(pattern, flags);
        let root = parser.pattern().ok()?;
        if !parser.has_duplicate_names && !automaton_diverges(&root) {
            return None;
        }
        // Reuse the parse, including the potentially expensive Unicode
        // property sets. This also keeps cacheable and uncached paths equal.
        Self::compile(&root, parser, flags).ok()
    }

    /// Compiled instructions, a measure of the pattern's memory.
    pub(super) fn program_len(&self) -> usize {
        self.program.len()
    }

    /// Group names by group number (index 0 is the whole match).
    pub(super) fn group_names(&self) -> &[Option<String>] {
        &self.group_names
    }

    pub(super) fn is_match(&self, text: &str) -> Result<bool, BacktrackError> {
        Ok(self.exec_at(&PreparedInput::new(text), 0, false)?.is_some())
    }

    /// The first match at or after character index `start` (only at
    /// `start` when `sticky`), as byte spans.
    pub(super) fn exec_at(
        &self,
        input: &PreparedInput,
        start: usize,
        sticky: bool,
    ) -> Result<Option<Captures>, BacktrackError> {
        let mut steps_left = Self::step_budget(input);
        self.exec_at_with_budget(input, start, sticky, &mut steps_left)
    }

    /// The step budget of one search over `input`.
    fn step_budget(input: &PreparedInput) -> u64 {
        STEP_BUDGET_BASE
            .saturating_add(STEP_BUDGET_PER_CHAR.saturating_mul(input.chars.len() as u64))
    }

    /// [`Self::exec_at`] drawing on the caller's `steps_left`, so the
    /// searches of one global operation share a single budget.
    fn exec_at_with_budget(
        &self,
        input: &PreparedInput,
        start: usize,
        sticky: bool,
        steps_left: &mut u64,
    ) -> Result<Option<Captures>, BacktrackError> {
        let mut run = Run::new(self, input, *steps_left);
        let result = run.search(start, sticky);
        *steps_left = run.steps_remaining();
        result
    }
}

impl BacktrackRegExp {
    fn all_captures(
        &self,
        input: &PreparedInput,
        retention: CaptureRetention,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<Captures>, GlobalMatchError> {
        // One operation owns one matcher workspace and one budget, including
        // every empty-match advance and every exact lone-surrogate search.
        let mut run = Run::new(self, input, Self::step_budget(input));
        let mut all: Vec<Captures> = Vec::new();
        let mut at = 0;
        while at <= input.char_len() {
            let Some(spans) = run
                .search(at, false)
                .map_err(|error| GlobalMatchError::Interpreter(budget_error(error)))?
            else {
                break;
            };
            let Some((from, to)) = spans[0] else {
                break;
            };
            let end = input.char_index_at_byte(to);
            at = if from == to { end + 1 } else { end };
            if retention == CaptureRetention::WholeMatchExceptLast
                && let Some(previous) = all.last_mut()
                && previous.len() > 1
            {
                budget.release(RetentionBudget::captures_bytes(previous.len()));
                *previous = vec![previous[0]];
                budget.charge(RetentionBudget::captures_bytes(1))?;
            }
            budget.charge(RetentionBudget::captures_bytes(spans.len()))?;
            all.push(spans);
        }
        Ok(all)
    }

    fn canonicalize(&self, c: char) -> char {
        canonicalize(c, self.unicode)
    }

    fn canonicalize_input(&self, c: CodePoint) -> CodePoint {
        char::from_u32(c.0).map_or(c, |scalar| self.canonicalize(scalar).into())
    }

    fn class_matches(&self, class: &CharClass, c: impl Into<CodePoint>) -> bool {
        self.class_matches_mode(class, c.into(), self.ignore_case)
    }

    fn class_matches_mode(&self, class: &CharClass, c: CodePoint, ignore_case: bool) -> bool {
        let found = class.contains(c)
            || (ignore_case
                && char::from_u32(c.0).is_some_and(|scalar| {
                    case_equivalents(scalar, self.unicode)
                        .iter()
                        .any(|&candidate| candidate != scalar && class.contains(candidate.into()))
                }));
        found != class.negated
    }
}

fn case_equivalents(c: char, unicode: bool) -> &'static [char] {
    type CaseTable = Box<[(char, Box<[char]>)]>;
    if unicode {
        return unicode_case_equivalents(c);
    }
    static LEGACY: OnceLock<CaseTable> = OnceLock::new();
    let table = LEGACY.get_or_init(build_legacy_case_equivalents);
    let target = canonicalize(c, false);
    match table.binary_search_by_key(&target, |&(key, _)| key) {
        Ok(index) => &table[index].1,
        Err(_) => &[],
    }
}

fn build_legacy_case_equivalents() -> Box<[(char, Box<[char]>)]> {
    let mut pairs: Vec<(char, char)> = ('\0'..='\u{FFFF}')
        .filter_map(|c| {
            let folded = canonicalize(c, false);
            (folded != c).then_some((folded, c))
        })
        .collect();
    pairs.sort_unstable_by_key(|&(folded, c)| (folded, c));
    let mut groups: Vec<(char, Box<[char]>)> = Vec::new();
    let mut index = 0;
    while index < pairs.len() {
        let target = pairs[index].0;
        let mut members = Vec::new();
        if canonicalize(target, false) == target {
            members.push(target);
        }
        while index < pairs.len() && pairs[index].0 == target {
            members.push(pairs[index].1);
            index += 1;
        }
        members.sort_unstable();
        members.dedup();
        groups.push((target, members.into_boxed_slice()));
    }
    groups.into_boxed_slice()
}

/// ES2020 21.2.2.8.2 Canonicalize. Without `u`: the single-character upper
/// case, except that a non-ASCII character never maps to ASCII. With `u`:
/// use the first member of the Unicode simple-fold class as its identity.
fn canonicalize(c: char, unicode: bool) -> char {
    if unicode {
        if c.is_ascii() {
            c.to_ascii_uppercase()
        } else {
            unicode_case_equivalents(c).first().copied().unwrap_or(c)
        }
    } else {
        let upper = single_upper(c);
        if !c.is_ascii() && upper.is_ascii() {
            c
        } else {
            upper
        }
    }
}

fn single_upper(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(single), None) => single,
        _ => c,
    }
}

fn is_line_terminator(c: CodePoint) -> bool {
    matches!(c.0, 0x0A | 0x0D | 0x2028 | 0x2029)
}

fn is_word_char(c: CodePoint, unicode_ignore_case: bool) -> bool {
    matches!(c.0, 0x30..=0x39 | 0x41..=0x5A | 0x5F | 0x61..=0x7A)
        || (unicode_ignore_case && matches!(c.0, 0x017F | 0x212A))
}

fn is_identifier_start(c: char) -> bool {
    matches!(c, '$' | '_')
        || icu_properties::CodePointSetData::new::<icu_properties::props::IdStart>().contains(c)
}

fn is_identifier_part(c: char) -> bool {
    matches!(c, '$' | '\u{200C}' | '\u{200D}')
        || icu_properties::CodePointSetData::new::<icu_properties::props::IdContinue>().contains(c)
}

// ---------------------------------------------------------------------------
// Character classes

struct CharClass {
    /// Sorted, merged, inclusive code point ranges.
    ranges: Vec<(u32, u32)>,
    /// Borrowed code point predicates, including the surrogate interval.
    properties: Vec<UnicodeProperty>,
    negated: bool,
}

impl CharClass {
    fn contains(&self, c: CodePoint) -> bool {
        let value = c.0;
        let index = self.ranges.partition_point(|&(_, last)| last < value);
        if self
            .ranges
            .get(index)
            .is_some_and(|&(first, _)| first <= value)
        {
            return true;
        }
        self.properties.iter().any(|set| set.contains(value))
    }
}

/// Code point ranges under construction.
#[derive(Default)]
struct RangeSet {
    ranges: Vec<(u32, u32)>,
    properties: Vec<UnicodeProperty>,
}

impl RangeSet {
    fn push(&mut self, first: u32, last: u32) {
        if first <= last {
            self.ranges.push((first, last));
        }
    }

    /// The scalar part of a code unit range, before surrogate-unit encoding.
    fn push_scalar(&mut self, first: u32, last: u32) {
        self.push(first, last.min(0xD7FF));
        self.push(first.max(0xE000), last);
    }

    /// A code unit range without `u`, with the surrogate interval mapped
    /// injectively into the same scalar interval as the input.
    fn push_code_units(&mut self, first: u32, last: u32) {
        self.push_scalar(first, last);
        let start = first.max(0xD800);
        let end = last.min(0xDFFF);
        if start <= end {
            self.push(
                u32::from(encode_code_unit(start as u16)),
                u32::from(encode_code_unit(end as u16)),
            );
        }
    }

    fn push_complement(&mut self, ranges: &[(u32, u32)]) {
        let mut next = 0u32;
        for &(first, last) in ranges {
            if first > next {
                self.push(next, first - 1);
            }
            next = last + 1;
        }
        if next <= 0x10_FFFF {
            self.push(next, 0x10_FFFF);
        }
    }

    fn finish(mut self, negated: bool) -> CharClass {
        self.ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.ranges.len());
        for (first, last) in self.ranges {
            match merged.last_mut() {
                Some(previous) if first <= previous.1.saturating_add(1) => {
                    previous.1 = previous.1.max(last);
                }
                _ => merged.push((first, last)),
            }
        }
        CharClass {
            ranges: merged,
            properties: self.properties,
            negated,
        }
    }
}

const DIGIT_RANGES: [(u32, u32); 1] = [(0x30, 0x39)];
const WORD_RANGES: [(u32, u32); 4] = [(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)];
// Long s and Kelvin sign are the only non-ASCII scalars whose simple
// Unicode case fold is an ASCII word character. Include both BEFORE
// complementing `\W`, including when the escape is inside another class.
const FOLDED_WORD_RANGES: [(u32, u32); 6] = [
    WORD_RANGES[0],
    WORD_RANGES[1],
    WORD_RANGES[2],
    WORD_RANGES[3],
    (0x017F, 0x017F),
    (0x212A, 0x212A),
];
/// ECMAScript WhiteSpace and LineTerminator (ES2020 11.2, 11.3), sorted.
const SPACE_RANGES: [(u32, u32); 10] = [
    (0x09, 0x0D),
    (0x20, 0x20),
    (0xA0, 0xA0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
    (0xFEFF, 0xFEFF),
];

/// Ranges of `\d`, `\w`, `\s`, and whether the escape is negated.
fn class_escape_ranges(
    escaped: char,
    unicode_ignore_case: bool,
) -> Option<(&'static [(u32, u32)], bool)> {
    let ranges: &'static [(u32, u32)] = match escaped.to_ascii_lowercase() {
        'd' => &DIGIT_RANGES,
        'w' if unicode_ignore_case => &FOLDED_WORD_RANGES,
        'w' => &WORD_RANGES,
        's' => &SPACE_RANGES,
        _ => return None,
    };
    Some((ranges, escaped.is_ascii_uppercase()))
}

fn combine(high: u32, low: u32) -> u32 {
    0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00)
}

fn split(code_point: u32) -> (u32, u32) {
    let offset = code_point - 0x1_0000;
    (0xD800 + (offset >> 10), 0xDC00 + (offset & 0x3FF))
}

fn is_in(unit: u32, (first, last): (u32, u32)) -> bool {
    (first..=last).contains(&unit)
}

// ---------------------------------------------------------------------------
// Parser

/// Numeric backreferences always refer to just one slot. Only a named
/// reference can select between alternatives. Share that list across all
/// references (including those emitted by unrolling a repetition).
#[derive(Clone)]
enum CaptureTarget {
    Single(usize),
    Alternatives(Rc<Vec<usize>>),
}

enum Node {
    Empty,
    Char(char),
    Any,
    Class(usize),
    Emoji(Families, usize),
    LineStart,
    LineEnd,
    WordBoundary {
        negated: bool,
    },
    /// A group; `index` is the capture number of a capturing group.
    Group {
        index: Option<usize>,
        modifiers: GroupModifiers,
        body: Box<Node>,
    },
    Look {
        ahead: bool,
        negated: bool,
        body: Box<Node>,
    },
    BackRef(CaptureTarget),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    /// `groups` are the capture numbers inside `body`, cleared at the start
    /// of every iteration.
    Repeat {
        body: Box<Node>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
        groups: (usize, usize),
    },
}

/// See [`BacktrackRegExp::preferred`]. The parser bounds
/// the tree's depth by [`MAX_GROUP_NESTING`].
fn automaton_diverges(node: &Node) -> bool {
    match node {
        Node::Repeat {
            body,
            max,
            groups: (from, to),
            ..
        } => {
            let repeats = max.is_none_or(|max| max > 1);
            // `(x)+` keeps its own capture's last iteration either way; only
            // the groups nested inside the atom are cleared per iteration.
            let own_group = matches!(body.as_ref(), Node::Group { index: Some(_), .. });
            let nested_groups = to
                .saturating_sub(*from)
                .saturating_sub(usize::from(own_group));
            (repeats && (nested_groups > 0 || node_is_nullable(body))) || automaton_diverges(body)
        }
        Node::Group {
            modifiers, body, ..
        } => *modifiers != GroupModifiers::default() || automaton_diverges(body),
        Node::Look { body, .. } => automaton_diverges(body),
        Node::Concat(nodes) | Node::Alt(nodes) => nodes.iter().any(automaton_diverges),
        Node::Empty
        | Node::Char(_)
        | Node::Any
        | Node::Class(_)
        | Node::Emoji(..)
        | Node::LineStart
        | Node::LineEnd
        | Node::WordBoundary { .. }
        | Node::BackRef(_) => false,
    }
}

/// Whether `node` can match the empty string.
fn node_is_nullable(node: &Node) -> bool {
    match node {
        Node::Empty
        | Node::LineStart
        | Node::LineEnd
        | Node::WordBoundary { .. }
        | Node::Look { .. }
        | Node::BackRef(_) => true,
        Node::Char(_) | Node::Any | Node::Class(_) | Node::Emoji(..) => false,
        Node::Group { body, .. } => node_is_nullable(body),
        Node::Concat(nodes) => nodes.iter().all(node_is_nullable),
        Node::Alt(nodes) => nodes.iter().any(node_is_nullable),
        Node::Repeat { body, min, .. } => *min == 0 || node_is_nullable(body),
    }
}

/// One element of a character class.
enum ClassAtom {
    /// A code unit (without `u`) or code point (with `u`).
    Char(u32),
    Set(RangeSet),
    /// An unescaped `-`, which may form a range.
    Dash,
}

struct Parser {
    chars: Vec<char>,
    index: usize,
    unicode: bool,
    unicode_sets: bool,
    /// Needed while assembling complemented word-character sets.
    ignore_case: bool,
    /// Capturing groups in the whole pattern (backreferences may point
    /// forward).
    group_total: usize,
    /// Capturing groups opened so far.
    group_count: usize,
    named_groups: bool,
    names: Vec<Option<String>>,
    captures_by_name: std::collections::HashMap<String, CaptureTarget>,
    has_duplicate_names: bool,
    /// Capture numbers in completed branches of each enclosing disjunction.
    earlier_alternatives: Vec<std::ops::Range<usize>>,
    classes: Vec<CharClass>,
    /// Named backreferences, resolved once every name is known.
    pending_names: Vec<String>,
    /// Groups open around the cursor (bounded by [`MAX_GROUP_NESTING`]).
    depth: usize,
    /// Repeated escapes share the same resolved property and folding mode.
    property_sets: std::collections::HashMap<(String, bool), UnicodeProperty>,
    /// Property escapes parsed so far (bounded by
    /// `regexp_syntax::MAX_PROPERTY_ESCAPES`).
    property_escapes: usize,
    /// Bound expanded explicit disjunctions before allocating their nodes.
    string_units: usize,
}

impl Parser {
    fn new(pattern: &str, flags: &str) -> Self {
        let chars: Vec<char> = pattern.chars().collect();
        let (group_total, named_groups) = count_groups(&chars);
        Self {
            chars,
            index: 0,
            unicode: flags.contains('u') || flags.contains('v'),
            unicode_sets: flags.contains('v'),
            ignore_case: flags.contains('i'),
            group_total,
            group_count: 0,
            named_groups,
            names: vec![None; group_total + 1],
            captures_by_name: std::collections::HashMap::new(),
            has_duplicate_names: false,
            earlier_alternatives: Vec::new(),
            classes: Vec::new(),
            pending_names: Vec::new(),
            depth: 0,
            property_sets: std::collections::HashMap::new(),
            property_escapes: 0,
            string_units: 0,
        }
    }

    /// The disjunction inside a group, one nesting level deeper. Every
    /// recursion of the parser goes through here, so [`MAX_GROUP_NESTING`]
    /// bounds the parser's native stack (and the depth of the tree the
    /// compiler and `Drop` later walk recursively).
    fn nested_disjunction(&mut self) -> Result<Node, String> {
        if self.depth >= MAX_GROUP_NESTING {
            return Err("Regular expression too deeply nested".to_string());
        }
        self.depth += 1;
        let body = self.disjunction();
        self.depth -= 1;
        body
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.index + offset).copied()
    }

    fn pattern(&mut self) -> Result<Node, String> {
        // The shared Unicode-set parser consumes whole nested classes.
        // Count their property escapes as well as standalone atoms before
        // constructing any sets, using the public builder's same bound.
        if self.unicode_sets
            && self
                .chars
                .windows(3)
                .filter(|s| matches!(*s, ['\\', 'p' | 'P', '{']))
                .nth(super::regexp_syntax::MAX_PROPERTY_ESCAPES)
                .is_some()
        {
            return Err(super::regexp_syntax::TOO_MANY_PROPERTY_ESCAPES.to_owned());
        }
        let mut root = self.disjunction()?;
        if self.index < self.chars.len() {
            return Err("Unmatched ')'".to_string());
        }
        // One name lookup table and one tree walk for every named
        // backreference: per-reference walks were quadratic in the pattern
        // (franken_engine#2 follow-up).
        let pending = std::mem::take(&mut self.pending_names);
        if !pending.is_empty() {
            let mut resolved = Vec::with_capacity(pending.len());
            for name in pending {
                let target = self
                    .captures_by_name
                    .get(&name)
                    .ok_or_else(|| "Invalid named capture referenced".to_string())?;
                resolved.push(target.clone());
            }
            resolve_named_backrefs(&mut root, &resolved);
        }
        Ok(root)
    }

    fn disjunction(&mut self) -> Result<Node, String> {
        // Exclude the enclosing group's own capture. It can participate
        // with every branch of its body.
        let first = self.group_count + 1;
        let mut alternatives = vec![self.alternative()?];
        while self.peek(0) == Some('|') {
            self.index += 1;
            self.earlier_alternatives.push(first..self.group_count + 1);
            let branch = self.alternative();
            self.earlier_alternatives.pop();
            alternatives.push(branch?);
        }
        Ok(if alternatives.len() == 1 {
            alternatives.pop().unwrap_or(Node::Empty)
        } else {
            Node::Alt(alternatives)
        })
    }

    fn alternative(&mut self) -> Result<Node, String> {
        let mut terms = Vec::new();
        while let Some(c) = self.peek(0) {
            if c == '|' || c == ')' {
                break;
            }
            terms.push(self.term()?);
        }
        Ok(match terms.len() {
            0 => Node::Empty,
            1 => terms.pop().unwrap_or(Node::Empty),
            _ => Node::Concat(terms),
        })
    }

    fn term(&mut self) -> Result<Node, String> {
        let groups_before = self.group_count;
        // A raw supplementary literal (also an Annex B identity escape)
        // denotes two atoms without `u`. Parse a following quantifier only
        // on the low unit. Keep names Unicode by doing this here, outside
        // group_name, instead of expanding every source character up front.
        let literal = match (self.peek(0), self.peek(1)) {
            (Some('\\'), Some(escaped)) if u32::from(escaped) > 0xFFFF => Some((escaped, 2)),
            (Some(character), _) if u32::from(character) > 0xFFFF => Some((character, 1)),
            _ => None,
        };
        let (leading, atom, quantifiable) = match literal.filter(|_| !self.unicode) {
            Some((character, consumed)) => {
                let (high, low) = split(u32::from(character));
                self.index += consumed;
                (
                    Some(encode_code_unit(high as u16)),
                    Node::Char(encode_code_unit(low as u16)),
                    true,
                )
            }
            None => {
                let (atom, quantifiable) = self.atom()?;
                (None, atom, quantifiable)
            }
        };
        let with_leading = |atom| match leading {
            Some(high) => Node::Concat(vec![Node::Char(high), atom]),
            None => atom,
        };
        let Some((min, max)) = self.quantifier()? else {
            return Ok(with_leading(atom));
        };
        if !quantifiable {
            return Err("Nothing to repeat".to_string());
        }
        let greedy = if self.peek(0) == Some('?') {
            self.index += 1;
            false
        } else {
            true
        };
        if max.is_some_and(|max| max < min) {
            return Err("numbers out of order in {} quantifier".to_string());
        }
        Ok(with_leading(Node::Repeat {
            body: Box::new(atom),
            min,
            max,
            greedy,
            groups: (groups_before + 1, self.group_count + 1),
        }))
    }

    /// A quantifier at the cursor; `{` that starts no quantifier is left for
    /// the next atom (Annex B).
    fn quantifier(&mut self) -> Result<Option<(u32, Option<u32>)>, String> {
        let bounds = match self.peek(0) {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => match self.braced_quantifier() {
                Some((bounds, length)) => {
                    self.index += length;
                    return Ok(Some(bounds));
                }
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        self.index += 1;
        Ok(Some(bounds))
    }

    /// `{n}`, `{n,}` or `{n,m}` at the cursor, and its length.
    fn braced_quantifier(&self) -> Option<((u32, Option<u32>), usize)> {
        let number = |from: usize| {
            let mut at = from;
            let mut value: u32 = 0;
            while let Some(digit) = self.chars.get(at).and_then(|c| c.to_digit(10)) {
                value = value.saturating_mul(10).saturating_add(digit);
                at += 1;
            }
            (at > from).then_some((value, at))
        };
        let start = self.index + 1;
        let (min, after_min) = number(start)?;
        let (max, end) = if self.chars.get(after_min) == Some(&',') {
            match number(after_min + 1) {
                Some((max, after_max)) => (Some(max), after_max),
                None => (None, after_min + 1),
            }
        } else {
            (Some(min), after_min)
        };
        (self.chars.get(end) == Some(&'}')).then_some(((min, max), end + 1 - self.index))
    }

    /// An atom or assertion, and whether a quantifier may follow it.
    fn atom(&mut self) -> Result<(Node, bool), String> {
        let c = self.peek(0).ok_or("Unexpected end of pattern")?;
        match c {
            '^' => {
                self.index += 1;
                Ok((Node::LineStart, false))
            }
            '$' => {
                self.index += 1;
                Ok((Node::LineEnd, false))
            }
            '.' => {
                self.index += 1;
                Ok((Node::Any, true))
            }
            '(' => self.group(),
            '[' => {
                let node = self.class()?;
                Ok((node, true))
            }
            '*' | '+' | '?' => Err("Nothing to repeat".to_string()),
            '{' if self.braced_quantifier().is_some() => Err("Nothing to repeat".to_string()),
            '\\' => match self.peek(1) {
                Some('b') | Some('B') => {
                    let negated = self.peek(1) == Some('B');
                    self.index += 2;
                    Ok((Node::WordBoundary { negated }, false))
                }
                Some(_) => {
                    let node = self.atom_escape()?;
                    Ok((node, true))
                }
                None => Err("\\ at end of pattern".to_string()),
            },
            _ => {
                self.index += 1;
                Ok((Node::Char(c), true))
            }
        }
    }

    fn group(&mut self) -> Result<(Node, bool), String> {
        let look = match (self.peek(1), self.peek(2), self.peek(3)) {
            (Some('?'), Some('='), _) => Some((true, false, 3)),
            (Some('?'), Some('!'), _) => Some((true, true, 3)),
            (Some('?'), Some('<'), Some('=')) => Some((false, false, 4)),
            (Some('?'), Some('<'), Some('!')) => Some((false, true, 4)),
            _ => None,
        };
        if let Some((ahead, negated, length)) = look {
            self.index += length;
            let body = self.nested_disjunction()?;
            self.close_group()?;
            // Annex B: look-ahead is quantifiable without `u`.
            let quantifiable = ahead && !self.unicode;
            return Ok((
                Node::Look {
                    ahead,
                    negated,
                    body: Box::new(body),
                },
                quantifiable,
            ));
        }
        let mut modifiers = GroupModifiers::default();
        let index = match (self.peek(1), self.peek(2)) {
            (Some('?'), Some(':')) => {
                self.index += 3;
                None
            }
            (Some('?'), Some('<')) => {
                self.index += 3;
                let name = self.group_name()?;
                self.group_count += 1;
                self.declare_capture(name)?;
                Some(self.group_count)
            }
            (Some('?'), _) => {
                (modifiers, self.index) = parse_group_modifiers(&self.chars, self.index + 2)?;
                None
            }
            _ => {
                self.index += 1;
                self.group_count += 1;
                Some(self.group_count)
            }
        };
        let outer = self.ignore_case;
        self.ignore_case = modifiers.ignore_case.unwrap_or(outer);
        let body = self.nested_disjunction()?;
        self.ignore_case = outer;
        self.close_group()?;
        Ok((
            Node::Group {
                index,
                modifiers,
                body: Box::new(body),
            },
            true,
        ))
    }

    fn close_group(&mut self) -> Result<(), String> {
        if self.peek(0) != Some(')') {
            return Err("Unterminated group".to_string());
        }
        self.index += 1;
        Ok(())
    }

    fn declare_capture(&mut self, name: String) -> Result<(), String> {
        use std::collections::hash_map::Entry;

        let number = self.group_count;
        match self.captures_by_name.entry(name.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(CaptureTarget::Single(number));
            }
            Entry::Occupied(mut entry) => {
                // MightBothParticipate. Only the last declaration needs
                // checking. The disjunctions separating it from its previous
                // and next namesakes both enclose it, so they are nested.
                // The outer split separates the first and third as well.
                let last = match entry.get() {
                    CaptureTarget::Single(previous) => *previous,
                    CaptureTarget::Alternatives(groups) => groups[groups.len() - 1],
                };
                if !self.earlier_alternatives.iter().any(|r| r.contains(&last)) {
                    return Err("Duplicate capture group name".to_string());
                }
                self.has_duplicate_names = true;
                let target = entry.get_mut();
                match target {
                    CaptureTarget::Single(_) => {
                        *target = CaptureTarget::Alternatives(Rc::new(vec![last, number]));
                    }
                    CaptureTarget::Alternatives(groups) => Rc::make_mut(groups).push(number),
                }
            }
        }
        let slot = self
            .names
            .get_mut(number)
            .ok_or_else(|| "Invalid capture group".to_string())?;
        *slot = Some(name);
        Ok(())
    }

    /// A RegExpIdentifierName after `(?<` or `\k<`, through the closing
    /// `>`: ID_Start then ID_Continue characters, `$`, `_`, ZWNJ and ZWJ,
    /// each possibly written as `\uHHHH` (a surrogate pair is one character)
    /// or `\u{H..}`.
    fn group_name(&mut self) -> Result<String, String> {
        let invalid = || "Invalid capture group name".to_string();
        let mut name = String::new();
        loop {
            let value = match self.peek(0).ok_or_else(invalid)? {
                '>' => {
                    self.index += 1;
                    break;
                }
                '\\' if self.peek(1) == Some('u') => {
                    if self.peek(2) == Some('{') {
                        let (value, length) = self.braced_code_point(2).ok_or_else(invalid)?;
                        self.index += 2 + length;
                        value
                    } else {
                        let unit = self.code_unit_escape_at(0).ok_or_else(invalid)?;
                        self.index += 6;
                        match self.code_unit_escape_at(0) {
                            Some(low)
                                if is_in(unit, HIGH_SURROGATES) && is_in(low, LOW_SURROGATES) =>
                            {
                                self.index += 6;
                                combine(unit, low)
                            }
                            _ => unit,
                        }
                    }
                }
                other => {
                    self.index += 1;
                    u32::from(other)
                }
            };
            let c = char::from_u32(value).ok_or_else(invalid)?;
            let valid = if name.is_empty() {
                is_identifier_start(c)
            } else {
                is_identifier_part(c)
            };
            if !valid {
                return Err(invalid());
            }
            name.push(c);
        }
        if name.is_empty() {
            return Err(invalid());
        }
        Ok(name)
    }

    /// An escape outside a class; the cursor is on the backslash.
    fn atom_escape(&mut self) -> Result<Node, String> {
        let escaped = self.chars[self.index + 1];
        if let Some((ranges, negated)) =
            class_escape_ranges(escaped, self.unicode && self.ignore_case)
        {
            self.index += 2;
            let mut set = RangeSet::default();
            if negated {
                set.push_complement(ranges);
            } else {
                set.ranges.extend_from_slice(ranges);
            }
            return Ok(self.add_class(set, false));
        }
        match escaped {
            '1'..='9' => {
                let start = self.index + 1;
                let mut end = start;
                let mut number: usize = 0;
                while let Some(digit) = self.chars.get(end).and_then(|c| c.to_digit(10)) {
                    number = number.saturating_mul(10).saturating_add(digit as usize);
                    end += 1;
                }
                if number <= self.group_total {
                    self.index = end;
                    return Ok(Node::BackRef(CaptureTarget::Single(number)));
                }
                if self.unicode {
                    return Err("Invalid escape".to_string());
                }
                // Annex B: a legacy octal escape, or `\8`/`\9` as themselves.
                self.index += 1;
                if matches!(escaped, '8' | '9') {
                    self.index += 1;
                    return Ok(Node::Char(escaped));
                }
                Ok(Node::Char(char_from(self.legacy_octal())))
            }
            '0' if !self.unicode && self.peek(2).is_some_and(|c| c.is_ascii_digit()) => {
                self.index += 1;
                Ok(Node::Char(char_from(self.legacy_octal())))
            }
            'k' if self.unicode || self.named_groups => {
                if self.peek(2) != Some('<') {
                    return Err("Invalid named reference".to_string());
                }
                self.index += 3;
                let name = self.group_name()?;
                let placeholder = self.pending_names.len();
                self.pending_names.push(name);
                Ok(Node::BackRef(CaptureTarget::Single(
                    usize::MAX - placeholder,
                )))
            }
            'c' if !self.peek(2).is_some_and(|c| c.is_ascii_alphabetic()) => {
                // A backslash; the `c` is read as the next atom.
                self.index += 1;
                Ok(Node::Char('\\'))
            }
            'u' => self.atom_unicode_escape(),
            'p' | 'P' if self.unicode => {
                let text = self.property_text()?;
                if self.unicode_sets
                    && escaped == 'p'
                    && let Some(name) = text.strip_prefix(r"\p{").and_then(|s| s.strip_suffix('}'))
                    && let Some(value) = VmClassSet::property(name)
                {
                    return self.unicode_set(value);
                }
                let set = self.property_ranges(text)?;
                Ok(self.add_class(set, false))
            }
            _ => {
                // Shared single-character escapes, then identity escapes.
                self.index += 1;
                let value = self.character_escape();
                Ok(Node::Char(char_from(value)))
            }
        }
    }

    /// `\u` outside a class.
    fn code_point_atom(&mut self, value: u32) -> Node {
        if let Some(scalar) = char::from_u32(value) {
            Node::Char(scalar)
        } else {
            debug_assert!((0xD800..=0xDFFF).contains(&value));
            let mut set = RangeSet::default();
            set.push(value, value);
            self.add_class(set, false)
        }
    }

    fn atom_unicode_escape(&mut self) -> Result<Node, String> {
        let Some(unit) = self.code_unit_escape_at(0) else {
            if self.unicode
                && self.peek(2) == Some('{')
                && let Some((value, length)) = self.braced_code_point(2)
            {
                self.index += 2 + length;
                return Ok(self.code_point_atom(value));
            }
            self.index += 2;
            return Ok(Node::Char('u'));
        };
        self.index += 6;
        if !self.unicode {
            return Ok(Node::Char(encode_code_unit(unit as u16)));
        }
        if !is_in(unit, (0xD800, 0xDFFF)) {
            return Ok(Node::Char(char_from(unit)));
        }
        if is_in(unit, HIGH_SURROGATES)
            && let Some(low) = self.code_unit_escape_at(0)
            && is_in(low, LOW_SURROGATES)
        {
            self.index += 6;
            return Ok(Node::Char(char_from(combine(unit, low))));
        }
        Ok(self.code_point_atom(unit))
    }

    /// `\uHHHH` with the backslash at `self.index + offset`.
    fn code_unit_escape_at(&self, offset: usize) -> Option<u32> {
        if self.peek(offset) != Some('\\') || self.peek(offset + 1) != Some('u') {
            return None;
        }
        hex_value(&self.chars, self.index + offset + 2, 4)
    }

    /// `{H..}` at `self.index + offset`: the code point and the length.
    fn braced_code_point(&self, offset: usize) -> Option<(u32, usize)> {
        let start = self.index + offset + 1;
        let close = self.chars.get(start..)?.iter().position(|&c| c == '}')?;
        let value = hex_value(&self.chars, start, close)?;
        Some((value, close + 2))
    }

    /// `\p{..}` or `\P{..}` with the cursor on the backslash.
    fn property_text(&mut self) -> Result<String, String> {
        if self.peek(2) != Some('{') {
            return Err("Invalid property name".to_string());
        }
        let close = self.chars[self.index..]
            .iter()
            .position(|&c| c == '}')
            .ok_or("Invalid property name")?;
        let text: String = self.chars[self.index..self.index + close + 1]
            .iter()
            .collect();
        self.index += close + 1;
        self.property_escapes += 1;
        if self.property_escapes > super::regexp_syntax::MAX_PROPERTY_ESCAPES {
            return Err(super::regexp_syntax::TOO_MANY_PROPERTY_ESCAPES.to_string());
        }
        Ok(text)
    }

    fn property_ranges(&mut self, text: String) -> Result<RangeSet, String> {
        // In v mode folding precedes complementation. In u mode the
        // matcher folds candidates against the already complemented set.
        // Include the effective mode in the intra-pattern property cache.
        let fold = self.unicode_sets && self.ignore_case;
        let cache_key = (text, fold);
        let set = match self.property_sets.get(&cache_key) {
            Some(set) => *set,
            None => {
                let set =
                    UnicodeProperty::parse(&cache_key.0, fold).ok_or("Invalid property name")?;
                self.property_sets.insert(cache_key, set);
                set
            }
        };
        Ok(RangeSet {
            ranges: Vec::new(),
            properties: vec![set],
        })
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

    /// A CharacterEscape (or identity escape) with the cursor on the escaped
    /// character; returns the code unit or code point.
    fn character_escape(&mut self) -> u32 {
        let escaped = self.chars[self.index];
        self.index += 1;
        match escaped {
            't' => 0x09,
            'n' => 0x0A,
            'v' => 0x0B,
            'f' => 0x0C,
            'r' => 0x0D,
            '0' => 0,
            'c' if self.peek(0).is_some_and(|c| c.is_ascii_alphabetic()) => {
                self.index += 1;
                u32::from(self.chars[self.index - 1]) % 32
            }
            'x' => match hex_value(&self.chars, self.index, 2) {
                Some(value) => {
                    self.index += 2;
                    value
                }
                None => u32::from('x'),
            },
            other => u32::from(other),
        }
    }

    fn add_class(&mut self, set: RangeSet, negated: bool) -> Node {
        self.classes.push(set.finish(negated));
        Node::Class(self.classes.len() - 1)
    }

    /// Order is the same in both directions. A lookbehind reverses each
    /// alternative's traversal, never the longest-first choice of word.
    fn unicode_set(&mut self, value: VmClassSet) -> Result<Node, String> {
        let mut branches = Vec::new();
        for width in value.emoji.widths() {
            branches.push(Node::Emoji(value.emoji, width));
        }
        // The translator resolves mixed inputs to one explicit set. No
        // expanded copies of complete emoji properties enter the program.
        debug_assert!(value.strings.is_empty() || branches.is_empty());
        let mut strings: Vec<_> = value.strings.into_iter().collect();
        let empty = strings.first().is_some_and(Vec::is_empty);
        for word in &strings {
            self.string_units = self.string_units.saturating_add(word.len());
            if self.string_units > MAX_PROGRAM_LEN {
                return Err("Regular expression too large".to_owned());
            }
        }
        strings.sort_by_key(|word| std::cmp::Reverse(word.len()));
        for word in strings {
            if !word.is_empty() {
                branches.push(Node::Concat(
                    word.into_iter().map(|p| self.code_point_atom(p)).collect(),
                ));
            }
        }
        if !value.ranges.is_empty() || (branches.is_empty() && !empty) {
            branches.push(self.add_class(
                RangeSet {
                    ranges: value.ranges,
                    properties: Vec::new(),
                },
                false,
            ));
        }
        if empty {
            branches.push(Node::Empty);
        }
        Ok(if branches.len() == 1 {
            branches.pop().unwrap_or(Node::Empty)
        } else {
            Node::Alt(branches)
        })
    }

    /// A character class; the cursor is on the `[`.
    fn class(&mut self) -> Result<Node, String> {
        if self.unicode_sets
            && let Some((value, length)) =
                VmClassSet::parse(&self.chars[self.index..], self.ignore_case)?
        {
            self.index += length;
            return self.unicode_set(value);
        }
        self.index += 1;
        let negated = self.peek(0) == Some('^');
        if negated {
            self.index += 1;
        }
        let mut atoms = Vec::new();
        loop {
            let c = self.peek(0).ok_or("Unterminated character class")?;
            match c {
                // The Unicode-set translator handles set algebra and
                // strings. Never interpret their operators as a union of
                // literal characters just because a group has modifiers.
                '[' if self.unicode_sets => return Err("Nested Unicode set".into()),
                '-' | '&' if self.unicode_sets && self.peek(1) == Some(c) => {
                    return Err("Unicode set operation".into());
                }
                '\\' if self.unicode_sets && self.peek(1) == Some('q') => {
                    return Err("Unicode string set".into());
                }
                ']' => {
                    self.index += 1;
                    break;
                }
                '-' => {
                    self.index += 1;
                    atoms.push(ClassAtom::Dash);
                }
                '\\' if self.peek(1).is_some() => match self.class_escape()? {
                    ClassAtom::Char(value) if !self.unicode && value > 0xFFFF => {
                        let (high, low) = split(value);
                        atoms.push(ClassAtom::Char(high));
                        atoms.push(ClassAtom::Char(low));
                    }
                    atom => atoms.push(atom),
                },
                _ => {
                    self.index += 1;
                    let value = u32::from(c);
                    if !self.unicode && value > 0xFFFF {
                        let (high, low) = split(value);
                        atoms.push(ClassAtom::Char(high));
                        atoms.push(ClassAtom::Char(low));
                    } else {
                        atoms.push(ClassAtom::Char(value));
                    }
                }
            }
        }
        // A `-` between two characters makes a range; either end may be a
        // `-` itself (`[+--]`). Next to a set it is a literal (Annex B).
        let as_char = |atom: &ClassAtom| match atom {
            ClassAtom::Char(value) => Some(*value),
            ClassAtom::Dash => Some(u32::from('-')),
            ClassAtom::Set(_) => None,
        };
        let mut set = RangeSet::default();
        let mut position = 0;
        while position < atoms.len() {
            if let (Some(first), Some(ClassAtom::Dash), Some(Some(last))) = (
                as_char(&atoms[position]),
                atoms.get(position + 1),
                atoms.get(position + 2).map(as_char),
            ) {
                if first > last {
                    return Err("Range out of order in character class".to_string());
                }
                self.push_class_range(&mut set, first, last);
                position += 3;
                continue;
            }
            if let ClassAtom::Set(inner) = &mut atoms[position] {
                let inner = std::mem::take(inner);
                set.ranges.extend(inner.ranges);
                set.properties.extend(inner.properties);
            } else if let Some(value) = as_char(&atoms[position]) {
                self.push_class_range(&mut set, value, value);
            }
            position += 1;
        }
        Ok(self.add_class(set, negated))
    }

    fn push_class_range(&self, set: &mut RangeSet, first: u32, last: u32) {
        if self.unicode {
            set.push(first, last);
        } else {
            set.push_code_units(first, last);
        }
    }

    /// An escape inside a class; the cursor is on the backslash.
    fn class_escape(&mut self) -> Result<ClassAtom, String> {
        let escaped = self.chars[self.index + 1];
        if let Some((ranges, negated)) =
            class_escape_ranges(escaped, self.unicode && self.ignore_case)
        {
            self.index += 2;
            let mut set = RangeSet::default();
            if negated {
                set.push_complement(ranges);
            } else {
                set.ranges.extend_from_slice(ranges);
            }
            return Ok(ClassAtom::Set(set));
        }
        match escaped {
            'b' => {
                self.index += 2;
                Ok(ClassAtom::Char(8))
            }
            '-' => {
                self.index += 2;
                Ok(ClassAtom::Char(u32::from('-')))
            }
            // Annex B ClassControlLetter includes digits and `_`.
            'c' if self
                .peek(2)
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                self.index += 3;
                Ok(ClassAtom::Char(u32::from(self.chars[self.index - 1]) % 32))
            }
            // `\c` without a control letter is a backslash; `c` follows.
            'c' => {
                self.index += 1;
                Ok(ClassAtom::Char(u32::from('\\')))
            }
            '0'..='7' if !self.unicode || escaped == '0' => {
                self.index += 1;
                Ok(ClassAtom::Char(self.legacy_octal()))
            }
            'u' => {
                if let Some(unit) = self.code_unit_escape_at(0) {
                    self.index += 6;
                    if self.unicode
                        && is_in(unit, HIGH_SURROGATES)
                        && let Some(low) = self.code_unit_escape_at(0)
                        && is_in(low, LOW_SURROGATES)
                    {
                        self.index += 6;
                        return Ok(ClassAtom::Char(combine(unit, low)));
                    }
                    return Ok(ClassAtom::Char(unit));
                }
                if self.unicode
                    && self.peek(2) == Some('{')
                    && let Some((value, length)) = self.braced_code_point(2)
                {
                    self.index += 2 + length;
                    return Ok(ClassAtom::Char(value));
                }
                self.index += 2;
                Ok(ClassAtom::Char(u32::from('u')))
            }
            'p' | 'P' if self.unicode => {
                let text = self.property_text()?;
                Ok(ClassAtom::Set(self.property_ranges(text)?))
            }
            _ => {
                self.index += 1;
                Ok(ClassAtom::Char(self.character_escape()))
            }
        }
    }
}

fn char_from(value: u32) -> char {
    char::from_u32(value).unwrap_or('\u{FFFD}')
}

/// Capturing groups in a pattern, and whether any is named.
fn count_groups(chars: &[char]) -> (usize, bool) {
    let (mut count, mut named, mut in_class, mut index) = (0, false, false, 0);
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 1,
            '[' => in_class = true,
            ']' => in_class = false,
            '(' if !in_class => {
                if chars.get(index + 1) != Some(&'?') {
                    count += 1;
                } else if chars.get(index + 2) == Some(&'<')
                    && !matches!(chars.get(index + 3), Some('=') | Some('!'))
                {
                    count += 1;
                    named = true;
                }
            }
            _ => {}
        }
        index += 1;
    }
    (count, named)
}

/// Replace every named-backreference placeholder (`usize::MAX - n`) with
/// `resolved[n]`, in one walk (its depth is bounded by [`MAX_GROUP_NESTING`]).
fn resolve_named_backrefs(node: &mut Node, resolved: &[CaptureTarget]) {
    match node {
        Node::BackRef(target) => {
            if let CaptureTarget::Single(index) = target
                && *index > usize::MAX - resolved.len()
            {
                *target = resolved[usize::MAX - *index].clone();
            }
        }
        Node::Group { body, .. } | Node::Look { body, .. } | Node::Repeat { body, .. } => {
            resolve_named_backrefs(body, resolved);
        }
        Node::Concat(nodes) | Node::Alt(nodes) => {
            for node in nodes {
                resolve_named_backrefs(node, resolved);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Compiler

/// Bind a flag to the instruction that consults it. A backtrack, a jump
/// into the middle of a group or a reversed lookbehind then always recovers
/// the same mode without pushing or undoing flag changes on the VM stack.
#[derive(Clone, Copy)]
enum ScopedAtom {
    Char(char),
    Class(usize),
    Any,
    LineStart,
    LineEnd,
    WordBoundary(bool),
}

enum Inst {
    Emoji {
        family: Families,
        width: usize,
        backward: bool,
        ignore_case: Option<bool>,
    },
    Scoped {
        atom: ScopedAtom,
        enabled: bool,
        backward: bool,
    },
    /// One character equal to `c` (canonicalized under `i`).
    Char {
        c: char,
        backward: bool,
    },
    Any {
        backward: bool,
    },
    Class {
        class: usize,
        backward: bool,
    },
    LineStart,
    LineEnd,
    WordBoundary {
        negated: bool,
    },
    /// Continue at `first`; on failure, at `second`.
    Split {
        first: usize,
        second: usize,
    },
    Jump(usize),
    Save(usize),
    /// Reset capture slots `from..to`.
    Clear {
        from: usize,
        to: usize,
    },
    /// Record the position at the start of an optional iteration.
    Mark(usize),
    /// Fail when the iteration begun at the marked position was empty.
    CheckProgress(usize),
    /// Set a counted loop's iteration counter to 0 (undoable).
    CounterReset(usize),
    /// The head of a counted loop: below `min` iterations the body is
    /// mandatory; from `min` up to `max` it is a greedy or lazy choice
    /// between `body` and `exit`; at `max` the loop exits.
    CountedLoop {
        counter: usize,
        min: usize,
        max: Option<usize>,
        greedy: bool,
        body: usize,
        exit: usize,
    },
    /// The end of a counted loop's iteration: once `min` iterations are
    /// done, an iteration that matched the empty string fails (ES2020
    /// 21.2.2.5.1 RepeatMatcher); otherwise count it (undoable).
    CounterStep {
        counter: usize,
        mark: usize,
        min: usize,
    },
    BackRef {
        group: CaptureTarget,
        backward: bool,
        ignore_case: Option<bool>,
    },
    /// Run the assertion at `body` (compiled in its direction) atomically,
    /// then continue at `next`.
    Look {
        negated: bool,
        body: usize,
        next: usize,
    },
    Match,
}

struct Compiler {
    program: Vec<Inst>,
    registers: usize,
    modifiers: GroupModifiers,
}

impl Compiler {
    fn push(&mut self, inst: Inst) -> usize {
        self.program.push(inst);
        self.program.len() - 1
    }

    fn atom(&mut self, atom: ScopedAtom, backward: bool) {
        use ScopedAtom as A;
        let mode = match atom {
            A::Char(_) | A::Class(_) | A::WordBoundary(_) => self.modifiers.ignore_case,
            A::Any => self.modifiers.dot_all,
            A::LineStart | A::LineEnd => self.modifiers.multiline,
        };
        // Keep ordinary programs on the existing literal, prefix and
        // repetition paths. Their guards stop at a locally modified atom.
        let inst = match (mode, atom) {
            (Some(enabled), _) => Inst::Scoped {
                atom,
                enabled,
                backward,
            },
            (_, A::Char(c)) => Inst::Char { c, backward },
            (_, A::Class(class)) => Inst::Class { class, backward },
            (_, A::Any) => Inst::Any { backward },
            (_, A::LineStart) => Inst::LineStart,
            (_, A::LineEnd) => Inst::LineEnd,
            (_, A::WordBoundary(negated)) => Inst::WordBoundary { negated },
        };
        self.push(inst);
    }

    fn emit(&mut self, node: &Node, backward: bool) -> Result<(), String> {
        if self.program.len() > MAX_PROGRAM_LEN {
            return Err("Regular expression too large".to_string());
        }
        match node {
            Node::Empty => {}
            Node::Char(c) => self.atom(ScopedAtom::Char(*c), backward),
            Node::Any => self.atom(ScopedAtom::Any, backward),
            Node::Class(class) => self.atom(ScopedAtom::Class(*class), backward),
            Node::Emoji(family, width) => {
                self.push(Inst::Emoji {
                    family: *family,
                    width: *width,
                    backward,
                    ignore_case: self.modifiers.ignore_case,
                });
            }
            Node::LineStart => self.atom(ScopedAtom::LineStart, backward),
            Node::LineEnd => self.atom(ScopedAtom::LineEnd, backward),
            Node::WordBoundary { negated } => {
                self.atom(ScopedAtom::WordBoundary(*negated), backward);
            }
            Node::Group {
                index: Some(index),
                body,
                ..
            } => {
                let (open, close) = if backward {
                    (index * 2 + 1, index * 2)
                } else {
                    (index * 2, index * 2 + 1)
                };
                self.push(Inst::Save(open));
                self.emit(body, backward)?;
                self.push(Inst::Save(close));
            }
            Node::Group {
                index: None,
                body,
                modifiers,
            } => {
                let outer = self.modifiers;
                self.modifiers = GroupModifiers {
                    ignore_case: modifiers.ignore_case.or(outer.ignore_case),
                    multiline: modifiers.multiline.or(outer.multiline),
                    dot_all: modifiers.dot_all.or(outer.dot_all),
                };
                self.emit(body, backward)?;
                self.modifiers = outer;
            }
            Node::Look {
                ahead,
                negated,
                body,
            } => {
                let look = self.push(Inst::Match);
                let body_start = self.program.len();
                self.emit(body, !ahead)?;
                self.push(Inst::Match);
                let next = self.program.len();
                self.program[look] = Inst::Look {
                    negated: *negated,
                    body: body_start,
                    next,
                };
            }
            Node::BackRef(group) => {
                self.push(Inst::BackRef {
                    group: group.clone(),
                    backward,
                    ignore_case: self.modifiers.ignore_case,
                });
            }
            Node::Concat(nodes) => {
                if backward {
                    for node in nodes.iter().rev() {
                        self.emit(node, backward)?;
                    }
                } else {
                    for node in nodes {
                        self.emit(node, backward)?;
                    }
                }
            }
            Node::Alt(alternatives) => {
                let mut exits = Vec::new();
                for (position, alternative) in alternatives.iter().enumerate() {
                    if position + 1 == alternatives.len() {
                        self.emit(alternative, backward)?;
                        break;
                    }
                    let split = self.push(Inst::Match);
                    let first = self.program.len();
                    self.emit(alternative, backward)?;
                    exits.push(self.push(Inst::Match));
                    let second = self.program.len();
                    self.program[split] = Inst::Split { first, second };
                }
                let end = self.program.len();
                for exit in exits {
                    self.program[exit] = Inst::Jump(end);
                }
            }
            Node::Repeat {
                body,
                min,
                max,
                greedy,
                groups,
            } => self.repeat(body, *min, *max, *greedy, *groups, backward)?,
        }
        Ok(())
    }

    /// `body{min,max}` as one copy of the body in a loop over a counter
    /// register, for counts too large to unroll. The counter and the
    /// iteration mark are registers, so backtracking undoes them.
    fn counted_repeat(
        &mut self,
        body: &Node,
        min: u32,
        max: Option<u32>,
        greedy: bool,
        clear: Option<Inst>,
        backward: bool,
    ) -> Result<(), String> {
        let (counter, mark) = (self.registers, self.registers + 1);
        self.registers += 2;
        let min = min as usize;
        self.push(Inst::CounterReset(counter));
        let head = self.push(Inst::Match);
        let body_start = self.push(Inst::Mark(mark));
        if let Some(Inst::Clear { from, to }) = clear {
            self.push(Inst::Clear { from, to });
        }
        self.emit(body, backward)?;
        self.push(Inst::CounterStep { counter, mark, min });
        self.push(Inst::Jump(head));
        let exit = self.program.len();
        self.program[head] = Inst::CountedLoop {
            counter,
            min,
            max: max.map(|max| max as usize),
            greedy,
            body: body_start,
            exit,
        };
        Ok(())
    }

    fn repeat(
        &mut self,
        body: &Node,
        min: u32,
        max: Option<u32>,
        greedy: bool,
        (first_group, end_group): (usize, usize),
        backward: bool,
    ) -> Result<(), String> {
        let clear = (first_group < end_group).then_some(Inst::Clear {
            from: first_group * 2,
            to: end_group * 2,
        });
        if min > MAX_UNROLLED_REPEAT || max.is_some_and(|max| max > MAX_UNROLLED_REPEAT) {
            return self.counted_repeat(body, min, max, greedy, clear, backward);
        }
        let iteration = |compiler: &mut Self| -> Result<(), String> {
            if let Some(Inst::Clear { from, to }) = clear {
                compiler.push(Inst::Clear { from, to });
            }
            compiler.emit(body, backward)
        };
        for _ in 0..min {
            iteration(self)?;
            if self.program.len() > MAX_PROGRAM_LEN {
                return Err("Regular expression too large".to_string());
            }
        }
        let split_to = |first: usize, second: usize| {
            if greedy {
                Inst::Split { first, second }
            } else {
                Inst::Split {
                    first: second,
                    second: first,
                }
            }
        };
        match max {
            None => {
                let register = self.registers;
                self.registers += 1;
                let head = self.push(Inst::Match);
                let body_start = self.program.len();
                self.push(Inst::Mark(register));
                iteration(self)?;
                self.push(Inst::CheckProgress(register));
                self.push(Inst::Jump(head));
                let exit = self.program.len();
                self.program[head] = split_to(body_start, exit);
            }
            Some(max) => {
                let mut splits = Vec::new();
                for _ in min..max {
                    let register = self.registers;
                    self.registers += 1;
                    let split = self.push(Inst::Match);
                    splits.push((split, self.program.len()));
                    self.push(Inst::Mark(register));
                    iteration(self)?;
                    self.push(Inst::CheckProgress(register));
                    if self.program.len() > MAX_PROGRAM_LEN {
                        return Err("Regular expression too large".to_string());
                    }
                }
                let exit = self.program.len();
                for (split, body_start) in splits {
                    self.program[split] = split_to(body_start, exit);
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Engine selection

/// Borrowed cached WTF-8 byte regex or one-shot uncached fallback when a
/// cached pattern's WTF-8 expansion exceeds the RegExp cache caps (bd-ufeaw).
enum Wtf8RegexRef<'a> {
    Borrowed(&'a regex::bytes::Regex),
    Owned(regex::bytes::Regex),
}

impl std::ops::Deref for Wtf8RegexRef<'_> {
    type Target = regex::bytes::Regex;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(regex) => regex,
            Self::Owned(regex) => regex,
        }
    }
}

/// A greedy run of one ASCII range with optional literal delimiters. Derive
/// this from the compiled pattern's translation, not from JS escape spelling.
/// No alternate search may retain subject text or per-match offsets.
struct AsciiRun {
    before: Box<[u8]>,
    after: Box<[u8]>,
    low: u8,
    width: u8,
    min: usize,
    max: usize,
}

impl AsciiRun {
    fn compile(automaton: &AutomatonRegExp) -> Option<Box<Self>> {
        use regex_syntax::hir::{Class, HirKind};

        let source = automaton.utf8.as_str();
        if automaton.cache_limits.is_none()
            || source.len() > 256
            || automaton.flags.contains(['i', 'v', 'g', 'y'])
            || automaton.utf8.captures_len() != 1
        {
            return None;
        }
        let hir = regex_syntax::ParserBuilder::new()
            .multi_line(automaton.flags.contains('m'))
            .dot_matches_new_line(automaton.flags.contains('s'))
            .build()
            .parse(source)
            .ok()?;
        let parts = match hir.kind() {
            HirKind::Concat(parts) => parts.as_slice(),
            _ => std::slice::from_ref(&hir),
        };
        let (first, tail) = parts.split_first()?;
        let (before, parts) = if let HirKind::Literal(lit) = first.kind() {
            (lit.0.as_ref(), tail)
        } else {
            (&[][..], parts)
        };
        let (run, rest) = parts.split_first()?;
        let HirKind::Repetition(rep) = run.kind() else {
            return None;
        };
        let after = match rest {
            [] => &[][..],
            [last] => {
                let HirKind::Literal(lit) = last.kind() else {
                    return None;
                };
                lit.0.as_ref()
            }
            _ => return None,
        };
        if !rep.greedy
            || (before.is_empty() && rep.min == 0)
            || !before.is_ascii()
            || !after.is_ascii()
        {
            return None;
        }
        let (low, high) = match rep.sub.kind() {
            HirKind::Literal(lit) if lit.0.len() == 1 => (lit.0[0], lit.0[0]),
            HirKind::Class(Class::Unicode(class)) if class.is_ascii() => {
                let [range] = class.ranges() else { return None };
                (range.start() as u8, range.end() as u8)
            }
            HirKind::Class(Class::Bytes(class)) if class.is_ascii() => {
                let [range] = class.ranges() else { return None };
                (range.start(), range.end())
            }
            _ => return None,
        };
        // If a suffix can start inside the run then a failed greedy match
        // may succeed by giving a byte back. Leave that to the automaton.
        if !high.is_ascii()
            || after
                .first()
                .is_some_and(|byte| (low..=high).contains(byte))
        {
            return None;
        }
        Some(Box::new(Self {
            before: before.into(),
            after: after.into(),
            low,
            width: high - low,
            min: rep.min as usize,
            max: rep.max.map_or(usize::MAX, |n| n as usize),
        }))
    }

    #[inline]
    fn accepts(&self, byte: u8) -> bool {
        byte.wrapping_sub(self.low) <= self.width
    }

    /// Outer None asks for a full search. Bound failed starts even for
    /// overlapping prefixes and long, nearly matching class runs.
    fn search(&self, text: &str) -> Option<Option<(usize, usize)>> {
        let bytes = text.as_bytes();
        let mut start = 0;
        for _ in 0..8 {
            let skip = if let Some(first) = self.before.first() {
                bytes[start..].iter().position(|byte| byte == first)
            } else {
                bytes[start..].iter().position(|&byte| self.accepts(byte))
            };
            let Some(skip) = skip else { return Some(None) };
            start += skip;
            if let Some(rest) = bytes[start..].strip_prefix(self.before.as_ref()) {
                let limit = rest.len().min(self.max);
                let mut n = 0;
                while n < limit && self.accepts(rest[n]) {
                    n += 1;
                }
                if n >= self.min && rest[n..].starts_with(&self.after) {
                    return Some(Some((
                        start,
                        start + self.before.len() + n + self.after.len(),
                    )));
                }
            }
            start += 1;
        }
        None
    }
}

#[derive(Default)]
struct AlternateMatchers {
    wtf8: std::cell::OnceCell<Result<regex::bytes::Regex, Wtf8CompileError>>,
    ascii_exec: std::cell::OnceCell<bool>,
    test_run: std::cell::OnceCell<Option<Box<AsciiRun>>>,
}

/// Compiled `regex` automaton with an on-demand WTF-8 byte matcher for
/// Unicode (`u`/`v`) subjects that contain unpaired UTF-16 surrogates
/// (bd-ufeaw).
pub(super) struct AutomatonRegExp {
    utf8: Regex,
    pattern: String,
    flags: String,
    /// `(program_bytes, dfa_bytes)` enforced on the cached WTF-8 automaton so
    /// a cached entry cannot lazily retain a larger DFA than the RegExp cache
    /// budget allows.
    cache_limits: Option<(usize, usize)>,
    alternate: AlternateMatchers,
}

/// A native syntax diagnostic can contain the entire expanded pattern. Cache
/// only its kind so a rejected automaton cannot retain that unbounded text.
#[derive(Clone, Copy, Debug)]
enum Wtf8CompileError {
    SizeLimit(usize),
    TranslationRejected,
}

impl AutomatonRegExp {
    pub(super) fn new(
        utf8: Regex,
        pattern: String,
        flags: String,
        cache_limits: Option<(usize, usize)>,
    ) -> Self {
        Self {
            utf8,
            pattern,
            flags,
            cache_limits,
            alternate: AlternateMatchers::default(),
        }
    }

    /// An exec match wholly inside an ASCII run is invariant when the
    /// surrounding non-ASCII runs change representation. In particular,
    /// turning a pair into one scalar or a lone surrogate into U+FFFD cannot
    /// introduce a start, remove a start, or change any capture. Empty
    /// matches and positional assertions would invalidate this argument.
    fn proves_ascii_exec(&self) -> bool {
        use regex_syntax::hir::{Class, HirKind};

        let translated = self.utf8.as_str();
        // Only analyze bounded, cached translations, and only on first use
        // with a subject that would otherwise need encoding.
        if self.cache_limits.is_none()
            || translated.len() > super::REGEXP_CACHE_MAX_PATTERN_BYTES
            || self.pattern.len() > super::REGEXP_CACHE_MAX_PATTERN_BYTES
            || self.flags.contains(['i', 'v'])
        {
            return false;
        }
        let Ok(hir) = regex_syntax::ParserBuilder::new()
            .multi_line(self.flags.contains('m'))
            .dot_matches_new_line(self.flags.contains('s'))
            .build()
            .parse(translated)
        else {
            return false;
        };
        if hir.properties().minimum_len().unwrap_or(0) == 0 {
            return false;
        }
        let mut pending = vec![&hir];
        while let Some(node) = pending.pop() {
            match node.kind() {
                HirKind::Literal(literal) if !literal.0.is_ascii() => return false,
                HirKind::Class(Class::Unicode(class)) if !class.is_ascii() => return false,
                HirKind::Class(Class::Bytes(class)) if !class.is_ascii() => return false,
                HirKind::Look(_) => return false,
                _ => pending.extend(node.kind().subs()),
            }
        }
        // The scalar translation of a Unicode pattern can omit surrogate
        // alternatives that the WTF-8 translation retains.
        !self.flags.contains('u')
            || super::regexp_syntax::js_pattern_to_rust_wtf8(&self.pattern, &self.flags)
                == translated
    }

    fn build_wtf8_regex(
        &self,
        limits: Option<(usize, usize)>,
    ) -> Result<regex::bytes::Regex, Wtf8CompileError> {
        let translated = super::regexp_syntax::js_pattern_to_rust_wtf8(&self.pattern, &self.flags);
        let mut builder = regex::bytes::RegexBuilder::new(&translated);
        builder
            .case_insensitive(self.flags.contains('i'))
            .multi_line(self.flags.contains('m'))
            .dot_matches_new_line(self.flags.contains('s'))
            .unicode(true);
        if let Some((program_bytes, dfa_bytes)) = limits {
            builder.size_limit(program_bytes).dfa_size_limit(dfa_bytes);
        }
        builder.build().map_err(|error| match error {
            regex::Error::CompiledTooBig(limit) => Wtf8CompileError::SizeLimit(limit),
            _ => Wtf8CompileError::TranslationRejected,
        })
    }

    fn wtf8_regex(&self) -> Result<Wtf8RegexRef<'_>, InterpreterError> {
        match self
            .alternate
            .wtf8
            .get_or_init(|| self.build_wtf8_regex(self.cache_limits))
        {
            Ok(cached) => Ok(Wtf8RegexRef::Borrowed(cached)),
            Err(Wtf8CompileError::SizeLimit(_)) if self.cache_limits.is_some() => {
                // The UTF-8 cache entry fit its caps but its WTF-8 expansion
                // did not. Preserve the existing bounded, one-shot retry.
                self.build_wtf8_regex(None)
                    .map(Wtf8RegexRef::Owned)
                    .map_err(|error| wtf8_compile_error(&error))
            }
            Err(error) => Err(wtf8_compile_error(error)),
        }
    }
}

#[derive(Clone)]
pub(super) enum CompiledRegExp {
    // Regex::clone shares compiled code but creates a fresh search pool.
    // Keep the bounded lazy DFA warm across calls on this interpreter.
    // Subject, captures and lastIndex stay with the individual operation.
    Automaton(Rc<AutomatonRegExp>),
    Backtracking(Rc<BacktrackRegExp>),
}

impl CompiledRegExp {
    pub(super) fn permits_ascii_exec_projection(&self) -> bool {
        match self {
            Self::Automaton(automaton) => *automaton
                .alternate
                .ascii_exec
                .get_or_init(|| automaton.proves_ascii_exec()),
            Self::Backtracking(_) => false,
        }
    }

    pub(super) fn automaton(utf8: Regex, pattern: &str, flags: &str) -> Self {
        Self::Automaton(Rc::new(AutomatonRegExp::new(
            utf8,
            pattern.to_string(),
            flags.to_string(),
            None,
        )))
    }

    pub(super) fn automaton_with_cache_limits(
        utf8: Regex,
        pattern: &str,
        flags: &str,
        max_program_bytes: usize,
        max_dfa_bytes: usize,
    ) -> Self {
        Self::Automaton(Rc::new(AutomatonRegExp::new(
            utf8,
            pattern.to_string(),
            flags.to_string(),
            Some((max_program_bytes, max_dfa_bytes)),
        )))
    }

    /// Group names by group number; group 0 (the whole match) has none.
    pub(super) fn group_names(&self) -> Vec<Option<String>> {
        match self {
            Self::Automaton(automaton) => automaton
                .utf8
                .capture_names()
                .map(|name| name.map(str::to_string))
                .collect(),
            Self::Backtracking(regexp) => regexp.group_names().to_vec(),
        }
    }

    pub(super) fn is_match(&self, text: &str) -> Result<bool, InterpreterError> {
        match self {
            Self::Automaton(automaton) => Ok(automaton.utf8.is_match(text)),
            Self::Backtracking(regexp) => regexp.is_match(text).map_err(budget_error),
        }
    }

    /// Invoked only after a RegExp.test cache hit. The ordinary first use,
    /// lastIndex, capture and encoded-input paths keep their existing search.
    pub(super) fn find_cached_test_span(
        &self,
        text: &str,
    ) -> Result<Option<Option<(usize, usize)>>, InterpreterError> {
        if text.len() <= 256
            && let Self::Automaton(automaton) = self
            && let Some(run) = automaton
                .alternate
                .test_run
                .get_or_init(|| AsciiRun::compile(automaton))
            && let Some(span) = run.search(text)
        {
            return Ok(Some(span));
        }
        self.find_single_span_at(text, 0, false)
    }

    /// Fast zero-capture-group match at or after byte offset `start`.
    /// Returns `Ok(Some(Some((from, to))))` on match, `Ok(Some(None))` on
    /// definite non-match, or `Ok(None)` when the pattern has capture groups
    /// or uses the backtracking engine (caller falls back to `captures_at`).
    pub(super) fn find_single_span_at(
        &self,
        text: &str,
        start: usize,
        sticky: bool,
    ) -> Result<Option<Option<(usize, usize)>>, InterpreterError> {
        match self {
            Self::Automaton(automaton) if automaton.utf8.captures_len() == 1 => {
                let Some(matched) = automaton.utf8.find_at(text, start) else {
                    return Ok(Some(None));
                };
                if sticky && matched.start() != start {
                    return Ok(Some(None));
                }
                Ok(Some(Some((matched.start(), matched.end()))))
            }
            _ => Ok(None),
        }
    }

    /// The first match at or after byte offset `start` (only at `start` when
    /// `sticky`), as byte spans.
    pub(super) fn captures_at(
        &self,
        text: &str,
        start: usize,
        sticky: bool,
    ) -> Result<Option<Captures>, InterpreterError> {
        match self {
            Self::Automaton(automaton) => {
                let regex = &automaton.utf8;
                if regex.captures_len() == 1 {
                    let Some(matched) = regex.find_at(text, start) else {
                        return Ok(None);
                    };
                    if sticky && matched.start() != start {
                        return Ok(None);
                    }
                    return Ok(Some(vec![Some((matched.start(), matched.end()))]));
                }
                let Some(captures) = regex.captures_at(text, start) else {
                    return Ok(None);
                };
                let spans: Captures = captures
                    .iter()
                    .map(|group| group.map(|group| (group.start(), group.end())))
                    .collect();
                if sticky && spans[0].is_some_and(|(from, _)| from != start) {
                    return Ok(None);
                }
                Ok(Some(spans))
            }
            Self::Backtracking(regexp) => {
                let input = PreparedInput::new(text);
                regexp
                    .exec_at(&input, input.char_index_at_byte(start), sticky)
                    .map_err(budget_error)
            }
        }
    }

    /// Match over a prepared [`RegExpInput`], using the WTF-8 byte automaton
    /// when `input` carries Unicode lone surrogates (bd-ufeaw).
    pub(super) fn captures_at_input(
        &self,
        _subject: &JsString,
        input: &RegExpInput<'_>,
        start: usize,
        sticky: bool,
    ) -> Result<Option<Captures>, InterpreterError> {
        if let Some(text) = input.utf8_text() {
            return self.captures_at(text, start, sticky);
        }
        if let Self::Backtracking(regexp) = self {
            let prepared = PreparedInput::from_input(input);
            return regexp
                .exec_at(&prepared, prepared.char_index_at_byte(start), sticky)
                .map_err(budget_error);
        }
        if let Self::Automaton(automaton) = self {
            let regex = automaton.wtf8_regex()?;
            let bytes = input.as_bytes();
            if regex.captures_len() == 1 {
                let Some(matched) = regex.find_at(bytes, start) else {
                    return Ok(None);
                };
                if sticky && matched.start() != start {
                    return Ok(None);
                }
                return Ok(Some(vec![Some((matched.start(), matched.end()))]));
            }
            let Some(captures) = regex.captures_at(bytes, start) else {
                return Ok(None);
            };
            let spans: Captures = captures
                .iter()
                .map(|group| group.map(|group| (group.start(), group.end())))
                .collect();
            if sticky && spans[0].is_some_and(|(from, _)| from != start) {
                return Ok(None);
            }
            return Ok(Some(spans));
        }
        unreachable!("both native RegExp matchers handled above")
    }

    /// The matches of a global exec loop over `text` (ES2020 21.2.5.8 and
    /// 21.2.5.6 step 8): each search starts where the previous match ended,
    /// or one character further after an empty match (AdvanceStringIndex).
    ///
    /// Bounded (franken_engine#2): the backtracking searches share one step
    /// budget, and every retained capture vector is charged to `budget`
    /// before it is kept, so a pattern with many groups over a long input
    /// stops with [`GlobalMatchError::Retention`] instead of building an
    /// unbounded match matrix. `retention` drops the groups a caller never
    /// reads.
    pub(super) fn all_captures(
        &self,
        text: &str,
        retention: CaptureRetention,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<Captures>, GlobalMatchError> {
        let mut all: Vec<Captures> = Vec::new();
        let mut keep = |all: &mut Vec<Captures>, spans: Captures| {
            if retention == CaptureRetention::WholeMatchExceptLast
                && let Some(previous) = all.last_mut()
                && previous.len() > 1
            {
                budget.release(RetentionBudget::captures_bytes(previous.len()));
                *previous = vec![previous[0]];
                budget.charge(RetentionBudget::captures_bytes(1))?;
            }
            budget.charge(RetentionBudget::captures_bytes(spans.len()))?;
            all.push(spans);
            Ok::<(), GlobalMatchError>(())
        };
        match self {
            Self::Automaton(automaton) if automaton.utf8.captures_len() == 1 => {
                let regex = &automaton.utf8;
                let mut at = 0;
                while at <= text.len() {
                    let Some(matched) = regex.find_at(text, at) else {
                        break;
                    };
                    let (from, to) = (matched.start(), matched.end());
                    at = if from == to {
                        to + text[to..].chars().next().map_or(1, char::len_utf8)
                    } else {
                        to
                    };
                    keep(&mut all, vec![Some((from, to))])?;
                }
            }
            Self::Automaton(automaton) => {
                let regex = &automaton.utf8;
                let mut at = 0;
                while at <= text.len() {
                    let Some(captures) = regex.captures_at(text, at) else {
                        break;
                    };
                    let spans: Captures = captures
                        .iter()
                        .map(|group| group.map(|group| (group.start(), group.end())))
                        .collect();
                    let Some((from, to)) = spans[0] else {
                        break;
                    };
                    at = if from == to {
                        to + text[to..].chars().next().map_or(1, char::len_utf8)
                    } else {
                        to
                    };
                    keep(&mut all, spans)?;
                }
            }
            Self::Backtracking(regexp) => {
                return regexp.all_captures(&PreparedInput::new(text), retention, budget);
            }
        }
        Ok(all)
    }

    /// Global capture loop over a prepared [`RegExpInput`], using the WTF-8
    /// byte automaton when `input` carries Unicode lone surrogates (bd-ufeaw).
    pub(super) fn all_captures_input(
        &self,
        _subject: &JsString,
        input: &RegExpInput<'_>,
        retention: CaptureRetention,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<Captures>, GlobalMatchError> {
        if let Some(text) = input.utf8_text() {
            return self.all_captures(text, retention, budget);
        }
        if let Self::Backtracking(regexp) = self {
            return regexp.all_captures(&PreparedInput::from_input(input), retention, budget);
        }
        if let Self::Automaton(automaton) = self {
            let regex = automaton
                .wtf8_regex()
                .map_err(GlobalMatchError::Interpreter)?;
            let bytes = input.as_bytes();
            let mut all: Vec<Captures> = Vec::new();
            let mut keep = |all: &mut Vec<Captures>, spans: Captures| {
                if retention == CaptureRetention::WholeMatchExceptLast
                    && let Some(previous) = all.last_mut()
                    && previous.len() > 1
                {
                    budget.release(RetentionBudget::captures_bytes(previous.len()));
                    *previous = vec![previous[0]];
                    budget.charge(RetentionBudget::captures_bytes(1))?;
                }
                budget.charge(RetentionBudget::captures_bytes(spans.len()))?;
                all.push(spans);
                Ok::<(), GlobalMatchError>(())
            };
            let mut at = 0usize;
            if regex.captures_len() == 1 {
                while at <= bytes.len() {
                    let Some(matched) = regex.find_at(bytes, at) else {
                        break;
                    };
                    let (from, to) = (matched.start(), matched.end());
                    at = if from == to {
                        next_code_point_byte_offset(bytes, to)
                    } else {
                        to
                    };
                    keep(&mut all, vec![Some((from, to))])?;
                }
            } else {
                while at <= bytes.len() {
                    let Some(captures) = regex.captures_at(bytes, at) else {
                        break;
                    };
                    let spans: Captures = captures
                        .iter()
                        .map(|group| group.map(|group| (group.start(), group.end())))
                        .collect();
                    let Some((from, to)) = spans[0] else {
                        break;
                    };
                    at = if from == to {
                        next_code_point_byte_offset(bytes, to)
                    } else {
                        to
                    };
                    keep(&mut all, spans)?;
                }
            }
            return Ok(all);
        }
        unreachable!("both native RegExp matchers handled above")
    }
}

/// The original pattern was already accepted. A byte-automaton size refusal
/// remains a resource error; a translation rejection is an internal error, not
/// an ordinary no-match or permission to use a lossy subject.
fn wtf8_compile_error(error: &Wtf8CompileError) -> InterpreterError {
    match error {
        Wtf8CompileError::SizeLimit(limit) => InterpreterError::RangeError {
            message: format!(
                "RegExp WTF-8 compilation exceeded its native size limit of {limit} bytes"
            ),
        },
        Wtf8CompileError::TranslationRejected => InterpreterError::InternalError {
            details: "RegExp WTF-8 translation was rejected by the native matcher".to_string(),
        },
    }
}

/// A search stopped by its step budget is a RangeError in the guest.
fn budget_error(error: BacktrackError) -> InterpreterError {
    match error {
        BacktrackError::StepBudget => InterpreterError::RangeError {
            message: "RegExp matching exceeded its backtracking step budget".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::regexp_input::RegExpInput;
    use super::super::{InterpreterConfig, InterpreterCore};
    use super::{
        BacktrackError, BacktrackRegExp, CaptureRetention, CaptureTarget, CompiledRegExp,
        GlobalMatchError, Inst, MAX_GLOBAL_MATCH_RETAINED_BYTES, MAX_GROUP_NESTING, PreparedInput,
        RetentionBudget,
    };
    use crate::js_string::JsString;
    use std::rc::Rc;

    fn unbounded() -> RetentionBudget {
        RetentionBudget::new(u64::MAX)
    }

    #[test]
    fn cached_test_span_matches_the_translated_automaton_at_every_start() {
        let core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "test-span");
        for pattern in [
            r"item:\d+;",
            r"\d+",
            r"[a-b]{1,3}0",
            r"aa[0-9]*!",
            r"0b+",
            r"a[0-9]{2,4}b",
            r"aa[0-9]+aa",
            r"[0-9]+!",
        ] {
            let compiled = core.compile_regexp_pattern(pattern, "").unwrap();
            let CompiledRegExp::Automaton(machine) = &compiled else {
                panic!("unexpected backtracking for {pattern}");
            };
            assert!(machine.alternate.test_run.get().is_none());
            let check = |text: &str| {
                let expected = machine.utf8.find(text).map(|m| (m.start(), m.end()));
                assert_eq!(
                    compiled.find_cached_test_span(text).unwrap(),
                    Some(expected),
                    "/{pattern}/ on {text:?}"
                );
            };
            for text in [
                "",
                "項item:１２;item:32;🦀",
                "item:42xitem:81;",
                "aa1aa2aa",
                "aaa!",
                "a12345ba1234b",
                "00000000000000000!",
                "a🙂2!",
                "a\0b1!",
            ] {
                check(text);
            }
            let run = machine
                .alternate
                .test_run
                .get()
                .unwrap()
                .as_ref()
                .unwrap_or_else(|| panic!("missing projection for {pattern}"));
            // Exhaust short strings, including overlapping starts and ends.
            for mut word in 0..5_usize.pow(5) {
                let mut bytes = [0; 5];
                for byte in &mut bytes {
                    *byte = b"ab01!"[word % 5];
                    word /= 5;
                }
                let text = std::str::from_utf8(&bytes).unwrap();
                let result = run.search(text).expect("short search must finish");
                assert_eq!(
                    result,
                    machine.utf8.find(text).map(|m| (m.start(), m.end())),
                    "/{pattern}/ on {text:?}"
                );
            }
        }
    }

    #[test]
    fn cached_test_span_bails_out_without_skipping_late_or_ambiguous_matches() {
        let core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "test-fallback");
        for (pattern, flags, text) in [
            (r"[0-9]+1", "", "321"),
            (r"[0-9]+?", "", "421"),
            (r"[0-9]*", "", ""),
            (r"\w+", "", "__0"),
            (r"^ab\d+$", "", "ab12"),
            (r"ab(\d+)", "", "ab9"),
            (r"ab\d+", "i", "AB2"),
            (r"ab\d+", "y", "ab2"),
            (r"ab\d+", "g", "ab2"),
            (r"é[0-9]+!", "", "é9!"),
            (r"[α-ω]+", "u", "βγ"),
            (r"(a)\1", "", "aa"),
        ] {
            let compiled = core.compile_regexp_pattern(pattern, flags).unwrap();
            assert_eq!(
                compiled.find_cached_test_span(text).unwrap(),
                compiled.find_single_span_at(text, 0, false).unwrap()
            );
            if let CompiledRegExp::Automaton(machine) = compiled {
                assert!(
                    matches!(machine.alternate.test_run.get(), Some(None)),
                    "/{pattern}/{flags}"
                );
            }
        }
        let compiled = core.compile_regexp_pattern(r"id[0-9]+!", "u").unwrap();
        let CompiledRegExp::Automaton(machine) = &compiled else {
            panic!("expected automaton")
        };
        let long = format!("{}id2!", "x".repeat(253));
        assert_eq!(
            compiled.find_cached_test_span(&long).unwrap(),
            Some(Some((253, 257)))
        );
        assert!(machine.alternate.test_run.get().is_none());
        let late = "iiiiiiiiid2!";
        assert_eq!(
            compiled.find_cached_test_span(late).unwrap(),
            Some(Some((8, 12)))
        );
        let run = machine.alternate.test_run.get().unwrap().as_ref().unwrap();
        assert!(run.search(late).is_none());
        assert_eq!(run.search("日id30!"), Some(Some((3, 8))));
        assert_eq!(run.search("id９!"), Some(None));
    }

    /// exec at 0 as (match index in UTF-16 units, captured strings).
    fn exec(pattern: &str, flags: &str, text: &str) -> Option<(usize, Vec<Option<String>>)> {
        let (index, captures) = exec_string(pattern, flags, &JsString::from(text))?;
        Some((
            index,
            captures
                .into_iter()
                .map(|capture| capture.map(|text| text.as_utf8_projection().to_string()))
                .collect(),
        ))
    }

    #[test]
    fn v_sets_in_assertions_preserve_alternatives_and_code_units() {
        let (index, captures) = exec(r"(?<=(\p{RGI_Emoji}))!", "v", "a👍🏿!").unwrap();
        assert_eq!(index, 5);
        assert_eq!(captures[1].as_deref(), Some("👍🏿"));
        let (_, captures) = exec(r"^(\p{RGI_Emoji})(\p{Emoji_Modifier})$", "v", "👍🏿").unwrap();
        assert_eq!(captures[1].as_deref(), Some("👍"));
        assert_eq!(captures[2].as_deref(), Some("🏿"));
        let (_, captures) = exec_string(
            r"(?<=([\p{Cs}\q{ok}]))!",
            "v",
            &JsString::from_code_units(&[0xD800, 0x21]),
        )
        .unwrap();
        assert_eq!(captures[1], Some(JsString::from_code_units(&[0xD800])));
        for (pattern, text, expected) in [
            (r"^(\p{RGI_Emoji})\1$", "🇺🇸🇺🇸", true),
            (r"(?<=\p{RGI_Emoji_ZWJ_Sequence})!", "😀‍😀!", false),
            (r"(?<=\p{RGI_Emoji_ZWJ_Sequence})!", "🏳️‍🌈!", true),
            (
                r"^(?=[\p{RGI_Emoji}--\p{Basic_Emoji}])\p{RGI_Emoji}$",
                "👍🏾",
                true,
            ),
            (
                r"^(?=[\p{RGI_Emoji}--\p{Basic_Emoji}])\p{RGI_Emoji}$",
                "👍",
                false,
            ),
            (r"^(?i:(\p{Basic_Emoji}))\1$", "ⓜ️ⓜ️", true),
            (r"^(?i:(\p{Basic_Emoji}))\1$", "ⓜ️Ⓜ️", false),
            (r"^(?=[[a-z]--[a-j]])(.)\1$", "xx", true),
            (r"^(?=[[a-z]--[a-j]])(.)\1$", "aa", false),
            (r"^(?=[\q{ab|a|x}])([\q{ab|a}])\1$", "abab", true),
            (r"^(?=a)[\q{xy|}]a$", "a", true),
        ] {
            assert_eq!(
                exec(pattern, "v", text).is_some(),
                expected,
                "{pattern} {text}"
            );
        }
    }

    fn exec_string(
        pattern: &str,
        flags: &str,
        text: &JsString,
    ) -> Option<(usize, Vec<Option<JsString>>)> {
        let regexp = BacktrackRegExp::new(pattern, flags)
            .unwrap_or_else(|error| panic!("/{pattern}/{flags}: {error}"));
        let input = RegExpInput::new(text, flags.contains('u') || flags.contains('v'));
        let spans = regexp
            .exec_at(&PreparedInput::from_input(&input), 0, flags.contains('y'))
            .expect("within budget")?;
        let core = InterpreterCore::new(
            InterpreterConfig::quickjs_defaults(),
            "regexp-backtrack-units",
        );
        let groups = spans
            .iter()
            .map(|span| {
                span.map(|(from, to)| {
                    core.decode_regexp_span(text, &input, from, to)
                        .expect("capture decoding within budget")
                })
            })
            .collect();
        Some((
            spans[0].map_or(0, |(from, _)| input.unit_index(from)),
            groups,
        ))
    }

    fn groups(values: &[Option<&str>]) -> Vec<Option<String>> {
        values
            .iter()
            .map(|value| value.map(str::to_string))
            .collect()
    }

    #[test]
    fn scoped_flags_follow_the_atom_through_backtracking_and_reversed_assertions() {
        assert_eq!(
            exec(r"(?<=((?i:ab)))(?<mid>c)(?i:\1)\k<mid>", "d", "AbcaBc"),
            Some((2, groups(&[Some("caBc"), Some("Ab"), Some("c")]))),
        );
        assert_eq!(
            exec(r"(?i:(a|ab)+)(?-i:\1)$", "", "ABAB"),
            Some((0, groups(&[Some("ABAB"), Some("AB")]))),
        );
        for (pattern, flags, text, expected) in [
            ("^(?is:A.(?-is:b.)(?i:c))D$", "", "a\nbxCD", true),
            ("^(?is:A.(?-is:b.)(?i:c))D$", "", "a\nb\nCD", false),
            ("^(?is:A.(?-is:b.)(?i:c))D$", "", "a\nbxCd", false),
            ("(?m-:^Ab$)", "", "\u{2028}Ab\r", true),
            ("(?-m:^Ab$)", "m", "\nAb\n", false),
            (r"(?i:\b\w\b)", "u", "ſ", true),
            (r"(?i:\B\W\B)", "u", "K", false),
            (r"(?i:[\W])", "u", "K", false),
            (r"(?-i:\W)", "iu", "ſ", true),
            (r"\b(?-i:ſ)\b", "iu", "ſ", true),
            (r"(?i-:\W)", "", "K", true),
            (r"(?i:\P{Lu})", "u", "Z", true),
            (r"(?i:\P{Lu})", "v", "Z", false),
            (r"(?i:\p{Lu})(?-i:\p{Lu})", "v", "zz", false),
            (r"(a)(?-i:\1)", "i", "aA", false),
            (r"(a)(?i-:\1)", "", "aA", true),
            (r"^(?i:\u{10400})$", "u", "\u{10428}", true),
            (r"^(?s:.)$", "u", "😀", true),
            (r"^(?s:.)$", "", "😀", false),
        ] {
            assert_eq!(
                exec(pattern, flags, text).is_some(),
                expected,
                "/{pattern}/{flags} on {text:?}"
            );
        }
        for invalid in ["(?i-i:.)", "(?m--s:.)", "(?-:.)", "(?is-i:.)", "(?s:"] {
            assert!(
                BacktrackRegExp::syntax_error(invalid, "").is_some(),
                "{invalid}"
            );
        }
    }

    // Expected values are Node v22.2.0's exec results.

    /// bd-9vouw.367: the repetitions that must run here (captures nested in
    /// a repeated atom, a repeated atom that can match empty) and ones that
    /// stay on the automaton, whose results agree with ES2020.
    #[test]
    fn es_repetition_semantics_selects_divergent_repetitions() {
        for pattern in [
            "((a)|(b))+",
            "(z)((a+)?(b+)?(c))*",
            "(?:(a)|b)*",
            r"(?:(\d+),){2,}",
            "(a?b??)*",
            "(a*?)*",
            "(?:a|())*",
            "x(?:y|z(w))+",
        ] {
            assert!(
                BacktrackRegExp::preferred(pattern, "").is_some(),
                "{pattern}"
            );
        }
        for pattern in [
            "(a)+",
            "(ab)*",
            "a*b+",
            "(?:ab)+(c)",
            "(?:(a)|b)?",
            r"(\w+)\s*=\s*(\d+)",
            "(a){1}",
            "(?:(a)|b){0,1}",
            r"^(?:\d{1,3}\.){3}\d{1,3}$",
        ] {
            assert!(
                BacktrackRegExp::preferred(pattern, "").is_none(),
                "{pattern}"
            );
        }
    }

    /// The routed patterns' results (bd-9vouw.367).
    #[test]
    fn repeated_atoms_clear_nested_captures_and_reject_empty_iterations() {
        assert_eq!(
            exec("((a)|(b))+", "", "ab"),
            Some((0, groups(&[Some("ab"), Some("b"), None, Some("b")])))
        );
        assert_eq!(
            exec("(z)((a+)?(b+)?(c))*", "", "zaacbbbcac"),
            Some((
                0,
                groups(&[
                    Some("zaacbbbcac"),
                    Some("z"),
                    Some("ac"),
                    Some("a"),
                    None,
                    Some("c")
                ])
            ))
        );
        assert_eq!(
            exec("(a?b??)*", "", "ab"),
            Some((0, groups(&[Some("ab"), Some("b")])))
        );
        assert_eq!(
            exec("(a*?)*", "", "aa"),
            Some((0, groups(&[Some("aa"), Some("a")])))
        );
    }

    /// `\p{Cs}` on this engine too (a look-behind keeps the pattern here):
    /// it compiles, `\P{Cs}` matches any character and `\p{Cs}` none.
    #[test]
    fn surrogate_category_escapes_compile() {
        assert_eq!(
            exec(r"(?<=a)\P{Cs}", "u", "ab"),
            Some((1, groups(&[Some("b")])))
        );
        assert_eq!(
            exec(r"(?<=a)[\p{Surrogate}b]", "u", "ab"),
            Some((1, groups(&[Some("b")])))
        );
        assert_eq!(exec(r"(?<=a)\p{gc=Cs}", "u", "ab"), None);
    }

    /// Counted repetition above MAX_UNROLLED_REPEAT runs as a loop over a
    /// counter register instead of being unrolled; the semantics match the
    /// unrolled form. marked's `reflinkSearch` (`{0,999}?` over a group,
    /// with lookaheads, so only this engine runs it) was "Regular
    /// expression too large". `(?=)` keeps the patterns on this engine.
    #[test]
    fn large_counted_repetition_runs_as_a_loop() {
        let many = |s: &str, n: usize| s.repeat(n);
        assert_eq!(
            exec(r"(?:ab){20}(?=)", "", &many("ab", 21)),
            Some((0, groups(&[Some(&many("ab", 20))])))
        );
        assert_eq!(
            exec(r"(?:a|b(?!c)){0,30}d", "", "ababbd"),
            Some((0, groups(&[Some("ababbd")])))
        );
        assert_eq!(
            exec(r"(?:a|b(?!c)){0,30}d", "", "abbcd"),
            Some((4, groups(&[Some("d")])))
        );
        assert_eq!(
            exec(r"a{0,30}?b(?=)", "", "aaab"),
            Some((0, groups(&[Some("aaab")])))
        );
        // The last iteration's captures, the others cleared.
        let alternating = format!("{}{}", many("a", 10), many("b", 8));
        assert_eq!(
            exec(r"(?:(a)|(b)){17,20}(?=)", "", &alternating),
            Some((0, groups(&[Some(&alternating), None, Some("b")])))
        );
        // Mandatory iterations may be empty.
        assert_eq!(
            exec(r"(?:a*){17,40}b(?=)", "", "aaab"),
            Some((0, groups(&[Some("aaab")])))
        );
        assert_eq!(
            exec(r"(a){20,}(?=)", "", &many("a", 25)),
            Some((0, groups(&[Some(&many("a", 25)), Some("a")])))
        );
        assert_eq!(
            exec(r"a{17}(?=)", "", &many("a", 20)),
            Some((0, groups(&[Some(&many("a", 17))])))
        );
        assert_eq!(exec(r"a{20}(?=)", "", &many("a", 10)), None);
        // Backward, inside a lookbehind.
        assert_eq!(
            exec(r"(?<=a{17,20})b", "", &format!("{}b", many("a", 18))),
            Some((18, groups(&[Some("b")])))
        );
        assert_eq!(
            exec(r"(?<=(a){17,20})b", "", &format!("{}b", many("a", 25))),
            Some((25, groups(&[Some("b"), Some("a")])))
        );
        let reflink = r#"!?\[((?:[^\[\]\\`]*(?:\[(?:\[(?:\\[\s\S]|[^\[\]\\])*\]|\\[\s\S]|[^\[\]\\])*\]|\\[\s\S]|`+(?!`)[^`]*?`+(?!`)|``+(?=\]))){0,999}?[^\[\]\\`]*?)\]\[((?!\s*\])(?:\\[\s\S]|[^\[\]\\]){1,999})\]|!?\[((?!\s*\])(?:\\[\s\S]|[^\[\]\\]){1,999})\](?:\[\])?(?!\()"#;
        assert_eq!(
            exec(reflink, "", "see ![alt][ref] and [x][] and [y] end"),
            Some((
                4,
                groups(&[Some("![alt][ref]"), Some("alt"), Some("ref"), None])
            ))
        );
    }

    #[test]
    fn look_behind_matches_right_to_left() {
        assert_eq!(
            exec(r"(?<=(\d+)(\d+))$", "", "1053"),
            Some((4, groups(&[Some(""), Some("1"), Some("053")])))
        );
        assert_eq!(
            exec(r"(?<=\1(a))b", "", "aab"),
            Some((2, groups(&[Some("b"), Some("a")])))
        );
    }

    #[test]
    fn non_unicode_lookaround_and_backreferences_preserve_surrogate_units() {
        let high = JsString::from_code_units(&[0xD83D]);
        let low = JsString::from_code_units(&[0xDE00]);
        let text = JsString::from("a😀b");
        assert_eq!(
            exec_string(r"(?<=a)(.)(.)(?=b)", "", &text),
            Some((
                1,
                vec![
                    Some(JsString::from("😀")),
                    Some(high.clone()),
                    Some(low.clone())
                ]
            ))
        );
        let text = JsString::from_code_units(&[0xD83D, 0xDE00, 0xD83D]);
        assert_eq!(
            exec_string(r"(?<𝒜>.)(?<tail>.)\k<𝒜>", "", &text),
            Some((0, vec![Some(text.clone()), Some(high.clone()), Some(low)]))
        );
        assert_eq!(
            exec_string(r"(?<=\uD83D)\uDE00", "", &JsString::from("😀")),
            Some((1, vec![Some(JsString::from_code_units(&[0xDE00]))]))
        );
        assert_eq!(
            exec_string(r"^(?=)[\uD800-\uDBFF]$", "", &high),
            Some((0, vec![Some(high.clone())]))
        );
    }

    #[test]
    fn non_unicode_raw_and_escaped_quantifiers_repeat_the_low_unit() {
        let high = JsString::from_code_units(&[0xD83D]);
        let pair = JsString::from("😀");
        for pattern in [
            "(?=)😀{0}",
            "(?=)😀??",
            r"(?=)\😀{0}",
            r"(?=)\uD83D\uDE00{0}",
            r"(?=)[\uD800-\uDBFF][\uDC00-\uDFFF]{0}",
        ] {
            assert_eq!(
                exec_string(pattern, "", &pair),
                Some((0, vec![Some(high.clone())])),
                "{pattern}"
            );
        }
        let repeated_low = JsString::from_code_units(&[0xD83D, 0xDE00, 0xDE00]);
        assert_eq!(
            exec_string("^😀{2}$", "", &repeated_low),
            Some((0, vec![Some(repeated_low.clone())]))
        );
        assert_eq!(
            exec("^(?:😀){2}$", "", "😀😀"),
            Some((0, groups(&[Some("😀😀")])))
        );
        assert_eq!(
            exec("^😀{2}$", "u", "😀😀"),
            Some((0, groups(&[Some("😀😀")])))
        );
        assert_eq!(exec_string("^😀{2}$", "u", &repeated_low), None);
    }

    #[test]
    fn look_ahead_keeps_captures_and_is_atomic() {
        assert_eq!(
            exec(r"(?=(a+))a*b\1", "", "baaabac"),
            Some((3, groups(&[Some("aba"), Some("a")])))
        );
        assert_eq!(
            exec(r"(.*?)a(?!(a+)b\2c)\2(.*)", "", "baaabaac"),
            Some((
                0,
                groups(&[Some("baaabaac"), Some("ba"), None, Some("abaac")])
            ))
        );
    }

    #[test]
    fn repetition_clears_captures_and_rejects_empty_iterations() {
        assert_eq!(
            exec(r"(z)((a+)?(b+)?(c))*", "", "zaacbbbcac"),
            Some((
                0,
                groups(&[
                    Some("zaacbbbcac"),
                    Some("z"),
                    Some("ac"),
                    Some("a"),
                    None,
                    Some("c")
                ])
            ))
        );
        assert_eq!(
            exec(r"(a*)*", "", "b"),
            Some((0, groups(&[Some(""), None])))
        );
        assert_eq!(
            exec(r"(?:()|a)*", "", "aaa"),
            Some((0, groups(&[Some("aaa"), None])))
        );
    }

    #[test]
    fn named_and_unset_backreferences() {
        assert_eq!(
            exec(r#"(?<q>["'])(?<body>.*?)\k<q>"#, "", r#"x='a"b' y"#),
            Some((2, groups(&[Some(r#"'a"b'"#), Some("'"), Some(r#"a"b"#)])))
        );
        let regexp = BacktrackRegExp::new(r"(?<q>.)(?<body>.)", "").unwrap();
        assert_eq!(
            regexp.group_names(),
            &[None, Some("q".to_string()), Some("body".to_string())]
        );
        assert_eq!(
            exec(r"(a)|\1b", "", "b"),
            Some((0, groups(&[Some("b"), None])))
        );
        // Names may be escaped and hold ZWJ (Node: _\u200D, the𝟚, $x𝟚).
        let regexp =
            BacktrackRegExp::new(r"(?<_\u200D>a)(?<the\u{1d7da}>b)(?<$x\ud835\udfda>c)", "")
                .unwrap();
        assert_eq!(
            regexp.group_names(),
            &[
                None,
                Some("_\u{200D}".to_string()),
                Some("the\u{1d7da}".to_string()),
                Some("$x\u{1d7da}".to_string())
            ]
        );
        assert!(BacktrackRegExp::new(r"(?<a\u0020>x)", "").is_err());
    }

    #[test]
    fn duplicate_names_require_a_common_disjunction_between_each_pair() {
        for valid in [
            r"(?<x>a)|(?<x>b)|(?<x>c)",
            r"(?:(?<x>a)|(?:(?<x>b)|(?<x>c)))|(?<x>d)",
            r"(?=(?<x>a))|(?<=(?<x>b))|(?<\u0078>c)",
            r"(?:(?<x>a)|(?<x>b))+",
            r"(?<x>a)|(?<y>b)(?:(?<x>c)|(?<x>d))",
        ] {
            assert_eq!(BacktrackRegExp::syntax_error(valid, "u"), None, "{valid}");
            assert!(BacktrackRegExp::preferred(valid, "u").is_some(), "{valid}");
        }
        for invalid in [
            r"(?<x>a)(?<x>b)",
            r"(?<x>a|(?<x>b))",
            r"(?<x>a)|(?<x>b)(?<\u0078>c)",
            r"(?:(?<x>a)|(?<x>b))(?<x>c)",
            r"(?:(?<x>a)|b)(?:c|(?<x>d))",
            r"(?<x>)(?!(?<x>)|y)",
            r"(?<x>a)[|](?<x>b)",
            r"(?<x>a)\|(?<x>b)",
        ] {
            assert_eq!(
                BacktrackRegExp::syntax_error(invalid, "u").as_deref(),
                Some("Duplicate capture group name"),
                "{invalid}"
            );
        }
    }

    #[test]
    fn named_backreferences_select_the_participating_branch_in_both_directions() {
        let pattern = r"^\k<x>(?:(?<x>a)|(?<\u0078>b)|c)+\k<x>$";
        for (text, first, second) in [
            ("abb", None, Some("b")),
            ("baa", Some("a"), None),
            ("abc", None, None),
        ] {
            assert_eq!(
                exec(pattern, "u", text),
                Some((0, groups(&[Some(text), first, second])))
            );
        }
        assert_eq!(exec(pattern, "u", "bba"), None);
        assert_eq!(
            exec(r"(?<=\k<x>(?:(?<x>a)|(?<x>b)))z", "u", "bbz"),
            Some((2, groups(&[Some("z"), None, Some("b")])))
        );
        assert_eq!(
            exec(r"^(?:(?<x>a)|(?<x>b))\1\2$", "", "bb"),
            Some((0, groups(&[Some("bb"), None, Some("b")])))
        );
        assert_eq!(
            exec(r"^(?:(?<x>a)|(?<x>\k<x>b))$", "", "b"),
            Some((0, groups(&[Some("b"), None, Some("b")])))
        );
        assert_eq!(exec(r"^(?:(?<x>a)|(?<x>b))\k<x>$", "", "ab"), None);
    }

    #[test]
    fn shared_named_reference_targets_do_not_expand_for_each_use() {
        // A quadratic expansion would require over a GiB of group numbers.
        let pattern = format!(
            "{}(?<x>b){}",
            "(?<x>a)|".repeat(8192),
            r"\k<x>".repeat(16384)
        );
        let regexp = BacktrackRegExp::new(&pattern, "u").unwrap();
        let mut targets = regexp.program.iter().filter_map(|inst| match inst {
            Inst::BackRef {
                group: CaptureTarget::Alternatives(targets),
                ..
            } => Some(targets),
            _ => None,
        });
        let first = targets.next().expect("a compiled named backreference");
        assert_eq!(first.len(), 8193);
        assert_eq!(targets.clone().count(), 16383);
        assert!(targets.all(|group| Rc::ptr_eq(first, group)));
    }

    #[test]
    fn case_folding_sticky_and_annex_b() {
        // U+212A KELVIN SIGN folds to `k` only under `u`.
        assert_eq!(exec("\u{212A}", "iu", "k"), Some((0, groups(&[Some("k")]))));
        assert_eq!(exec("\u{212A}", "i", "k"), None);
        assert_eq!(exec("ǆ", "i", "ǅ"), Some((0, groups(&[Some("ǅ")]))));
        assert_eq!(exec("a", "y", "ba"), None);
        assert_eq!(exec(r"\01|\8", "", "8"), Some((0, groups(&[Some("8")]))));
    }

    /// lodash's `stringToPath` loop over `rePropName`, with `lastIndex`
    /// stepped past empty matches as `RegExp.prototype.exec` callers do.
    #[test]
    fn lodash_property_path() {
        let regexp = BacktrackRegExp::new(
            r#"[^.[\]]+|\[(?:(-?\d+(?:\.\d+)?)|(["'])((?:(?!\2)[^\\]|\\.)*?)\2)\]|(?=(?:\.|\[\])(?:\.|\[\]|$))"#,
            "g",
        )
        .unwrap();
        let text = "a[0].b['c.d']";
        let input = PreparedInput::new(text);
        let (mut at, mut keys) = (0, Vec::new());
        while let Some(spans) = regexp.exec_at(&input, at, false).unwrap() {
            let piece = |group: usize| spans[group].map(|(from, to)| &text[from..to]);
            let whole = spans[0].unwrap();
            keys.push(
                piece(1)
                    .or(piece(3))
                    .unwrap_or(&text[whole.0..whole.1])
                    .to_string(),
            );
            at = input.char_index_at_byte(whole.1) + usize::from(whole.0 == whole.1);
        }
        assert_eq!(keys, ["a", "0", "b", "c.d"]);
    }

    #[test]
    fn syntax_errors() {
        for pattern in [
            "(",
            "a**",
            "[b-a]",
            "(?<a>x)(?<a>y)",
            r"\k<nope>(?<a>x)",
            "x{2,1}",
            "(?<=a)+",
            "(?=a)*",
        ] {
            assert!(BacktrackRegExp::new(pattern, "u").is_err(), "{pattern}");
        }
        assert!(BacktrackRegExp::new("(?=a)*", "").is_ok(), "Annex B");
    }

    /// Both engines iterate a global search the same way: an empty match
    /// directly after a match counts, then the search moves one character on
    /// (Node: `'abc'.match(/b*/g)` is `["", "b", "", ""]`).
    #[test]
    fn global_iteration_is_the_same_on_both_engines() {
        let automaton = CompiledRegExp::automaton(regex::Regex::new("b*").unwrap(), "b*", "");
        let backtracking =
            CompiledRegExp::Backtracking(std::rc::Rc::new(BacktrackRegExp::new("b*", "").unwrap()));
        for engine in [automaton, backtracking] {
            let spans: Vec<_> = engine
                .all_captures("abc", CaptureRetention::AllGroups, &mut unbounded())
                .unwrap()
                .into_iter()
                .map(|captures| captures[0])
                .collect();
            assert_eq!(
                spans,
                [Some((0, 0)), Some((1, 2)), Some((2, 2)), Some((3, 3))]
            );
            let text = JsString::from("😀");
            let input = RegExpInput::new(&text, false);
            let emoji: Vec<_> = engine
                .all_captures(input.text(), CaptureRetention::AllGroups, &mut unbounded())
                .unwrap()
                .into_iter()
                .map(|captures| {
                    captures[0].map(|(from, to)| (input.unit_index(from), input.unit_index(to)))
                })
                .collect();
            assert_eq!(
                emoji,
                [Some((0, 0)), Some((1, 1)), Some((2, 2))],
                "UTF-16 units"
            );
        }
    }

    #[test]
    fn catastrophic_patterns_stop_at_the_step_budget() {
        let regexp = BacktrackRegExp::new("(a+)+b", "").unwrap();
        assert_eq!(
            regexp.exec_at(&PreparedInput::new(&"a".repeat(30)), 0, false),
            Err(BacktrackError::StepBudget)
        );
        assert_eq!(regexp.is_match("aaab"), Ok(true));
    }

    // franken_engine#2: resource containment.

    fn nested(depth: usize, open: &str) -> String {
        format!("{}a{}", open.repeat(depth), ")".repeat(depth))
    }

    /// Group nesting at the bound still parses and matches; one level more
    /// is a clean SyntaxError message, for every kind of group, and a
    /// pathologically deep pattern (the issue's 200,000 levels) is rejected
    /// without exhausting the native stack.
    #[test]
    fn group_nesting_is_bounded() {
        for open in ["(", "(?:", "(?=", "(?<=", "(?!", "(?<!"] {
            let at_limit = nested(MAX_GROUP_NESTING, open);
            assert_eq!(BacktrackRegExp::syntax_error(&at_limit, ""), None, "{open}");
            let too_deep = nested(MAX_GROUP_NESTING + 1, open);
            assert_eq!(
                BacktrackRegExp::syntax_error(&too_deep, "").as_deref(),
                Some("Regular expression too deeply nested"),
                "{open}"
            );
            assert!(BacktrackRegExp::new(&too_deep, "u").is_err(), "{open}");
        }
        assert_eq!(
            exec(&nested(MAX_GROUP_NESTING, "(?:"), "", "xa"),
            Some((1, groups(&[Some("a")])))
        );
        let at_limit = BacktrackRegExp::new(&nested(MAX_GROUP_NESTING, "("), "").unwrap();
        assert_eq!(at_limit.group_names().len(), MAX_GROUP_NESTING + 1);
        let pathological = nested(200_000, "(");
        assert_eq!(
            BacktrackRegExp::syntax_error(&pathological, "").as_deref(),
            Some("Regular expression too deeply nested")
        );
        assert!(BacktrackRegExp::new(&pathological, "").is_err());
        // Sibling groups are not nesting: many of them stay valid.
        assert_eq!(
            BacktrackRegExp::syntax_error(&"(a)".repeat(10_000), ""),
            None
        );
    }

    /// The issue's `'a'.repeat(N).match(/()()...()/g)` shape: every engine
    /// stops at the retention budget with an error instead of building the
    /// whole match matrix, and the budget it reports is the one exceeded.
    #[test]
    fn global_capture_retention_is_bounded() {
        let pattern = "()".repeat(64);
        let text = "a".repeat(100_000);
        let backtracking = CompiledRegExp::Backtracking(std::rc::Rc::new(
            BacktrackRegExp::new(&format!("(?=){pattern}"), "").unwrap(),
        ));
        let automaton =
            CompiledRegExp::automaton(regex::Regex::new(&pattern).unwrap(), &pattern, "");
        for engine in [automaton, backtracking] {
            let limit = 1024 * 1024;
            let mut budget = RetentionBudget::new(limit);
            match engine.all_captures(&text, CaptureRetention::AllGroups, &mut budget) {
                Err(GlobalMatchError::Retention { requested_bytes }) => {
                    assert!(requested_bytes > limit);
                    assert!(budget.used() <= limit);
                }
                other => panic!("expected a retention error, got {other:?}"),
            }
            // Keeping only the whole-match span fits many more matches in
            // the same budget, and the last match keeps every group.
            let mut budget = RetentionBudget::new(64 * 1024 * 1024);
            let all = engine
                .all_captures(&text, CaptureRetention::WholeMatchExceptLast, &mut budget)
                .unwrap();
            assert_eq!(all.len(), text.len() + 1);
            assert!(
                all[..all.len() - 1]
                    .iter()
                    .all(|captures| captures.len() == 1)
            );
            assert_eq!(all.last().map(Vec::len), Some(65));
            assert_eq!(
                budget.used(),
                RetentionBudget::captures_bytes(1) * text.len() as u64
                    + RetentionBudget::captures_bytes(65)
            );
        }
    }

    /// Ordinary global matches are unaffected and the cap never exceeds
    /// its absolute ceiling.
    #[test]
    fn ordinary_global_matches_fit_the_budget() {
        assert_eq!(
            RetentionBudget::new(u64::MAX),
            RetentionBudget::new(MAX_GLOBAL_MATCH_RETAINED_BYTES)
        );
        let engine = CompiledRegExp::Backtracking(std::rc::Rc::new(
            BacktrackRegExp::new("(?<=a)(b)", "").unwrap(),
        ));
        let mut budget = RetentionBudget::new(4096);
        let all = engine
            .all_captures("abab", CaptureRetention::AllGroups, &mut budget)
            .unwrap();
        assert_eq!(
            all,
            vec![
                vec![Some((1, 2)), Some((1, 2))],
                vec![Some((3, 4)), Some((3, 4))]
            ]
        );
    }

    /// A global loop shares one step budget: a pattern that backtracks
    /// moderately before each match runs out across the loop instead of
    /// receiving a fresh budget for every match.
    #[test]
    fn global_searches_share_one_step_budget() {
        // Before each `x` the alternation explores ~2^12 paths and fails;
        // one search fits its own budget easily, 2,000 of them do not fit
        // one shared budget.
        let regexp = BacktrackRegExp::new("(?:a|a){12}(?!)|x", "").unwrap();
        let text = ("a".repeat(12) + "x").repeat(2_000);
        let input = PreparedInput::new(&text);
        let mut at = 0;
        let mut separate = 0;
        while let Some(spans) = regexp.exec_at(&input, at, false).unwrap() {
            separate += 1;
            at = input.char_index_at_byte(spans[0].unwrap().1);
        }
        assert_eq!(separate, 2_000, "each search alone fits its budget");
        let engine = CompiledRegExp::Backtracking(std::rc::Rc::new(regexp));
        match engine.all_captures(&text, CaptureRetention::AllGroups, &mut unbounded()) {
            Err(GlobalMatchError::Interpreter(error)) => {
                assert!(format!("{error:?}").contains("step budget"), "{error:?}")
            }
            other => panic!("expected the shared step budget to run out, got {other:?}"),
        }
    }

    /// Look-arounds save every slot, so each one costs the slot count: with
    /// many groups an exponential pattern stops after a few hundred
    /// look-arounds instead of copying megabytes per step.
    #[test]
    fn look_around_work_is_charged_per_slot() {
        let pattern = format!("{}(?:(?=a)a|(?=a)a)*b", "()".repeat(30_000));
        let regexp = BacktrackRegExp::new(&pattern, "").unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            regexp.exec_at(&PreparedInput::new(&"a".repeat(30)), 0, true),
            Err(BacktrackError::StepBudget)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
    }

    /// Oversized patterns are refused before either parser runs.
    #[test]
    fn oversized_patterns_are_refused() {
        let pattern = "a".repeat(super::MAX_PATTERN_LEN + 1);
        assert_eq!(
            BacktrackRegExp::syntax_error(&pattern, "").as_deref(),
            Some(super::PATTERN_TOO_LARGE)
        );
        assert!(BacktrackRegExp::new(&pattern, "").is_err());
        assert_eq!(
            BacktrackRegExp::syntax_error(&"a".repeat(super::MAX_PATTERN_LEN), ""),
            None
        );
    }

    /// Named backreferences resolve in one walk: 200,000 of them parse
    /// promptly (one walk per reference was quadratic).
    #[test]
    fn many_named_backreferences_parse_in_linear_time() {
        let pattern = format!("(?<a>x){}", r"\k<a>".repeat(200_000));
        let started = std::time::Instant::now();
        assert_eq!(BacktrackRegExp::syntax_error(&pattern, "u"), None);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "took {:?}",
            started.elapsed()
        );
        assert_eq!(
            exec(r"(?<a>x)\k<a>(?<b>y)\k<b>\k<a>", "", "xxyyx"),
            Some((0, groups(&[Some("xxyyx"), Some("x"), Some("y")])))
        );
    }

    #[test]
    fn unicode_property_predicates_retain_fold_order_and_surrogate_keys() {
        for (pattern, flags, input, expected) in [
            (r"(?<=x)\p{sc=Berf}", "u", "x\u{16ea0}", true),
            (r"(?<=x)\P{scx=Beria_Erfe}", "v", "x\u{16ea0}", false),
            (r"(?<=x)\p{CWKCF}", "u", "x\u{a0}", true),
            (r"(?=\p{scx=Latin})\p{Mark}", "u", "\u{301}", true),
            (
                r"(?<\u{16ea0}>\p{Lu})\k<\u{16ea0}>",
                "iu",
                "\u{16ea0}\u{16ebb}",
                true,
            ),
            (r"(?i:\P{Lu})\P{Lu}", "v", "7a", true),
            (r"(?i:\P{Lu})\P{Lu}", "v", "aa", false),
            (r"(?i:\P{Lu})\P{Lu}", "u", "Aa", true),
            (r"(?i:\P{Lu})", "v", "\u{16ebb}", false),
            (r"(?i:\P{Lu})", "u", "\u{16ea0}", true),
        ] {
            assert_eq!(
                exec(pattern, flags, input).is_some(),
                expected,
                "/{pattern}/{flags}"
            );
        }
        let lone = JsString::from_code_units(&[0xd800, 0x78, 0xd800]);
        let (_, captured) = exec_string(r"^(\p{sc=Unknown})(?=x)x\1$", "u", &lone)
            .expect("capture and compare an unpaired surrogate");
        assert_eq!(captured[1], Some(JsString::from_code_units(&[0xd800])));
    }

    /// Property escapes are bounded in number and compiled once per name.
    #[test]
    fn property_escapes_are_bounded_and_shared() {
        use super::super::regexp_syntax::{
            MAX_PROPERTY_ESCAPES, TOO_MANY_PROPERTY_ESCAPES, unicode_property_escape_error,
        };
        let at_limit = r"\p{L}".repeat(MAX_PROPERTY_ESCAPES);
        assert_eq!(BacktrackRegExp::syntax_error(&at_limit, "u"), None);
        let over = format!(r"{at_limit}\p{{L}}");
        assert_eq!(
            BacktrackRegExp::syntax_error(&over, "u").as_deref(),
            Some(TOO_MANY_PROPERTY_ESCAPES)
        );
        assert_eq!(
            unicode_property_escape_error(&over, "u"),
            Some(TOO_MANY_PROPERTY_ESCAPES)
        );
        // Without `u`/`v`, `\p` is an identity escape and is not counted.
        assert_eq!(unicode_property_escape_error(&over, ""), None);
        assert_eq!(
            exec(r"(?<=a)\p{Lu}\p{Lu}\P{Lu}", "u", "aBCd"),
            Some((1, groups(&[Some("BCd")])))
        );
    }

    /// Cached WTF-8 automatons enforce the same program/DFA byte caps as the
    /// UTF-8 automaton, falling back to an uncached one-shot compile if the
    /// WTF-8 expansion exceeds the cache limit rather than retaining an
    /// oversized DFA or degrading to U+FFFD projection (bd-ufeaw).
    #[test]
    fn compiled_automaton_cache_reuses_search_state_without_sharing_offsets() {
        fn engine() -> InterpreterCore {
            InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "regexp-cache-test")
        }
        fn shared(regexp: &CompiledRegExp) -> &Rc<super::AutomatonRegExp> {
            let CompiledRegExp::Automaton(automaton) = regexp else {
                panic!("expected the native automaton");
            };
            automaton
        }

        let core = engine();
        let pattern = "([a-z]+)([0-9]+)";
        let first = core.compile_regexp_pattern(pattern, "g").unwrap();
        let saved = first.captures_at("ab5 cd23", 3, false).unwrap();
        let second = core.compile_regexp_pattern(pattern, "g").unwrap();
        assert!(Rc::ptr_eq(shared(&first), shared(&second)));
        assert_eq!(second.captures_at("x4", 1, true).unwrap(), None);
        assert_eq!(
            second.captures_at("x4", 0, true).unwrap(),
            Some(vec![Some((0, 2)), Some((0, 1)), Some((1, 2))])
        );
        assert_eq!(saved, Some(vec![Some((4, 8)), Some((4, 6)), Some((6, 8))]));
        let insensitive = core.compile_regexp_pattern(pattern, "gi").unwrap();
        assert!(!Rc::ptr_eq(shared(&first), shared(&insensitive)));
        assert!(insensitive.captures_at("Y3", 0, true).unwrap().is_some());
        assert_eq!(first.captures_at("Y3", 0, true).unwrap(), None);
        let other_realm = engine().compile_regexp_pattern(pattern, "g").unwrap();
        assert!(!Rc::ptr_eq(shared(&first), shared(&other_realm)));

        for n in 0..super::super::REGEXP_CACHE_ENTRIES {
            core.compile_regexp_pattern(&format!("pattern{n}"), "")
                .unwrap();
        }
        let fresh = core.compile_regexp_pattern(pattern, "g").unwrap();
        assert!(!Rc::ptr_eq(shared(&first), shared(&fresh)));
        assert_eq!(fresh.captures_at("ab5 cd23", 3, false).unwrap(), saved);
        assert_eq!(first.captures_at("ab5 cd23", 3, false).unwrap(), saved);
    }

    #[test]
    fn cached_wtf8_automaton_respects_cache_limits_and_preserves_matching() {
        let pattern = r"\p{C}";
        let flags = "u";
        let utf8 = regex::Regex::new(r"\p{C}").expect("valid utf8 regex");
        // Tiny cap (1 byte) forces the cached WTF-8 build to refuse retention,
        // while the one-shot fallback must still match a lone surrogate.
        let capped =
            CompiledRegExp::automaton_with_cache_limits(utf8.clone(), pattern, flags, 1, 1);
        let subject = JsString::from_code_units(&[b'a' as u16, 0xD800, b'b' as u16]);
        let input = RegExpInput::new(&subject, true);
        let found = capped
            .captures_at_input(&subject, &input, 0, false)
            .expect("matching succeeds");
        // Byte 0 is 'a' (1 byte), bytes 1..4 are the 3-byte WTF-8 surrogate.
        assert_eq!(found, Some(vec![Some((1, 4))]));
        if let CompiledRegExp::Automaton(automaton) = &capped {
            assert!(
                automaton.alternate.wtf8.get().is_some_and(Result::is_err),
                "oversized WTF-8 regex must not be retained in the cached OnceCell"
            );
        } else {
            panic!("expected Automaton variant");
        }

        // With generous cache limits, the WTF-8 automaton IS cached in OnceCell.
        let cached = CompiledRegExp::automaton_with_cache_limits(
            utf8,
            pattern,
            flags,
            1024 * 1024,
            512 * 1024,
        );
        let found_cached = cached
            .captures_at_input(&subject, &input, 0, false)
            .expect("matching succeeds");
        assert_eq!(found_cached, Some(vec![Some((1, 4))]));
        if let CompiledRegExp::Automaton(automaton) = &cached {
            assert!(
                automaton.alternate.wtf8.get().is_some_and(Result::is_ok),
                "within-limit WTF-8 regex should be cached in OnceCell"
            );
        } else {
            panic!("expected Automaton variant");
        }
    }
}

#[cfg(test)]
mod input_tests;

#[cfg(test)]
mod surrogate_tests;
