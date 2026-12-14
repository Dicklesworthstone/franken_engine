//! Unicode 17 finite string properties for the ECMAScript v flag.
//!
//! The six lists in UTS #51 are disjoint. Keep multi-code-point members
//! as a mask for set algebra. Expand only when mixing them with explicit
//! \q alternatives. The scalar members of Basic_Emoji participate in
//! ordinary character-class operations (including ranges and complements).

use std::sync::OnceLock;

use super::{ClassSetValue, push_char};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(in super::super) struct Families(u8);

const BASIC: u8 = 1;
const ALL: u8 = 63;
/// Maximum number of code points in a Unicode 17 RGI sequence.
pub(in super::super) const MAX_WIDTH: usize = 10;

impl Families {
    pub(super) fn named(name: &str) -> Option<Self> {
        Some(Self(match name {
            "Basic_Emoji" => BASIC,
            "Emoji_Keycap_Sequence" => 2,
            "RGI_Emoji_Flag_Sequence" => 4,
            "RGI_Emoji_Modifier_Sequence" => 8,
            "RGI_Emoji_Tag_Sequence" => 16,
            "RGI_Emoji_ZWJ_Sequence" => 32,
            "RGI_Emoji" => ALL,
            _ => return None,
        }))
    }

    pub(super) fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(super) fn combine(&mut self, other: Self, operator: &str) {
        self.0 = match operator {
            "&&" => self.0 & other.0,
            "--" => self.0 & !other.0,
            _ => self.0 | other.0,
        };
    }

    pub(super) fn class(self) -> ClassSetValue {
        let mut result = ClassSetValue::empty();
        if self.0 & BASIC != 0 {
            result.chars.clone_from(&table().scalars);
        }
        result.emoji = self;
        result
    }

    pub(super) fn scalar_ranges(self) -> &'static [(u32, u32)] {
        if self.0 & BASIC == 0 {
            &[]
        } else {
            &table().ranges
        }
    }

    /// One VM branch per possible width lets a suffix failure try a
    /// shorter member. The scalar branch is a normal character class.
    pub(in super::super) fn widths(self) -> impl Iterator<Item = usize> {
        let widths = (!self.is_empty()).then(|| &table().widths);
        (2..=MAX_WIDTH)
            .rev()
            .filter(move |&n| widths.is_some_and(|by_width| by_width[n].0 & self.0 != 0))
    }

    /// Exact membership for lookaround and backreferences. Build the
    /// search index only for the requested case mode. Iterating over an
    /// entire family per attempted match would make failures expensive.
    pub(in super::super) fn matches(self, word: &mut [u32], ignore_case: bool) -> bool {
        type Index = std::collections::BTreeMap<Box<[u32]>, Families>;
        static INDEX: [OnceLock<Index>; 2] = [const { OnceLock::new() }; 2];
        let normalize = |points: &mut [u32]| {
            if ignore_case {
                let mapper = icu_casemap::CaseMapper::new();
                for point in points {
                    if let Some(c) = char::from_u32(*point) {
                        *point = u32::from(mapper.simple_fold(c));
                    }
                }
            }
        };
        let index = INDEX[usize::from(ignore_case)].get_or_init(|| {
            let mut index = Index::new();
            for bit in 0..ALL.count_ones() {
                let family = Self(1 << bit);
                family.enumerate(|points| {
                    let mut key = Box::<[u32]>::from(points);
                    normalize(&mut key);
                    index.entry(key).or_default().0 |= family.0;
                });
            }
            index
        });
        normalize(word);
        index.get(&*word).is_some_and(|found| self.0 & found.0 != 0)
    }

    /// The common case is a complete property or a combination of entire
    /// families. Cache the alternation text for at most 63 nonempty masks.
    /// Longer alternatives precede their prefixes, including under repeats.
    pub(super) fn alternatives(self) -> &'static str {
        static CACHE: [OnceLock<String>; 64] = [const { OnceLock::new() }; 64];
        CACHE[self.0 as usize].get_or_init(|| {
            let mut out = String::new();
            for row in &table().sequences {
                if self.0 & row.family.0 == 0 {
                    continue;
                }
                if !out.is_empty() {
                    out.push('|');
                }
                for &(lo, hi) in &row.columns {
                    if lo == hi {
                        literal(&mut out, lo);
                    } else {
                        out.push('[');
                        range(&mut out, lo, hi);
                        out.push(']');
                    }
                }
            }
            out
        })
    }

    fn enumerate(self, mut visit: impl FnMut(&[u32])) {
        // Only the static data supplies columns. Depth is bounded by the
        // longest listed sequence, independent of the guest pattern.
        fn collect(columns: &[(char, char)], word: &mut Vec<u32>, visit: &mut impl FnMut(&[u32])) {
            if let Some((&(lo, hi), rest)) = columns.split_first() {
                for c in lo..=hi {
                    word.push(u32::from(c));
                    collect(rest, word, visit);
                    word.pop();
                }
            } else {
                visit(word);
            }
        }
        let mut word = Vec::new();
        for row in &table().sequences {
            if self.0 & row.family.0 != 0 {
                collect(&row.columns, &mut word, &mut visit);
            }
        }
    }

    #[cfg(test)]
    pub(in super::super) fn contains_sequence(
        self,
        mut matches: impl FnMut(&[u32]) -> bool,
    ) -> bool {
        let mut found = false;
        self.enumerate(|seq| found |= matches(seq));
        found
    }
}

impl ClassSetValue {
    pub(super) fn expand_emoji(&mut self, ignore_case: bool) {
        if !self.emoji.is_empty() {
            std::mem::take(&mut self.emoji).enumerate(|word| {
                self.add_string(word.to_vec(), ignore_case);
            });
        }
    }
}

struct Row {
    family: Families,
    columns: Box<[(char, char)]>,
}

struct Table {
    scalars: String,
    ranges: Vec<(u32, u32)>,
    sequences: Vec<Row>,
    widths: [Families; MAX_WIDTH + 1],
}

fn literal(out: &mut String, c: char) {
    // All regex punctuation is ASCII. Other scalars are much smaller
    // as UTF-8 than hexadecimal escapes in the translated expression.
    if c.is_ascii() {
        push_char(out, u32::from(c));
    } else {
        out.push(c);
    }
}

fn range(out: &mut String, lo: char, hi: char) {
    literal(out, lo);
    if lo != hi {
        out.push('-');
        literal(out, hi);
    }
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut scalars = String::from("[");
        let mut ranges = Vec::new();
        let mut sequences = Vec::new();
        let mut widths = [Families::default(); MAX_WIDTH + 1];
        let mut family = Families::default();
        for line in include_str!("emoji_sequences.txt").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                family = Families::named(name).expect("known Unicode emoji section");
                continue;
            }
            let columns: Box<[_]> = line
                .split_ascii_whitespace()
                .map(|field| {
                    let point = |s| {
                        u32::from_str_radix(s, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .expect("Unicode emoji data contains only scalar values")
                    };
                    let (lo, hi) = field.split_once("..").unwrap_or((field, field));
                    (point(lo), point(hi))
                })
                .collect();
            if let &[(lo, hi)] = columns.as_ref() {
                range(&mut scalars, lo, hi);
                ranges.push((u32::from(lo), u32::from(hi)));
            } else {
                widths[columns.len()].0 |= family.0;
                sequences.push(Row { family, columns });
            }
        }
        scalars.push(']');
        sequences.sort_by_key(|r| std::cmp::Reverse(r.columns.len()));
        Table {
            scalars,
            ranges,
            sequences,
            widths,
        }
    })
}
