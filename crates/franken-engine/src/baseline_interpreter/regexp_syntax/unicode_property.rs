//! ECMAScript Unicode properties shared by the VM and both automata.
//!
//! Lookups keep borrowed, compiled ICU data. A property atom in a
//! backreference or lookaround therefore needs neither a second regex
//! program nor conversion of the current code point to UTF-8.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use icu_properties::{
    CodePointMapData, CodePointSetData, CodePointSetDataBorrowed, PropertyParser,
    props::{GeneralCategory, GeneralCategoryGroup, Script},
    script::ScriptWithExtensions,
};
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, HirKind};

/// Simple (one code point) case folding. Retain the complete equivalence
/// classes for the VM, plus the much smaller set of edges that the
/// automaton's own Unicode tables do not yet include.
struct Folds {
    groups: BTreeMap<char, Arc<[char]>>,
    extra: Vec<(u32, u32)>,
}

fn folds() -> &'static Folds {
    static FOLDS: OnceLock<Folds> = OnceLock::new();
    FOLDS.get_or_init(|| {
        let mapper = icu_casemap::CaseMapper::new();
        let mut folded = BTreeMap::<char, Vec<char>>::new();
        let cased = CodePointSetData::new::<icu_properties::props::Cased>();
        for c in cased.iter_ranges().flatten().filter_map(char::from_u32) {
            let key = mapper.simple_fold(c);
            if c != key {
                folded.entry(key).or_insert_with(|| vec![key]).push(c);
            }
        }
        let mut groups = BTreeMap::new();
        let mut extra = Vec::new();
        for (key, mut members) in folded {
            members.sort_unstable();
            let members: Arc<[char]> = members.into();
            let mut native = ClassUnicode::new([ClassUnicodeRange::new(key, key)]);
            native.case_fold_simple();
            for &c in members.iter() {
                groups.insert(c, Arc::clone(&members));
                if !includes(&native, c) {
                    for &other in members.iter().filter(|&&other| other != c) {
                        extra.push((u32::from(c), u32::from(other)));
                        extra.push((u32::from(other), u32::from(c)));
                    }
                }
            }
        }
        extra.sort_unstable();
        extra.dedup();
        Folds { groups, extra }
    })
}

fn includes(class: &ClassUnicode, c: char) -> bool {
    let ranges = class.ranges();
    let index = ranges.partition_point(|range| range.end() < c);
    ranges.get(index).is_some_and(|range| range.start() <= c)
}

pub(in super::super) fn unicode_case_equivalents(c: char) -> &'static [char] {
    folds().groups.get(&c).map_or(&[], Arc::as_ref)
}

pub(super) fn additional_folds(first: u32, last: u32) -> &'static [(u32, u32)] {
    if first > last || last < 128 {
        return &[];
    }
    let extra = &folds().extra;
    &extra[extra.partition_point(|&(c, _)| c < first)..extra.partition_point(|&(c, _)| c <= last)]
}

fn fold_class(class: &mut ClassUnicode) {
    class.case_fold_simple();
    let extra = folds().extra.iter().filter_map(|&(point, other)| {
        let c = char::from_u32(other)?;
        (includes(class, char::from_u32(point)?) && !includes(class, c))
            .then(|| ClassUnicodeRange::new(c, c))
    });
    let missing = ClassUnicode::new(extra);
    if !missing.ranges().is_empty() {
        class.union(&missing);
    }
}

#[derive(Clone, Copy)]
enum Set {
    Ascii,
    Binary(CodePointSetDataBorrowed<'static>),
    Category(GeneralCategoryGroup),
    Script(Script),
    Extensions(Script),
}

impl Set {
    fn parse(name: &str) -> Option<Self> {
        let category = |value| {
            let value = match value {
                "cntrl" => "Cc",
                "digit" => "Nd",
                "punct" => "P",
                "Combining_Mark" => "M",
                _ => value,
            };
            PropertyParser::<GeneralCategoryGroup>::new()
                .get_strict(value)
                .map(Self::Category)
        };
        let script = |value| {
            let value = match value {
                "Qaac" => "Copt",
                "Qaai" => "Zinh",
                _ => value,
            };
            PropertyParser::<Script>::new().get_strict(value)
        };
        match name.split_once('=') {
            Some(("gc" | "General_Category", value)) => category(value),
            Some(("sc" | "Script", value)) => script(value).map(Self::Script),
            Some(("scx" | "Script_Extensions", value)) => script(value).map(Self::Extensions),
            Some(_) => None,
            None => match name {
                "Any" => Some(Self::Category(GeneralCategoryGroup::all())),
                "ASCII" => Some(Self::Ascii),
                "Assigned" => Some(Self::Category(
                    GeneralCategoryGroup::Unassigned.complement(),
                )),
                _ => {
                    let binary = if name == "space" { "White_Space" } else { name };
                    CodePointSetData::new_for_ecma262(binary.as_bytes())
                        .map(Self::Binary)
                        .or_else(|| category(name))
                }
            },
        }
    }

    fn includes(self, point: u32) -> bool {
        match self {
            Self::Ascii => point < 128,
            Self::Binary(set) => set.contains32(point),
            Self::Category(group) => {
                group.contains(CodePointMapData::<GeneralCategory>::new().get32(point))
            }
            Self::Script(script) => CodePointMapData::<Script>::new().get32(point) == script,
            Self::Extensions(script) => ScriptWithExtensions::new().has_script32(point, script),
        }
    }

    fn scalars(self) -> ClassUnicode {
        // ICU iterates code points, including surrogate code points. A
        // scalar interval may span the gap but neither endpoint can land
        // in it. The WTF-8 translator emits that part independently.
        fn collect(ranges: impl Iterator<Item = std::ops::RangeInclusive<u32>>) -> ClassUnicode {
            ClassUnicode::new(ranges.filter_map(|range| {
                let (lo, hi) = range.into_inner();
                let start = char::from_u32(lo).unwrap_or('\u{e000}');
                let end = char::from_u32(hi).unwrap_or('\u{d7ff}');
                (start <= end).then(|| ClassUnicodeRange::new(start, end))
            }))
        }
        match self {
            Self::Ascii => ClassUnicode::new([ClassUnicodeRange::new('\0', '\x7f')]),
            Self::Binary(set) => collect(set.iter_ranges()),
            Self::Category(group) => {
                collect(CodePointMapData::<GeneralCategory>::new().iter_ranges_for_group(group))
            }
            Self::Script(script) => {
                collect(CodePointMapData::<Script>::new().iter_ranges_for_value(script))
            }
            Self::Extensions(script) => {
                collect(ScriptWithExtensions::new().get_script_extensions_ranges(script))
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(in super::super) struct UnicodeProperty {
    set: Set,
    negated: bool,
    fold_first: bool,
}

impl UnicodeProperty {
    pub(in super::super) fn parse(text: &str, fold_first: bool) -> Option<Self> {
        let negated = text.starts_with(r"\P{");
        let body = text
            .strip_prefix(if negated { r"\P{" } else { r"\p{" })?
            .strip_suffix('}')?;
        if !super::valid_property_escape(body, negated, false) {
            return None;
        }
        Some(Self {
            set: Set::parse(body)?,
            negated,
            fold_first: negated && fold_first,
        })
    }

    pub(in super::super) fn contains(self, point: u32) -> bool {
        // In /iv, complement the entire simple-fold class. In /iu the
        // caller tries case-equivalent points against the complement.
        let found = self.set.includes(point)
            || (self.fold_first
                && char::from_u32(point).is_some_and(|c| {
                    unicode_case_equivalents(c)
                        .iter()
                        .any(|&other| self.set.includes(u32::from(other)))
                }));
        found != self.negated
    }

    /// Keep expressions such as repeated Letter or Script=Han escapes
    /// small. Use the automaton's own spelling wherever its actual ranges
    /// agree, correcting only the symmetric difference. This calculation
    /// takes place after folding and complement in the required order.
    pub(super) fn scalar_class(self, text: &str, ignore_case: bool) -> String {
        let mut class = self.set.scalars();
        if self.negated && !self.fold_first {
            class.negate();
        }
        if ignore_case {
            fold_class(&mut class);
        }
        if self.fold_first {
            class.negate();
        }
        if class.ranges().is_empty() {
            return super::NEVER.to_owned();
        }
        if let Ok(hir) = regex_syntax::ParserBuilder::new()
            .case_insensitive(ignore_case)
            .build()
            .parse(text)
            && let HirKind::Class(Class::Unicode(native)) = hir.kind()
        {
            if &class == native {
                return text.to_owned();
            }
            let mut delta = native.clone();
            delta.symmetric_difference(&class);
            if delta.ranges().len() < class.ranges().len() {
                return format!("[{text}~~{}]", render(&delta));
            }
        }
        render(&class)
    }
}

fn render(class: &ClassUnicode) -> String {
    let mut out = String::from("[");
    for range in class.ranges() {
        super::push_range(&mut out, u32::from(range.start()), u32::from(range.end()));
    }
    out.push(']');
    out
}
