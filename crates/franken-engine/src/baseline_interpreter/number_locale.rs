//! Number and BigInt locale formatting (ECMA-402 subset).
//!
//! The engine has no ICU. `number_locales.txt` holds what Node 26 (ICU 78)
//! writes in each of its 941 number locales: digits, separators, group
//! sizes, the patterns of percentages, currencies and accounting, compact
//! names and currency symbols. Units are named in English only.
//! What the table does not hold is a typed refusal, never a silently
//! different string.
//! Rounding uses decimal digits, including exact BigInts, with the nine
//! ECMA-402 rounding modes and permitted rounding increments. The default
//! half-expand rounds a Number's shortest round-trip decimal form as ICU
//! does, so `(1.0005).toLocaleString()` is "1.001" while
//! `(1.0005).toFixed(3)` is "1.000".

use std::borrow::Cow;
use std::sync::OnceLock;

/// Keep mathematical integers in decimal form through formatting. Converting
/// a BigInt to f64 would silently round its low digits or turn it into infinity.
#[derive(Debug, Clone, Copy)]
pub(super) enum NumberLocaleValue<'a> {
    Number(f64),
    BigInt(&'a str),
    /// Validated decimal text, without an exponent or a leading plus.
    Decimal(&'a str),
}

impl NumberLocaleValue<'_> {
    pub(super) fn digit_bytes(self) -> usize {
        match self {
            Self::Number(_) => 0,
            Self::BigInt(text) | Self::Decimal(text) => text.len(),
        }
    }

    fn sign_and_zero(self) -> (bool, bool) {
        match self {
            Self::Number(n) => (n.is_sign_negative(), n == 0.0),
            Self::BigInt(text) | Self::Decimal(text) => (
                text.starts_with('-'),
                !text.bytes().any(|b| matches!(b, b'1'..=b'9')),
            ),
        }
    }
}

impl From<f64> for NumberLocaleValue<'_> {
    fn from(value: f64) -> Self {
        Self::Number(value)
    }
}

/// An option whose values are names.
macro_rules! named_option {
    ($(#[$meta:meta])* $name:ident {
        $($(#[$variant_meta:meta])* $variant:ident = $text:literal),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub(super) enum $name {
            $($(#[$variant_meta])* $variant),+
        }

        impl $name {
            pub(super) const NAMES: &'static [&'static str] = &[$($text),+];

            pub(super) fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub(super) fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }
    };
}

/// A formatting style (`style` option).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NumberLocaleStyle {
    Decimal,
    Percent,
    /// ISO 4217 code, upper case.
    Currency(String),
    Unit(Unit),
}

named_option! {
    /// `notation`.
    Notation {
        #[default]
        Standard = "standard",
        Scientific = "scientific",
        Engineering = "engineering",
        Compact = "compact",
    }
}

named_option! {
    /// `currencyDisplay`.
    CurrencyDisplay {
        #[default]
        Symbol = "symbol",
        NarrowSymbol = "narrowSymbol",
        Code = "code",
        /// "1.00 US dollars", which the table does not hold.
        Name = "name",
    }
}

/// `useGrouping`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Grouping {
    #[default]
    Auto,
    Always,
    /// Only if two digits precede the last group.
    Min2,
    /// The value false.
    Never,
}

impl Grouping {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "auto" => Self::Auto,
            "always" => Self::Always,
            "min2" => Self::Min2,
            _ => return None,
        })
    }

    pub(super) fn name(self) -> Option<&'static str> {
        match self {
            Self::Auto => Some("auto"),
            Self::Always => Some("always"),
            Self::Min2 => Some("min2"),
            Self::Never => None,
        }
    }
}

named_option! {
    /// `roundingPriority`: which limit counts if there are two.
    RoundingPriority {
        #[default]
        Auto = "auto",
        MorePrecision = "morePrecision",
        LessPrecision = "lessPrecision",
    }
}

named_option! {
    /// `unitDisplay` (ECMA-402 15.1.1).
    UnitDisplay {
        #[default]
        Short = "short",
        Narrow = "narrow",
        Long = "long",
    }
}

/// A unit that ECMA-402 permits, alone or per another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unit {
    unit: &'static [&'static str; 8],
    per: Option<&'static [&'static str; 8]>,
    display: UnitDisplay,
}

/// The permitted units with their English names, from Node 26 (ICU 78):
/// identifier; long, singular and plural; short, singular and plural, with
/// the space before them if there is one; narrow; short and narrow after
/// "per".
#[rustfmt::skip]
static UNITS: [[&str; 8]; 45] = [
    ["acre", "acre", "acres", " ac", " ac", "ac", "ac", "ac"],
    ["bit", "bit", "bits", " bit", " bit", "bit", "bit", "bit"],
    ["byte", "byte", "bytes", " byte", " byte", "B", "byte", "B"],
    ["celsius", "degree Celsius", "degrees Celsius", "°C", "°C", "°C", "°C", "°C"],
    ["centimeter", "centimeter", "centimeters", " cm", " cm", "cm", "cm", "cm"],
    ["day", "day", "days", " day", " days", "d", "d", "d"],
    ["degree", "degree", "degrees", " deg", " deg", "°", "deg", "°"],
    ["fahrenheit", "degree Fahrenheit", "degrees Fahrenheit", "°F", "°F", "°", "°F", "°"],
    ["fluid-ounce", "fluid ounce", "fluid ounces", " fl oz", " fl oz", "fl oz", "fl oz", "fl oz"],
    ["foot", "foot", "feet", " ft", " ft", "′", "ft", "ft"],
    ["gallon", "gallon", "gallons", " gal", " gal", "gal", "gal US", "gal"],
    ["gigabit", "gigabit", "gigabits", " Gb", " Gb", "Gb", "Gb", "Gb"],
    ["gigabyte", "gigabyte", "gigabytes", " GB", " GB", "GB", "GB", "GB"],
    ["gram", "gram", "grams", " g", " g", "g", "g", "g"],
    ["hectare", "hectare", "hectares", " ha", " ha", "ha", "ha", "ha"],
    ["hour", "hour", "hours", " hr", " hr", "h", "h", "h"],
    ["inch", "inch", "inches", " in", " in", "″", "in", "in"],
    ["kilobit", "kilobit", "kilobits", " kb", " kb", "kb", "kb", "kb"],
    ["kilobyte", "kilobyte", "kilobytes", " kB", " kB", "kB", "kB", "kB"],
    ["kilogram", "kilogram", "kilograms", " kg", " kg", "kg", "kg", "kg"],
    ["kilometer", "kilometer", "kilometers", " km", " km", "km", "km", "km"],
    ["liter", "liter", "liters", " L", " L", "L", "L", "L"],
    ["megabit", "megabit", "megabits", " Mb", " Mb", "Mb", "Mb", "Mb"],
    ["megabyte", "megabyte", "megabytes", " MB", " MB", "MB", "MB", "MB"],
    ["meter", "meter", "meters", " m", " m", "m", "m", "m"],
    ["microsecond", "microsecond", "microseconds", " μs", " μs", "μs", "μs", "μs"],
    ["mile", "mile", "miles", " mi", " mi", "mi", "mi", "mi"],
    ["mile-scandinavian", "mile-scandinavian", "miles-scandinavian", " smi", " smi", "smi", "smi", "smi"],
    ["milliliter", "milliliter", "milliliters", " mL", " mL", "mL", "mL", "mL"],
    ["millimeter", "millimeter", "millimeters", " mm", " mm", "mm", "mm", "mm"],
    ["millisecond", "millisecond", "milliseconds", " ms", " ms", "ms", "ms", "ms"],
    ["minute", "minute", "minutes", " min", " min", "m", "min", "min"],
    ["month", "month", "months", " mth", " mths", "m", "m", "m"],
    ["nanosecond", "nanosecond", "nanoseconds", " ns", " ns", "ns", "ns", "ns"],
    ["ounce", "ounce", "ounces", " oz", " oz", "oz", "oz", "oz"],
    ["percent", "percent", "percent", "%", "%", "%", "%", "%"],
    ["petabyte", "petabyte", "petabytes", " PB", " PB", "PB", "PB", "PB"],
    ["pound", "pound", "pounds", " lb", " lb", "#", "lb", "lb"],
    ["second", "second", "seconds", " sec", " sec", "s", "s", "s"],
    ["stone", "stone", "stones", " st", " st", "st", "st", "st"],
    ["terabit", "terabit", "terabits", " Tb", " Tb", "Tb", "Tb", "Tb"],
    ["terabyte", "terabyte", "terabytes", " TB", " TB", "TB", "TB", "TB"],
    ["week", "week", "weeks", " wk", " wks", "w", "w", "w"],
    ["yard", "yard", "yards", " yd", " yd", "yd", "yd", "yd"],
    ["year", "year", "years", " yr", " yrs", "y", "y", "y"],
];

impl Unit {
    pub(super) fn from_identifier(identifier: &str, display: UnitDisplay) -> Option<Self> {
        let find = |name: &str| UNITS.iter().find(|unit| unit[0] == name);
        let (unit, per) = match (find(identifier), identifier.split_once("-per-")) {
            (Some(unit), _) => (unit, None),
            (None, Some((unit, per))) => (find(unit)?, Some(find(per)?)),
            (None, None) => return None,
        };
        Some(Self { unit, per, display })
    }

    pub(super) fn identifier(self) -> String {
        match self.per {
            Some(per) => format!("{}-per-{}", self.unit[0], per[0]),
            None => self.unit[0].to_string(),
        }
    }

    pub(super) fn display(self) -> UnitDisplay {
        self.display
    }

    pub(super) fn shown(self, display: UnitDisplay) -> Self {
        Self { display, ..self }
    }

    /// What follows the number, with the space between them.
    fn text(self, singular: bool) -> String {
        let [name, long_one, long, short_one, short, narrow, ..] = *self.unit;
        let per = self.per.map(|per| (per[0], per[1], per[6], per[7]));
        let long = if singular { long_one } else { long };
        let short = if singular { short_one } else { short };
        match (self.display, per) {
            (UnitDisplay::Long, None) => format!(" {long}"),
            (UnitDisplay::Long, Some((_, per, ..))) => format!(" {long} per {per}"),
            (UnitDisplay::Short, None) => short.to_string(),
            (UnitDisplay::Narrow, None) => narrow.to_string(),
            // ICU has names of their own for these two, and says nothing of
            // what a percentage is per.
            (UnitDisplay::Short, Some(("hour", ..))) if name == "mile" => " mph".to_string(),
            (UnitDisplay::Narrow, Some(("hour", ..))) if name == "mile" => "mph".to_string(),
            (UnitDisplay::Short, Some(("gallon", ..))) if name == "mile" => " mpg".to_string(),
            (UnitDisplay::Narrow, Some(("gallon", ..))) if name == "mile" => "mpg".to_string(),
            (_, Some(_)) if name == "percent" => "%".to_string(),
            (UnitDisplay::Short, Some((.., per, _))) => format!("{short}/{per}"),
            (UnitDisplay::Narrow, Some((.., per))) => format!("{narrow}/{per}"),
        }
    }
}

named_option! {
    /// When a sign is written (`signDisplay`, ECMA-402 15.5.11); "zero" is
    /// the rounded value, so `-0.0004` is a negative zero.
    SignDisplay {
        /// `-` for negative numbers and negative zero.
        #[default]
        Auto = "auto",
        Never = "never",
        /// `+` or `-` on every number, zero included.
        Always = "always",
        /// `+` or `-`, but none on zero or NaN.
        ExceptZero = "exceptZero",
        /// `-` for negative numbers other than zero.
        Negative = "negative",
    }
}

named_option! {
    /// The signed rounding policy shared by ToRawFixed and ToRawPrecision.
    RoundingMode {
        Ceil = "ceil",
        Floor = "floor",
        Expand = "expand",
        Trunc = "trunc",
        HalfCeil = "halfCeil",
        HalfFloor = "halfFloor",
        #[default]
        HalfExpand = "halfExpand",
        HalfTrunc = "halfTrunc",
        HalfEven = "halfEven",
    }
}

impl RoundingMode {
    /// Select the greater magnitude after GetUnsignedRoundingMode. `half`
    /// compares the discarded remainder with half an increment, and parity
    /// belongs to the lower increment multiple, not its final decimal digit.
    fn rounds_up(
        self,
        negative: bool,
        inexact: bool,
        half: std::cmp::Ordering,
        lower_even: bool,
    ) -> bool {
        use std::cmp::Ordering::{Equal, Greater};
        if !inexact {
            return false;
        }
        match self {
            Self::Ceil => !negative,
            Self::Floor => negative,
            Self::Expand => true,
            Self::Trunc => false,
            Self::HalfCeil => half == Greater || (half == Equal && !negative),
            Self::HalfFloor => half == Greater || (half == Equal && negative),
            Self::HalfExpand => half != std::cmp::Ordering::Less,
            Self::HalfTrunc => half == Greater,
            Self::HalfEven => half == Greater || (half == Equal && !lower_even),
        }
    }
}

pub(super) const ROUNDING_INCREMENTS: [u32; 15] = [
    1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000,
];

/// The options NumberFormat and toLocaleString honor; digits that are `None`
/// take the defaults of the style and notation ([`Self::digit_limits`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NumberLocaleOptions {
    pub(super) style: NumberLocaleStyle,
    /// Another numbering system than the locale's own.
    pub(super) numbering_system: Option<&'static str>,
    pub(super) notation: Notation,
    /// `compactDisplay: 'long'`.
    pub(super) long_compact: bool,
    pub(super) currency_display: CurrencyDisplay,
    /// `currencySign: 'accounting'`.
    pub(super) accounting: bool,
    pub(super) minimum_integer_digits: u32,
    pub(super) minimum_fraction_digits: Option<u32>,
    pub(super) maximum_fraction_digits: Option<u32>,
    /// Minimum and maximum significant digits (1..=21).
    pub(super) significant_digits: Option<(u32, u32)>,
    pub(super) rounding_priority: RoundingPriority,
    pub(super) rounding_mode: RoundingMode,
    pub(super) rounding_increment: u32,
    pub(super) strip_trailing_zeros_if_integer: bool,
    pub(super) sign_display: SignDisplay,
    pub(super) use_grouping: Grouping,
}

impl Default for NumberLocaleOptions {
    fn default() -> Self {
        Self {
            style: NumberLocaleStyle::Decimal,
            numbering_system: None,
            notation: Notation::Standard,
            long_compact: false,
            currency_display: CurrencyDisplay::Symbol,
            accounting: false,
            minimum_integer_digits: 1,
            minimum_fraction_digits: None,
            maximum_fraction_digits: None,
            significant_digits: None,
            rounding_priority: RoundingPriority::Auto,
            rounding_mode: RoundingMode::HalfExpand,
            rounding_increment: 1,
            strip_trailing_zeros_if_integer: false,
            sign_display: SignDisplay::Auto,
            use_grouping: Grouping::Auto,
        }
    }
}

/// The least and the most digits to show, as resolvedOptions tells them.
/// Where both limits are given, the priority decides number by number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DigitLimits {
    pub(super) fraction: Option<(u32, u32)>,
    pub(super) significant: Option<(u32, u32)>,
    pub(super) priority: RoundingPriority,
}

impl NumberLocaleOptions {
    /// ECMA-402 SetNumberFormatDigitOptions, once the options are read.
    /// Limits that came from here give the same limits again.
    pub(super) fn digit_limits(&self) -> Result<DigitLimits, NumberLocaleError> {
        let out_of_range = |option: &str| {
            Err(NumberLocaleError::Range(format!(
                "{option} value is out of range."
            )))
        };
        if !(1..=21).contains(&self.minimum_integer_digits) {
            return out_of_range("minimumIntegerDigits");
        }
        if !ROUNDING_INCREMENTS.contains(&self.rounding_increment) {
            return out_of_range("roundingIncrement");
        }
        let (default_low, default_high) = match &self.style {
            NumberLocaleStyle::Currency(code) if self.notation == Notation::Standard => {
                let digits = currency_digits(code);
                (digits, digits)
            }
            NumberLocaleStyle::Percent => (0, 0),
            _ => (0, 3),
        };
        let default_high = if self.rounding_increment == 1 {
            default_high
        } else {
            default_low
        };
        let asked = (self.minimum_fraction_digits, self.maximum_fraction_digits);
        let fraction = match asked {
            (Some(low), Some(high)) => (low, high),
            (Some(low), None) => (low, default_high.max(low)),
            (None, Some(high)) => (default_low.min(high), high),
            (None, None) => (default_low, default_high),
        };
        let mut limits = DigitLimits {
            fraction: Some(fraction),
            significant: self.significant_digits,
            priority: self.rounding_priority,
        };
        if self.rounding_priority != RoundingPriority::Auto {
            limits.significant.get_or_insert((1, 21));
        } else if self.significant_digits.is_some() {
            limits.fraction = None;
        } else if self.notation == Notation::Compact && asked == (None, None) {
            // `1.2K` and `12K`.
            limits = DigitLimits {
                fraction: Some((0, 0)),
                significant: Some((1, 2)),
                priority: RoundingPriority::MorePrecision,
            };
        }
        if let Some((low, high)) = limits.significant
            && (low < 1 || low > high || high > 21)
        {
            return out_of_range("maximumSignificantDigits");
        }
        if let Some((low, high)) = limits.fraction
            && (low > high || high > 100)
        {
            return out_of_range("maximumFractionDigits");
        }
        if self.rounding_increment != 1 {
            if limits.significant.is_some() {
                return Err(NumberLocaleError::Type(
                    "RoundingType is not fractionDigits".to_string(),
                ));
            }
            if fraction.0 != fraction.1 {
                return out_of_range("maximumFractionDigits");
            }
        }
        Ok(limits)
    }
}

/// Why a number could not be formatted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NumberLocaleError {
    /// An option value ECMA-402 rejects (a RangeError in JavaScript).
    Range(String),
    /// Options ECMA-402 does not combine (a TypeError).
    Type(String),
    /// A locale or option the engine does not format (typed refusal).
    Unsupported(String),
}

/// The numbering systems of Node 26. The table holds the one each locale
/// uses by itself and, as `ar-EG-u-nu-latn`, Western digits for the others.
const NUMBERING_SYSTEMS: &str = "adlm ahom arab arabext bali beng bhks brah cakm cham \
    deva diak fullwide gara gong gonm gujr gukh guru hanidec hmng hmnp java kali kawi khmr knda \
    krai lana lanatham laoo latn lepc limb mathbold mathdbl mathmono mathsanb mathsans mlym modi \
    mong mroo mtei mymr mymrepka mymrpao mymrshan mymrtlng nagm newa nkoo olck onao orya osma \
    outlined rohg saur segment shrd sind sinh sora sund sunu takr talu tamldec telu thai tibt \
    tirh tnsa tols vaii wara wcho";

pub(super) fn known_numbering_system(name: &str) -> Option<&'static str> {
    NUMBERING_SYSTEMS.split(' ').find(|known| *known == name)
}

/// Four blocks with an empty line between them, written from Node 26.15.1:
/// currencies without two decimal digits; layouts; compact names; locales.
/// In patterns `#` is the number, `-` its sign, `%` the percent sign, `¤` the
/// currency and `<…>` a compact name; the rest stands for itself.
const DATA: &str = include_str!("number_locales.txt");

/// Without a sign, with a minus and with a plus; `-` is either sign.
type SignPatterns = [&'static str; 3];

/// How a group of locales writes numbers.
struct Layout {
    numbering_system: &'static str,
    zero: char,
    /// The group and the decimal separator.
    separators: (&'static str, &'static str),
    currency_separators: (&'static str, &'static str),
    /// Digits of the last group and of those before it (`12,34,567`).
    group_sizes: (usize, usize),
    percent_group_sizes: (usize, usize),
    currency_group_sizes: (usize, usize),
    accounting_group_sizes: (usize, usize),
    /// How many digits have to precede the last group for it to be one.
    minimum_grouping: usize,
    nan: &'static str,
    infinity: &'static str,
    minus: &'static str,
    percent_sign: &'static str,
    /// A number with a minus.
    negative: &'static str,
    percent: SignPatterns,
    currency: SignPatterns,
    /// For currencies with a letter beside the number.
    currency_letters: SignPatterns,
    accounting: SignPatterns,
    accounting_letters: SignPatterns,
    range: &'static str,
    approximately: &'static str,
    exponent: &'static str,
    exponent_minus: &'static str,
}

impl Layout {
    fn parse(line: &'static str) -> Self {
        fn sizes(text: &str) -> (usize, usize) {
            let mut digits = text.bytes().map(|digit| usize::from(digit - b'0'));
            (digits.next().unwrap_or(3), digits.next().unwrap_or(3))
        }
        fn both(plain: &'static str, signed: &'static str) -> SignPatterns {
            [plain, signed, signed]
        }
        let mut fields = line.split('\t');
        let mut next = || fields.next().unwrap_or_default();
        // In the order of the fields.
        Self {
            numbering_system: next(),
            zero: next().chars().next().unwrap_or('0'),
            separators: (next(), next()),
            currency_separators: (next(), next()),
            group_sizes: sizes(next()),
            percent_group_sizes: sizes(next()),
            currency_group_sizes: sizes(next()),
            accounting_group_sizes: sizes(next()),
            minimum_grouping: next().parse().unwrap_or(1),
            nan: next(),
            infinity: next(),
            minus: next(),
            percent_sign: next(),
            negative: next(),
            percent: both(next(), next()),
            currency: both(next(), next()),
            currency_letters: both(next(), next()),
            accounting: [next(), next(), next()],
            accounting_letters: [next(), next(), next()],
            range: next(),
            approximately: next(),
            exponent: next(),
            exponent_minus: next(),
        }
    }
}

/// `3,3,#<K>`: from the power of ten `from` on, numbers are written as
/// multiples of the power `unit` in one of the patterns: the only one, or
/// those of 1, of 1.0, of 1.5 and of others.
struct CompactRow {
    from: isize,
    unit: isize,
    patterns: Vec<&'static str>,
}

struct LocaleRow {
    tag: &'static str,
    /// Where to look for currencies that are not in the row.
    parent: &'static str,
    layout: usize,
    /// The compact names, short and long, if the table has them.
    compact: [Option<usize>; 2],
    /// How compact prices are written: `p`, a compact number in the price
    /// pattern; `m`, the same with the minus first; `A|B`, patterns of their
    /// own, the second for letters, with the minus first; `-`, unknown.
    price: &'static str,
    /// `USD=$;…`, and the same for narrow symbols. `!` is unknown, and `^`
    /// a currency written as in English.
    symbols: [&'static str; 2],
}

struct Tables {
    /// How many digits the currencies in the text have.
    currency_digits: Vec<(u32, &'static str)>,
    layouts: Vec<Layout>,
    compact: Vec<Vec<CompactRow>>,
    /// In the order of the tags.
    locales: Vec<LocaleRow>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    fn compact_row(text: &'static str) -> Option<CompactRow> {
        let mut fields = text.splitn(3, ',');
        Some(CompactRow {
            from: fields.next()?.parse().ok()?,
            unit: fields.next()?.parse().ok()?,
            patterns: fields.next()?.split('|').collect(),
        })
    }
    fn locale_row(line: &'static str) -> Option<LocaleRow> {
        let mut fields = line.split('\t');
        Some(LocaleRow {
            tag: fields.next()?,
            parent: fields.next()?,
            layout: fields.next()?.parse().ok()?,
            compact: [fields.next()?.parse().ok(), fields.next()?.parse().ok()],
            price: fields.next()?,
            symbols: [fields.next()?, fields.next()?],
        })
    }
    TABLES.get_or_init(|| {
        let mut blocks = DATA.split("\n\n").map(str::lines);
        let mut lines = || blocks.next().into_iter().flatten();
        Tables {
            currency_digits: lines()
                .filter_map(|line| {
                    let (digits, codes) = line.split_once(' ')?;
                    Some((digits.parse().ok()?, codes))
                })
                .collect(),
            layouts: lines().map(Layout::parse).collect(),
            compact: lines()
                .map(|line| line.split(';').filter_map(compact_row).collect())
                .collect(),
            locales: lines().filter_map(locale_row).collect(),
        }
    })
}

fn locale_row(tag: &str) -> Option<&'static LocaleRow> {
    let locales = &tables().locales;
    let at = locales.binary_search_by(|row| row.tag.cmp(tag)).ok()?;
    locales.get(at)
}

/// Whether numbers are formatted for exactly this tag, which has no extension.
pub(super) fn has_locale(tag: &str) -> bool {
    !tag.contains("-u-") && locale_row(tag).is_some()
}

/// The numbering system in which the locale's numbers are written.
pub(super) fn numbering_system(tag: &str) -> &'static str {
    locale_row(tag).map_or("latn", |row| tables().layouts[row.layout].numbering_system)
}

/// The currencies that `Intl.supportedValuesOf` lists: those in use, in Node
/// 26. Any other code of three letters is formatted as well.
pub(super) const CURRENCIES: &str = "AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND \
     BOB BRL BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP CRC CUC CUP CVE CZK \
     DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD \
     HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF \
     KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP \
     MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP \
     PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS \
     SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD \
     UYU UZS VES VND VUV WST XAF XCD XCG XDR XOF XPF XSU YER ZAR ZMW ZWG ZWL";

/// The names of the units, sorted.
pub(super) fn unit_names() -> impl Iterator<Item = &'static str> {
    UNITS.iter().map(|unit| unit[0])
}

fn currency_digits(code: &str) -> u32 {
    tables()
        .currency_digits
        .iter()
        .find(|(_, codes)| codes.split(' ').any(|other| other == code))
        .map_or(2, |(digits, _)| *digits)
}

/// The currency as the locale writes it, or its nearest relative that says
/// so, or the code.
fn currency_symbol<'a>(tag: &str, code: &'a str, narrow: bool) -> &'a str {
    let mut next = locale_row(tag);
    while let Some(row) = next {
        let mut symbols = row.symbols[usize::from(narrow)].split(';');
        let symbol = symbols.find_map(|entry| entry.strip_prefix(code)?.strip_prefix('='));
        if let Some(symbol) = symbol {
            return symbol;
        }
        next = locale_row(row.parent);
    }
    code
}

/// What a formatted number consists of: type, text and, in ranges, source.
pub(super) type NumberPart = (&'static str, String, Option<&'static str>);

/// Takes the parts of a number as they are written.
type Sink<'a> = &'a mut dyn FnMut(&'static str, &str);

/// Text beside text is one part, which the numbers of a range share.
fn push_part(
    parts: &mut Vec<NumberPart>,
    kind: &'static str,
    text: &str,
    source: Option<&'static str>,
) {
    match parts.last_mut() {
        Some((last, before, from)) if kind == "literal" && *last == kind => {
            before.push_str(text);
            if *from != source {
                *from = Some("shared");
            }
        }
        _ => parts.push((kind, text.to_string(), source)),
    }
}

/// Refuse a locale and options that cannot be formatted.
pub(super) fn check_options(
    locale: &str,
    options: &NumberLocaleOptions,
) -> Result<(), NumberLocaleError> {
    Formatter::new(Some(locale), options).map(|_| ())
}

/// Format `value` as `Number.prototype.toLocaleString(locale, options)`.
pub(super) fn format_number_locale<'a>(
    value: impl Into<NumberLocaleValue<'a>>,
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<String, NumberLocaleError> {
    let formatter = Formatter::new(locale, options)?;
    let mut text = String::new();
    formatter.write(&formatter.round(value.into()), &mut |_, part| {
        text.push_str(part);
    });
    Ok(text)
}

/// The same number with ECMA-402 PartitionNumberPattern types.
pub(super) fn format_number_locale_parts<'a>(
    value: impl Into<NumberLocaleValue<'a>>,
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<Vec<NumberPart>, NumberLocaleError> {
    let formatter = Formatter::new(locale, options)?;
    let mut parts = Vec::new();
    formatter.write(&formatter.round(value.into()), &mut |kind, text| {
        push_part(&mut parts, kind, text, None);
    });
    Ok(parts)
}

/// ECMA-402 PartitionNumberRangePattern. Preserve endpoint order even for
/// decreasing ranges.
pub(super) fn format_range_parts(
    start: NumberLocaleValue<'_>,
    end: NumberLocaleValue<'_>,
    locale: &str,
    options: &NumberLocaleOptions,
) -> Result<Vec<NumberPart>, NumberLocaleError> {
    let formatter = Formatter::new(Some(locale), options)?;
    let (first, last) = (formatter.round(start), formatter.round(end));
    let mut parts = Vec::new();
    let mut from = |source: &'static str, write: &dyn Fn(Sink<'_>)| {
        write(&mut |kind, text| push_part(&mut parts, kind, text, Some(source)));
    };
    // Hidden signs must not collapse opposite nonzero endpoints. Two
    // exact zeroes collapse only if their displayed signs agree.
    let (start_negative, start_zero) = start.sign_and_zero();
    let (end_negative, end_zero) = end.sign_and_zero();
    if first == last && (start_negative == end_negative || (start_zero && end_zero)) {
        let around = formatter.around(&first, true);
        from("shared", &|sink| {
            formatter.write_between(&around, &first, sink);
            formatter.write_unit(first.is_one(), sink);
        });
        return Ok(parts);
    }
    let (around_first, around_last) = (
        formatter.around(&first, false),
        formatter.around(&last, false),
    );
    let mut width = 0;
    for text in [&around_first.0, &around_first.1] {
        formatter.write_text(text, first.sign, &mut |_, text| {
            width += text.chars().count();
        });
    }
    // What is around both numbers is written once if it is longer than a
    // character: `-$3 – 2`, but `$3 – $2`.
    let once = width > 1 && first.sign == last.sign && around_first == around_last;
    let spaced = first.exponent.is_some() || (width > 0 && !once);
    let range = formatter.layout.range;
    let separator = [
        if spaced && !range.starts_with(' ') {
            " "
        } else {
            ""
        },
        range,
        if spaced && !range.ends_with(' ') {
            " "
        } else {
            ""
        },
    ]
    .concat();
    if once {
        from("shared", &|sink| {
            formatter.write_text(&around_first.0, first.sign, sink);
        });
        from("startRange", &|sink| formatter.write_digits(&first, sink));
        from("shared", &|sink| sink("literal", &separator));
        from("endRange", &|sink| formatter.write_digits(&last, sink));
        from("shared", &|sink| {
            formatter.write_text(&around_first.1, first.sign, sink);
        });
    } else {
        from("startRange", &|sink| {
            formatter.write_between(&around_first, &first, sink);
        });
        from("shared", &|sink| sink("literal", &separator));
        from("endRange", &|sink| {
            formatter.write_between(&around_last, &last, sink);
        });
    }
    // The two numbers share a unit. In English a range is never singular.
    from("shared", &|sink| formatter.write_unit(false, sink));
    Ok(parts)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    None = 0,
    Minus = 1,
    Plus = 2,
}

/// A number with the digits to show.
#[derive(PartialEq, Eq)]
struct Rounded {
    sign: Sign,
    integer: String,
    fraction: String,
    /// NaN and infinity: the type and the text.
    special: Option<(&'static str, &'static str)>,
    /// The power of ten after the digits, in scientific notations.
    exponent: Option<isize>,
    /// Whether the digits count something larger than ones.
    scaled: bool,
    /// The number in its compact pattern; `#` if it has no name.
    pattern: &'static str,
}

impl Rounded {
    /// Whether one of a unit is shown. `1.0` is a plural, as is `1K`.
    fn is_one(&self) -> bool {
        self.integer.trim_start_matches('0') == "1" && self.fraction.is_empty() && !self.scaled
    }
}

/// A locale and options, ready for numbers.
struct Formatter<'a> {
    options: &'a NumberLocaleOptions,
    limits: DigitLimits,
    layout: &'static Layout,
    compact: &'static [CompactRow],
    separators: (&'static str, &'static str),
    group_sizes: (usize, usize),
    /// How many digits have to precede the last group.
    minimum_grouping: usize,
    currency: &'a str,
    patterns: SignPatterns,
    /// For NaN and infinity, which have no digit beside the currency.
    special_patterns: SignPatterns,
    /// The pattern of a price with a compact name if the minus precedes all.
    compact_price: Option<&'static str>,
}

/// Whether the currency has a letter where the number is.
fn letter_beside(pattern: &str, currency: &str) -> bool {
    let beside = if pattern.find('¤') < pattern.find('#') {
        currency.chars().next_back()
    } else {
        currency.chars().next()
    };
    beside.is_some_and(|c| c.is_alphanumeric() || c == '.')
}

impl<'a> Formatter<'a> {
    fn new(
        locale: Option<&str>,
        options: &'a NumberLocaleOptions,
    ) -> Result<Self, NumberLocaleError> {
        let limits = options.digit_limits()?;
        let tag = locale.unwrap_or("en-US");
        let refused =
            |what: &str| NumberLocaleError::Unsupported(format!("{what} for locale {tag:?}"));
        let own = tag.split("-u-").next().unwrap_or(tag);
        let row = match options.numbering_system {
            None => locale_row(tag),
            Some(system) if system == numbering_system(own) => locale_row(own),
            Some(system) => locale_row(&format!("{own}-u-nu-{system}")),
        };
        let mut row = row.ok_or_else(|| {
            refused(match options.numbering_system {
                Some(_) => "numbers in another numbering system",
                None => "numbers",
            })
        })?;
        // The rows of currencies and units.
        let tag = row.tag;
        let mut currency = "";
        match &options.style {
            NumberLocaleStyle::Decimal | NumberLocaleStyle::Percent => {}
            // Other regions of English spell some units differently.
            NumberLocaleStyle::Unit(_) if matches!(own, "en" | "en-US" | "en-PH") => {}
            NumberLocaleStyle::Unit(_) => {
                return Err(refused("unit names (known: en, en-US, en-PH)"));
            }
            NumberLocaleStyle::Currency(code) => {
                let usual = currency_symbol(tag, code, false);
                currency = match options.currency_display {
                    CurrencyDisplay::Symbol => usual,
                    CurrencyDisplay::NarrowSymbol => currency_symbol(tag, code, true),
                    CurrencyDisplay::Code => code,
                    CurrencyDisplay::Name => return Err(refused("currency names")),
                };
                if usual == "!" || currency == "!" {
                    return Err(refused(&format!("currency {code}")));
                }
                currency = currency.trim_start_matches('^');
                if usual.starts_with('^') {
                    row = locale_row("en").unwrap_or(row);
                }
            }
        }
        let Tables {
            layouts, compact, ..
        } = tables();
        let layout = &layouts[row.layout];
        let is_currency = matches!(options.style, NumberLocaleStyle::Currency(_));
        let is_percent = options.style == NumberLocaleStyle::Percent;
        let mut names: &'static [CompactRow] = &[];
        let mut compact_price = None;
        if options.notation == Notation::Compact {
            let known = row.compact[usize::from(options.long_compact && !is_currency)];
            let Some(known) = known.filter(|_| !is_percent && !(is_currency && row.price == "-"))
            else {
                return Err(refused(if is_currency {
                    "compact prices"
                } else if is_percent {
                    "compact percentages"
                } else {
                    "compact numbers of this length"
                }));
            };
            names = &compact[known];
        }
        let (patterns, special_patterns) = if is_currency {
            let (symbols, letters) = if options.accounting {
                (layout.accounting, layout.accounting_letters)
            } else {
                (layout.currency, layout.currency_letters)
            };
            let used = if letter_beside(symbols[0], currency) {
                letters
            } else {
                symbols
            };
            if options.notation == Notation::Compact {
                compact_price = match row.price.split_once('|') {
                    Some((own, letters)) if letter_beside(own, currency) => Some(letters),
                    Some((own, _)) => Some(own),
                    None => (row.price == "m").then_some(used[0]),
                };
            }
            (used, symbols)
        } else if is_percent {
            (layout.percent, layout.percent)
        } else {
            let numbers = ["#", layout.negative, layout.negative];
            (numbers, numbers)
        };
        Ok(Self {
            options,
            limits,
            layout,
            compact: names,
            separators: if is_currency {
                layout.currency_separators
            } else {
                layout.separators
            },
            group_sizes: if is_percent {
                layout.percent_group_sizes
            } else if !is_currency {
                layout.group_sizes
            } else if options.accounting {
                layout.accounting_group_sizes
            } else {
                layout.currency_group_sizes
            },
            minimum_grouping: match options.use_grouping {
                Grouping::Auto => layout.minimum_grouping,
                Grouping::Always => 1,
                Grouping::Min2 => layout.minimum_grouping.max(2),
                Grouping::Never => usize::MAX,
            },
            currency,
            patterns,
            special_patterns,
            compact_price,
        })
    }

    fn compact_row(&self, magnitude: isize) -> Option<&'static CompactRow> {
        self.compact.iter().rfind(|row| row.from <= magnitude)
    }

    /// The power of ten that a number of this magnitude is written in.
    fn unit(&self, magnitude: isize) -> isize {
        match self.options.notation {
            Notation::Standard => 0,
            Notation::Scientific => magnitude,
            Notation::Engineering => magnitude - magnitude.rem_euclid(3),
            Notation::Compact => self.compact_row(magnitude).map_or(0, |row| row.unit),
        }
    }

    fn round(&self, value: NumberLocaleValue<'_>) -> Rounded {
        let (negative, magnitude) = match value {
            NumberLocaleValue::Number(number) => (
                number.is_sign_negative() && !number.is_nan(),
                Cow::Owned(number.abs().to_string()),
            ),
            NumberLocaleValue::Decimal(text) => (
                text.starts_with('-'),
                Cow::Borrowed(text.strip_prefix('-').unwrap_or(text)),
            ),
            NumberLocaleValue::BigInt(digits) => {
                let magnitude = digits.strip_prefix('-').unwrap_or(digits);
                debug_assert!(
                    !magnitude.is_empty() && magnitude.bytes().all(|byte| byte.is_ascii_digit())
                );
                (
                    digits.starts_with('-') && magnitude.bytes().any(|byte| byte != b'0'),
                    Cow::Borrowed(magnitude),
                )
            }
        };
        let mut rounded = Rounded {
            sign: Sign::None,
            integer: String::new(),
            fraction: String::new(),
            special: None,
            exponent: None,
            scaled: false,
            pattern: "#",
        };
        let (mut zero, mut nan) = (false, false);
        if let NumberLocaleValue::Number(number) = value
            && !number.is_finite()
        {
            nan = number.is_nan();
            rounded.special = Some(if nan {
                ("nan", self.layout.nan)
            } else {
                ("infinity", self.layout.infinity)
            });
        } else {
            let hundredfold = if self.options.style == NumberLocaleStyle::Percent {
                2
            } else {
                0
            };
            let mut unit = 0;
            let first = leading_digit(&magnitude).map(|first| first + hundredfold as isize);
            let (mut integer, mut fraction) = match first {
                Some(first) if self.options.notation != Notation::Standard => {
                    unit = self.unit(first);
                    let text = scaled(&magnitude, hundredfold as isize - unit);
                    let digits = self.limit_digits(&text, 0, negative);
                    // 999,999 is rounded to 1000K, and then to 1M.
                    let text = format!("{}.{}", digits.0, digits.1);
                    let next = self.unit(first + 1);
                    if next != unit
                        && leading_digit(&text).is_some_and(|carried| carried != first - unit)
                    {
                        let text = scaled(&text, unit - next);
                        unit = next;
                        self.limit_digits(&text, 0, negative)
                    } else {
                        digits
                    }
                }
                _ => self.limit_digits(&magnitude, hundredfold, negative),
            };
            zero = integer.bytes().chain(fraction.bytes()).all(|b| b == b'0');
            if self.options.strip_trailing_zeros_if_integer && fraction.bytes().all(|b| b == b'0') {
                fraction.clear();
            }
            if !zero {
                let magnitude = leading_digit(&format!("{integer}.{fraction}")).unwrap_or(0);
                let form = if integer != "1" {
                    3
                } else if fraction.is_empty() {
                    0
                } else if fraction.bytes().all(|b| b == b'0') {
                    1
                } else {
                    2
                };
                rounded.pattern = self
                    .compact_row(magnitude + unit)
                    .and_then(|row| row.patterns.get(form).or(row.patterns.last()))
                    .copied()
                    .unwrap_or("#");
            }
            if matches!(
                self.options.notation,
                Notation::Scientific | Notation::Engineering
            ) {
                rounded.exponent = Some(unit);
            }
            rounded.scaled = unit != 0;
            let width = self.options.minimum_integer_digits as usize;
            if integer.len() < width {
                integer.insert_str(0, &"0".repeat(width - integer.len()));
            }
            rounded.integer = integer;
            rounded.fraction = fraction;
        }
        rounded.sign = match self.options.sign_display {
            SignDisplay::Never => Sign::None,
            SignDisplay::ExceptZero | SignDisplay::Negative if zero => Sign::None,
            _ if negative => Sign::Minus,
            SignDisplay::Always => Sign::Plus,
            SignDisplay::ExceptZero if !nan => Sign::Plus,
            _ => Sign::None,
        };
        rounded
    }

    /// The integer and fraction digits of `magnitude` times 10^`shift` that
    /// the limits leave.
    fn limit_digits(&self, magnitude: &str, shift: usize, negative: bool) -> (String, String) {
        use std::cmp::Ordering::{Equal, Greater, Less};
        let fixed = |(minimum, maximum)| {
            round_fixed(
                magnitude,
                shift,
                minimum,
                maximum,
                self.options.rounding_increment,
                self.options.rounding_mode,
                negative,
            )
        };
        let precise = |(minimum, maximum)| {
            round_significant(
                magnitude,
                shift,
                minimum,
                maximum,
                self.options.rounding_mode,
                negative,
            )
        };
        let (fraction, significant) = match (self.limits.fraction, self.limits.significant) {
            (Some(fraction), Some(significant)) => (fraction, significant),
            (fraction, None) => return fixed(fraction.unwrap_or((0, 3))),
            (None, Some(significant)) => return precise(significant),
        };
        // Which limit rounds at the smaller place, that is, less?
        let more = self.limits.priority == RoundingPriority::MorePrecision;
        let first = leading_digit(magnitude).map_or(0, |first| first + shift as isize);
        let place = first - significant.1 as isize + 1;
        match place.cmp(&-(fraction.1 as isize)) {
            Less if more => precise(significant),
            Greater if !more => precise(significant),
            Less | Greater => fixed(fraction),
            Equal => {
                // Both round alike. If that made a digit more, the limit of
                // significant digits would have rounded at a larger place.
                let digits = fixed(fraction);
                let text = format!("{}.{}", digits.0, digits.1);
                let carried = leading_digit(&text).unwrap_or(0) != first;
                if carried == more {
                    digits
                } else {
                    precise(significant)
                }
            }
        }
    }

    /// The patterns before and after the digits, with `~` for "about".
    fn around(&self, number: &Rounded, about: bool) -> (String, String) {
        let patterns = if number.special.is_some() {
            self.special_patterns
        } else {
            self.patterns
        };
        // The sign with its direction marks; `~` stands before it.
        let sign = self.layout.negative.trim_end_matches('#');
        let shown = match (about, number.sign) {
            (false, Sign::None) => String::new(),
            (false, _) => sign.to_string(),
            (true, Sign::None) => "~".to_string(),
            (true, _) => format!("~{sign}"),
        };
        let pattern = match (self.compact_price, number.sign) {
            (Some(price), _) if number.pattern != "#" => format!("{shown}{price}"),
            // Without a sign, "about" stands where a plus would.
            (_, Sign::None) if about => patterns[Sign::Plus as usize].replace(sign, &shown),
            (_, at) => patterns[at as usize].replace(sign, &shown),
        };
        let pattern = pattern.replace('#', number.pattern);
        match pattern.split_once('#') {
            Some((before, after)) => (before.to_string(), after.to_string()),
            None => (pattern, String::new()),
        }
    }

    fn write(&self, number: &Rounded, sink: Sink<'_>) {
        self.write_between(&self.around(number, false), number, sink);
        self.write_unit(number.is_one(), sink);
    }

    fn write_between(&self, around: &(String, String), number: &Rounded, sink: Sink<'_>) {
        self.write_text(&around.0, number.sign, sink);
        self.write_digits(number, sink);
        self.write_text(&around.1, number.sign, sink);
    }

    /// A part of a pattern without the number.
    fn write_text(&self, text: &str, sign: Sign, sink: Sink<'_>) {
        let mut rest = text;
        while let Some(symbol) = rest.chars().next() {
            let literal = rest.find(['-', '~', '%', '¤', '<']).unwrap_or(rest.len());
            if literal > 0 {
                sink("literal", &rest[..literal]);
                rest = &rest[literal..];
                continue;
            }
            rest = &rest[symbol.len_utf8()..];
            match symbol {
                '-' if sign == Sign::Plus => sink("plusSign", "+"),
                '-' => sink("minusSign", self.layout.minus),
                '~' => sink("approximatelySign", self.layout.approximately),
                '%' => sink("percentSign", self.layout.percent_sign),
                '¤' => {
                    let name = self.currency.trim_end_matches(['\u{200e}', '\u{200f}']);
                    sink("currency", name);
                    if name.len() < self.currency.len() {
                        sink("literal", &self.currency[name.len()..]);
                    }
                }
                _ => {
                    let (name, after) = rest.split_once('>').unwrap_or((rest, ""));
                    sink("compact", name);
                    rest = after;
                }
            }
        }
    }

    fn write_digits(&self, number: &Rounded, sink: Sink<'_>) {
        if let Some((kind, text)) = number.special {
            return sink(kind, text);
        }
        // French "mille" is a thousand without a digit.
        if !number.pattern.contains('#') {
            return;
        }
        let (group, decimal) = self.separators;
        let (last, others) = self.group_sizes;
        let integer = number.integer.as_str();
        let mut start = 0;
        let grouped = integer.len().saturating_sub(last);
        if grouped >= self.minimum_grouping {
            while start < grouped {
                let size = match (grouped - start) % others {
                    0 => others,
                    fewer => fewer,
                };
                self.write_run("integer", &integer[start..start + size], sink);
                sink("group", group);
                start += size;
            }
        }
        self.write_run("integer", &integer[start..], sink);
        if !number.fraction.is_empty() {
            sink("decimal", decimal);
            self.write_run("fraction", &number.fraction, sink);
        }
        if let Some(exponent) = number.exponent {
            sink("exponentSeparator", self.layout.exponent);
            if exponent < 0 {
                let minus = self.layout.exponent_minus;
                let (before, after) = minus.split_once('-').unwrap_or((minus, ""));
                for (kind, text) in [
                    ("literal", before),
                    ("exponentMinusSign", self.layout.minus),
                    ("literal", after),
                ] {
                    if !text.is_empty() {
                        sink(kind, text);
                    }
                }
            }
            let digits = exponent.unsigned_abs().to_string();
            self.write_run("exponentInteger", &digits, sink);
        }
    }

    /// Digits of one kind, as the numbering system writes them.
    fn write_run(&self, kind: &'static str, digits: &str, sink: Sink<'_>) {
        let zero = self.layout.zero;
        if zero == '0' {
            return sink(kind, digits);
        }
        let digits: String = digits
            .bytes()
            .filter_map(|digit| char::from_u32(zero as u32 + u32::from(digit - b'0')))
            .collect();
        sink(kind, &digits);
    }

    fn write_unit(&self, singular: bool, sink: Sink<'_>) {
        if let NumberLocaleStyle::Unit(unit) = &self.options.style {
            let text = unit.text(singular);
            let name = text.trim_start_matches(' ');
            if name.len() < text.len() {
                sink("literal", " ");
            }
            sink("unit", name);
        }
    }
}

/// The power of ten of the first digit of decimal text that is not a zero.
fn leading_digit(text: &str) -> Option<isize> {
    let point = text.find('.').unwrap_or(text.len()) as isize;
    let first = text.find(|digit: char| matches!(digit, '1'..='9'))? as isize;
    Some(if first < point {
        point - 1 - first
    } else {
        point - first
    })
}

/// Decimal text times 10^`power`.
fn scaled(text: &str, power: isize) -> String {
    let (integer, fraction) = text.split_once('.').unwrap_or((text, ""));
    let mut digits = [integer, fraction].concat();
    let point = integer.len() as isize + power;
    if point <= 0 {
        return format!("0.{}{digits}", "0".repeat(point.unsigned_abs()));
    }
    let point = point.unsigned_abs();
    if digits.len() <= point {
        digits.push_str(&"0".repeat(point - digits.len()));
    } else {
        digits.insert(point, '.');
    }
    digits
}

/// The integer and fraction digits of `magnitude` times 10^`shift`, rounded
/// to at most `maximum` significant digits and shown with at
/// least `minimum` (ECMA-402 ToRawPrecision), from its shortest round-trip
/// decimal form: `1234.5678` to 3 is `1230`, `0.0004` with at least 3 is
/// `0.000400`, zero with at least 3 is `0.00`.
fn round_significant(
    magnitude: &str,
    shift: usize,
    minimum: u32,
    maximum: u32,
    mode: RoundingMode,
    negative: bool,
) -> (String, String) {
    let (integer, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    let mut digits: Vec<u8> = integer
        .bytes()
        .chain(fraction.bytes())
        .map(|b| b - b'0')
        .collect();
    let mut point = integer.len() + shift;
    while digits.len() < point {
        digits.push(0);
    }
    let to_text = |slice: &[u8]| {
        slice
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect::<String>()
    };
    let Some(first) = digits.iter().position(|&d| d != 0) else {
        let zeros = minimum.saturating_sub(1) as usize;
        return ("0".to_string(), "0".repeat(zeros));
    };
    let keep = first + maximum as usize;
    point += round_decimal_digits(&mut digits, keep, 1, mode, negative);
    while digits.len() < point {
        digits.push(0);
    }
    let integer = to_text(&digits[..point]);
    let integer = integer.trim_start_matches('0');
    let integer = if integer.is_empty() { "0" } else { integer }.to_string();
    let mut fraction = to_text(&digits[point..]);
    let shown = |integer: &str, fraction: &str| {
        if integer == "0" {
            fraction.trim_start_matches('0').len()
        } else {
            integer.len() + fraction.len()
        }
    };
    while fraction.ends_with('0') && shown(&integer, &fraction) > minimum as usize {
        fraction.pop();
    }
    while shown(&integer, &fraction) < minimum as usize {
        fraction.push('0');
    }
    (integer, fraction)
}

/// The integer and fraction digits of `magnitude` times 10^`shift`, from its
/// shortest round-trip decimal form, rounded to a multiple of `increment`
/// at `maximum` fraction digits and padded to at least `minimum`.
fn round_fixed(
    magnitude: &str,
    shift: usize,
    minimum: u32,
    maximum: u32,
    increment: u32,
    mode: RoundingMode,
    negative: bool,
) -> (String, String) {
    // The caller supplies unsigned decimal digits with an optional point,
    // never exponent notation.
    let (integer, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    let mut digits: Vec<u8> = integer
        .bytes()
        .chain(fraction.bytes())
        .map(|b| b - b'0')
        .collect();
    let mut point = integer.len() + shift;
    while digits.len() < point {
        digits.push(0);
    }
    let keep = point + maximum as usize;
    point += round_decimal_digits(&mut digits, keep, increment, mode, negative);
    let to_text = |slice: &[u8]| {
        slice
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect::<String>()
    };
    let integer = to_text(&digits[..point]);
    let integer = integer.trim_start_matches('0');
    let integer = if integer.is_empty() { "0" } else { integer }.to_string();
    let mut fraction = to_text(&digits[point..]);
    while fraction.len() > minimum as usize && fraction.ends_with('0') {
        fraction.pop();
    }
    while fraction.len() < minimum as usize {
        fraction.push('0');
    }
    (integer, fraction)
}

/// Round a decimal coefficient without converting it to a machine integer
/// or floating point. Long division only needs an increment-sized remainder
/// and the quotient's final digit; half-even therefore remains exact for
/// arbitrarily wide BigInts and non-power-of-ten cash increments such as 25.
/// Return the number of leading digits introduced by a carry, so callers can
/// keep their decimal point fixed relative to the original magnitude.
fn round_decimal_digits(
    digits: &mut Vec<u8>,
    keep: usize,
    increment: u32,
    mode: RoundingMode,
    negative: bool,
) -> usize {
    use std::cmp::Ordering::{Equal, Greater, Less};
    if digits.len() < keep {
        digits.resize(keep, 0);
    }
    let mut remainder = 0;
    let mut quotient_digit = 0;
    for &digit in &digits[..keep] {
        let current = remainder * 10 + u32::from(digit);
        quotient_digit = current / increment;
        remainder = current % increment;
    }
    let tail = &digits[keep..];
    let tail_nonzero = tail.iter().any(|&digit| digit != 0);
    let half = match (2 * remainder).cmp(&increment) {
        Greater => Greater,
        Equal if tail_nonzero => Greater,
        Equal => Equal,
        Less if 2 * remainder + 1 == increment => {
            // An odd increment puts the midpoint halfway through the next
            // integer unit, so the fractional tail decides this comparison.
            match tail.first().copied().unwrap_or(0).cmp(&5) {
                Equal if tail.iter().skip(1).any(|&digit| digit != 0) => Greater,
                other => other,
            }
        }
        Less => Less,
    };
    let round_up = mode.rounds_up(
        negative,
        remainder != 0 || tail_nonzero,
        half,
        quotient_digit.is_multiple_of(2),
    );
    digits.truncate(keep);
    if round_up {
        let mut carry = increment - remainder;
        for digit in digits.iter_mut().rev() {
            if carry == 0 {
                break;
            }
            let current = u32::from(*digit) + carry;
            *digit = (current % 10) as u8;
            carry = current / 10;
        }
        let previous_length = digits.len();
        while carry != 0 {
            digits.insert(0, (carry % 10) as u8);
            carry /= 10;
        }
        digits.len() - previous_length
    } else {
        let mut borrow = remainder;
        for digit in digits.iter_mut().rev() {
            if borrow == 0 {
                break;
            }
            let subtract = borrow % 10;
            borrow /= 10;
            if u32::from(*digit) < subtract {
                *digit = (u32::from(*digit) + 10 - subtract) as u8;
                borrow += 1;
            } else {
                *digit -= subtract as u8;
            }
        }
        debug_assert_eq!(borrow, 0, "the remainder cannot exceed its dividend");
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bigint_locale_formatting_preserves_exact_digits_and_decimal_rounding() {
        let value = NumberLocaleValue::BigInt("-900719925474099312345678901234567890");
        for (locale, options, expected) in [
            (
                "en-US",
                NumberLocaleOptions::default(),
                "-900,719,925,474,099,312,345,678,901,234,567,890",
            ),
            (
                "de-DE",
                NumberLocaleOptions {
                    minimum_fraction_digits: Some(2),
                    ..NumberLocaleOptions::default()
                },
                "-900.719.925.474.099.312.345.678.901.234.567.890,00",
            ),
            (
                "en-IN",
                NumberLocaleOptions::default(),
                "-9,00,71,99,25,47,40,99,31,23,45,67,89,01,23,45,67,890",
            ),
            (
                "en-US",
                NumberLocaleOptions {
                    style: NumberLocaleStyle::Currency("USD".to_string()),
                    ..NumberLocaleOptions::default()
                },
                "-$900,719,925,474,099,312,345,678,901,234,567,890.00",
            ),
            (
                "en-US",
                NumberLocaleOptions {
                    style: NumberLocaleStyle::Percent,
                    ..NumberLocaleOptions::default()
                },
                "-90,071,992,547,409,931,234,567,890,123,456,789,000%",
            ),
            (
                "en-US",
                NumberLocaleOptions {
                    significant_digits: Some((1, 3)),
                    ..NumberLocaleOptions::default()
                },
                "-901,000,000,000,000,000,000,000,000,000,000,000",
            ),
        ] {
            assert_eq!(
                format_number_locale(value, Some(locale), &options).unwrap(),
                expected
            );
        }
        let options = NumberLocaleOptions {
            significant_digits: Some((1, 3)),
            ..NumberLocaleOptions::default()
        };
        assert_eq!(
            format_number_locale(
                NumberLocaleValue::BigInt("999500000000000000000001"),
                None,
                &options,
            )
            .unwrap(),
            "1,000,000,000,000,000,000,000,000"
        );
        let digits = "9".repeat(400);
        assert_eq!(
            format_number_locale(
                NumberLocaleValue::BigInt(&digits),
                None,
                &NumberLocaleOptions {
                    use_grouping: Grouping::Never,
                    ..NumberLocaleOptions::default()
                },
            )
            .unwrap(),
            digits
        );
    }

    #[test]
    fn bigint_parts_preserve_large_integer_and_currency_boundaries() {
        let parts = format_number_locale_parts(
            NumberLocaleValue::BigInt("-9007199254740993"),
            Some("en-US"),
            &NumberLocaleOptions {
                style: NumberLocaleStyle::Currency("USD".to_string()),
                ..NumberLocaleOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            parts
                .iter()
                .map(|(kind, value, _)| format!("{kind}={value}"))
                .collect::<Vec<_>>()
                .join("|"),
            "minusSign=-|currency=$|integer=9|group=,|integer=007|group=,|integer=199|group=,|integer=254|group=,|integer=740|group=,|integer=993|decimal=.|fraction=00"
        );
    }

    #[test]
    fn every_row_of_the_table_is_read_and_leads_somewhere() {
        let blocks: Vec<&str> = DATA.split("\n\n").collect();
        let lines: Vec<usize> = blocks.iter().map(|block| block.lines().count()).collect();
        let tables = tables();
        assert_eq!(
            lines,
            [
                tables.currency_digits.len(),
                tables.layouts.len(),
                tables.compact.len(),
                tables.locales.len()
            ]
        );
        for (layout, line) in tables.layouts.iter().zip(blocks[1].lines()) {
            assert_eq!(line.split('\t').count(), 32, "{line}");
            assert!(known_numbering_system(layout.numbering_system).is_some());
            assert!(layout.negative.ends_with("-#") || layout.negative.contains('-'));
            for (_, before) in [
                layout.group_sizes,
                layout.percent_group_sizes,
                layout.currency_group_sizes,
                layout.accounting_group_sizes,
            ] {
                assert!(before > 0, "{line}");
            }
            for patterns in [
                layout.currency,
                layout.currency_letters,
                layout.accounting,
                layout.accounting_letters,
            ] {
                for pattern in patterns {
                    assert!(pattern.contains('#') && pattern.contains('¤'), "{line}");
                }
            }
        }
        for (rows, line) in tables.compact.iter().zip(blocks[2].lines()) {
            assert_eq!(rows.len(), line.split(';').count(), "{line}");
            assert!(rows.is_sorted_by(|a, b| a.from < b.from), "{line}");
            assert!(rows.iter().all(|row| matches!(row.patterns.len(), 1 | 4)));
        }
        assert!(tables.locales.is_sorted_by(|a, b| a.tag < b.tag));
        for row in &tables.locales {
            assert!(row.layout < tables.layouts.len(), "{}", row.tag);
            let known = |at: &usize| *at < tables.compact.len();
            assert!(row.compact.iter().flatten().all(known), "{}", row.tag);
            let mut ancestors = 0;
            let mut next = row.parent;
            while !next.is_empty() {
                next = locale_row(next).expect("a parent in the table").parent;
                ancestors += 1;
                assert!(ancestors < 20, "{} has no root", row.tag);
            }
            let text = format_number_locale(1.0, Some(row.tag), &NumberLocaleOptions::default());
            assert_eq!(text.unwrap().chars().count(), 1, "{}", row.tag);
        }
        assert!(has_locale("ar-EG") && !has_locale("ar-EG-u-nu-latn"));
        assert_eq!(numbering_system("ar-EG"), "arab");
        assert_eq!(numbering_system("ar-AE"), "latn");
    }

    fn en(value: f64) -> String {
        format_number_locale(value, None, &NumberLocaleOptions::default()).expect("en format")
    }

    fn with(value: f64, locale: &str, options: NumberLocaleOptions) -> String {
        format_number_locale(value, Some(locale), &options).expect("format")
    }

    #[test]
    fn decimal_defaults_group_and_round_to_three_digits() {
        // Node v22.2.0 (ICU) values.
        assert_eq!(en(1234567.891), "1,234,567.891");
        assert_eq!(en(1.23456), "1.235");
        assert_eq!(en(1.0005), "1.001");
        assert_eq!(en(0.9999), "1");
        assert_eq!(en(999.9996), "1,000");
        assert_eq!(en(-1234.5), "-1,234.5");
        assert_eq!(en(-0.0), "-0");
        assert_eq!(en(-0.0001), "-0");
        assert_eq!(en(1e21), "1,000,000,000,000,000,000,000");
        assert_eq!(en(0.000001), "0");
        assert_eq!(en(f64::NAN), "NaN");
        assert_eq!(en(f64::INFINITY), "∞");
        assert_eq!(en(f64::NEG_INFINITY), "-∞");
    }

    #[test]
    fn options_and_locales() {
        let digits = |min, max| NumberLocaleOptions {
            minimum_fraction_digits: min,
            maximum_fraction_digits: max,
            ..NumberLocaleOptions::default()
        };
        assert_eq!(with(1.5, "en-US", digits(Some(2), None)), "1.50");
        assert_eq!(with(1.23456, "en-US", digits(None, Some(1))), "1.2");
        assert_eq!(with(2.0, "en-US", digits(Some(1), Some(1))), "2.0");
        assert_eq!(
            with(1234.5, "de-DE", NumberLocaleOptions::default()),
            "1.234,5"
        );
        let ungrouped = NumberLocaleOptions {
            use_grouping: Grouping::Never,
            ..NumberLocaleOptions::default()
        };
        assert_eq!(with(1234567.0, "en-US", ungrouped), "1234567");
        let percent = NumberLocaleOptions {
            style: NumberLocaleStyle::Percent,
            ..NumberLocaleOptions::default()
        };
        assert_eq!(with(0.256, "en-US", percent.clone()), "26%");
        assert_eq!(with(0.2555, "en", percent), "26%");
        let currency = |code: &str| NumberLocaleOptions {
            style: NumberLocaleStyle::Currency(code.to_string()),
            ..NumberLocaleOptions::default()
        };
        assert_eq!(with(1234.5, "en-US", currency("USD")), "$1,234.50");
        assert_eq!(with(-3.0, "en-US", currency("EUR")), "-€3.00");
        assert_eq!(with(1234.5, "en-US", currency("JPY")), "¥1,235");
    }

    #[test]
    fn number_parts_distinguish_groups_signs_affixes_and_special_values() {
        // Exact part sequences independently executed on Node v24.22.3.
        let render = |value, locale, options| {
            format_number_locale_parts(value, Some(locale), &options)
                .expect("supported number parts")
                .into_iter()
                .map(|(kind, text, _)| format!("{kind}={text}"))
                .collect::<Vec<_>>()
                .join("|")
        };
        assert_eq!(
            render(-1234567.891, "en-US", NumberLocaleOptions::default()),
            "minusSign=-|integer=1|group=,|integer=234|group=,|integer=567|decimal=.|fraction=891"
        );
        assert_eq!(
            render(1234567.891, "de-DE", NumberLocaleOptions::default()),
            "integer=1|group=.|integer=234|group=.|integer=567|decimal=,|fraction=891"
        );
        assert_eq!(
            render(1234567.891, "en-IN", NumberLocaleOptions::default()),
            "integer=12|group=,|integer=34|group=,|integer=567|decimal=.|fraction=891"
        );
        let currency = |code: &str| NumberLocaleOptions {
            style: NumberLocaleStyle::Currency(code.to_string()),
            ..NumberLocaleOptions::default()
        };
        assert_eq!(
            render(-1234.5, "en-GB", currency("USD")),
            "minusSign=-|currency=US$|integer=1|group=,|integer=234|decimal=.|fraction=50"
        );
        assert_eq!(
            render(1234.5, "ja-JP", currency("JPY")),
            "currency=￥|integer=1|group=,|integer=235"
        );
        assert_eq!(
            render(
                0.256,
                "en-US",
                NumberLocaleOptions {
                    style: NumberLocaleStyle::Percent,
                    sign_display: SignDisplay::Always,
                    ..NumberLocaleOptions::default()
                }
            ),
            "plusSign=+|integer=26|percentSign=%"
        );
        for (value, expected) in [
            (-0.0, "minusSign=-|integer=0"),
            (-0.0001, "minusSign=-|integer=0"),
            (f64::NAN, "nan=NaN"),
            (f64::INFINITY, "infinity=∞"),
            (f64::NEG_INFINITY, "minusSign=-|infinity=∞"),
        ] {
            assert_eq!(
                render(value, "en-US", NumberLocaleOptions::default()),
                expected
            );
        }
        assert_eq!(
            render(f64::NAN, "en-US", currency("USD")),
            "currency=$|nan=NaN"
        );
        assert_eq!(
            render(
                f64::NAN,
                "en-US",
                NumberLocaleOptions {
                    sign_display: SignDisplay::Always,
                    ..NumberLocaleOptions::default()
                }
            ),
            "plusSign=+|nan=NaN"
        );
    }

    #[test]
    fn number_parts_join_to_the_existing_formatter_for_every_supported_layout() {
        for locale in [
            "en-US", "en-GB", "en-IN", "de-DE", "ja-JP", "zh-TW", "ko-KR",
        ] {
            for style in [
                NumberLocaleStyle::Decimal,
                NumberLocaleStyle::Percent,
                NumberLocaleStyle::Currency("USD".into()),
                NumberLocaleStyle::Currency("JPY".into()),
            ] {
                for sign_display in [
                    SignDisplay::Auto,
                    SignDisplay::Always,
                    SignDisplay::Never,
                    SignDisplay::ExceptZero,
                    SignDisplay::Negative,
                ] {
                    for use_grouping in [Grouping::Auto, Grouping::Min2, Grouping::Never] {
                        for significant_digits in [None, Some((2, 4))] {
                            let options = NumberLocaleOptions {
                                style: style.clone(),
                                sign_display,
                                use_grouping,
                                significant_digits,
                                ..NumberLocaleOptions::default()
                            };
                            for value in [
                                0.0,
                                -0.0,
                                -0.0004,
                                0.256,
                                999.95,
                                -1234567.891,
                                f64::MIN_POSITIVE,
                                f64::MAX,
                                f64::NAN,
                                f64::INFINITY,
                                f64::NEG_INFINITY,
                            ] {
                                let parts =
                                    format_number_locale_parts(value, Some(locale), &options);
                                let text = format_number_locale(value, Some(locale), &options);
                                match (parts, text) {
                                    (Ok(parts), Ok(text)) => {
                                        assert!(
                                            parts.iter().all(|(_, value, _)| !value.is_empty())
                                        );
                                        assert_eq!(
                                            parts
                                                .into_iter()
                                                .map(|(_, value, _)| value)
                                                .collect::<String>(),
                                            text,
                                            "{locale} {value} {options:?}"
                                        );
                                    }
                                    (Err(parts), Err(text)) => assert_eq!(parts, text),
                                    result => panic!("format/parts disagree: {result:?}"),
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn invalid_or_unsupported_input_is_refused() {
        let bad_range = NumberLocaleOptions {
            minimum_fraction_digits: Some(3),
            maximum_fraction_digits: Some(1),
            ..NumberLocaleOptions::default()
        };
        assert!(matches!(
            format_number_locale(1.0, None, &bad_range),
            Err(NumberLocaleError::Range(_))
        ));
        let unit =
            NumberLocaleStyle::Unit(Unit::from_identifier("day", UnitDisplay::Short).unwrap());
        let compact = NumberLocaleOptions {
            notation: Notation::Compact,
            ..NumberLocaleOptions::default()
        };
        let with_style =
            |style: NumberLocaleStyle, options: &NumberLocaleOptions| NumberLocaleOptions {
                style,
                ..options.clone()
            };
        // A few currencies and names have texts of their own that the table
        // does not hold.
        for (locale, options) in [
            ("en-US-u-nu-arab", NumberLocaleOptions::default()),
            ("tlh", NumberLocaleOptions::default()),
            ("en-GB", with_style(unit, &NumberLocaleOptions::default())),
            (
                "it-CH",
                with_style(NumberLocaleStyle::Currency("ITL".to_string()), &compact),
            ),
            ("en-US", with_style(NumberLocaleStyle::Percent, &compact)),
            ("ar-EG", compact.clone()),
            (
                "pl",
                NumberLocaleOptions {
                    long_compact: true,
                    ..compact.clone()
                },
            ),
            (
                "es-PE",
                with_style(NumberLocaleStyle::Currency("PEN".to_string()), &compact),
            ),
        ] {
            assert!(
                matches!(
                    format_number_locale(1.0, Some(locale), &options),
                    Err(NumberLocaleError::Unsupported(_))
                ),
                "{locale} must be refused"
            );
        }
    }

    #[test]
    fn regions_and_currencies_follow_icu() {
        // Node v26.15.1; the first fourteen are the same in v22.2.0
        // (bd-9vouw.462).
        let default = NumberLocaleOptions::default;
        let currency = |code: &str| NumberLocaleOptions {
            style: NumberLocaleStyle::Currency(code.to_string()),
            ..NumberLocaleOptions::default()
        };
        for (value, locale, options, expected) in [
            (1234567.891, "en-IN", default(), "12,34,567.891"),
            (-123.0, "en-IN", default(), "-123"),
            (1234567.891, "en-GB", default(), "1,234,567.891"),
            (1234567.891, "de-LU", default(), "1.234.567,891"),
            (1234567.891, "zh-Hant-TW", default(), "1,234,567.891"),
            (-1234.5, "en-GB", currency("USD"), "-US$1,234.50"),
            (-1234.5, "en-GB", currency("JPY"), "-JP¥1,235"),
            (-1234.5, "en-PH", currency("USD"), "-$1,234.50"),
            (-1234.5, "en-IN", currency("JPY"), "-JP¥1,235"),
            (-1234.5, "ja-JP", currency("JPY"), "-￥1,235"),
            (-1234.5, "zh-CN", currency("USD"), "-US$1,234.50"),
            (-1234.5, "zh-TW", currency("JPY"), "-¥1,235"),
            (-1234.5, "zh-Hant", currency("JPY"), "-¥1,235"),
            (-1234.5, "ko-KR", currency("GBP"), "-£1,234.50"),
            (1234567.891, "en-CH", default(), "1'234'567.891"),
            (1234567.891, "en-DE", default(), "1.234.567,891"),
            (1234567.891, "en-SE", default(), "1\u{a0}234\u{a0}567,891"),
            (1234567.891, "de-AT", default(), "1\u{a0}234\u{a0}567,891"),
            (1234567.891, "de-CH", default(), "1'234'567.891"),
            (
                1234567.891,
                "fr-FR",
                default(),
                "1\u{202f}234\u{202f}567,891",
            ),
            (1234.5, "es-ES", default(), "1234,5"),
            (12345.5, "es-ES", default(), "12.345,5"),
            (1234567.891, "ar-EG", default(), "١٬٢٣٤٬٥٦٧٫٨٩١"),
            (-1234.5, "fa-IR", default(), "\u{200e}−۱٬۲۳۴٫۵"),
            (-1234.5, "en-AU", currency("USD"), "-USD\u{a0}1,234.50"),
            (-1234.5, "en-150", currency("EUR"), "-€1,234.50"),
            (-1234.5, "de-DE", currency("EUR"), "-1.234,50\u{a0}€"),
            (-1234.5, "de-CH", currency("CHF"), "CHF-1'234.50"),
            (
                -1234.5,
                "he-IL",
                currency("ILS"),
                "\u{200f}\u{200e}-1,234.50\u{a0}\u{200f}₪",
            ),
            (
                -1234.5,
                "ar-AE",
                currency("AED"),
                "\u{200f}\u{200e}-1,234.50\u{a0}د.إ.\u{200f}",
            ),
            (1234.5, "en-US", currency("KWD"), "KWD\u{a0}1,234.500"),
            (1234.5, "en-US", currency("ZZZ"), "ZZZ\u{a0}1,234.50"),
            (f64::NAN, "en-US", currency("CHF"), "CHFNaN"),
        ] {
            assert_eq!(with(value, locale, options), expected, "{locale} {value}");
        }
    }

    #[test]
    fn western_digits_may_be_asked_for() {
        // Node v26.15.1.
        let latin = NumberLocaleOptions {
            numbering_system: Some("latn"),
            ..NumberLocaleOptions::default()
        };
        for (locale, expected) in [
            ("ar-EG", "\u{200e}-1,234.5"),
            ("ar-EG-u-nu-latn", "\u{200e}-1,234.5"),
            ("de-DE-u-nu-latn", "-1.234,5"),
        ] {
            assert_eq!(with(-1234.5, locale, latin.clone()), expected, "{locale}");
        }
        let arabic = NumberLocaleOptions {
            numbering_system: Some("arab"),
            ..NumberLocaleOptions::default()
        };
        assert_eq!(with(1.0, "ar-EG-u-nu-latn", arabic.clone()), "١");
        assert!(matches!(
            format_number_locale(1.0, Some("en"), &arabic),
            Err(NumberLocaleError::Unsupported(_))
        ));
    }

    #[test]
    fn notations_round_and_name_as_icu() {
        // Node v26.15.1.
        let notation = |notation: Notation| NumberLocaleOptions {
            notation,
            ..NumberLocaleOptions::default()
        };
        // The default grouping of `Intl.NumberFormat` for this notation.
        let compact = NumberLocaleOptions {
            use_grouping: Grouping::Min2,
            ..notation(Notation::Compact)
        };
        for (value, expected) in [
            (0.0, "0"),
            (999.0, "999"),
            (999.95, "1K"),
            (1234.0, "1.2K"),
            (9999.0, "10K"),
            (12345.0, "12K"),
            (999_999.0, "1M"),
            (-1.5e9, "-1.5B"),
            (1e15, "1000T"),
            (1e18, "1,000,000T"),
        ] {
            assert_eq!(with(value, "en-US", compact.clone()), expected);
        }
        let long = NumberLocaleOptions {
            long_compact: true,
            ..compact.clone()
        };
        for (locale, expected) in [
            ("fr", "mille|1 million|1,5 million|2 millions"),
            ("de", "1 Tausend|1 Million|1,5 Millionen|2 Millionen"),
            ("es", "1 mil|1 millón|1,5 millones|2 millones"),
            ("ja", "1000|100万|150万|200万"),
            ("hi", "1 हज़ार|10 लाख|15 लाख|20 लाख"),
        ] {
            let texts = [1e3, 1e6, 1.5e6, 2e6].map(|value| with(value, locale, long.clone()));
            assert_eq!(texts.join("|"), expected, "{locale}");
        }
        let price = |code: &str| NumberLocaleOptions {
            style: NumberLocaleStyle::Currency(code.to_string()),
            ..compact.clone()
        };
        assert_eq!(with(1_234_567.0, "en-US", price("EUR")), "€1.2M");
        assert_eq!(
            with(-1_234_567.0, "de-DE", price("EUR")),
            "-1,2\u{a0}Mio.\u{a0}€"
        );
        assert_eq!(
            with(-1_234_567.0, "nl", price("USD")),
            "-US$\u{a0}1,2\u{a0}mln."
        );
        for (value, scientific, engineering, swedish) in [
            (0.0, "0E0", "0E0", "0×10^0"),
            (0.000123, "1.23E-4", "123E-6", "1,23×10^−4"),
            (999_999.0, "1E6", "999.999E3", "1×10^6"),
            (-1234.5, "-1.235E3", "-1.235E3", "−1,235×10^3"),
        ] {
            let texts = [
                with(value, "en-US", notation(Notation::Scientific)),
                with(value, "en-US", notation(Notation::Engineering)),
                with(value, "sv", notation(Notation::Scientific)),
            ];
            assert_eq!(texts, [scientific, engineering, swedish]);
        }
    }

    #[test]
    fn two_digit_limits_are_weighed_number_by_number() {
        // Node v26.15.1: `morePrecision`, then `lessPrecision`.
        let values = [
            0.0, 1.0, 1.2, 1.23456, 12.3456, 9.996, 99.95, 999.95, 1234.5678, 0.00123456, 123456.0,
        ];
        for (fraction, significant, more, less) in [
            (
                (None, Some(2)),
                (1, 3),
                "0 1 1.2 1.23 12.35 10 99.95 999.95 1,234.57 0.00123 123,456",
                "0 1 1.2 1.23 12.3 10 100 1,000 1,230 0 123,000",
            ),
            (
                (Some(2), Some(2)),
                (2, 2),
                "0.00 1.00 1.20 1.23 12.35 10.00 99.95 999.95 1,234.57 0.0012 123,456.00",
                "0.0 1.0 1.2 1.2 12 10 100 1,000 1,200 0.00 120,000",
            ),
            (
                (Some(2), None),
                (1, 3),
                "0.00 1.00 1.20 1.235 12.346 9.996 99.95 999.95 1,234.568 0.00123 123,456.00",
                "0 1 1.2 1.23 12.3 10 100 1,000 1,230 0.001 123,000",
            ),
        ] {
            for (rounding_priority, expected) in [
                (RoundingPriority::MorePrecision, more),
                (RoundingPriority::LessPrecision, less),
            ] {
                let options = NumberLocaleOptions {
                    minimum_fraction_digits: fraction.0,
                    maximum_fraction_digits: fraction.1,
                    significant_digits: Some(significant),
                    rounding_priority,
                    ..NumberLocaleOptions::default()
                };
                let texts = values.map(|value| with(value, "en", options.clone()));
                assert_eq!(texts.join(" "), expected, "{options:?}");
            }
        }
    }

    #[test]
    fn sign_display_and_significant_digits_match_icu() {
        // Node v22.2.0 (ICU), en-US (bd-9vouw.463).
        let fmt = |value: f64, options: NumberLocaleOptions| {
            format_number_locale(value, Some("en-US"), &options).expect("format")
        };
        let sign = |display: SignDisplay| NumberLocaleOptions {
            sign_display: display,
            ..NumberLocaleOptions::default()
        };
        let sig = |minimum: u32, maximum: u32| NumberLocaleOptions {
            significant_digits: Some((minimum, maximum)),
            ..NumberLocaleOptions::default()
        };
        let cases: [(f64, NumberLocaleOptions, &str); 37] = [
            (0.0, sign(SignDisplay::Always), "+0"),
            (-0.0, sign(SignDisplay::Always), "-0"),
            (1.0, sign(SignDisplay::Always), "+1"),
            (0.0004, sign(SignDisplay::Always), "+0"),
            (-0.0004, sign(SignDisplay::Always), "-0"),
            (f64::NAN, sign(SignDisplay::Always), "+NaN"),
            (f64::INFINITY, sign(SignDisplay::Always), "+∞"),
            (-1.0, sign(SignDisplay::Never), "1"),
            (f64::NEG_INFINITY, sign(SignDisplay::Never), "∞"),
            (0.0, sign(SignDisplay::ExceptZero), "0"),
            (-0.0004, sign(SignDisplay::ExceptZero), "0"),
            (1.0, sign(SignDisplay::ExceptZero), "+1"),
            (f64::NAN, sign(SignDisplay::ExceptZero), "NaN"),
            (f64::NEG_INFINITY, sign(SignDisplay::ExceptZero), "-∞"),
            (-0.0, sign(SignDisplay::Negative), "0"),
            (-1.0, sign(SignDisplay::Negative), "-1"),
            (-0.0004, sign(SignDisplay::Negative), "0"),
            (-0.0004, sign(SignDisplay::Auto), "-0"),
            (1234.5678, sig(1, 3), "1,230"),
            (123456.0, sig(1, 3), "123,000"),
            (0.000123456, sig(1, 3), "0.000123"),
            (99.95, sig(1, 3), "100"),
            (999.95, sig(1, 3), "1,000"),
            (0.0004, sig(1, 3), "0.0004"),
            (0.0, sig(3, 21), "0.00"),
            (1.0, sig(3, 21), "1.00"),
            (0.0004, sig(3, 21), "0.000400"),
            (1234.5678, sig(3, 21), "1,234.5678"),
            (1234.5678, sig(2, 4), "1,235"),
            (123456.0, sig(2, 4), "123,500"),
            (0.000123456, sig(2, 4), "0.0001235"),
            (999.95, sig(2, 4), "1,000"),
            (0.0, sig(2, 4), "0.0"),
            (-0.0, sig(2, 4), "-0.0"),
            (1234.5678, sig(1, 1), "1,000"),
            (99.95, sig(1, 1), "100"),
            (99.95, sig(2, 4), "99.95"),
        ];
        for (value, options, expected) in cases {
            assert_eq!(fmt(value, options.clone()), expected, "{value} {options:?}");
        }
        let percent = NumberLocaleOptions {
            style: NumberLocaleStyle::Percent,
            significant_digits: Some((1, 2)),
            ..NumberLocaleOptions::default()
        };
        assert_eq!(fmt(0.0004, percent.clone()), "0.04%");
        assert_eq!(fmt(1234.5678, percent), "120,000%");
        let dollars = |significant_digits, sign_display| NumberLocaleOptions {
            style: NumberLocaleStyle::Currency("USD".to_string()),
            significant_digits,
            sign_display,
            ..NumberLocaleOptions::default()
        };
        assert_eq!(
            fmt(1234.5678, dollars(Some((1, 2)), SignDisplay::Auto)),
            "$1,200"
        );
        assert_eq!(
            fmt(0.000123456, dollars(Some((1, 2)), SignDisplay::Auto)),
            "$0.00012"
        );
        assert_eq!(fmt(1.0, dollars(None, SignDisplay::Always)), "+$1.00");
        assert_eq!(fmt(-0.0, dollars(None, SignDisplay::Always)), "-$0.00");
    }

    #[test]
    fn rounding_modes_preserve_signed_ties_zero_and_significant_precision() {
        // Independently executed Node v24.22.3 Intl.NumberFormat outputs.
        // Each row includes negative ties and both signs of zero.
        let values = [
            -2.6, -2.5, -1.5, -0.5, -0.1, -0.0, 0.0, 0.1, 0.5, 1.5, 2.5, 2.6,
        ];
        for (mode, expected) in [
            ("ceil", "-2|-2|-1|-0|-0|-0|0|1|1|2|3|3"),
            ("floor", "-3|-3|-2|-1|-1|-0|0|0|0|1|2|2"),
            ("expand", "-3|-3|-2|-1|-1|-0|0|1|1|2|3|3"),
            ("trunc", "-2|-2|-1|-0|-0|-0|0|0|0|1|2|2"),
            ("halfCeil", "-3|-2|-1|-0|-0|-0|0|0|1|2|3|3"),
            ("halfFloor", "-3|-3|-2|-1|-0|-0|0|0|0|1|2|3"),
            ("halfExpand", "-3|-3|-2|-1|-0|-0|0|0|1|2|3|3"),
            ("halfTrunc", "-3|-2|-1|-0|-0|-0|0|0|0|1|2|3"),
            ("halfEven", "-3|-2|-2|-0|-0|-0|0|0|0|2|2|3"),
        ] {
            let options = NumberLocaleOptions {
                maximum_fraction_digits: Some(0),
                rounding_mode: RoundingMode::from_name(mode).unwrap(),
                ..NumberLocaleOptions::default()
            };
            let actual = values
                .iter()
                .map(|&value| with(value, "en-US", options.clone()))
                .collect::<Vec<_>>()
                .join("|");
            assert_eq!(actual, expected, "fraction digits, {mode}");
        }

        let values = [
            -1250.0, -1249.0, -1.25, -1.249, -0.0125, 0.0125, 1.249, 1.25, 1249.0, 1250.0, 9950.0,
        ];
        for (mode, expected) in [
            (
                "ceil",
                "-1200|-1200|-1.2|-1.2|-0.012|0.013|1.3|1.3|1300|1300|10000",
            ),
            (
                "floor",
                "-1300|-1300|-1.3|-1.3|-0.013|0.012|1.2|1.2|1200|1200|9900",
            ),
            (
                "expand",
                "-1300|-1300|-1.3|-1.3|-0.013|0.013|1.3|1.3|1300|1300|10000",
            ),
            (
                "trunc",
                "-1200|-1200|-1.2|-1.2|-0.012|0.012|1.2|1.2|1200|1200|9900",
            ),
            (
                "halfCeil",
                "-1200|-1200|-1.2|-1.2|-0.012|0.013|1.2|1.3|1200|1300|10000",
            ),
            (
                "halfFloor",
                "-1300|-1200|-1.3|-1.2|-0.013|0.012|1.2|1.2|1200|1200|9900",
            ),
            (
                "halfExpand",
                "-1300|-1200|-1.3|-1.2|-0.013|0.013|1.2|1.3|1200|1300|10000",
            ),
            (
                "halfTrunc",
                "-1200|-1200|-1.2|-1.2|-0.012|0.012|1.2|1.2|1200|1200|9900",
            ),
            (
                "halfEven",
                "-1200|-1200|-1.2|-1.2|-0.012|0.012|1.2|1.2|1200|1200|10000",
            ),
        ] {
            let options = NumberLocaleOptions {
                significant_digits: Some((2, 2)),
                rounding_mode: RoundingMode::from_name(mode).unwrap(),
                use_grouping: Grouping::Never,
                ..NumberLocaleOptions::default()
            };
            let actual = values
                .iter()
                .map(|&value| with(value, "en-US", options.clone()))
                .collect::<Vec<_>>()
                .join("|");
            assert_eq!(actual, expected, "significant digits, {mode}");
        }
    }

    #[test]
    fn every_cash_increment_and_rounding_policy_uses_exact_decimal_remainders() {
        // Node v24.22.3, with equal fraction bounds required for increments.
        let values = [-1.125, 1.125, 1.375, 12.345, 0.001, 100.001];
        for (increment, expected) in [
            (1, "-1.12|1.12|1.38|12.34|0.00|100.00"),
            (2, "-1.12|1.12|1.38|12.34|0.00|100.00"),
            (5, "-1.10|1.10|1.40|12.35|0.00|100.00"),
            (10, "-1.10|1.10|1.40|12.30|0.00|100.00"),
            (20, "-1.20|1.20|1.40|12.40|0.00|100.00"),
            (25, "-1.00|1.00|1.50|12.25|0.00|100.00"),
            (50, "-1.00|1.00|1.50|12.50|0.00|100.00"),
            (100, "-1.00|1.00|1.00|12.00|0.00|100.00"),
            (200, "-2.00|2.00|2.00|12.00|0.00|100.00"),
            (250, "-0.00|0.00|2.50|12.50|0.00|100.00"),
            (500, "-0.00|0.00|0.00|10.00|0.00|100.00"),
            (1000, "-0.00|0.00|0.00|10.00|0.00|100.00"),
            (2000, "-0.00|0.00|0.00|20.00|0.00|100.00"),
            (2500, "-0.00|0.00|0.00|0.00|0.00|100.00"),
            (5000, "-0.00|0.00|0.00|0.00|0.00|100.00"),
        ] {
            let options = NumberLocaleOptions {
                minimum_fraction_digits: Some(2),
                maximum_fraction_digits: Some(2),
                rounding_increment: increment,
                rounding_mode: RoundingMode::HalfEven,
                ..NumberLocaleOptions::default()
            };
            let actual = values
                .iter()
                .map(|&value| with(value, "en-US", options.clone()))
                .collect::<Vec<_>>()
                .join("|");
            assert_eq!(actual, expected, "increment {increment}");
            for value in values {
                let parts = format_number_locale_parts(value, Some("en-US"), &options).unwrap();
                assert_eq!(
                    parts
                        .into_iter()
                        .map(|(_, text, _)| text)
                        .collect::<String>(),
                    with(value, "en-US", options.clone())
                );
            }
        }
        let values = [-1.375, -1.125, -0.125, 0.125, 1.125, 1.375];
        for (mode, expected) in [
            ("ceil", "-1.25|-1.00|-0.00|0.25|1.25|1.50"),
            ("floor", "-1.50|-1.25|-0.25|0.00|1.00|1.25"),
            ("expand", "-1.50|-1.25|-0.25|0.25|1.25|1.50"),
            ("trunc", "-1.25|-1.00|-0.00|0.00|1.00|1.25"),
            ("halfCeil", "-1.25|-1.00|-0.00|0.25|1.25|1.50"),
            ("halfFloor", "-1.50|-1.25|-0.25|0.00|1.00|1.25"),
            ("halfExpand", "-1.50|-1.25|-0.25|0.25|1.25|1.50"),
            ("halfTrunc", "-1.25|-1.00|-0.00|0.00|1.00|1.25"),
            ("halfEven", "-1.50|-1.00|-0.00|0.00|1.00|1.50"),
        ] {
            let options = NumberLocaleOptions {
                minimum_fraction_digits: Some(2),
                maximum_fraction_digits: Some(2),
                rounding_increment: 25,
                rounding_mode: RoundingMode::from_name(mode).unwrap(),
                ..NumberLocaleOptions::default()
            };
            let actual = values
                .iter()
                .map(|&value| with(value, "en-US", options.clone()))
                .collect::<Vec<_>>()
                .join("|");
            assert_eq!(actual, expected, "quarter increments, {mode}");
        }
    }

    #[test]
    fn bigint_rounding_uses_increment_quotient_parity_without_float_conversion() {
        // Node v24.22.3: the common prefix is unchanged; these suffixes are
        // the independently observed outputs for +/-901 and +/-903.
        let prefix = "900719925474099312345678";
        let inputs = [
            format!("{prefix}901"),
            format!("{prefix}903"),
            format!("-{prefix}901"),
            format!("-{prefix}903"),
        ];
        for (mode, endings) in [
            ("ceil", [902, 904, 900, 902]),
            ("floor", [900, 902, 902, 904]),
            ("expand", [902, 904, 902, 904]),
            ("trunc", [900, 902, 900, 902]),
            ("halfCeil", [902, 904, 900, 902]),
            ("halfFloor", [900, 902, 902, 904]),
            ("halfExpand", [902, 904, 902, 904]),
            ("halfTrunc", [900, 902, 900, 902]),
            ("halfEven", [900, 904, 900, 904]),
        ] {
            let options = NumberLocaleOptions {
                maximum_fraction_digits: Some(0),
                rounding_increment: 2,
                rounding_mode: RoundingMode::from_name(mode).unwrap(),
                use_grouping: Grouping::Never,
                ..NumberLocaleOptions::default()
            };
            for (index, (input, ending)) in inputs.iter().zip(endings).enumerate() {
                let sign = if index < 2 { "" } else { "-" };
                assert_eq!(
                    format_number_locale(NumberLocaleValue::BigInt(input), Some("en"), &options)
                        .unwrap(),
                    format!("{sign}{prefix}{ending}"),
                    "{mode}, {input}"
                );
            }
        }
        let options = NumberLocaleOptions {
            maximum_fraction_digits: Some(0),
            rounding_increment: 2,
            rounding_mode: RoundingMode::HalfEven,
            use_grouping: Grouping::Never,
            ..NumberLocaleOptions::default()
        };
        // Clause-derived: ECMA-402 2025 16.5.16 uses Number::toString,
        // "9.007199254740993e+26", and 16.5.18 preserves an exact multiple.
        // Node v24.22.3 agrees without roundingIncrement, but its increment-2
        // path spuriously changes this Number's last significant 3 to 4.
        assert_eq!(
            with(inputs[0].parse::<f64>().unwrap(), "en", options.clone()),
            "900719925474099300000000000"
        );
        let large = "9".repeat(400);
        assert_eq!(
            format_number_locale(NumberLocaleValue::BigInt(&large), Some("en"), &options).unwrap(),
            format!("1{}", "0".repeat(400))
        );
        assert_eq!(
            format_number_locale(
                NumberLocaleValue::BigInt(&format!("-{large}")),
                Some("en"),
                &options
            )
            .unwrap(),
            format!("-1{}", "0".repeat(400))
        );
    }

    #[test]
    fn integer_padding_and_zero_stripping_follow_rounding_and_precede_grouping() {
        let options = NumberLocaleOptions {
            minimum_integer_digits: 6,
            minimum_fraction_digits: Some(2),
            maximum_fraction_digits: Some(2),
            rounding_mode: RoundingMode::HalfEven,
            strip_trailing_zeros_if_integer: true,
            sign_display: SignDisplay::Always,
            ..NumberLocaleOptions::default()
        };
        for (locale, expected) in [
            ("en-US", "-000,000|+000,001|+000,001.02|+001,234.50"),
            ("de-DE", "-000.000|+000.001|+000.001,02|+001.234,50"),
            ("en-IN", "-0,00,000|+0,00,001|+0,00,001.02|+0,01,234.50"),
        ] {
            let actual = [-0.001, 1.005, 1.025, 1234.5]
                .iter()
                .map(|&value| with(value, locale, options.clone()))
                .collect::<Vec<_>>()
                .join("|");
            assert_eq!(actual, expected, "{locale}");
        }
        assert_eq!(with(f64::NAN, "en", options.clone()), "+NaN");
        assert_eq!(with(f64::INFINITY, "en", options.clone()), "+∞");
        assert_eq!(with(f64::NEG_INFINITY, "en", options), "-∞");
        let options = NumberLocaleOptions {
            minimum_integer_digits: 4,
            significant_digits: Some((3, 21)),
            strip_trailing_zeros_if_integer: true,
            ..NumberLocaleOptions::default()
        };
        for (value, expected) in [
            (0.0, "0,000"),
            (-0.0, "-0,000"),
            (1.0, "0,001"),
            (1.5, "0,001.50"),
            (0.001, "0,000.00100"),
        ] {
            assert_eq!(with(value, "en", options.clone()), expected);
        }
    }

    #[test]
    fn rounding_increment_defaults_and_precision_constraints_follow_ecma402() {
        // ECMA-402 2025 16.1.2 step 13 lowers mxfdDefault to mnfdDefault
        // when roundingIncrement is not one. Node v24.22.3 still rejects
        // this unqualified decimal form; this expectation is spec-derived.
        let options = NumberLocaleOptions {
            rounding_increment: 5,
            ..NumberLocaleOptions::default()
        };
        assert_eq!(options.digit_limits().unwrap().fraction, Some((0, 0)));
        assert_eq!(with(23.0, "en", options), "25");
        for options in [
            NumberLocaleOptions {
                minimum_integer_digits: 0,
                ..NumberLocaleOptions::default()
            },
            NumberLocaleOptions {
                minimum_integer_digits: 22,
                ..NumberLocaleOptions::default()
            },
            NumberLocaleOptions {
                rounding_increment: 3,
                ..NumberLocaleOptions::default()
            },
            NumberLocaleOptions {
                rounding_increment: 2,
                minimum_fraction_digits: Some(1),
                maximum_fraction_digits: Some(2),
                ..NumberLocaleOptions::default()
            },
        ] {
            assert!(matches!(
                format_number_locale(1.0, Some("en"), &options),
                Err(NumberLocaleError::Range(_))
            ));
        }
        let options = NumberLocaleOptions {
            rounding_increment: 2,
            significant_digits: Some((1, 2)),
            ..NumberLocaleOptions::default()
        };
        assert!(format_number_locale(1.0, Some("en"), &options).is_err());
    }
}
