//! Number and BigInt locale formatting (ECMA-402 subset).
//!
//! The engine has no ICU. It formats the locales whose number symbols it
//! knows (English, Japanese, Chinese and Korean: `1,234.5`; German:
//! `1.234,5`) in decimal style, and percent and a few currencies in the
//! English-like locales, with the fraction-digit and grouping options, and
//! units in English.
//! Everything else is a typed refusal, never a silently different string.
//! Rounding uses decimal digits, including exact BigInts, with the nine
//! ECMA-402 rounding modes and permitted rounding increments. The default
//! half-expand rounds a Number's shortest round-trip decimal form as ICU
//! does, so `(1.0005).toLocaleString()` is "1.001" while
//! `(1.0005).toFixed(3)` is "1.000".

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

/// A formatting style (`style` option).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NumberLocaleStyle {
    Decimal,
    Percent,
    /// ISO 4217 code, upper case.
    Currency(String),
    Unit(Unit),
}

/// `unitDisplay` (ECMA-402 15.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum UnitDisplay {
    #[default]
    Short,
    Narrow,
    Long,
}

impl UnitDisplay {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "short" => Self::Short,
            "narrow" => Self::Narrow,
            "long" => Self::Long,
            _ => return None,
        })
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Narrow => "narrow",
            Self::Long => "long",
        }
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

/// When a sign is written (`signDisplay`, ECMA-402 15.5.11); "zero" is the
/// rounded value, so `-0.0004` is a negative zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum SignDisplay {
    /// `-` for negative numbers and negative zero.
    #[default]
    Auto,
    Never,
    /// `+` or `-` on every number, zero included.
    Always,
    /// `+` or `-`, but none on zero or NaN.
    ExceptZero,
    /// `-` for negative numbers other than zero.
    Negative,
}

impl SignDisplay {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "auto" => Self::Auto,
            "never" => Self::Never,
            "always" => Self::Always,
            "exceptZero" => Self::ExceptZero,
            "negative" => Self::Negative,
            _ => return None,
        })
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Never => "never",
            Self::Always => "always",
            Self::ExceptZero => "exceptZero",
            Self::Negative => "negative",
        }
    }
}

/// The signed rounding policy shared by ToRawFixed and ToRawPrecision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum RoundingMode {
    Ceil,
    Floor,
    Expand,
    Trunc,
    HalfCeil,
    HalfFloor,
    #[default]
    HalfExpand,
    HalfTrunc,
    HalfEven,
}

impl RoundingMode {
    pub(super) const NAMES: [&'static str; 9] = [
        "ceil",
        "floor",
        "expand",
        "trunc",
        "halfCeil",
        "halfFloor",
        "halfExpand",
        "halfTrunc",
        "halfEven",
    ];

    pub(super) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "ceil" => Self::Ceil,
            "floor" => Self::Floor,
            "expand" => Self::Expand,
            "trunc" => Self::Trunc,
            "halfCeil" => Self::HalfCeil,
            "halfFloor" => Self::HalfFloor,
            "halfExpand" => Self::HalfExpand,
            "halfTrunc" => Self::HalfTrunc,
            "halfEven" => Self::HalfEven,
            _ => return None,
        })
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Ceil => "ceil",
            Self::Floor => "floor",
            Self::Expand => "expand",
            Self::Trunc => "trunc",
            Self::HalfCeil => "halfCeil",
            Self::HalfFloor => "halfFloor",
            Self::HalfExpand => "halfExpand",
            Self::HalfTrunc => "halfTrunc",
            Self::HalfEven => "halfEven",
        }
    }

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

/// The options toLocaleString honors; `None` fraction digits take the
/// style's defaults (ECMA-402 SetNumberFormatDigitOptions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NumberLocaleOptions {
    pub(super) style: NumberLocaleStyle,
    pub(super) minimum_integer_digits: u32,
    pub(super) minimum_fraction_digits: Option<u32>,
    pub(super) maximum_fraction_digits: Option<u32>,
    /// Minimum and maximum significant digits (1..=21). When present they
    /// decide the rounding and the fraction digits are not used
    /// (roundingPriority "auto"), as in ICU.
    pub(super) significant_digits: Option<(u32, u32)>,
    pub(super) rounding_mode: RoundingMode,
    pub(super) rounding_increment: u32,
    pub(super) strip_trailing_zeros_if_integer: bool,
    pub(super) sign_display: SignDisplay,
    pub(super) use_grouping: bool,
}

impl Default for NumberLocaleOptions {
    fn default() -> Self {
        Self {
            style: NumberLocaleStyle::Decimal,
            minimum_integer_digits: 1,
            minimum_fraction_digits: None,
            maximum_fraction_digits: None,
            significant_digits: None,
            rounding_mode: RoundingMode::HalfExpand,
            rounding_increment: 1,
            strip_trailing_zeros_if_integer: false,
            sign_display: SignDisplay::Auto,
            use_grouping: true,
        }
    }
}

/// Why a number could not be formatted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NumberLocaleError {
    /// An option value ECMA-402 rejects (a RangeError in JavaScript).
    Range(String),
    /// A locale or option the engine does not format (typed refusal).
    Unsupported(String),
}

struct LocaleSymbols {
    group: char,
    decimal: char,
    /// Whether the percent layout (`26%`) is known for the locale.
    english_layout: bool,
    /// `12,34,567`: three digits, then pairs (en-IN).
    indian_grouping: bool,
    /// How the locale writes the currencies the engine formats, if its
    /// currency layout (`-$1,234.50`) is known.
    currencies: Option<CurrencySymbols>,
}

/// The symbols CLDR (Node v22.2.0's ICU) gives USD, EUR, GBP and JPY in a
/// locale group whose currency layout is `<sign><symbol><number>`.
#[derive(Clone, Copy)]
enum CurrencySymbols {
    /// en, en-US, en-PH: `$ € £ ¥`.
    UnitedStates,
    /// en-GB and most English regions, zh, zh-CN, zh-SG, ko: `US$ € £ JP¥`.
    International,
    /// en-IN: `$ € £ JP¥`.
    India,
    /// ja: `$ € £ ￥`.
    Japan,
    /// zh-TW, zh-HK, zh-Hant: `US$ € £ ¥`.
    TraditionalChinese,
}

impl CurrencySymbols {
    fn symbol(self, code: &str) -> Option<&'static str> {
        use CurrencySymbols::{India, International, Japan, TraditionalChinese, UnitedStates};
        Some(match (code, self) {
            ("USD", UnitedStates | India | Japan) => "$",
            ("USD", International | TraditionalChinese) => "US$",
            ("EUR", _) => "€",
            ("GBP", _) => "£",
            ("JPY", UnitedStates | TraditionalChinese) => "¥",
            ("JPY", International | India) => "JP¥",
            ("JPY", Japan) => "￥",
            _ => return None,
        })
    }
}

/// The language, script and region subtags of a BCP 47 tag (`zh-Hant-TW`),
/// and whether it carries a Unicode `nu` (numbering system) keyword.
fn locale_subtags(tag: &str) -> (String, Option<String>, Option<String>, bool) {
    let mut subtags = tag.split(['-', '_']);
    let language = subtags.next().unwrap_or_default().to_ascii_lowercase();
    let (mut script, mut region) = (None, None);
    let mut numbering = false;
    let mut in_extension = false;
    for subtag in subtags {
        if subtag.len() == 1 {
            in_extension = true;
            continue;
        }
        if in_extension {
            numbering |= subtag.eq_ignore_ascii_case("nu");
        } else if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            script.get_or_insert_with(|| subtag.to_ascii_lowercase());
        } else if (subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit()))
        {
            region.get_or_insert_with(|| subtag.to_ascii_uppercase());
        }
    }
    (language, script, region, numbering)
}

/// The locales whose number symbols the engine knows, region by region:
/// a region of a known language that writes numbers differently (en-CH
/// `1’234’567.891`, en-DE and de-AT, de-CH) is refused rather than
/// formatted as the language's default (bd-9vouw.462). Values are Node
/// v22.2.0's (ICU).
pub(super) const AVAILABLE_LOCALES: &[&str] = &[
    "de",
    "de-BE",
    "de-DE",
    "de-IT",
    "de-LU",
    "en",
    "en-001",
    "en-150",
    "en-AU",
    "en-CA",
    "en-GB",
    "en-HK",
    "en-IE",
    "en-IN",
    "en-JM",
    "en-KE",
    "en-MY",
    "en-NG",
    "en-NZ",
    "en-PH",
    "en-PK",
    "en-SG",
    "en-US",
    "en-ZA",
    "ja",
    "ja-JP",
    "ko",
    "ko-KP",
    "ko-KR",
    "zh",
    "zh-CN",
    "zh-HK",
    "zh-Hans",
    "zh-Hans-CN",
    "zh-Hans-SG",
    "zh-Hant",
    "zh-Hant-HK",
    "zh-Hant-TW",
    "zh-SG",
    "zh-TW",
];

fn locale_symbols(locale: Option<&str>) -> Result<LocaleSymbols, NumberLocaleError> {
    let tag = locale.unwrap_or("en-US");
    let (language, script, region, numbering) = locale_subtags(tag);
    let unsupported = || {
        NumberLocaleError::Unsupported(format!(
            "locale {tag:?} (formatted: en and its regions US GB AU CA NZ IE SG HK PH NG KE \
             ZA IN 150 MY PK JM 001; ja; zh; ko; de, de-DE, de-LU, de-BE, de-IT)"
        ))
    };
    if numbering {
        return Err(unsupported());
    }
    let english_like = |currencies| LocaleSymbols {
        group: ',',
        decimal: '.',
        english_layout: true,
        indian_grouping: false,
        currencies,
    };
    use CurrencySymbols::{India, International, Japan, TraditionalChinese, UnitedStates};
    match (language.as_str(), region.as_deref()) {
        ("en", None | Some("US" | "PH")) => Ok(english_like(Some(UnitedStates))),
        (
            "en",
            Some(
                "GB" | "CA" | "NZ" | "IE" | "SG" | "HK" | "NG" | "KE" | "ZA" | "MY" | "PK" | "JM"
                | "001",
            ),
        ) => Ok(english_like(Some(International))),
        // en-AU writes `USD 1,234.50` and en-150 `1,234.50 US$`: numbers
        // and percent as in English, currency refused.
        ("en", Some("AU" | "150")) => Ok(english_like(None)),
        ("en", Some("IN")) => Ok(LocaleSymbols {
            indian_grouping: true,
            ..english_like(Some(India))
        }),
        ("ja", None | Some("JP")) => Ok(english_like(Some(Japan))),
        ("zh", Some("TW" | "HK")) => Ok(english_like(Some(TraditionalChinese))),
        ("zh", None) if script.as_deref() == Some("hant") => {
            Ok(english_like(Some(TraditionalChinese)))
        }
        ("zh", None | Some("CN" | "SG")) => Ok(english_like(Some(International))),
        ("ko", None | Some("KR" | "KP")) => Ok(english_like(Some(International))),
        ("de", None | Some("DE" | "LU" | "BE" | "IT")) => Ok(LocaleSymbols {
            group: '.',
            decimal: ',',
            english_layout: false,
            indian_grouping: false,
            currencies: None,
        }),
        _ => Err(unsupported()),
    }
}

/// Fraction digits of the currencies the engine formats.
fn currency_digits(code: &str) -> Option<u32> {
    match code {
        "USD" | "EUR" | "GBP" => Some(2),
        "JPY" => Some(0),
        _ => None,
    }
}

/// The fraction digits `options` resolve to for `locale` (ECMA-402
/// SetNumberFormatDigitOptions), after checking that the engine formats the
/// locale, style and currency.
pub(super) fn resolved_fraction_digits(
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<(u32, u32), NumberLocaleError> {
    let layout = layout_and_digits(locale, options)?;
    Ok((layout.minimum, layout.maximum))
}

/// The locale's symbols, the style's prefix and suffix, and the resolved
/// fraction digits.
struct NumberLayout {
    symbols: LocaleSymbols,
    prefix: &'static str,
    suffix: &'static str,
    minimum: u32,
    maximum: u32,
}

fn layout_and_digits(
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<NumberLayout, NumberLocaleError> {
    if !(1..=21).contains(&options.minimum_integer_digits) {
        return Err(NumberLocaleError::Range(
            "minimumIntegerDigits value is out of range".to_string(),
        ));
    }
    if !ROUNDING_INCREMENTS.contains(&options.rounding_increment) {
        return Err(NumberLocaleError::Range(
            "roundingIncrement value is out of range".to_string(),
        ));
    }
    if let Some((minimum, maximum)) = options.significant_digits {
        if !(1..=21).contains(&minimum) || !(minimum..=21).contains(&maximum) {
            return Err(NumberLocaleError::Range(
                "significant digits value is out of range".to_string(),
            ));
        }
        if options.rounding_increment != 1 {
            return Err(NumberLocaleError::Unsupported(
                "roundingIncrement cannot be combined with significant digits".to_string(),
            ));
        }
    }
    let symbols = locale_symbols(locale)?;
    let unsupported_style = || {
        NumberLocaleError::Unsupported(format!(
            "style {:?} for locale {:?}",
            options.style,
            locale.unwrap_or("en-US")
        ))
    };
    let (prefix, suffix, default_min, default_max) = match &options.style {
        NumberLocaleStyle::Decimal => ("", "", 0, 3),
        // The names are those of en. Other regions spell them differently.
        NumberLocaleStyle::Unit(_)
            if !matches!(symbols.currencies, Some(CurrencySymbols::UnitedStates)) =>
        {
            return Err(NumberLocaleError::Unsupported(format!(
                "unit names for locale {:?} (known: en, en-US, en-PH)",
                locale.unwrap_or("en-US")
            )));
        }
        NumberLocaleStyle::Unit(_) => ("", "", 0, 3),
        NumberLocaleStyle::Percent if !symbols.english_layout => {
            return Err(unsupported_style());
        }
        NumberLocaleStyle::Percent => ("", "%", 0, 0),
        NumberLocaleStyle::Currency(code) => {
            let digits = currency_digits(code).ok_or_else(|| {
                NumberLocaleError::Unsupported(format!(
                    "currency {code:?} (formatted currencies: USD, EUR, GBP, JPY)"
                ))
            })?;
            let symbol = symbols
                .currencies
                .and_then(|currencies| currencies.symbol(code))
                .ok_or_else(unsupported_style)?;
            (symbol, "", digits, digits)
        }
    };
    if options.significant_digits.is_none() {
        for digits in [
            options.minimum_fraction_digits,
            options.maximum_fraction_digits,
        ]
        .into_iter()
        .flatten()
        {
            if digits > 100 {
                return Err(NumberLocaleError::Range(format!(
                    "fraction digits value is out of range: {digits}"
                )));
            }
        }
    }
    let default_max = if options.rounding_increment == 1 {
        default_max
    } else {
        default_min
    };
    let (minimum, maximum) = if options.significant_digits.is_some() {
        (default_min, default_max)
    } else {
        match (
            options.minimum_fraction_digits,
            options.maximum_fraction_digits,
        ) {
            (Some(min), Some(max)) if min > max => {
                return Err(NumberLocaleError::Range(format!(
                    "maximumFractionDigits value is out of range: {max} < {min}"
                )));
            }
            (Some(min), Some(max)) => (min, max),
            (Some(min), None) => (min, default_max.max(min)),
            (None, Some(max)) => (default_min.min(max), max),
            (None, None) => (default_min, default_max),
        }
    };
    if options.rounding_increment != 1 && minimum != maximum {
        return Err(NumberLocaleError::Range(
            "roundingIncrement requires equal minimumFractionDigits and maximumFractionDigits"
                .to_string(),
        ));
    }
    Ok(NumberLayout {
        symbols,
        prefix,
        suffix,
        minimum,
        maximum,
    })
}

/// Format `value` as `Number.prototype.toLocaleString(locale, options)`.
pub(super) fn format_number_locale<'a>(
    value: impl Into<NumberLocaleValue<'a>>,
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<String, NumberLocaleError> {
    let formatted = format_number(value.into(), locale, options)?;
    let singular = formatted.is_one();
    Ok(format!(
        "{}{}{}{}{}",
        formatted.sign,
        formatted.prefix,
        formatted.body,
        formatted.suffix,
        formatted
            .unit
            .map_or_else(String::new, |unit| unit.text(singular)),
    ))
}

/// The same rounded number as `format_number_locale`, with ECMA-402
/// PartitionNumberPattern types. Keep signs, currency and percent outside
/// the numeric body so neither currency text nor special values can be
/// mistaken for digits or separators.
pub(super) fn format_number_locale_parts<'a>(
    value: impl Into<NumberLocaleValue<'a>>,
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<Vec<(&'static str, String)>, NumberLocaleError> {
    Ok(number_parts(format_number(value.into(), locale, options)?))
}

fn unit_parts(text: &str) -> impl Iterator<Item = (&'static str, String)> {
    let name = text.trim_start_matches(' ');
    (name.len() < text.len())
        .then(|| ("literal", " ".to_string()))
        .into_iter()
        .chain([("unit", name.to_string())])
}

fn number_parts(formatted: FormattedNumber) -> Vec<(&'static str, String)> {
    let mut parts = Vec::new();
    let unit = formatted.unit.map(|unit| unit.text(formatted.is_one()));
    if !formatted.sign.is_empty() {
        let kind = if formatted.sign == "-" {
            "minusSign"
        } else {
            "plusSign"
        };
        parts.push((kind, formatted.sign.to_string()));
    }
    if !formatted.prefix.is_empty() {
        parts.push(("currency", formatted.prefix.to_string()));
    }
    if let Some(kind) = formatted.special {
        parts.push((kind, formatted.body));
    } else {
        let (integer, fraction) = formatted
            .body
            .split_once(formatted.decimal)
            .map_or((formatted.body.as_str(), None), |(integer, fraction)| {
                (integer, Some(fraction))
            });
        for (index, digits) in integer.split(formatted.group).enumerate() {
            if index != 0 {
                parts.push(("group", formatted.group.to_string()));
            }
            parts.push(("integer", digits.to_string()));
        }
        if let Some(fraction) = fraction {
            parts.push(("decimal", formatted.decimal.to_string()));
            parts.push(("fraction", fraction.to_string()));
        }
    }
    if !formatted.suffix.is_empty() {
        parts.push(("percentSign", formatted.suffix.to_string()));
    }
    parts.extend(unit.iter().flat_map(|text| unit_parts(text)));
    parts
}

type RangePart = (&'static str, String, &'static str);

/// ECMA-402 PartitionNumberRangePattern for the same provider layouts
/// used by format(). Preserve endpoint order even for decreasing ranges.
pub(super) fn format_range_parts(
    start: NumberLocaleValue<'_>,
    end: NumberLocaleValue<'_>,
    locale: &str,
    options: &NumberLocaleOptions,
) -> Result<Vec<RangePart>, NumberLocaleError> {
    let mut first = format_number(start, Some(locale), options)?;
    let mut last = format_number(end, Some(locale), options)?;
    // CLDR 46 range and approximation symbols (Node 22.13.1, ICU 76.1).
    let (separator, approximate) = match locale.split('-').next() {
        Some("de") => ("–", "≈"),
        Some("ja") => ("～", "約"),
        Some("ko") => ("~", "~"),
        Some("zh") => ("-", "~"),
        _ => ("–", "~"),
    };
    let mut result = Vec::new();
    // Hidden signs must not collapse opposite nonzero endpoints. Two
    // exact zeroes collapse only if their displayed signs agree.
    let (start_negative, start_zero) = start.sign_and_zero();
    let (end_negative, end_zero) = end.sign_and_zero();
    if first.sign == last.sign
        && first.body == last.body
        && (start_negative == end_negative || (start_zero && end_zero))
    {
        result.push(("approximatelySign", approximate.to_owned(), "shared"));
        result.extend(
            number_parts(first)
                .into_iter()
                .map(|(k, v)| (k, v, "shared")),
        );
        return Ok(result);
    }

    // The two numbers share a unit. In English a range is never singular.
    last.unit = None;
    let shared_unit = first.unit.take().map(|unit| unit.text(false));
    // A multi-character unit modifier (e.g. US$ or -$) is shared if
    // both endpoints have it. A single currency or percent sign repeats.
    let unit = !first.prefix.is_empty() || !first.suffix.is_empty();
    let collapse = unit
        && first.sign == last.sign
        && (!first.sign.is_empty() || first.prefix.chars().count() > 1);
    let spaced = !collapse && (unit || !first.sign.is_empty());
    let mut left = number_parts(first);
    let mut right = number_parts(last);
    let mut suffix = None;
    if collapse {
        let prefix = left
            .iter()
            .take_while(|(kind, _)| matches!(*kind, "plusSign" | "minusSign" | "currency"))
            .count();
        result.extend(left.drain(..prefix).map(|(k, v)| (k, v, "shared")));
        right.drain(..prefix);
        if left.last().is_some_and(|(kind, _)| *kind == "percentSign") {
            suffix = left.pop();
            right.pop();
        }
    }
    result.extend(left.into_iter().map(|(k, v)| (k, v, "startRange")));
    result.push((
        "literal",
        if spaced {
            format!(" {separator} ")
        } else {
            separator.to_owned()
        },
        "shared",
    ));
    result.extend(right.into_iter().map(|(k, v)| (k, v, "endRange")));
    if let Some((kind, text)) = suffix {
        result.push((kind, text, "shared"));
    }
    if let Some(text) = &shared_unit {
        result.extend(unit_parts(text).map(|(kind, text)| (kind, text, "shared")));
    }
    Ok(result)
}

/// Preserve a direct string assembly path for `format` while sharing every
/// rounding, grouping and sign decision with `formatToParts`.
struct FormattedNumber {
    sign: &'static str,
    prefix: &'static str,
    body: String,
    suffix: &'static str,
    group: char,
    decimal: char,
    special: Option<&'static str>,
    unit: Option<Unit>,
}

impl FormattedNumber {
    /// Whether the digits shown are those of one. `1.0` is a plural.
    fn is_one(&self) -> bool {
        self.body.trim_start_matches('0') == "1"
    }
}

fn format_number(
    value: NumberLocaleValue<'_>,
    locale: Option<&str>,
    options: &NumberLocaleOptions,
) -> Result<FormattedNumber, NumberLocaleError> {
    let NumberLayout {
        symbols,
        prefix,
        suffix,
        minimum,
        maximum,
    } = layout_and_digits(locale, options)?;
    let (negative, magnitude, special) = match value {
        NumberLocaleValue::Number(number) => (
            number.is_sign_negative() && !number.is_nan(),
            std::borrow::Cow::Owned(number.abs().to_string()),
            if number.is_nan() {
                Some("nan")
            } else if number.is_infinite() {
                Some("infinity")
            } else {
                None
            },
        ),
        NumberLocaleValue::Decimal(text) => (
            text.starts_with('-'),
            std::borrow::Cow::Borrowed(text.strip_prefix('-').unwrap_or(text)),
            None,
        ),
        NumberLocaleValue::BigInt(digits) => {
            let magnitude = digits.strip_prefix('-').unwrap_or(digits);
            debug_assert!(
                !magnitude.is_empty() && magnitude.bytes().all(|byte| byte.is_ascii_digit())
            );
            (
                digits.starts_with('-') && magnitude.bytes().any(|byte| byte != b'0'),
                std::borrow::Cow::Borrowed(magnitude),
                None,
            )
        }
    };
    let mut rounded_zero = false;
    let body = if special == Some("nan") {
        "NaN".to_string()
    } else if special == Some("infinity") {
        "∞".to_string()
    } else {
        let shift = if options.style == NumberLocaleStyle::Percent {
            2
        } else {
            0
        };
        let (mut integer, mut fraction) = match options.significant_digits {
            Some((minimum_significant, maximum_significant)) => round_significant(
                &magnitude,
                shift,
                minimum_significant,
                maximum_significant,
                options.rounding_mode,
                negative,
            ),
            None => round_fixed(
                &magnitude,
                shift,
                minimum,
                maximum,
                options.rounding_increment,
                options.rounding_mode,
                negative,
            ),
        };
        rounded_zero = integer.bytes().chain(fraction.bytes()).all(|b| b == b'0');
        if options.strip_trailing_zeros_if_integer && fraction.bytes().all(|b| b == b'0') {
            fraction.clear();
        }
        if integer.len() < options.minimum_integer_digits as usize {
            integer = format!(
                "{}{integer}",
                "0".repeat(options.minimum_integer_digits as usize - integer.len())
            );
        }
        let integer = if !options.use_grouping {
            integer
        } else if symbols.indian_grouping {
            group_digits_indian(&integer, symbols.group)
        } else {
            group_digits(&integer, symbols.group)
        };
        if fraction.is_empty() {
            integer
        } else {
            format!("{integer}{}{fraction}", symbols.decimal)
        }
    };
    let sign = match options.sign_display {
        SignDisplay::Auto if negative => "-",
        SignDisplay::Auto | SignDisplay::Never => "",
        SignDisplay::Always if negative => "-",
        SignDisplay::Always => "+",
        SignDisplay::ExceptZero if special == Some("nan") || rounded_zero => "",
        SignDisplay::ExceptZero if negative => "-",
        SignDisplay::ExceptZero => "+",
        SignDisplay::Negative if negative && !rounded_zero => "-",
        SignDisplay::Negative => "",
    };
    Ok(FormattedNumber {
        sign,
        prefix,
        body,
        suffix,
        group: symbols.group,
        decimal: symbols.decimal,
        special,
        unit: match options.style {
            NumberLocaleStyle::Unit(unit) => Some(unit),
            _ => None,
        },
    })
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

/// `1234567` → `1,234,567` with `separator`.
fn group_digits(integer: &str, separator: char) -> String {
    let mut out = String::with_capacity(integer.len() + integer.len() / 3);
    for (index, digit) in integer.chars().enumerate() {
        if index > 0 && (integer.len() - index).is_multiple_of(3) {
            out.push(separator);
        }
        out.push(digit);
    }
    out
}

/// `1234567` → `12,34,567`: the last three digits, then groups of two
/// (Indian grouping, en-IN).
fn group_digits_indian(integer: &str, separator: char) -> String {
    if integer.len() <= 3 {
        return integer.to_string();
    }
    let (head, tail) = integer.split_at(integer.len() - 3);
    let mut out = String::with_capacity(integer.len() + integer.len() / 2);
    for (index, digit) in head.chars().enumerate() {
        if index > 0 && (head.len() - index).is_multiple_of(2) {
            out.push(separator);
        }
        out.push(digit);
    }
    out.push(separator);
    out.push_str(tail);
    out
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
                    use_grouping: false,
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
                .map(|(kind, value)| format!("{kind}={value}"))
                .collect::<Vec<_>>()
                .join("|"),
            "minusSign=-|currency=$|integer=9|group=,|integer=007|group=,|integer=199|group=,|integer=254|group=,|integer=740|group=,|integer=993|decimal=.|fraction=00"
        );
    }

    #[test]
    fn available_locales_have_real_default_number_data() {
        for locale in AVAILABLE_LOCALES {
            assert!(
                format_number_locale(1234.5, Some(locale), &NumberLocaleOptions::default()).is_ok(),
                "advertised locale {locale} must have formatter data"
            );
        }
        for locale in ["en-CH", "de-CH", "fr", "en-u-nu-arab"] {
            assert!(!AVAILABLE_LOCALES.contains(&locale));
            assert!(
                format_number_locale(1234.5, Some(locale), &NumberLocaleOptions::default())
                    .is_err(),
                "raw provider refusal for {locale} must remain intact"
            );
        }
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
            use_grouping: false,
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
                .map(|(kind, text)| format!("{kind}={text}"))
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
                    for use_grouping in [true, false] {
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
                                        assert!(parts.iter().all(|(_, value)| !value.is_empty()));
                                        assert_eq!(
                                            parts
                                                .into_iter()
                                                .map(|(_, value)| value)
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
        assert!(matches!(
            format_number_locale(1.0, Some("fr-FR"), &NumberLocaleOptions::default()),
            Err(NumberLocaleError::Unsupported(_))
        ));
        let percent = NumberLocaleOptions {
            style: NumberLocaleStyle::Percent,
            ..NumberLocaleOptions::default()
        };
        assert!(matches!(
            format_number_locale(1.0, Some("de-DE"), &percent),
            Err(NumberLocaleError::Unsupported(_))
        ));
    }

    #[test]
    fn regions_and_currencies_follow_icu_or_are_refused() {
        // Node v22.2.0 (ICU) values (bd-9vouw.462).
        let default = NumberLocaleOptions::default;
        let currency = |code: &str| NumberLocaleOptions {
            style: NumberLocaleStyle::Currency(code.to_string()),
            ..NumberLocaleOptions::default()
        };
        assert_eq!(with(1234567.891, "en-IN", default()), "12,34,567.891");
        assert_eq!(with(-123.0, "en-IN", default()), "-123");
        assert_eq!(with(1234567.891, "en-GB", default()), "1,234,567.891");
        assert_eq!(with(1234567.891, "de-LU", default()), "1.234.567,891");
        assert_eq!(with(1234567.891, "zh-Hant-TW", default()), "1,234,567.891");
        assert_eq!(with(-1234.5, "en-GB", currency("USD")), "-US$1,234.50");
        assert_eq!(with(-1234.5, "en-GB", currency("JPY")), "-JP¥1,235");
        assert_eq!(with(-1234.5, "en-PH", currency("USD")), "-$1,234.50");
        assert_eq!(with(-1234.5, "en-IN", currency("JPY")), "-JP¥1,235");
        assert_eq!(with(-1234.5, "ja-JP", currency("JPY")), "-￥1,235");
        assert_eq!(with(-1234.5, "zh-CN", currency("USD")), "-US$1,234.50");
        assert_eq!(with(-1234.5, "zh-TW", currency("JPY")), "-¥1,235");
        assert_eq!(with(-1234.5, "zh-Hant", currency("JPY")), "-¥1,235");
        assert_eq!(with(-1234.5, "ko-KR", currency("GBP")), "-£1,234.50");
        for (locale, options) in [
            ("en-CH", default()),
            ("en-DE", default()),
            ("en-SE", default()),
            ("de-AT", default()),
            ("de-CH", default()),
            ("en-US-u-nu-arab", default()),
            ("en-AU", currency("USD")),
            ("en-150", currency("EUR")),
            ("de-DE", currency("EUR")),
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
                use_grouping: false,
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
                    parts.into_iter().map(|(_, text)| text).collect::<String>(),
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
                use_grouping: false,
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
            use_grouping: false,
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
        assert_eq!(
            resolved_fraction_digits(Some("en"), &options).unwrap(),
            (0, 0)
        );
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
