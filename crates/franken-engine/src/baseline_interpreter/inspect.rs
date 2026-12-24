//! Node's `util.inspect` rendering for console output.
//!
//! Console arguments used to go through ToString: `console.log({ a: 1 })`
//! printed `[object Object]`, `console.log([1, [2]])` printed `1,2` and
//! `console.log(-0)` printed `0`. Node renders every non-string argument
//! with `util.inspect` and applies `printf`-style directives when the first
//! argument is a string (`util.formatWithOptions`). This follows
//! lib/internal/util/inspect.js at its default options (depth 2,
//! breakLength 80, compact 3, at most 100 entries per array or collection
//! and 10000 characters per string) for the value kinds the engine has.
//!
//! Ordinary rendering runs no guest code. Explicit `util.inspect` calls also
//! honor `util.inspect.custom`; those getters and callbacks run under the
//! formatter's monotone IFC context and their results join its output label.
//! Ordinary accessors still print as `[Getter]`/`[Setter]`. A Proxy prints its target, as Node does without
//! `showProxy`. `constructor` names are read off the prototype chain
//! without `Symbol.hasInstance`. Console preflights reachable argument labels;
//! explicit `util.inspect` gathers that same provenance for its return value
//! and for data exposed by hooks. Rendered containers are charged as native work.
//!
//! Known differences from Node:
//! - the engine unboxes `new Number(1)`;
//! - `Symbol.toStringTag` getters are not run;
//! - `%o` renders like `%O` at depth 4, without hidden properties;
//! - `%d`/`%i`/`%f` convert objects to `NaN` instead of calling `valueOf`;
//! - `%j` serializes plain data (objects, arrays, primitives, Dates)
//!   without calling user `toJSON` methods;
//! - a custom hook's direct string result preserves exact UTF-16, but raw
//!   hook strings nested inside ordinary containers still pass through the
//!   renderer's UTF-8 projection;
//! - error stacks carry the engine's own frames.

use super::*;

#[cfg(test)]
mod native_runtime_source_tests {
    use super::*;

    #[test]
    fn native_runtime_audit_text_stays_native_for_direct_and_foreign_functions() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = DEFAULT_V8_BUDGET;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Timer,
        ]
        .into_iter()
        .collect();
        let stack_bytes =
            interpreter_execution_stack_bytes(config.max_call_depth.min(MAX_NATIVE_RUN_LOOP_DEPTH))
                .unwrap();
        std::thread::Builder::new()
            .name("native-source-display".into())
            .stack_size(stack_bytes)
            .spawn(move || {
                let caller = Ir3Module::new(
                    ContentHash::compute(b"native-source-display"),
                    "native-source-display-caller",
                );
                let mut core = InterpreterCore::new(config, "native-source-display");
                let stream = core
                    .source_builtin_module(&caller, NativeBuiltinModule::Stream, None)
                    .unwrap();
                let exports = core
                    .function_own_property_object(&caller, &stream)
                    .unwrap()
                    .unwrap();
                let readable = core.prototype_chain_get(exports, "Readable").unwrap();
                let Value::Object(prototype) = core
                    .get_v(
                        &caller,
                        &readable,
                        &RuntimePropertyKey::String(JsString::from("prototype")),
                    )
                    .unwrap()
                else {
                    panic!("Readable.prototype");
                };
                let Some(Value::Accessor {
                    get: Some(getter), ..
                }) = core.heap[prototype.0 as usize].own_runtime_property_value(
                    &RuntimePropertyKey::String(JsString::from("closed")),
                )
                else {
                    panic!("canonical Readable.closed getter");
                };
                let Value::Closure(id) = getter.as_ref() else {
                    panic!("foreign native getter closure");
                };
                let owner = core
                    .foreign_closure_module(getter.as_ref(), &caller)
                    .unwrap()
                    .unwrap();
                let index = core.closures[*id as usize].function_index;
                assert!(
                    owner.function_sources[&index]
                        .as_str()
                        .starts_with("closed(")
                );
                assert_eq!(
                    core.function_native_source_text(Some(&caller), getter.as_ref()),
                    "function closed() { [native code] }"
                );
                assert_eq!(
                    core.function_native_source_text(Some(&owner), &Value::Function(index)),
                    "function closed() { [native code] }"
                );

                let source = "function visible(/*é*/ x) { return x; }";
                let tree = crate::parser::CanonicalEs2020Parser
                    .parse_with_options(
                        crate::parser::ParserSource {
                            label: "guest-source-display".into(),
                            text: source.into(),
                        },
                        crate::ast::ParseGoal::Script,
                        &crate::parser::ParserOptions::default(),
                    )
                    .unwrap();
                let guest = crate::lowering_pipeline::lower_ir0_to_ir3(
                    &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "guest-source-display"),
                    &crate::lowering_pipeline::LoweringContext::new(
                        "guest-source",
                        "source-display",
                        "builtin-only",
                    ),
                )
                .unwrap()
                .ir3;
                let index = guest
                    .function_table
                    .iter()
                    .position(|code| code.name.as_deref() == Some("visible"))
                    .unwrap() as u32;
                assert_eq!(
                    core.function_native_source_text(Some(&guest), &Value::Function(index)),
                    source
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

const INSPECT_DEPTH: i64 = 2;
const INSPECT_PERCENT_O_DEPTH: i64 = 4;
const INSPECT_BREAK_LENGTH: usize = 80;
const INSPECT_COMPACT: i64 = 3;
const INSPECT_MAX_ARRAY_LENGTH: usize = 100;
const INSPECT_MAX_STRING_LENGTH: usize = 10_000;
/// Strings up to this many code units are never split at line breaks.
const INSPECT_MIN_LINE_WIDTH: usize = 16;
/// Output produced at one indentation level after which Node stops
/// descending into containers.
const INSPECT_LEVEL_BUDGET: usize = 1 << 27;
/// Buffers print at most this many bytes.
const INSPECT_MAX_BUFFER_BYTES: usize = 50;

/// Whether a container's entries are array elements (grouped into columns,
/// printed without keys) or keyed properties.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Object,
    Array,
}

/// Identity of a value that can be on the current formatting path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InspectIdentity {
    Object(u32),
    Function(u32),
    Closure(u32),
    Promise(u32),
}

#[derive(Clone)]
enum InspectSort {
    None,
    Lexical,
    Custom(Value),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InspectGetters {
    None,
    All,
    GetOnly,
    SetOnly,
}

#[derive(Clone, Default)]
struct InspectColorStyles {
    special: Option<(i64, i64)>,
    number: Option<(i64, i64)>,
    bigint: Option<(i64, i64)>,
    boolean: Option<(i64, i64)>,
    undefined: Option<(i64, i64)>,
    null: Option<(i64, i64)>,
    string: Option<(i64, i64)>,
    symbol: Option<(i64, i64)>,
    date: Option<(i64, i64)>,
    regexp: Option<(i64, i64)>,
}

impl InspectColorStyles {
    fn defaults() -> Self {
        Self {
            special: Some((36, 39)),
            number: Some((33, 39)),
            bigint: Some((33, 39)),
            boolean: Some((33, 39)),
            undefined: Some((90, 39)),
            null: Some((1, 22)),
            string: Some((32, 39)),
            symbol: Some((32, 39)),
            date: Some((35, 39)),
            regexp: Some((31, 39)),
        }
    }

    fn codes(&self, kind: &str) -> Option<(i64, i64)> {
        match kind {
            "special" => self.special,
            "number" => self.number,
            "bigint" => self.bigint,
            "boolean" => self.boolean,
            "undefined" => self.undefined,
            "null" => self.null,
            "string" => self.string,
            "symbol" => self.symbol,
            "date" => self.date,
            "regexp" => self.regexp,
            _ => None,
        }
    }
}

struct InspectState<'m> {
    module: Option<&'m Ir3Module>,
    depth: i64,
    /// `maxArrayLength`: array, typed array, Map and Set entries shown.
    max_array_length: usize,
    /// `maxStringLength`: maximum UTF-16 code units shown per string.
    max_string_length: usize,
    /// `breakLength`: the width past which entries go on separate lines
    /// (`usize::MAX` for Infinity).
    break_length: usize,
    /// `compact`: `0` for `false`, `i64::MAX` for `true`, else positive level.
    compact: i64,
    /// `sorted`: `false`, `true` (UTF-16 lexical), or comparator function.
    sorted: InspectSort,
    /// `showHidden`: include non-enumerable own properties in `[key]` form.
    show_hidden: bool,
    /// `showProxy`: render proxies as `Proxy [ target, handler ]`.
    show_proxy: bool,
    /// `numericSeparator`: insert `_` separators into numbers and BigInts.
    numeric_separator: bool,
    /// `getters`: whether to invoke own accessor getters (`false`, `true`, `'get'`, `'set'`).
    getters: InspectGetters,
    /// `colors`: ANSI SGR color styles loaded from `util.inspect.styles`/`colors`.
    color_styles: Option<InspectColorStyles>,
    seen: Vec<InspectIdentity>,
    /// Targets of `[Circular *n]` references; reference `n` is index `n - 1`.
    circular: Vec<InspectIdentity>,
    indentation: usize,
    current_depth: i64,
    level_budget: BTreeMap<usize, usize>,
    custom: Option<CustomInspect>,
    /// Custom hooks can return another custom-inspectable value without
    /// descending an ordinary object edge. Bound that native recursion too.
    custom_depth: usize,
}

#[derive(Clone)]
struct CustomInspect {
    options: ObjectId,
    inspect: Value,
    symbol: SymbolId,
    depth: Value,
}

impl<'m> InspectState<'m> {
    fn new(module: Option<&'m Ir3Module>, depth: i64) -> Self {
        Self {
            module,
            depth,
            max_array_length: INSPECT_MAX_ARRAY_LENGTH,
            max_string_length: INSPECT_MAX_STRING_LENGTH,
            break_length: INSPECT_BREAK_LENGTH,
            compact: INSPECT_COMPACT,
            sorted: InspectSort::None,
            show_hidden: false,
            show_proxy: false,
            numeric_separator: false,
            getters: InspectGetters::None,
            color_styles: None,
            seen: Vec::new(),
            circular: Vec::new(),
            indentation: 0,
            current_depth: 0,
            level_budget: BTreeMap::new(),
            custom: None,
            custom_depth: 0,
        }
    }

    fn stylize(&self, kind: &str, text: String) -> String {
        if let Some(styles) = &self.color_styles
            && let Some((open, close)) = styles.codes(kind)
        {
            format!("\u{001b}[{open}m{text}\u{001b}[{close}m")
        } else {
            text
        }
    }

    fn circular_index(&mut self, identity: InspectIdentity) -> usize {
        match self.circular.iter().position(|seen| *seen == identity) {
            Some(index) => index + 1,
            None => {
                self.circular.push(identity);
                self.circular.len()
            }
        }
    }
}

/// An own property key: string keys print as names, symbol keys as their
/// rendered `[Symbol(description)]`.
enum InspectKey {
    String(JsString),
    Symbol(SymbolId, String),
}

impl InspectKey {
    fn text(&self) -> Option<&str> {
        match self {
            Self::String(key) => key.as_str(),
            Self::Symbol(_, _) => None,
        }
    }
}

/// A heap object's own property, as far as rendering is concerned.
enum InspectProperty {
    Data(Value),
    Getter(Option<Value>),
    Setter,
    GetterSetter(Option<Value>),
}

/// JavaScript `.length` of visible rendered text (UTF-16 code units, ignoring
/// ANSI CSI SGR escape sequences `\x1b[...m`).
fn js_length(text: &str) -> usize {
    let mut len = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{001b}' && chars.peek() == Some(&'[') {
            chars.next();
            for esc in chars.by_ref() {
                if esc == 'm' {
                    break;
                }
            }
            continue;
        }
        len += ch.len_utf16();
    }
    len
}

/// Display width used for column alignment (Node's `getStringWidth`,
/// ignoring ANSI CSI SGR escape sequences, without its East Asian table).
fn display_width(text: &str) -> usize {
    let mut width = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{001b}' && chars.peek() == Some(&'[') {
            chars.next();
            for esc in chars.by_ref() {
                if esc == 'm' {
                    break;
                }
            }
            continue;
        }
        width += 1;
    }
    width
}

/// Node's internal/cli_table (bd-9vouw.158): a box table of `head` over
/// `columns`, rows as long as the longest column, a missing cell empty, every
/// cell left-justified to its column's display width.
pub(super) fn console_table_text(head: &[String], columns: &[Vec<Option<String>>]) -> String {
    let rows = columns.iter().map(Vec::len).max().unwrap_or(0);
    let cell = |column: usize, row: usize| -> &str {
        columns
            .get(column)
            .and_then(|cells| cells.get(row))
            .and_then(|cell| cell.as_deref())
            .unwrap_or("")
    };
    let mut widths: Vec<usize> = head.iter().map(|text| display_width(text)).collect();
    for (column, width) in widths.iter_mut().enumerate() {
        for row in 0..rows {
            *width = (*width).max(display_width(cell(column, row)));
        }
    }
    let render = |cells: &[&str]| {
        let mut out = String::from("\u{2502} ");
        for (index, text) in cells.iter().enumerate() {
            out.push_str(text);
            out.push_str(&" ".repeat(widths[index].saturating_sub(display_width(text))));
            if index + 1 != cells.len() {
                out.push_str(" \u{2502} ");
            }
        }
        out.push_str(" \u{2502}");
        out
    };
    let divider: Vec<String> = widths
        .iter()
        .map(|width| "\u{2500}".repeat(width + 2))
        .collect();
    let head: Vec<&str> = head.iter().map(String::as_str).collect();
    let mut out = format!("\u{250c}{}\u{2510}\n", divider.join("\u{252c}"));
    out.push_str(&render(&head));
    out.push_str(&format!("\n\u{251c}{}\u{2524}\n", divider.join("\u{253c}")));
    for row in 0..rows {
        let cells: Vec<&str> = (0..head.len()).map(|column| cell(column, row)).collect();
        out.push_str(&render(&cells));
        out.push('\n');
    }
    out.push_str(&format!("\u{2514}{}\u{2518}", divider.join("\u{2534}")));
    out
}

fn pad_start(text: &str, width: usize) -> String {
    let current = display_width(text);
    if current >= width {
        return text.to_string();
    }
    format!("{}{text}", " ".repeat(width - current))
}

fn pad_end(text: &str, width: usize) -> String {
    let current = display_width(text);
    if current >= width {
        return text.to_string();
    }
    format!("{text}{}", " ".repeat(width - current))
}

/// Node's `strEscape`: quote with `'`, or `"` when the text contains `'`
/// but no `"`, or a backtick when it also contains `"` but no backtick or
/// `${`. Control characters, the chosen quote, backslashes and lone
/// surrogates are escaped.
pub(super) fn inspect_quote(units: &[u16]) -> String {
    let contains = |needle: u16| units.contains(&needle);
    let has_template_open = units.windows(2).any(|pair| pair == [0x24, 0x7b]);
    let (quote, escape_single) = if contains(0x27) {
        if !contains(0x22) {
            ('"', false)
        } else if !contains(0x60) && !has_template_open {
            ('`', false)
        } else {
            ('\'', true)
        }
    } else {
        ('\'', true)
    };
    let mut out = String::with_capacity(units.len() + 2);
    out.push(quote);
    let mut index = 0;
    while index < units.len() {
        let unit = units[index];
        match unit {
            0x27 if escape_single => out.push_str("\\'"),
            0x5c => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0c => out.push_str("\\f"),
            0x0d => out.push_str("\\r"),
            0x00..=0x1f | 0x7f..=0x9f => out.push_str(&format!("\\x{unit:02X}")),
            0xd800..=0xdbff => {
                if let Some(&low) = units.get(index + 1)
                    && (0xdc00..=0xdfff).contains(&low)
                {
                    let code =
                        0x10000 + ((u32::from(unit) - 0xd800) << 10) + (u32::from(low) - 0xdc00);
                    out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    index += 1;
                } else {
                    out.push_str(&format!("\\u{unit:x}"));
                }
            }
            0xdc00..=0xdfff => out.push_str(&format!("\\u{unit:x}")),
            _ => out.push(char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}')),
        }
        index += 1;
    }
    out.push(quote);
    out
}

/// Node's `formatNumber`: `-0` keeps its sign.
fn inspect_number(value: f64) -> String {
    if value == 0.0 && value.is_sign_negative() {
        "-0".to_string()
    } else {
        Float64::new(value).to_string()
    }
}

/// Node's `addNumericSeparator`: group >3-digit integer and fractional runs
/// with `_` (skipping scientific notation, NaN, and Infinity).
fn add_numeric_separator(text: &str) -> String {
    if text.contains(['e', 'E', 'N', 'I']) {
        return text.to_string();
    }
    let (negative, rest) = match text.strip_prefix('-') {
        Some(stripped) => (true, stripped),
        None => (false, text),
    };
    let (body, suffix) = match rest.strip_suffix('n') {
        Some(stripped) => (stripped, "n"),
        None => (rest, ""),
    };
    let (int_part, frac_part) = match body.split_once('.') {
        Some((int_part, frac_part)) => (int_part, Some(frac_part)),
        None => (body, None),
    };
    let mut out = String::with_capacity(text.len() + text.len() / 3);
    if negative {
        out.push('-');
    }
    if int_part.len() > 3 {
        let rem = int_part.len() % 3;
        for (idx, ch) in int_part.chars().enumerate() {
            if idx > 0 && (idx == rem || (idx > rem && (idx - rem).is_multiple_of(3))) {
                out.push('_');
            }
            out.push(ch);
        }
    } else {
        out.push_str(int_part);
    }
    if let Some(frac) = frac_part {
        out.push('.');
        if frac.len() > 3 {
            for (idx, ch) in frac.chars().enumerate() {
                if idx > 0 && idx.is_multiple_of(3) {
                    out.push('_');
                }
                out.push(ch);
            }
        } else {
            out.push_str(frac);
        }
    }
    out.push_str(suffix);
    out
}

/// Property names print bare when they look like identifiers, else quoted.
fn inspect_key_name(key: &JsString) -> String {
    let text = key.as_str();
    if let Some(text) = text {
        if text == "__proto__" {
            return "['__proto__']".to_string();
        }
        let mut chars = text.chars();
        if chars
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && chars.all(|rest| rest.is_ascii_alphanumeric() || rest == '_')
        {
            return text.to_string();
        }
    }
    inspect_quote(&key.code_units_vec())
}

/// Node's `groupArrayElements`: lay out more than six short array entries
/// in aligned columns.
fn group_array_elements(
    output: Vec<String>,
    has_more: bool,
    numeric: &[bool],
    break_length: usize,
    compact: i64,
) -> Vec<String> {
    let mut total_length = 0usize;
    let mut max_length = 0usize;
    let output_length = if has_more {
        output.len() - 1
    } else {
        output.len()
    };
    const SEPARATOR_SPACE: usize = 2;
    let data_len: Vec<usize> = output[..output_length]
        .iter()
        .map(|entry| display_width(entry))
        .collect();
    for &len in &data_len {
        total_length += len + SEPARATOR_SPACE;
        max_length = max_length.max(len);
    }
    let actual_max = max_length + SEPARATOR_SPACE;
    if actual_max * 3 < break_length
        && (total_length as f64 / actual_max as f64 > 5.0 || max_length <= 6)
    {
        let approx_char_heights = 2.5_f64;
        let average_bias = (actual_max as f64 - total_length as f64 / output.len() as f64).sqrt();
        let biased_max = (actual_max as f64 - 3.0 - average_bias).max(1.0);
        let columns = ((approx_char_heights * biased_max * output_length as f64).sqrt()
            / biased_max)
            .round()
            .min((break_length / actual_max) as f64)
            .min((compact.min(15) * 4) as f64)
            .min(15.0) as usize;
        if columns <= 1 {
            return output;
        }
        let mut max_line_length = Vec::with_capacity(columns);
        for column in 0..columns {
            let mut line_length = 0;
            let mut index = column;
            while index < output_length {
                line_length = line_length.max(data_len[index]);
                index += columns;
            }
            max_line_length.push(line_length + SEPARATOR_SPACE);
        }
        let pad_numbers = numeric
            .iter()
            .take(output.len())
            .all(|is_number| *is_number)
            && numeric.len() >= output.len();
        let mut grouped = Vec::new();
        let mut row_start = 0;
        while row_start < output_length {
            let row_end = (row_start + columns).min(output_length);
            let mut line = String::new();
            for index in row_start..row_end - 1 {
                let cell = format!("{}, ", output[index]);
                let width = max_line_length[index - row_start];
                line.push_str(&if pad_numbers {
                    pad_start(&cell, width)
                } else {
                    pad_end(&cell, width)
                });
            }
            let last = row_end - 1;
            if pad_numbers {
                let width = max_line_length[last - row_start] - SEPARATOR_SPACE;
                line.push_str(&pad_start(&output[last], width));
            } else {
                line.push_str(&output[last]);
            }
            grouped.push(line);
            row_start += columns;
        }
        if has_more && let Some(more) = output.last() {
            grouped.push(more.clone());
        }
        return grouped;
    }
    output
}

fn more_items(remaining: usize) -> String {
    format!(
        "... {remaining} more item{}",
        if remaining > 1 { "s" } else { "" }
    )
}

fn empty_items(count: usize) -> String {
    format!("<{count} empty item{}>", if count > 1 { "s" } else { "" })
}

/// Node's `getPrefix`.
fn inspect_prefix(constructor: Option<&str>, tag: &str, fallback: &str, size: &str) -> String {
    match constructor {
        None if !tag.is_empty() && tag != fallback => {
            format!("[{fallback}{size}: null prototype] [{tag}] ")
        }
        None => format!("[{fallback}{size}: null prototype] "),
        Some(constructor) if !tag.is_empty() && tag != constructor => {
            format!("{constructor}{size} [{tag}] ")
        }
        Some(constructor) => format!("{constructor}{size} "),
    }
}

impl InterpreterCore {
    /// `util.formatWithOptions` for one console call.
    pub(super) fn console_format_arguments(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<String, InterpreterError> {
        let mut values = Vec::with_capacity(args.count as usize);
        for offset in 0..args.count {
            values.push(self.builtin_arg(args, offset)?.unwrap_or(Value::Undefined));
        }
        self.format_values(module, &values)
    }

    /// `console.table`'s cell: `util.inspect(value, { depth, maxArrayLength:
    /// 3, breakLength: Infinity })` (bd-9vouw.158).
    pub(super) fn inspect_table_cell(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        depth: i64,
    ) -> Result<String, InterpreterError> {
        let mut state = InspectState::new(module, depth);
        state.max_array_length = 3;
        state.break_length = usize::MAX;
        self.inspect_value(&mut state, value, 0)
    }

    /// `util.inspect(value)` at the default depth (console.dir).
    pub(super) fn console_inspect(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<String, InterpreterError> {
        self.inspect_with_depth(module, value, INSPECT_DEPTH)
    }

    /// `util.format(...values)`.
    pub(super) fn format_values(
        &mut self,
        module: Option<&Ir3Module>,
        values: &[Value],
    ) -> Result<String, InterpreterError> {
        self.format_values_with_options(module, values, Value::Undefined, Value::Undefined)
    }

    /// `util.formatWithOptions(inspectOptions, ...values)`.
    fn format_values_with_options(
        &mut self,
        module: Option<&Ir3Module>,
        values: &[Value],
        options: Value,
        inspect: Value,
    ) -> Result<String, InterpreterError> {
        let has_options = matches!(options, Value::Object(_));
        let mut out = String::new();
        let mut next = 0;
        let mut join = "";
        if let Some(Value::Str(first)) = values.first() {
            if values.len() == 1 {
                return Ok(first.to_string());
            }
            let text: Vec<char> = first.to_string().chars().collect();
            let mut last = 0;
            let mut index = 0;
            while index + 1 < text.len() {
                if text[index] != '%' {
                    index += 1;
                    continue;
                }
                index += 1;
                let directive = text[index];
                if next + 1 == values.len() {
                    if directive == '%' {
                        out.extend(&text[last..index]);
                        last = index + 1;
                    }
                    index += 1;
                    continue;
                }
                let rendered = match directive {
                    's' => {
                        next += 1;
                        Some(self.console_format_percent_s(module, &values[next])?)
                    }
                    'd' | 'i' | 'f' => {
                        next += 1;
                        Some(Self::console_format_numeric(directive, &values[next]))
                    }
                    'j' => {
                        next += 1;
                        Some(self.console_format_json(&values[next])?)
                    }
                    'O' => {
                        next += 1;
                        Some(if has_options {
                            self.inspect_with_options(
                                module,
                                &values[next],
                                options.clone(),
                                inspect.clone(),
                                None,
                            )?
                        } else {
                            self.inspect_with_depth(module, &values[next], INSPECT_DEPTH)?
                        })
                    }
                    'o' => {
                        next += 1;
                        Some(if has_options {
                            self.inspect_with_options(
                                module,
                                &values[next],
                                options.clone(),
                                inspect.clone(),
                                Some(INSPECT_PERCENT_O_DEPTH),
                            )?
                        } else {
                            self.inspect_with_depth(module, &values[next], INSPECT_PERCENT_O_DEPTH)?
                        })
                    }
                    'c' => {
                        next += 1;
                        Some(String::new())
                    }
                    '%' => {
                        out.extend(&text[last..index]);
                        last = index + 1;
                        None
                    }
                    _ => None,
                };
                if let Some(rendered) = rendered {
                    if last != index - 1 {
                        out.extend(&text[last..index - 1]);
                    }
                    out.push_str(&rendered);
                    last = index + 1;
                }
                index += 1;
            }
            if last != 0 {
                next += 1;
                join = " ";
                if last < text.len() {
                    out.extend(&text[last..]);
                }
            }
        }
        while next < values.len() {
            out.push_str(join);
            match &values[next] {
                Value::Str(text) => out.push_str(text.as_ref()),
                value => {
                    let rendered = if has_options {
                        self.inspect_with_options(
                            module,
                            value,
                            options.clone(),
                            inspect.clone(),
                            None,
                        )?
                    } else {
                        self.inspect_with_depth(module, value, INSPECT_DEPTH)?
                    };
                    out.push_str(&rendered);
                }
            }
            join = " ";
            next += 1;
        }
        Ok(out)
    }

    fn inspect_with_options(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        options: Value,
        inspect: Value,
        override_depth: Option<i64>,
    ) -> Result<String, InterpreterError> {
        let mut state = InspectState::new(module, override_depth.unwrap_or(INSPECT_DEPTH));
        self.apply_inspect_options(
            &mut state,
            module,
            options,
            inspect,
            override_depth.is_none(),
        )?;
        self.inspect_value(&mut state, value, 0)
    }

    fn apply_inspect_options(
        &mut self,
        state: &mut InspectState<'_>,
        module: Option<&Ir3Module>,
        options: Value,
        inspect: Value,
        apply_depth: bool,
    ) -> Result<(), InterpreterError> {
        let Value::Object(options) = options else {
            return Ok(());
        };
        let read_option = |core: &mut Self, name: &str| -> Result<Value, InterpreterError> {
            let value = core.iterator_protocol_property(
                module,
                options,
                &RuntimePropertyKey::String(JsString::from(name)),
                Value::Object(options),
            )?;
            core.observe_scoped_callback_result()?;
            Ok(value)
        };
        if apply_depth {
            match read_option(self, "depth")? {
                Value::Null => state.depth = i64::MAX,
                Value::Int(depth) => state.depth = depth,
                Value::Float(depth) if depth.inner().is_nan() => state.depth = i64::MAX,
                Value::Float(depth) => state.depth = depth.inner().floor() as i64,
                _ => {}
            }
        }
        match read_option(self, "maxArrayLength")? {
            Value::Null => state.max_array_length = usize::MAX,
            Value::Int(n) => state.max_array_length = if n <= 0 { 0 } else { n as usize },
            Value::Float(f) => {
                let v = f.inner();
                state.max_array_length = if v.is_nan() || (v.is_infinite() && v.is_sign_positive())
                {
                    usize::MAX
                } else if v <= 0.0 {
                    0
                } else {
                    v.floor() as usize
                };
            }
            _ => {}
        }
        match read_option(self, "maxStringLength")? {
            Value::Null => state.max_string_length = usize::MAX,
            Value::Int(n) => state.max_string_length = if n <= 0 { 0 } else { n as usize },
            Value::Float(f) => {
                let v = f.inner();
                state.max_string_length = if v.is_nan() || (v.is_infinite() && v.is_sign_positive())
                {
                    usize::MAX
                } else if v <= 0.0 {
                    0
                } else {
                    v.floor() as usize
                };
            }
            _ => {}
        }
        match read_option(self, "breakLength")? {
            Value::Int(n) => state.break_length = if n <= 0 { 1 } else { n as usize },
            Value::Float(f) => {
                let v = f.inner();
                state.break_length = if v.is_infinite() && v.is_sign_positive() {
                    usize::MAX
                } else if v.is_finite() && v >= 1.0 {
                    v.floor() as usize
                } else {
                    1
                };
            }
            _ => {}
        }
        match read_option(self, "compact")? {
            Value::Bool(false) => state.compact = 0,
            Value::Bool(true) => state.compact = i64::MAX,
            Value::Int(n) => state.compact = n.max(0),
            Value::Float(f) => {
                let v = f.inner();
                state.compact = if v.is_infinite() && v.is_sign_positive() {
                    i64::MAX
                } else if v.is_finite() && v > 0.0 {
                    v.floor() as i64
                } else {
                    0
                };
            }
            _ => {}
        }
        match read_option(self, "sorted")? {
            Value::Bool(true) => state.sorted = InspectSort::Lexical,
            Value::Bool(false) | Value::Undefined | Value::Null => {
                state.sorted = InspectSort::None;
            }
            value if value.is_callable() => state.sorted = InspectSort::Custom(value),
            _ => {}
        }
        let show_hidden = read_option(self, "showHidden")?;
        if !matches!(show_hidden, Value::Undefined) {
            state.show_hidden = show_hidden.is_truthy();
        }
        let show_proxy = read_option(self, "showProxy")?;
        if !matches!(show_proxy, Value::Undefined) {
            state.show_proxy = show_proxy.is_truthy();
        }
        let numeric_separator = read_option(self, "numericSeparator")?;
        if !matches!(numeric_separator, Value::Undefined) {
            state.numeric_separator = numeric_separator.is_truthy();
        }
        match read_option(self, "getters")? {
            Value::Bool(true) => state.getters = InspectGetters::All,
            Value::Bool(false) | Value::Undefined | Value::Null => {
                state.getters = InspectGetters::None;
            }
            Value::Str(s) if s.as_str() == Some("get") => state.getters = InspectGetters::GetOnly,
            Value::Str(s) if s.as_str() == Some("set") => state.getters = InspectGetters::SetOnly,
            other => {
                state.getters = if other.is_truthy() {
                    InspectGetters::All
                } else {
                    InspectGetters::None
                };
            }
        }
        let colors_enabled = read_option(self, "colors")?;
        if !matches!(colors_enabled, Value::Undefined) && colors_enabled.is_truthy() {
            state.color_styles = Some(self.read_inspect_color_styles(module, &inspect)?);
        }
        if inspect.is_callable() && module.is_some() {
            let enabled = read_option(self, "customInspect")?;
            if enabled.is_truthy() {
                let requested_depth = read_option(self, "depth")?;
                state.custom = Some(CustomInspect {
                    options,
                    inspect,
                    symbol: self
                        .intern_global_symbol(JsString::from("nodejs.util.inspect.custom"))?,
                    depth: requested_depth,
                });
            }
        }
        Ok(())
    }

    fn read_inspect_color_styles(
        &mut self,
        module: Option<&Ir3Module>,
        inspect: &Value,
    ) -> Result<InspectColorStyles, InterpreterError> {
        let Some(module) = module else {
            return Ok(InspectColorStyles::defaults());
        };
        if !inspect.is_object_like() {
            return Ok(InspectColorStyles::defaults());
        }
        let styles_val = self.get_v(
            module,
            inspect,
            &RuntimePropertyKey::String(JsString::from("styles")),
        )?;
        self.observe_scoped_callback_result()?;
        let colors_val = self.get_v(
            module,
            inspect,
            &RuntimePropertyKey::String(JsString::from("colors")),
        )?;
        self.observe_scoped_callback_result()?;
        if !styles_val.is_object_like() || !colors_val.is_object_like() {
            return Ok(InspectColorStyles::defaults());
        }
        let mut read_pair = |kind: &str| -> Result<Option<(i64, i64)>, InterpreterError> {
            let style_name = self.get_v(
                module,
                &styles_val,
                &RuntimePropertyKey::String(JsString::from(kind)),
            )?;
            self.observe_scoped_callback_result()?;
            let Value::Str(style_name) = style_name else {
                return Ok(None);
            };
            let codes = self.get_v(module, &colors_val, &RuntimePropertyKey::String(style_name))?;
            self.observe_scoped_callback_result()?;
            if !codes.is_object_like() {
                return Ok(None);
            }
            let open = self.get_v(
                module,
                &codes,
                &RuntimePropertyKey::String(JsString::from("0")),
            )?;
            self.observe_scoped_callback_result()?;
            let close = self.get_v(
                module,
                &codes,
                &RuntimePropertyKey::String(JsString::from("1")),
            )?;
            self.observe_scoped_callback_result()?;
            let to_i64 = |v: Value| match v {
                Value::Int(n) => Some(n),
                Value::Float(f) if f.inner().is_finite() => Some(f.inner() as i64),
                _ => None,
            };
            Ok(match (to_i64(open), to_i64(close)) {
                (Some(open), Some(close)) => Some((open, close)),
                _ => None,
            })
        };
        Ok(InspectColorStyles {
            special: read_pair("special")?,
            number: read_pair("number")?,
            bigint: read_pair("bigint")?,
            boolean: read_pair("boolean")?,
            undefined: read_pair("undefined")?,
            null: read_pair("null")?,
            string: read_pair("string")?,
            symbol: read_pair("symbol")?,
            date: read_pair("date")?,
            regexp: read_pair("regexp")?,
        })
    }

    /// `util.inspect(value)` at the given depth.
    pub(super) fn inspect_with_depth(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        depth: i64,
    ) -> Result<String, InterpreterError> {
        let mut state = InspectState::new(module, depth);
        self.inspect_value(&mut state, value, 0)
    }

    /// The object that a Proxy without traps stands for, or the object itself.
    fn past_proxies(&self, mut id: ObjectId) -> ObjectId {
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            match self.proxy_record(id) {
                Ok(Some((target, _, false))) => id = target,
                _ => break,
            }
        }
        id
    }

    /// Node's `determineSpecificType` (lib/internal/errors.js), the
    /// "Received ..." of an ERR_INVALID_ARG_TYPE message: `null` or
    /// `undefined`, `function <name>`, `an instance of <constructor>`, else
    /// `type <typeof> (<inspected>)` with an inspection longer than 28
    /// characters cut to 25 and `...` (bd-9vouw.181).
    pub(super) fn node_received_description(&mut self, value: &Value) -> String {
        match value {
            Value::Undefined => "undefined".to_string(),
            Value::Null => "null".to_string(),
            _ if value.is_callable() && !self.inspect_function_name(None, value).is_empty() => {
                format!("function {}", self.inspect_function_name(None, value))
            }
            Value::Object(id) if !value.is_callable() => {
                match self.inspect_constructor_name(None, self.past_proxies(*id)) {
                    Some(name) => format!("an instance of {name}"),
                    None => self
                        .inspect_with_depth(None, value, -1)
                        .unwrap_or_else(|_| "an object".to_string()),
                }
            }
            _ => {
                let inspected = self
                    .inspect_with_depth(None, value, INSPECT_DEPTH)
                    .unwrap_or_default();
                let inspected = if inspected.chars().count() > 28 {
                    format!("{}...", inspected.chars().take(25).collect::<String>())
                } else {
                    inspected
                };
                let kind = if value.is_callable() {
                    "function"
                } else {
                    value.type_name()
                };
                format!("type {kind} ({inspected})")
            }
        }
    }

    /// `util.inspect` for `require('util')` (bd-9vouw.109).
    /// args = (value, depth, normalized options, canonical inspect function).
    /// Legacy direct hostcalls keep the original value/depth contract. Console
    /// and util.format still use their ordinary, non-callback formatter.
    pub(super) fn util_inspect_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let depth = match self.builtin_arg(args, 1)? {
            Some(Value::Int(depth)) => depth,
            Some(Value::Float(depth)) if depth.inner().is_nan() => i64::MAX,
            Some(Value::Float(depth)) => depth.inner().floor() as i64,
            _ => INSPECT_DEPTH,
        };
        let options = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
        let inspect = self.builtin_arg(args, 3)?.unwrap_or(Value::Undefined);
        self.util_format_exact_labelled(module, args, &[value.clone(), options.clone()], |core| {
            let mut state = InspectState::new(module, depth);
            core.apply_inspect_options(&mut state, module, options, inspect, false)?;
            core.inspect_value_exact(&mut state, &value, 0)
        })
    }

    /// Look up hooks on a Proxy's target without running its `get` trap, but
    /// call the hook with the original Proxy as receiver, matching inspect's
    /// diagnostic view. Ordinary property getters on the target are observable.
    fn inspect_custom_value(
        &mut self,
        state: &mut InspectState<'_>,
        value: &Value,
        recurse_times: i64,
    ) -> Result<Option<JsString>, InterpreterError> {
        let Some(custom) = state.custom.clone() else {
            return Ok(None);
        };
        if !value.is_object_like() {
            return Ok(None);
        }
        let Some(module) = state.module else {
            return Ok(None);
        };
        if state.show_proxy {
            let is_proxy = match value {
                Value::Object(id) => self.proxy_record(*id)?.is_some(),
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::CallableProxy =>
                {
                    true
                }
                _ => false,
            };
            if is_proxy {
                return Ok(None);
            }
        }
        let mut target = value.clone();
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let proxy = match &target {
                Value::Object(id) => Some(*id),
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::CallableProxy =>
                {
                    Some(Self::callable_proxy_record_id(builtin)?)
                }
                _ => None,
            };
            let Some(proxy) = proxy else { break };
            match self.proxy_record(proxy)? {
                Some((_, _, true)) => return Ok(None),
                Some((object, _, false)) => {
                    target = self
                        .proxy_original_target(proxy)
                        .unwrap_or(Value::Object(object));
                }
                None => break,
            }
        }
        self.json_charge_work()?;
        let key = RuntimePropertyKey::Symbol(custom.symbol);
        let backing = self.own_property_holder(Some(module), &target, true)?;
        let method = match backing {
            Some(backing) => {
                self.iterator_protocol_property(Some(module), backing, &key, target.clone())?
            }
            None => self.get_v(module, &target, &key)?,
        };
        self.observe_scoped_callback_result()?;
        if !method.is_callable() || method == custom.inspect {
            return Ok(None);
        }
        // Do not call an inherited instance hook on the constructor's own
        // prototype. Reading an accessor named constructor is not necessary.
        let constructor = backing.and_then(|backing| {
            self.heap.get(backing.0 as usize).and_then(|object| {
                object
                    .properties
                    .get("constructor")
                    .filter(|value| !matches!(value, Value::Accessor { .. }))
                    .cloned()
            })
        });
        if let Some(constructor) = constructor
            && constructor.is_object_like()
        {
            let prototype = self.get_v(
                module,
                &constructor,
                &RuntimePropertyKey::String(JsString::from("prototype")),
            )?;
            self.observe_scoped_callback_result()?;
            if prototype == target {
                return Ok(None);
            }
        }
        // Recursive inspection can continue outside a nested run loop.
        let max = self.config.max_call_depth.min(NATIVE_STACK_WINDOW_DEPTH);
        if state.custom_depth >= max {
            return Err(InterpreterError::StackOverflow {
                depth: state.custom_depth.saturating_add(1),
                max,
            });
        }
        let prototype = self.ensure_builtin_prototype("Object")?;
        let options = self.alloc_object_with_prototype(Some(prototype))?;
        self.copy_data_properties(
            Some(module),
            options,
            Value::Object(custom.options),
            &BTreeSet::new(),
            false,
        )?;
        let remaining_depth = match custom.depth {
            Value::Null => Value::Null,
            Value::Int(depth) => Value::Int(depth.saturating_sub(recurse_times)),
            Value::Float(number) => {
                Value::Float(Float64::new(number.inner() - recurse_times as f64))
            }
            _ => Value::Int(state.depth.saturating_sub(recurse_times)),
        };
        let context = self.json_parse_context_label()?;
        let (result, label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            method,
            value.clone(),
            vec![remaining_depth, Value::Object(options), custom.inspect],
            Some(context),
        )?;
        self.json_observe_label(label)?;
        // A hook can return data that was not reachable from the original
        // argument, including a public carrier of a deeply secret property.
        self.console_observe_reachable_value_in_module(state.module, &result)?;
        if result == *value {
            return Ok(None);
        }
        if let Value::Str(text) = result {
            self.check_string_limit(text.len())?;
            if state.indentation == 0 {
                return Ok(Some(text));
            }
            let mut newlines = 0usize;
            for unit in text.encode_utf16() {
                self.json_charge_work()?;
                newlines += usize::from(unit == 10);
            }
            if newlines == 0 {
                return Ok(Some(text));
            }
            let extra = newlines.saturating_mul(state.indentation);
            let bytes = text.len().saturating_add(extra);
            self.check_string_limit(bytes)?;
            let units = text.utf16_len().saturating_add(extra);
            // Admit the expanded buffer, exact-unit backing and UTF-8
            // projection before allocating; depth × newlines can amplify a
            // small callback result. The direct result needs no conversion.
            let temporary = (units as u64)
                .saturating_mul(4)
                .saturating_add((bytes as u64).saturating_mul(2));
            self.json_reserve_temporary(temporary)?;
            let mut expanded = Vec::with_capacity(units);
            for unit in text.encode_utf16() {
                expanded.push(unit);
                if unit == 10 {
                    expanded.extend(std::iter::repeat_n(32, state.indentation));
                }
            }
            let result = JsString::from_code_units(&expanded);
            drop(expanded);
            self.json_release_temporary(temporary);
            return Ok(Some(result));
        }
        state.custom_depth += 1;
        let result = self.inspect_value_exact(state, &result, recurse_times);
        state.custom_depth -= 1;
        result.map(Some)
    }

    /// `util.format(...values)` / `util.formatWithOptions(options, ...values)`:
    /// args = (values array[, normalized options, canonical inspect function]).
    pub(super) fn util_format_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let values_arg = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let values = match values_arg {
            Value::Object(array) => self.array_like_values(array)?,
            _ => Vec::new(),
        };
        let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let inspect = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
        let mut observed = Vec::with_capacity(values.len() + 2);
        if matches!(values_arg, Value::Object(_)) {
            observed.push(values_arg);
        }
        observed.extend(values.iter().cloned());
        if matches!(options, Value::Object(_)) {
            observed.push(options.clone());
        }
        self.util_format_labelled(module, args, &observed, |core| {
            core.format_values_with_options(module, &values, options, inspect)
        })
    }

    /// Runs a formatter whose text shows `values`. The text carries the
    /// labels of everything console output of `values` could show: the
    /// arguments' labels and the console sink's reachable walk, joined into
    /// the HostCall's result label as JSON.stringify does.
    fn util_format_labelled(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        values: &[Value],
        format: impl FnOnce(&mut Self) -> Result<String, InterpreterError>,
    ) -> Result<Value, InterpreterError> {
        self.util_format_exact_labelled(module, args, values, |core| {
            format(core).map(JsString::from)
        })
    }

    fn util_format_exact_labelled(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        values: &[Value],
        format: impl FnOnce(&mut Self) -> Result<JsString, InterpreterError>,
    ) -> Result<Value, InterpreterError> {
        let context = self.join_arg_range_label(args)?;
        self.observed_operation(context, |core| {
            let mut outcome = (|| {
                for value in values {
                    core.console_observe_reachable_value_in_module(module, value)?;
                }
                let text = format(core)?;
                core.check_string_limit(text.len())?;
                Ok(text)
            })();
            if let Err(error) = core.observe_scoped_callback_result() {
                outcome = Err(error);
            }
            match outcome {
                Err(error) if Self::js_catchable_error_name(&error).is_some() => {
                    Err(match core.scoped_native_error(&error) {
                        Ok(error) | Err(error) => error,
                    })
                }
                outcome => outcome.map(Value::Str),
            }
        })
    }

    /// Runs `produce` under a label that starts at `context` and only rises:
    /// it joins whatever the operation observes, also what guest code that it
    /// calls returns. The pending label holds it afterwards; after a throw the
    /// exception carries it as well.
    fn observed_operation<T>(
        &mut self,
        context: Label,
        produce: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let context_bytes = Self::estimate_label_bytes(&context);
        let previous_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        self.json_reserve_temporary(previous_bytes)?;
        if let Err(error) = self.apply_memory_component_delta(previous_bytes, context_bytes) {
            self.json_release_temporary(previous_bytes);
            return Err(error);
        }
        let previous = self.active_inline_callback_context_label.replace(context);
        let mut outcome = produce(self);
        if let Err(error) = self.observe_scoped_callback_result() {
            outcome = Err(error);
        }
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("the operation restores its context");
        if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&context)
        {
            outcome = Err(error);
        }
        let joined = self.clone_dominant_label_with_temporary_budget(
            &context,
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
            0,
        );
        if let Err(error) =
            joined.and_then(|label| self.replace_pending_hostcall_result_label(Some(label)))
            && outcome.is_ok()
        {
            outcome = Err(error);
        }
        self.active_inline_callback_context_label = previous;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(previous_bytes);
        self.json_release_temporary(previous_bytes);
        outcome
    }

    /// Makes text for the console method `method` and checks it as the
    /// arguments were checked. A getter, a `toString` or a Proxy trap that the
    /// method runs can return protected data that the arguments did not show.
    pub(super) fn console_text<T>(
        &mut self,
        method: &str,
        produce: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let context = self.json_parse_context_label()?;
        let earlier = self.take_pending_hostcall_result_label();
        let text = self.observed_operation(context, produce)?;
        let label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        self.join_into_pending_hostcall_result_label(earlier)?;
        if !label.can_flow_to(&Label::Internal) || !self.run_label.can_flow_to(&Label::Internal) {
            self.evaluate_sink_flow_decision(
                &format!("console:{method}"),
                &label,
                &Label::Internal,
            )?;
        }
        Ok(text)
    }

    /// The internal type `util.types` tests: the engine's tag of a native
    /// object (Map, Date, Uint8Array, ...), `Proxy`, `DataView`, `Error` for
    /// an object carrying [[ErrorData]], `Boxed<Type>` for a primitive
    /// wrapper, the kind of a function, promise or generator value, and
    /// otherwise `Array`, `Object` or `primitive`.
    pub(super) fn util_type_tag(&mut self, value: &Value) -> Result<String, InterpreterError> {
        let id = match value {
            Value::Object(id) => *id,
            Value::Promise(_) | Value::AsyncFunctionObject(_) => return Ok("Promise".into()),
            Value::Generator(_) => return Ok("Generator".into()),
            Value::AsyncGeneratorObject(_) => return Ok("AsyncGenerator".into()),
            Value::GeneratorFunction(_) => return Ok("GeneratorFunction".into()),
            Value::AsyncFunction(_) => return Ok("AsyncFunction".into()),
            Value::AsyncGeneratorFunction(_) => return Ok("AsyncGeneratorFunction".into()),
            Value::Function(_) | Value::Closure(_) | Value::BuiltinFunction(_) => {
                return Ok("Function".into());
            }
            _ => return Ok("primitive".into()),
        };
        if self.proxy_record(id)?.is_some() {
            return Ok(PROXY_TYPE_TAG.into());
        }
        let object = self
            .heap
            .get(id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
        let boxed = match object.primitive_value() {
            Some(Value::Int(_) | Value::Float(_)) => Some("BoxedNumber"),
            Some(Value::Str(_)) => Some("BoxedString"),
            Some(Value::Bool(_)) => Some("BoxedBoolean"),
            Some(Value::BigInt(_)) => Some("BoxedBigInt"),
            Some(Value::Symbol(_)) => Some("BoxedSymbol"),
            _ => None,
        };
        if let Some(boxed) = boxed {
            return Ok(boxed.into());
        }
        if object.data_view.is_some() {
            return Ok("DataView".into());
        }
        let is_array = object.is_array;
        if let Some(kind) = self.inspect_internal_type(id) {
            return Ok(kind);
        }
        Ok(if self.inspect_is_error(id) {
            "Error".into()
        } else if is_array {
            "Array".into()
        } else {
            "Object".into()
        })
    }

    fn console_format_percent_s(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<String, InterpreterError> {
        Ok(match value {
            Value::Int(number) => inspect_number(*number as f64),
            Value::Float(number) => inspect_number(number.inner()),
            Value::BigInt(digits) => format!("{digits}n"),
            Value::Object(_) | Value::Promise(_) => self.inspect_with_depth(module, value, 0)?,
            Value::Symbol(symbol) => self.symbol_display_string(*symbol),
            other => self.value_to_string(other),
        })
    }

    fn console_format_numeric(directive: char, value: &Value) -> String {
        let number = match value {
            Value::BigInt(digits) => return format!("{digits}n"),
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            Value::Bool(value) => f64::from(u8::from(*value)),
            Value::Null => 0.0,
            Value::Str(text) => match directive {
                'd' => super::primitive_conversion::string_number(text),
                _ => {
                    let text = text.to_string();
                    let trimmed = text.trim_start();
                    let prefix: String = trimmed
                        .chars()
                        .enumerate()
                        .take_while(|(index, ch)| {
                            ch.is_ascii_digit()
                                || (*index == 0 && (*ch == '-' || *ch == '+'))
                                || (directive == 'f' && (*ch == '.' || *ch == 'e' || *ch == 'E'))
                        })
                        .map(|(_, ch)| ch)
                        .collect();
                    let parsed = prefix.parse::<f64>().unwrap_or(f64::NAN);
                    if directive == 'i' {
                        parsed.trunc()
                    } else {
                        parsed
                    }
                }
            },
            _ => f64::NAN,
        };
        let number = if directive == 'i' && number.is_finite() {
            number.trunc()
        } else {
            number
        };
        inspect_number(number)
    }

    /// `%j`: JSON of plain data, `[Circular]` for a cycle.
    fn console_format_json(&mut self, value: &Value) -> Result<String, InterpreterError> {
        let mut path = Vec::new();
        match self.inspect_json(value, &mut path) {
            Ok(rendered) => Ok(rendered.unwrap_or_else(|| "undefined".to_string())),
            // Node's `%j` prints `[Circular]` instead of throwing.
            Err(InterpreterError::TypeError { got, .. }) if got == "[Circular]" => {
                Ok("[Circular]".to_string())
            }
            Err(error) => Err(error),
        }
    }

    fn inspect_json(
        &mut self,
        value: &Value,
        path: &mut Vec<u32>,
    ) -> Result<Option<String>, InterpreterError> {
        if matches!(value, Value::Object(_)) {
            self.json_charge_work()?;
        }
        Ok(Some(match value {
            Value::Null => "null".to_string(),
            Value::Bool(value) => value.to_string(),
            Value::Int(number) => number.to_string(),
            // JSON writes `-0` as `0`.
            Value::Float(number) if number.inner() == 0.0 => "0".to_string(),
            Value::Float(number) if number.inner().is_finite() => number.to_string(),
            Value::Float(_) => "null".to_string(),
            Value::Str(text) => {
                serde_json::to_string(&text.to_string()).unwrap_or_else(|_| "\"\"".to_string())
            }
            Value::Object(id) => {
                if path.contains(&id.0) {
                    return Err(InterpreterError::TypeError {
                        expected: "acyclic value".to_string(),
                        got: "[Circular]".to_string(),
                    });
                }
                if let Some(time) = self.inspect_date_time(*id) {
                    return Ok(Some(if time.is_finite() {
                        format!("\"{}\"", Self::inspect_iso_date(time))
                    } else {
                        "null".to_string()
                    }));
                }
                path.push(id.0);
                let is_array = self.heap.get(id.0 as usize).is_some_and(|o| o.is_array);
                let rendered = if is_array {
                    let length = self.inspect_array_length(*id);
                    let mut items = Vec::new();
                    for index in 0..length {
                        let element = self
                            .array_index_value(*id, index)?
                            .unwrap_or(Value::Undefined);
                        items.push(
                            self.inspect_json(&element, path)?
                                .unwrap_or_else(|| "null".to_string()),
                        );
                    }
                    format!("[{}]", items.join(","))
                } else {
                    let mut items = Vec::new();
                    for (key, property) in self.inspect_own_string_properties(*id) {
                        let InspectProperty::Data(property) = property else {
                            continue;
                        };
                        if let Some(rendered) = self.inspect_json(&property, path)? {
                            let key = serde_json::to_string(&key.to_string())
                                .unwrap_or_else(|_| "\"\"".to_string());
                            items.push(format!("{key}:{rendered}"));
                        }
                    }
                    format!("{{{}}}", items.join(","))
                };
                path.pop();
                rendered
            }
            _ => return Ok(None),
        }))
    }

    fn inspect_value(
        &mut self,
        state: &mut InspectState<'_>,
        value: &Value,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        if let Some(rendered) = self.inspect_custom_value(state, value, recurse_times)? {
            return Ok(rendered.to_string());
        }
        self.inspect_ordinary_value(state, value, recurse_times)
    }

    fn inspect_value_exact(
        &mut self,
        state: &mut InspectState<'_>,
        value: &Value,
        recurse_times: i64,
    ) -> Result<JsString, InterpreterError> {
        if let Some(rendered) = self.inspect_custom_value(state, value, recurse_times)? {
            return Ok(rendered);
        }
        self.inspect_ordinary_value(state, value, recurse_times)
            .map(JsString::from)
    }

    fn inspect_ordinary_value(
        &mut self,
        state: &mut InspectState<'_>,
        value: &Value,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        // Containers are charged as native work (their cost grows with their
        // size); primitives are O(1) and were already charged by the
        // confidentiality walk, so logging them keeps instruction counts
        // unchanged.
        if matches!(value, Value::Object(_) | Value::Promise(_)) {
            self.json_charge_work()?;
        }
        match value {
            Value::Undefined => Ok(state.stylize("undefined", "undefined".to_string())),
            Value::Null => Ok(state.stylize("null", "null".to_string())),
            Value::Bool(value) => Ok(state.stylize("boolean", value.to_string())),
            Value::Int(number) => {
                let text = number.to_string();
                let text = if state.numeric_separator {
                    add_numeric_separator(&text)
                } else {
                    text
                };
                Ok(state.stylize("number", text))
            }
            Value::Float(number) => {
                let text = inspect_number(number.inner());
                let text = if state.numeric_separator {
                    add_numeric_separator(&text)
                } else {
                    text
                };
                Ok(state.stylize("number", text))
            }
            Value::BigInt(digits) => {
                let text = format!("{digits}n");
                let text = if state.numeric_separator {
                    add_numeric_separator(&text)
                } else {
                    text
                };
                Ok(state.stylize("bigint", text))
            }
            Value::Symbol(symbol) => {
                Ok(state.stylize("symbol", self.symbol_display_string(*symbol)))
            }
            Value::Str(text) => Ok(Self::inspect_string(state, text)),
            Value::Accessor { get, set } => Ok(state.stylize(
                "special",
                match (get.is_some(), set.is_some()) {
                    (true, true) => "[Getter/Setter]",
                    (true, false) => "[Getter]",
                    (false, true) => "[Setter]",
                    (false, false) => "undefined",
                }
                .to_string(),
            )),
            Value::Promise(handle) => self.inspect_promise(state, *handle, recurse_times),
            Value::Generator(_) => Ok("Object [Generator] {}".to_string()),
            Value::AsyncGeneratorObject(_) => Ok("Object [AsyncGenerator] {}".to_string()),
            Value::Iterator(handle) => {
                let tag = match self.iterator_intrinsic_prototype_name(*handle) {
                    MAP_ITERATOR_PROTOTYPE => "Map Iterator",
                    SET_ITERATOR_PROTOTYPE => "Set Iterator",
                    STRING_ITERATOR_PROTOTYPE => "String Iterator",
                    _ => "Array Iterator",
                };
                Ok(format!("Object [{tag}] {{}}"))
            }
            Value::AsyncFunctionObject(_) => Ok(format!(
                "Promise {{ {} }}",
                state.stylize("special", "<pending>".to_string())
            )),
            Value::Object(id) => self.inspect_object(state, *id, recurse_times),
            Value::Function(_)
            | Value::Closure(_)
            | Value::GeneratorFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_)
            | Value::BuiltinFunction(_) => self.inspect_function(state, value, recurse_times),
        }
    }

    fn inspect_string(state: &InspectState<'_>, text: &JsString) -> String {
        let mut units = text.code_units_vec();
        let mut trailer = String::new();
        if units.len() > state.max_string_length {
            let remaining = units.len() - state.max_string_length;
            units.truncate(state.max_string_length);
            trailer = format!(
                "... {remaining} more character{}",
                if remaining > 1 { "s" } else { "" }
            );
        }
        if units.len() > INSPECT_MIN_LINE_WIDTH
            && units.len() + state.indentation + 4 > state.break_length
        {
            // Split after each line break.
            let mut lines = Vec::new();
            let mut start = 0;
            for (index, unit) in units.iter().enumerate() {
                if *unit == 0x0a {
                    lines.push(state.stylize("string", inspect_quote(&units[start..=index])));
                    start = index + 1;
                }
            }
            if start < units.len() {
                lines.push(state.stylize("string", inspect_quote(&units[start..])));
            }
            if lines.len() > 1 {
                let separator = format!(" +\n{}", " ".repeat(state.indentation + 2));
                return lines.join(&separator) + &trailer;
            }
        }
        state.stylize("string", inspect_quote(&units)) + &trailer
    }

    fn inspect_promise(
        &mut self,
        state: &mut InspectState<'_>,
        handle: u32,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        let identity = InspectIdentity::Promise(handle);
        if state.seen.contains(&identity) {
            let index = state.circular_index(identity);
            return Ok(format!("[Circular *{index}]"));
        }
        if recurse_times > state.depth {
            return Ok("[Promise]".to_string());
        }
        // An earlier hook can settle a promise after the formatter's initial
        // reachable walk. Observe the value again at the point it is shown.
        if self.active_inline_callback_context_label.is_some() {
            self.console_observe_reachable_value_in_module(state.module, &Value::Promise(handle))?;
        }
        let recurse_times = recurse_times + 1;
        state.seen.push(identity);
        state.current_depth = recurse_times;
        let settled = self
            .promise_store
            .get(crate::promise_model::PromiseHandle(handle))
            .ok()
            .map(|record| record.state.clone());
        let entry = match settled {
            Some(crate::promise_model::PromiseState::Fulfilled(value)) => {
                let value = self.js_value_to_value(&value);
                state.indentation += 2;
                let rendered = self.inspect_value(state, &value, recurse_times);
                state.indentation -= 2;
                rendered?
            }
            Some(crate::promise_model::PromiseState::Rejected(reason)) => {
                let reason = self.js_value_to_value(&reason);
                state.indentation += 2;
                let rendered = self.inspect_value(state, &reason, recurse_times);
                state.indentation -= 2;
                format!("<rejected> {}", rendered?)
            }
            _ => "<pending>".to_string(),
        };
        state.seen.pop();
        let base = match state.circular.iter().position(|seen| *seen == identity) {
            Some(index) => format!("<ref *{}>", index + 1),
            None => String::new(),
        };
        Ok(Self::reduce_to_single_string(
            state,
            vec![entry],
            &base,
            ("Promise {".to_string(), "}"),
            EntryKind::Object,
            recurse_times,
            &[],
        ))
    }

    fn inspect_proxy(
        &mut self,
        state: &mut InspectState<'_>,
        proxy_id: ObjectId,
        callable_target: Option<Value>,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        let Some((target_id, handler, revoked)) = self.proxy_record(proxy_id)? else {
            return Ok("[Proxy]".to_string());
        };
        if revoked {
            return Ok("<Revoked Proxy>".to_string());
        }
        let identity = InspectIdentity::Object(proxy_id.0);
        if state.seen.contains(&identity) {
            let index = state.circular_index(identity);
            return Ok(format!("[Circular *{index}]"));
        }
        if recurse_times > state.depth {
            return Ok("Proxy [Array]".to_string());
        }
        let recurse_times = recurse_times + 1;
        state.seen.push(identity);
        state.current_depth = recurse_times;
        let target = callable_target.unwrap_or(Value::Object(target_id));
        state.indentation += 2;
        let rendered_pair =
            self.inspect_value(state, &target, recurse_times)
                .and_then(|rendered_target| {
                    self.inspect_value(state, &handler, recurse_times)
                        .map(|rendered_handler| vec![rendered_target, rendered_handler])
                });
        state.indentation -= 2;
        state.seen.pop();
        let entries = rendered_pair?;
        let base = match state.circular.iter().position(|seen| *seen == identity) {
            Some(index) => format!("<ref *{}>", index + 1),
            None => String::new(),
        };
        Ok(Self::reduce_to_single_string(
            state,
            entries,
            &base,
            ("Proxy [".to_string(), "]"),
            EntryKind::Array,
            recurse_times,
            &[],
        ))
    }

    fn sort_inspect_entries(
        &mut self,
        state: &InspectState<'_>,
        entries: &mut [String],
    ) -> Result<(), InterpreterError> {
        if entries.len() <= 1 {
            return Ok(());
        }
        match &state.sorted {
            InspectSort::None => Ok(()),
            InspectSort::Lexical => {
                entries.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
                Ok(())
            }
            InspectSort::Custom(comparator) => {
                let Some(module) = state.module else {
                    return Ok(());
                };
                let comparator = comparator.clone();
                let len = entries.len();
                let mut width = 1usize;
                while width < len {
                    let mut left = 0usize;
                    while left < len {
                        let mid = (left + width).min(len);
                        let right = (left + 2 * width).min(len);
                        if mid < right {
                            let mut merged = Vec::with_capacity(right - left);
                            let mut i = left;
                            let mut j = mid;
                            while i < mid && j < right {
                                self.json_charge_work()?;
                                let context = self.json_parse_context_label()?;
                                let (result, label) = self
                                    .invoke_inline_method_call_with_argument_label(
                                        Some(module),
                                        comparator.clone(),
                                        Value::Undefined,
                                        vec![
                                            Value::str(entries[i].as_str()),
                                            Value::str(entries[j].as_str()),
                                        ],
                                        Some(context),
                                    )?;
                                self.json_observe_label(label)?;
                                self.console_observe_reachable_value_in_module(
                                    Some(module),
                                    &result,
                                )?;
                                let primitive =
                                    self.object_to_number_primitive(Some(module), result)?;
                                self.observe_scoped_callback_result()?;
                                let order = match primitive {
                                    Value::Int(n) => n as f64,
                                    Value::Float(f) => f.inner(),
                                    Value::Bool(b) => f64::from(u8::from(b)),
                                    Value::Null => 0.0,
                                    Value::Undefined => f64::NAN,
                                    Value::Str(s) => super::primitive_conversion::string_number(&s),
                                    Value::BigInt(_) => {
                                        return Err(InterpreterError::TypeError {
                                            expected: "number".to_string(),
                                            got: "bigint".to_string(),
                                        });
                                    }
                                    Value::Symbol(_) => {
                                        return Err(InterpreterError::TypeError {
                                            expected: "number".to_string(),
                                            got: "symbol".to_string(),
                                        });
                                    }
                                    _ => f64::NAN,
                                };
                                if order > 0.0 {
                                    merged.push(entries[j].clone());
                                    j += 1;
                                } else {
                                    merged.push(entries[i].clone());
                                    i += 1;
                                }
                            }
                            while i < mid {
                                merged.push(entries[i].clone());
                                i += 1;
                            }
                            while j < right {
                                merged.push(entries[j].clone());
                                j += 1;
                            }
                            for (offset, item) in merged.into_iter().enumerate() {
                                entries[left + offset] = item;
                            }
                        }
                        left += 2 * width;
                    }
                    width *= 2;
                }
                Ok(())
            }
        }
    }

    /// Node's `getFunctionBase` plus the function's own enumerable
    /// properties.
    fn inspect_function(
        &mut self,
        state: &mut InspectState<'_>,
        value: &Value,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        // Node formats a proxy as its target (showProxy is off), a revoked
        // one as <Revoked Proxy> (bd-9vouw.132).
        if let Value::BuiltinFunction(builtin) = value
            && builtin.kind == BuiltinFunctionKind::CallableProxy
        {
            let proxy = Self::callable_proxy_record_id(builtin)?;
            if state.show_proxy {
                let target = self.proxy_call_target(proxy);
                return self.inspect_proxy(state, proxy, target, recurse_times);
            }
            if matches!(self.proxy_record(proxy)?, Some((_, _, true))) {
                return Ok("<Revoked Proxy>".to_string());
            }
            if let Some(target) = self.proxy_call_target(proxy) {
                return self.inspect_function(state, &target, recurse_times);
            }
        }
        let kind = match value {
            Value::GeneratorFunction(_) => "GeneratorFunction",
            Value::AsyncFunction(_) => "AsyncFunction",
            Value::AsyncGeneratorFunction(_) => "AsyncGeneratorFunction",
            _ => "Function",
        };
        let name = self.inspect_function_name(state.module, value);
        // A class prints as Node's getClassBase does: `[class A]`,
        // `[class B extends A]` (bd-9vouw.442); its source text tells it from
        // a function, as in Node.
        let is_class = self
            .function_source_text(state.module, value)
            .is_some_and(|text| text.starts_with("class") && text.ends_with('}'));
        let base = if is_class {
            let mut base = if name.is_empty() {
                "class (anonymous)".to_string()
            } else {
                format!("class {name}")
            };
            if let Some(module) = state.module
                && let Some(parent) = self.derived_constructor_parent(module, value)
            {
                let parent_name = self.inspect_function_name(state.module, &parent);
                if !parent_name.is_empty() {
                    base.push_str(" extends ");
                    base.push_str(&parent_name);
                }
            }
            state.stylize("special", format!("[{base}]"))
        } else if name.is_empty() {
            state.stylize("special", format!("[{kind} (anonymous)]"))
        } else {
            state.stylize("special", format!("[{kind}: {name}]"))
        };
        let identity = match value {
            Value::Function(index) => InspectIdentity::Function(*index),
            Value::Closure(id)
            | Value::GeneratorFunction(id)
            | Value::AsyncFunction(id)
            | Value::AsyncGeneratorFunction(id) => InspectIdentity::Closure(*id),
            _ => return Ok(base),
        };
        let Some(module) = state.module else {
            return Ok(base);
        };
        let backing = self
            .function_own_property_key(module, value)?
            .and_then(|key| self.function_prototypes.get(&key).copied());
        let Some(backing) = backing else {
            return Ok(base);
        };
        let properties: Vec<_> = self
            .inspect_own_properties(backing, state.show_hidden)
            .into_iter()
            .filter(|(key, _, _)| state.show_hidden || key.text() != Some("prototype"))
            .collect();
        if properties.is_empty() {
            return Ok(base);
        }
        if self.active_inline_callback_context_label.is_some() {
            if let Some(mutation_label) = self.object_mutation_labels.get(&backing).cloned() {
                self.json_observe_label(mutation_label)?;
            }
            for (key, property, _) in &properties {
                let prop_label = match key {
                    InspectKey::String(name) => self.own_stored_runtime_property_label(
                        backing,
                        &RuntimePropertyKey::String(name.clone()),
                    ),
                    InspectKey::Symbol(symbol, _) => self.own_stored_runtime_property_label(
                        backing,
                        &RuntimePropertyKey::Symbol(*symbol),
                    ),
                };
                if prop_label != Label::Public {
                    self.json_observe_label(prop_label)?;
                }
                if let InspectProperty::Data(val) = property {
                    self.console_observe_reachable_value_in_module(state.module, val)?;
                }
            }
        }
        if state.seen.contains(&identity) {
            let index = state.circular_index(identity);
            return Ok(state.stylize("special", format!("[Circular *{index}]")));
        }
        if recurse_times > state.depth {
            return Ok(state.stylize("special", "[Function]".to_string()));
        }
        let recurse_times = recurse_times + 1;
        state.seen.push(identity);
        state.current_depth = recurse_times;
        let mut output = Vec::with_capacity(properties.len());
        for (key, property, enumerable) in properties {
            output.push(self.inspect_property(
                state,
                value.clone(),
                &key,
                property,
                enumerable,
                recurse_times,
            )?);
        }
        self.sort_inspect_entries(state, &mut output)?;
        state.seen.pop();
        let base = match state.circular.iter().position(|seen| *seen == identity) {
            Some(index) => format!(
                "{} {base}",
                state.stylize("special", format!("<ref *{}>", index + 1))
            ),
            None => base,
        };
        Ok(Self::reduce_to_single_string(
            state,
            output,
            &base,
            ("{".to_string(), "}"),
            EntryKind::Object,
            recurse_times,
            &[],
        ))
    }

    /// `Function.prototype.toString` (ES2024 20.2.3.5): a user function,
    /// arrow, method or class answers its source text as written
    /// (bd-9vouw.184); built-ins, bound functions and a function whose text
    /// was not recorded answer the NativeFunction form
    /// (`function name() { [native code] }`).
    pub(super) fn function_native_source_text(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> String {
        if let Some(text) = self.function_source_text(module, value) {
            return text;
        }
        if let Value::BuiltinFunction(builtin) = value
            && builtin.kind == BuiltinFunctionKind::BoundFunction
        {
            return "function () { [native code] }".to_string();
        }
        let name = self.inspect_function_name(module, value);
        if name.is_empty() {
            "function () { [native code] }".to_string()
        } else {
            format!("function {name}() {{ [native code] }}")
        }
    }

    /// The source text the module that compiled `value` recorded for it
    /// (Ir3Module::function_sources), if `value` is a user function.
    fn function_source_text(&self, module: Option<&Ir3Module>, value: &Value) -> Option<String> {
        let module = module?;
        let (index, owner) = match value {
            Value::Function(index) => (*index, None),
            Value::Closure(id)
            | Value::GeneratorFunction(id)
            | Value::AsyncFunction(id)
            | Value::AsyncGeneratorFunction(id) => (
                self.closure_function_index(*id).ok()?,
                self.foreign_closure_module(value, module).ok().flatten(),
            ),
            _ => return None,
        };
        let owner = owner.as_deref().unwrap_or(module);
        // Authenticated runtime factories retain exact source ranges for
        // their internal accessor audit, never for guest-visible toString.
        // Legacy facades still carry no source metadata. Resolve foreign
        // closure ownership before this check, just as for user source below.
        if owner
            .header
            .source_label
            .starts_with("\0franken-engine/native-")
        {
            return None;
        }
        owner
            .function_sources
            .get(&index)
            .map(|text| text.as_str().to_string())
    }

    /// `fn.name` without running guest code.
    fn inspect_function_name(&self, module: Option<&Ir3Module>, value: &Value) -> String {
        match value {
            Value::BuiltinFunction(builtin) => match builtin.kind {
                BuiltinFunctionKind::BoundFunction => {
                    let target = self
                        .bound_function_parts(builtin)
                        .map(|parts| parts.0)
                        .unwrap_or(Value::Undefined);
                    format!("bound {}", self.inspect_function_name(module, &target))
                }
                BuiltinFunctionKind::StandardConstructor => {
                    Self::standard_constructor_name(builtin)
                        .unwrap_or_default()
                        .to_string()
                }
                // The built-in's `name` (bd-9vouw.177): symbol-keyed methods
                // read `[Symbol.match]`, a promise's resolving functions are
                // anonymous.
                _ => builtin.spec_name().to_string(),
            },
            Value::Function(index) => module
                .and_then(|module| Self::function_name_or_length(module, *index, "name"))
                .map(|name| self.value_to_string(&name))
                .unwrap_or_default(),
            Value::Closure(id)
            | Value::GeneratorFunction(id)
            | Value::AsyncFunction(id)
            | Value::AsyncGeneratorFunction(id) => {
                if let Some(metadata) = self.closure_method_metadata.get(id) {
                    return metadata.name.to_string();
                }
                let Some(module) = module else {
                    return String::new();
                };
                let owner = self.foreign_closure_module(value, module).ok().flatten();
                self.closure_function_index(*id)
                    .ok()
                    .and_then(|index| {
                        Self::function_name_or_length(
                            owner.as_deref().unwrap_or(module),
                            index,
                            "name",
                        )
                    })
                    .map(|name| self.value_to_string(&name))
                    .unwrap_or_default()
            }
            _ => String::new(),
        }
    }

    /// Own properties in `[[OwnPropertyKeys]]` order, without the engine's
    /// internal slots. When `show_hidden` is true, non-enumerable own
    /// properties are included with `enumerable = false`.
    fn inspect_own_properties(
        &self,
        id: ObjectId,
        show_hidden: bool,
    ) -> Vec<(InspectKey, InspectProperty, bool)> {
        let mut properties: Vec<_> = self
            .inspect_own_string_properties_filtered(id, show_hidden)
            .into_iter()
            .map(|(key, property, enumerable)| (InspectKey::String(key), property, enumerable))
            .collect();
        let Some(object) = self.heap.get(id.0 as usize) else {
            return properties;
        };
        for symbol in object
            .properties
            .baseline_symbol_key_order()
            .iter()
            .copied()
        {
            let key = RuntimePropertyKey::Symbol(engine_symbol_id(symbol));
            let enumerable = !object
                .property_attributes()
                .and_then(|attributes| attributes.get(&key))
                .is_some_and(|attributes| !attributes.enumerable);
            if !enumerable && !show_hidden {
                continue;
            }
            let property = match object.properties.baseline_symbol_property(symbol) {
                Some(BaselineSymbolProperty::Data(value)) => InspectProperty::Data(value.clone()),
                Some(BaselineSymbolProperty::Accessor { get, set }) => {
                    match (get.clone(), set.is_some()) {
                        (Some(getter), true) => InspectProperty::GetterSetter(Some(getter)),
                        (None, true) => InspectProperty::Setter,
                        (Some(getter), false) => InspectProperty::Getter(Some(getter)),
                        (None, false) => InspectProperty::Getter(None),
                    }
                }
                None => continue,
            };
            let symbol_id = engine_symbol_id(symbol);
            let name = format!("[{}]", self.symbol_display_string(symbol_id));
            properties.push((InspectKey::Symbol(symbol_id, name), property, enumerable));
        }
        properties
    }

    fn inspect_own_string_properties(&self, id: ObjectId) -> Vec<(JsString, InspectProperty)> {
        self.inspect_own_string_properties_filtered(id, false)
            .into_iter()
            .map(|(key, property, _)| (key, property))
            .collect()
    }

    fn inspect_own_string_properties_filtered(
        &self,
        id: ObjectId,
        show_hidden: bool,
    ) -> Vec<(JsString, InspectProperty, bool)> {
        let Some(object) = self.heap.get(id.0 as usize) else {
            return Vec::new();
        };
        let internal = self.inspect_internal_type(id);
        let hidden: &[&str] = match internal.as_deref() {
            _ if object.typed_array.is_some() => &[
                "length",
                "byteLength",
                "byteOffset",
                "buffer",
                "BYTES_PER_ELEMENT",
            ],
            Some("RegExp") => &["lastIndex"],
            _ => &[],
        };
        object
            .properties
            .exact_keys()
            .into_iter()
            .filter(|key| {
                // Date stores its value privately; even the former storage
                // key is now an ordinary guest property that inspection shows.
                !(internal.as_deref().is_some_and(|kind| kind != "Date")
                    && key.as_str().is_some_and(|text| {
                        text.starts_with("__") || (!show_hidden && hidden.contains(&text))
                    }))
            })
            .filter_map(|key| {
                let enumerable = self.ordinary_own_string_key_is_enumerable(id, &key);
                if !enumerable && !show_hidden {
                    return None;
                }
                let property = match object.properties.get_exact(&key)? {
                    Value::Accessor { get, set } => {
                        match (get.as_ref().map(|v| Value::clone(v)), set.is_some()) {
                            (Some(getter), true) => InspectProperty::GetterSetter(Some(getter)),
                            (None, true) => InspectProperty::Setter,
                            (Some(getter), false) => InspectProperty::Getter(Some(getter)),
                            (None, false) => InspectProperty::Getter(None),
                        }
                    }
                    value => InspectProperty::Data(value.clone()),
                };
                Some((key, property, enumerable))
            })
            .collect()
    }

    /// The engine's brand of a native object (Map, Set, Date, ...). Guest
    /// data can carry a `__type` field (a common JSON discriminator); it is
    /// ordinary data, never the brand (bd-9vouw.150). Map, Set and Date must
    /// also have their storage slot.
    pub(super) fn inspect_internal_type(&self, id: ObjectId) -> Option<String> {
        let object = self.heap.get(id.0 as usize)?;
        let kind = object.brand()?.to_string();
        let native = match kind.as_str() {
            "Map" => self.collection_storage_id(id, "Map").is_some(),
            "Set" => self.collection_storage_id(id, "Set").is_some(),
            "Date" => object.has_date_value(),
            "RegExp"
            | "WeakMap"
            | "WeakSet"
            | PROXY_TYPE_TAG
            | TIMER_HANDLE_TIMEOUT_TYPE
            | TIMER_HANDLE_IMMEDIATE_TYPE
            | TIMERS_PROMISES_INTERVAL_TYPE => true,
            _ => object.typed_array.is_some() || object.array_buffer.is_some(),
        };
        native.then_some(kind)
    }

    fn inspect_array_length(&self, id: ObjectId) -> usize {
        match self
            .heap
            .get(id.0 as usize)
            .and_then(|object| object.properties.get("length"))
        {
            Some(Value::Int(length)) => usize::try_from(*length).unwrap_or(0),
            Some(Value::Float(length)) => length.inner().max(0.0) as usize,
            _ => 0,
        }
    }

    fn inspect_date_time(&self, id: ObjectId) -> Option<f64> {
        if self.inspect_internal_type(id).as_deref() != Some("Date") {
            return None;
        }
        self.heap.get(id.0 as usize).and_then(HeapObject::date_time)
    }

    fn inspect_iso_date(time: f64) -> String {
        use super::date_math::*;
        let year = year_from_time(time);
        let year_text = if (0.0..=9999.0).contains(&year) {
            format!("{:04}", year as i64)
        } else {
            format!(
                "{}{:06}",
                if year < 0.0 { '-' } else { '+' },
                year.abs() as i64
            )
        };
        format!(
            "{year_text}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            month_from_time(time) as i64 + 1,
            date_from_time(time) as i64,
            hour(time) as i64,
            minute(time) as i64,
            second(time) as i64,
            millisecond(time) as i64
        )
    }

    /// Node's `getConstructorName` without `instanceof`: the name of the
    /// first named `constructor` function on the prototype chain above the
    /// object itself; `None` when the chain ends without one.
    fn inspect_constructor_name(&self, module: Option<&Ir3Module>, id: ObjectId) -> Option<String> {
        let reverse_builtin = |candidate: ObjectId| {
            self.builtin_prototypes
                .iter()
                .find(|(_, prototype)| **prototype == candidate)
                .map(|(name, _)| name.clone())
        };
        let object = self.heap.get(id.0 as usize)?;
        let mut current = if object.prototype.is_some() || object.is_null_prototype {
            object.prototype
        } else if object.is_array {
            return Some("Array".to_string());
        } else {
            return Some("Object".to_string());
        };
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let prototype_id = current?;
            if let Some(name) = reverse_builtin(prototype_id) {
                return Some(name);
            }
            let prototype = self.heap.get(prototype_id.0 as usize)?;
            if let Some(constructor) = prototype.properties.get("constructor") {
                let name = self.inspect_function_name(module, constructor);
                if !name.is_empty() {
                    return Some(name);
                }
            }
            current = if prototype.prototype.is_some() || prototype.is_null_prototype {
                prototype.prototype
            } else {
                return Some("Object".to_string());
            };
        }
        None
    }

    pub(super) fn inspect_is_error(&self, id: ObjectId) -> bool {
        self.heap
            .get(id.0 as usize)
            .is_some_and(|object| object.error_data().is_some())
    }

    fn inspect_object(
        &mut self,
        state: &mut InspectState<'_>,
        id: ObjectId,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        if state.show_proxy && self.proxy_record(id)?.is_some() {
            return self.inspect_proxy(state, id, None, recurse_times);
        }
        let mut id = id;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            match self.proxy_record(id) {
                Ok(Some((_, _, true))) => return Ok("<Revoked Proxy>".to_string()),
                Ok(Some((target, _, false))) => {
                    if let Some(original) = self.proxy_original_target(id) {
                        return self.inspect_ordinary_value(state, &original, recurse_times);
                    }
                    id = target;
                }
                _ => break,
            }
        }
        self.console_observe_shown_object(id)?;
        let identity = InspectIdentity::Object(id.0);
        if state.seen.contains(&identity) {
            let index = state.circular_index(identity);
            return Ok(state.stylize("special", format!("[Circular *{index}]")));
        }
        let Some(object) = self.heap.get(id.0 as usize) else {
            return Ok("[Object]".to_string());
        };
        let is_array = object.is_array;
        let typed_array = object.typed_array.as_deref().cloned();
        let array_buffer = object.array_buffer.is_some();
        let constructor = self.inspect_constructor_name(state.module, id);
        let internal = self.inspect_internal_type(id);
        let mut properties = self.inspect_own_properties(id, state.show_hidden);

        let mut base = String::new();
        let mut entries: Vec<String> = Vec::new();
        let mut entry_kind = EntryKind::Object;
        let mut numeric: Vec<bool> = Vec::new();
        let braces: (String, &str);

        enum Body {
            Array(usize),
            Typed(TypedArrayView),
            Map,
            Set,
            Weak,
            Plain,
        }
        let body;

        if is_array {
            let length = self.inspect_array_length(id);
            properties.retain(|(key, _, _)| {
                !key.text()
                    .and_then(|text| {
                        text.parse::<usize>()
                            .ok()
                            .filter(|index| index.to_string() == text)
                    })
                    .is_some_and(|index| index < length)
            });
            let prefix = if constructor.as_deref() != Some("Array") {
                inspect_prefix(constructor.as_deref(), "", "Array", &format!("({length})"))
            } else {
                String::new()
            };
            if length == 0 && properties.is_empty() {
                return Ok(format!("{prefix}[]"));
            }
            braces = (format!("{prefix}["), "]");
            entry_kind = EntryKind::Array;
            body = Body::Array(length);
        } else if let Some(view) = typed_array {
            if view.is_buffer {
                return self.inspect_buffer(&view);
            }
            let length = view.length;
            properties.retain(|(key, _, _)| {
                !key.text()
                    .and_then(|text| text.parse::<usize>().ok())
                    .is_some_and(|index| index < length)
            });
            // The engine does not link typed arrays to their constructor's
            // prototype, so the chain only reaches Object.prototype.
            let name = view.kind.type_name();
            let constructor = match constructor.as_deref() {
                None | Some("Object") => name,
                Some(other) => other,
            };
            let prefix = inspect_prefix(Some(constructor), "", name, &format!("({length})"));
            if length == 0 && properties.is_empty() {
                return Ok(format!("{prefix}[]"));
            }
            braces = (format!("{prefix}["), "]");
            entry_kind = EntryKind::Array;
            body = Body::Typed(view);
        } else if array_buffer {
            return self.inspect_array_buffer(state, id, recurse_times);
        } else if matches!(internal.as_deref(), Some("Map" | "Set")) {
            let is_map = internal.as_deref() == Some("Map");
            let size = if is_map {
                self.collection_storage_id(id, "Map")
            } else {
                self.collection_storage_id(id, "Set")
            }
            .and_then(|storage| self.heap.get(storage.0 as usize))
            .map_or(0, |storage| storage.properties.len());
            let fallback = if is_map { "Map" } else { "Set" };
            let prefix = inspect_prefix(constructor.as_deref(), "", fallback, &format!("({size})"));
            if size == 0 && properties.is_empty() {
                return Ok(format!("{prefix}{{}}"));
            }
            braces = (format!("{prefix}{{"), "}");
            body = if is_map { Body::Map } else { Body::Set };
        } else if matches!(internal.as_deref(), Some("WeakMap" | "WeakSet")) {
            let fallback = internal.as_deref().unwrap_or("WeakMap");
            braces = (
                format!(
                    "{}{{",
                    inspect_prefix(constructor.as_deref(), "", fallback, "")
                ),
                "}",
            );
            body = Body::Weak;
        } else if let Some(time) = self.inspect_date_time(id) {
            let text = state.stylize(
                "date",
                if time.is_finite() {
                    Self::inspect_iso_date(time)
                } else {
                    "Invalid Date".to_string()
                },
            );
            if properties.is_empty() {
                return Ok(text);
            }
            base = text;
            braces = ("{".to_string(), "}");
            body = Body::Plain;
        } else if let Some(primitive) = self.primitive_wrapper_value(id).cloned() {
            // Node: `[Number: 3]`, `[String: 'ab']`, `[Boolean: false]`,
            // `[BigInt: 1n]`, `[Symbol: Symbol(q)]` (bd-9vouw.73).
            let type_name = match &primitive {
                Value::Bool(_) => "Boolean",
                Value::Int(_) | Value::Float(_) => "Number",
                Value::Str(_) => "String",
                Value::BigInt(_) => "BigInt",
                _ => "Symbol",
            };
            let shown = match &primitive {
                Value::Str(text) => Self::inspect_string(state, text),
                Value::BigInt(digits) => format!("{digits}n"),
                other => self.value_to_string(other),
            };
            let text = format!("[{type_name}: {shown}]");
            if properties.is_empty() {
                return Ok(text);
            }
            base = text;
            braces = ("{".to_string(), "}");
            body = Body::Plain;
        } else if internal.as_deref() == Some("RegExp") {
            let text = state.stylize("regexp", self.inspect_regexp_source(id));
            if properties.is_empty() || recurse_times > state.depth {
                return Ok(text);
            }
            base = text;
            braces = ("{".to_string(), "}");
            body = Body::Plain;
        } else if self.inspect_is_error(id) {
            let text = self.inspect_error(state, id, constructor.as_deref(), &mut properties);
            if properties.is_empty() {
                return Ok(text);
            }
            base = text;
            braces = ("{".to_string(), "}");
            body = Body::Plain;
        } else {
            let prefix = match constructor.as_deref() {
                Some("Object") => String::new(),
                other => inspect_prefix(other, "", "Object", ""),
            };
            if properties.is_empty() {
                return Ok(format!("{prefix}{{}}"));
            }
            braces = (format!("{prefix}{{"), "}");
            body = Body::Plain;
        }

        if recurse_times > state.depth {
            let name = match (constructor.as_deref(), &body) {
                (_, Body::Array(_)) if constructor.as_deref() == Some("Array") => {
                    "Array".to_string()
                }
                (Some(name), _) => name.to_string(),
                (None, _) => "Object: null prototype".to_string(),
            };
            return Ok(state.stylize("special", format!("[{name}]")));
        }
        let recurse_times = recurse_times + 1;
        state.seen.push(identity);
        state.current_depth = recurse_times;

        match body {
            Body::Array(length) => {
                // Node's formatArray / formatSpecialArray: walk the present
                // indices, one `<n empty items>` entry per run of holes, at
                // most 100 entries.
                let indices: Vec<usize> = self
                    .heap
                    .get(id.0 as usize)
                    .map(|object| {
                        object
                            .properties
                            .exact_keys()
                            .into_iter()
                            .filter_map(|key| {
                                let text = key.as_str()?;
                                let index = text.parse::<usize>().ok()?;
                                (index < length && index.to_string() == text).then_some(index)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut index = 0;
                for present in indices {
                    if entries.len() >= state.max_array_length {
                        break;
                    }
                    if present != index {
                        entries.push(empty_items(present - index));
                        index = present;
                        if entries.len() == state.max_array_length {
                            break;
                        }
                    }
                    let element = self
                        .array_index_value(id, present)?
                        .unwrap_or(Value::Undefined);
                    state.indentation += 2;
                    let rendered = self.inspect_value(state, &element, recurse_times);
                    state.indentation -= 2;
                    entries.push(rendered?);
                    index += 1;
                }
                let remaining = length - index.min(length);
                if entries.len() != state.max_array_length {
                    if remaining > 0 {
                        entries.push(empty_items(remaining));
                    }
                } else if remaining > 0 {
                    entries.push(more_items(remaining));
                }
                // Columns are right-aligned only when every slot up to the
                // entry count holds a number (Node checks `value[i]`).
                for slot in 0..entries.len() {
                    let element = if slot < length {
                        self.array_index_value(id, slot)?
                    } else {
                        None
                    };
                    numeric.push(matches!(
                        element,
                        Some(Value::Int(_) | Value::Float(_) | Value::BigInt(_))
                    ));
                }
            }
            Body::Typed(view) => {
                let length = view.length;
                let shown = length.min(state.max_array_length);
                for index in 0..shown {
                    let element = self
                        .array_index_value(id, index)?
                        .unwrap_or(Value::Undefined);
                    entries.push(self.inspect_value(state, &element, recurse_times)?);
                    numeric.push(true);
                }
                if shown < length {
                    entries.push(more_items(length - shown));
                    numeric.push(true);
                }
            }
            Body::Map => {
                let storage = self.collection_storage_id(id, "Map");
                let pairs: Vec<(Value, Value)> = storage
                    .and_then(|storage| self.heap.get(storage.0 as usize))
                    .map(|storage| {
                        storage
                            .properties
                            .iter()
                            .map(|(repr, value)| {
                                (Self::collection_key_from_repr(repr), value.clone())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let total = pairs.len();
                state.indentation += 2;
                for (key, value) in pairs.into_iter().take(state.max_array_length) {
                    let key = self.inspect_value(state, &key, recurse_times);
                    let value = key.and_then(|key| {
                        self.inspect_value(state, &value, recurse_times)
                            .map(|value| format!("{key} => {value}"))
                    });
                    match value {
                        Ok(entry) => entries.push(entry),
                        Err(error) => {
                            state.indentation -= 2;
                            return Err(error);
                        }
                    }
                }
                state.indentation -= 2;
                self.sort_inspect_entries(state, &mut entries)?;
                if total > state.max_array_length {
                    entries.push(more_items(total - state.max_array_length));
                }
            }
            Body::Set => {
                let storage = self.collection_storage_id(id, "Set");
                let values: Vec<Value> = storage
                    .and_then(|storage| self.heap.get(storage.0 as usize))
                    .map(|storage| storage.properties.values().cloned().collect())
                    .unwrap_or_default();
                let total = values.len();
                state.indentation += 2;
                for value in values.into_iter().take(state.max_array_length) {
                    match self.inspect_value(state, &value, recurse_times) {
                        Ok(entry) => entries.push(entry),
                        Err(error) => {
                            state.indentation -= 2;
                            return Err(error);
                        }
                    }
                }
                state.indentation -= 2;
                self.sort_inspect_entries(state, &mut entries)?;
                if total > state.max_array_length {
                    entries.push(more_items(total - state.max_array_length));
                }
            }
            Body::Weak => entries.push("<items unknown>".to_string()),
            Body::Plain => {}
        }
        let property_start = entries.len();
        for (key, property, enumerable) in properties {
            let entry = self.inspect_property(
                state,
                Value::Object(id),
                &key,
                property,
                enumerable,
                recurse_times,
            )?;
            entries.push(entry);
        }
        self.sort_inspect_entries(state, &mut entries[property_start..])?;
        state.seen.pop();
        if let Some(index) = state.circular.iter().position(|seen| *seen == identity) {
            let reference = state.stylize("special", format!("<ref *{}>", index + 1));
            base = if base.is_empty() {
                reference
            } else {
                format!("{reference} {base}")
            };
        }
        let rendered = Self::reduce_to_single_string(
            state,
            entries,
            &base,
            braces,
            entry_kind,
            recurse_times,
            &numeric,
        );
        let spent = state.level_budget.entry(state.indentation).or_insert(0);
        *spent += rendered.len();
        if *spent > INSPECT_LEVEL_BUDGET {
            state.depth = -1;
        }
        Ok(rendered)
    }

    fn inspect_property(
        &mut self,
        state: &mut InspectState<'_>,
        receiver: Value,
        key: &InspectKey,
        property: InspectProperty,
        enumerable: bool,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        let rendered = match property {
            InspectProperty::Data(value) => {
                state.indentation += 2;
                let rendered = self.inspect_value(state, &value, recurse_times);
                state.indentation -= 2;
                rendered?
            }
            InspectProperty::Getter(getter) => {
                if matches!(state.getters, InspectGetters::All | InspectGetters::GetOnly)
                    && let Some(getter) = getter
                    && state.module.is_some()
                {
                    self.inspect_getter_value(state, receiver, getter, "Getter", recurse_times)?
                } else {
                    state.stylize("special", "[Getter]".to_string())
                }
            }
            InspectProperty::Setter => state.stylize("special", "[Setter]".to_string()),
            InspectProperty::GetterSetter(getter) => {
                if matches!(state.getters, InspectGetters::All | InspectGetters::SetOnly)
                    && let Some(getter) = getter
                    && state.module.is_some()
                {
                    self.inspect_getter_value(
                        state,
                        receiver,
                        getter,
                        "Getter/Setter",
                        recurse_times,
                    )?
                } else {
                    state.stylize("special", "[Getter/Setter]".to_string())
                }
            }
        };
        let name = match key {
            InspectKey::Symbol(_, name) => name.clone(),
            InspectKey::String(key) => {
                let rendered_key = inspect_key_name(key);
                if enumerable {
                    rendered_key
                } else if rendered_key.starts_with('[') && rendered_key.ends_with(']') {
                    rendered_key
                } else {
                    format!("[{rendered_key}]")
                }
            }
        };
        Ok(format!("{name}: {rendered}"))
    }

    fn inspect_getter_value(
        &mut self,
        state: &mut InspectState<'_>,
        receiver: Value,
        getter: Value,
        label_name: &str,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        let Some(module) = state.module else {
            return Ok(state.stylize("special", format!("[{label_name}]")));
        };
        let max = self.config.max_call_depth.min(NATIVE_STACK_WINDOW_DEPTH);
        if state.custom_depth >= max {
            return Err(InterpreterError::StackOverflow {
                depth: state.custom_depth.saturating_add(1),
                max,
            });
        }
        self.json_charge_work()?;
        let context = self.json_parse_context_label()?;
        state.custom_depth += 1;
        let call_outcome = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            getter,
            receiver,
            Vec::new(),
            Some(context),
        );
        match call_outcome {
            Ok((val, label)) => {
                if let Err(err) = self.json_observe_label(label).and_then(|()| {
                    self.console_observe_reachable_value_in_module(state.module, &val)
                }) {
                    state.custom_depth -= 1;
                    return Err(err);
                }
                let is_obj = val.is_object_like();
                state.indentation += 2;
                let rendered = self.inspect_value(state, &val, recurse_times);
                state.indentation -= 2;
                state.custom_depth -= 1;
                let rendered = rendered?;
                if is_obj {
                    Ok(format!(
                        "{} {rendered}",
                        state.stylize("special", format!("[{label_name}]"))
                    ))
                } else if state.color_styles.is_some() {
                    Ok(format!(
                        "{}{rendered}{}",
                        state.stylize("special", format!("[{label_name}: ")),
                        state.stylize("special", "]".to_string())
                    ))
                } else {
                    Ok(format!("[{label_name}: {rendered}]"))
                }
            }
            Err(InterpreterError::UncaughtException { value: err_text }) => {
                let (err_val, exc_label) = match self.take_pending_exception_slot() {
                    Some((val, label)) => (val, label),
                    None => {
                        let old_bytes = Self::estimate_label_bytes(&self.pending_exception_label);
                        let label =
                            std::mem::replace(&mut self.pending_exception_label, Label::Public);
                        let new_bytes = Self::estimate_label_bytes(&self.pending_exception_label);
                        let _ = self.apply_memory_component_delta(old_bytes, new_bytes);
                        (Value::str(err_text), label)
                    }
                };
                if let Err(err) = self.json_observe_label(exc_label).and_then(|()| {
                    self.console_observe_reachable_value_in_module(state.module, &err_val)
                }) {
                    state.custom_depth -= 1;
                    return Err(err);
                }
                state.indentation += 2;
                let rendered = self.inspect_value(state, &err_val, recurse_times);
                state.indentation -= 2;
                state.custom_depth -= 1;
                let rendered = rendered?;
                Ok(format!("[{label_name}: <Inspection threw ({rendered})>]"))
            }
            Err(error) if Self::js_catchable_error_name(&error).is_some() => {
                state.custom_depth -= 1;
                self.observe_scoped_callback_result()?;
                let name = Self::js_catchable_error_name(&error).unwrap_or("Error");
                Ok(format!("[{label_name}: <Inspection threw ({name})>]"))
            }
            Err(fatal) => {
                state.custom_depth -= 1;
                Err(fatal)
            }
        }
    }

    fn inspect_regexp_source(&self, id: ObjectId) -> String {
        let (source, flags) = self.regexp_source_flags_from_object(id).unwrap_or_default();
        format!("/{source}/{flags}")
    }

    /// Node's `formatError`: the stack (or `Name: message`), with the
    /// constructor name worked in and continuation lines indented.
    fn inspect_error(
        &self,
        state: &InspectState<'_>,
        id: ObjectId,
        constructor: Option<&str>,
        properties: &mut Vec<(InspectKey, InspectProperty, bool)>,
    ) -> String {
        // Own or inherited data properties; accessors are not run.
        let read = |key: &str| self.chain_data_property(id, key).cloned();
        let name = match read("name") {
            None | Some(Value::Undefined | Value::Null) => "Error".to_string(),
            Some(value) => self.value_to_string(&value),
        };
        let message = match read("message") {
            None | Some(Value::Undefined) => String::new(),
            Some(value) => self.value_to_string(&value),
        };
        let mut stack = match read("stack") {
            Some(Value::Str(stack)) if !stack.is_empty() => stack.to_string(),
            _ if message.is_empty() => name.clone(),
            _ => format!("{name}: {message}"),
        };
        // Keys whose value the stack already shows are not repeated.
        properties.retain(|(key, property, _)| {
            let Some(text) = key.text() else {
                return true;
            };
            if !matches!(text, "name" | "message" | "stack") {
                return true;
            }
            match property {
                InspectProperty::Data(value) => !stack.contains(&self.value_to_string(value)),
                _ => true,
            }
        });
        // `improveStack`: name the constructor when a normal-looking stack
        // does not (`class MyError extends Error {}` prints `MyError: ...`).
        let name_len = name.len();
        let looks_normal = name.ends_with("Error")
            && stack.starts_with(&name)
            && (stack.len() == name_len
                || stack[name_len..].starts_with(':')
                || stack[name_len..].starts_with('\n'));
        if looks_normal {
            let prefix = inspect_prefix(constructor, "", "Error", "");
            let prefix = prefix.trim_end();
            if name != prefix {
                stack = if prefix.contains(name.as_str()) {
                    format!("{prefix}{}", &stack[name_len..])
                } else {
                    format!("{prefix} [{name}]{}", &stack[name_len..])
                };
            }
        }
        let message_end = if message.is_empty() {
            None
        } else {
            stack
                .find(&message)
                .map(|position| position + message.len())
        };
        let search_from = message_end.unwrap_or(0);
        if !stack[search_from..].contains("\n    at") {
            stack = format!("[{stack}]");
        }
        if state.indentation != 0 {
            let indentation = " ".repeat(state.indentation);
            stack = stack.replace('\n', &format!("\n{indentation}"));
        }
        stack
    }

    fn inspect_buffer(&self, view: &TypedArrayView) -> Result<String, InterpreterError> {
        let bytes = self.typed_array_view_bytes(view)?;
        // An empty one keeps the space: `<Buffer >`.
        let mut out = String::from("<Buffer ");
        for (index, byte) in bytes.iter().take(INSPECT_MAX_BUFFER_BYTES).enumerate() {
            if index > 0 {
                out.push(' ');
            }
            out.push_str(&format!("{byte:02x}"));
        }
        if bytes.len() > INSPECT_MAX_BUFFER_BYTES {
            let remaining = bytes.len() - INSPECT_MAX_BUFFER_BYTES;
            out.push_str(&format!(
                " ... {remaining} more byte{}",
                if remaining > 1 { "s" } else { "" }
            ));
        }
        out.push('>');
        Ok(out)
    }

    fn inspect_array_buffer(
        &mut self,
        state: &mut InspectState<'_>,
        id: ObjectId,
        recurse_times: i64,
    ) -> Result<String, InterpreterError> {
        let bytes = self
            .heap
            .get(id.0 as usize)
            .and_then(|object| object.array_buffer.as_ref())
            .map(|backing| backing.bytes.clone())
            .unwrap_or_default();
        // A SharedArrayBuffer prints under its own name (bd-9vouw.244).
        let name = match self.heap.get(id.0 as usize).and_then(HeapObject::brand) {
            Some("SharedArrayBuffer") => "SharedArrayBuffer",
            _ => "ArrayBuffer",
        };
        if recurse_times > state.depth {
            return Ok(format!("[{name}]"));
        }
        let mut contents = String::from("<");
        for (index, byte) in bytes.iter().take(INSPECT_MAX_BUFFER_BYTES).enumerate() {
            if index > 0 {
                contents.push(' ');
            }
            contents.push_str(&format!("{byte:02x}"));
        }
        if bytes.len() > INSPECT_MAX_BUFFER_BYTES {
            let remaining = bytes.len() - INSPECT_MAX_BUFFER_BYTES;
            contents.push_str(&format!(
                " ... {remaining} more byte{}",
                if remaining > 1 { "s" } else { "" }
            ));
        }
        contents.push('>');
        let entries = vec![
            format!("[Uint8Contents]: {contents}"),
            format!("byteLength: {}", bytes.len()),
        ];
        Ok(Self::reduce_to_single_string(
            state,
            entries,
            "",
            (format!("{name} {{"), "}"),
            EntryKind::Object,
            recurse_times + 1,
            &[],
        ))
    }

    /// Node's `reduceToSingleString` for `compact`.
    fn reduce_to_single_string(
        state: &InspectState<'_>,
        output: Vec<String>,
        base: &str,
        braces: (String, &str),
        entry_kind: EntryKind,
        recurse_times: i64,
        numeric: &[bool],
    ) -> String {
        let entries = output.len();
        let has_more = output
            .last()
            .is_some_and(|last| last.starts_with("... ") && last.contains(" more item"));
        let output = if entry_kind == EntryKind::Array && entries > 6 && state.compact > 0 {
            group_array_elements(output, has_more, numeric, state.break_length, state.compact)
        } else {
            output
        };
        let base_prefix = if base.is_empty() {
            String::new()
        } else {
            format!("{base} ")
        };
        if state.compact > 0
            && state.current_depth - recurse_times < state.compact
            && entries == output.len()
        {
            let start =
                output.len() + state.indentation + js_length(&braces.0) + js_length(base) + 10;
            let mut total = output.len() + start;
            let mut fits = total + output.len() <= state.break_length;
            if fits {
                for entry in &output {
                    total += js_length(entry);
                    if total > state.break_length {
                        fits = false;
                        break;
                    }
                }
            }
            if fits && !base.contains('\n') {
                let joined = output.join(", ");
                if !joined.contains('\n') {
                    return format!("{base_prefix}{} {joined} {}", braces.0, braces.1);
                }
            }
        }
        let indentation = format!("\n{}", " ".repeat(state.indentation));
        format!(
            "{base_prefix}{}{indentation}  {}{indentation}{}",
            braces.0,
            output.join(&format!(",{indentation}  ")),
            braces.1
        )
    }
}
