//! What the messages of `node:assert` need from the engine: the text of the
//! call that failed, for `assert(value)` without a message, and the lines in
//! which two printed values differ. Everything else about them is in
//! `lowering_pipeline/assert_module.js`.
//!
//! Both follow Node 26.15.1 (`internal/errors/error_source` and
//! `internal/assert/myers_diff`), so the texts are the same. Two inputs that
//! Node does not manage are answered here: it throws a SyntaxError for a call
//! on a line that ends inside a template or a comment, and gives up on a call
//! with a semicolon between its parentheses.

use super::lane_router::StackTraceConfig;
use super::*;

type ResultOf<T> = Result<T, InterpreterError>;

/// Equal lines in a row that are printed; of more, all but the last one are
/// left out.
const EQUAL_LINES_SHOWN: usize = 5;

/// One line of a comparison and the side it is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line<'t> {
    Both(&'t str),
    Actual(&'t str),
    Expected(&'t str),
}

/// With `commas`, a line may differ in a comma at its end: whether an entry is
/// the last one of its object is no difference between two objects.
fn same_line(actual: &str, expected: &str, commas: bool) -> bool {
    actual == expected
        || commas
            && (actual.strip_suffix(',') == Some(expected)
                || expected.strip_suffix(',') == Some(actual))
}

/// The shortest edit from `expected` to `actual` by Myers, with the choices
/// Node makes among equally short ones. `admit` is asked before each round,
/// with the work since the last one and the bytes the rounds hold by then: two
/// long values without a line in common take a square of both.
fn compare_lines<'t>(
    actual: &[&'t str],
    expected: &[&'t str],
    commas: bool,
    mut admit: impl FnMut(u64, u64) -> ResultOf<()>,
) -> ResultOf<Vec<Line<'t>>> {
    // Round `edits` finds how many lines of `actual` that many edits get past,
    // on each of the diagonals `x - y` = -edits, -edits + 2, ..., edits.
    let mut rounds: Vec<Vec<usize>> = Vec::new();
    let mut work = 0u64;
    let mut kept = 0u64;
    let edits = loop {
        let edits = rounds.len();
        work = work.saturating_add(edits as u64 + 1);
        kept = kept.saturating_add(((edits + 1) * std::mem::size_of::<usize>()) as u64);
        admit(std::mem::take(&mut work), kept)?;
        let mut round = Vec::with_capacity(edits + 1);
        let mut done = false;
        for diagonal in 0..=edits {
            let mut x = match rounds.last() {
                None => 0,
                Some(previous) if skips_expected(previous, diagonal) => previous[diagonal],
                Some(previous) => previous[diagonal - 1] + 1,
            };
            let mut y = x + edits - 2 * diagonal;
            while x < actual.len()
                && y < expected.len()
                && same_line(actual[x], expected[y], commas)
            {
                work = work.saturating_add(1 + actual[x].len() as u64 / 64);
                x += 1;
                y += 1;
            }
            round.push(x);
            if x >= actual.len() && y >= expected.len() {
                done = true;
                break;
            }
        }
        if done {
            admit(work, kept)?;
            break edits;
        }
        rounds.push(round);
    };

    // Back from the end, one round at a time.
    let (mut x, mut y) = (actual.len(), expected.len());
    let mut lines = Vec::with_capacity(x.max(y));
    for edits in (0..=edits).rev() {
        let step = edits.checked_sub(1).map(|before| {
            let previous = &rounds[before];
            let diagonal = (x + edits - y) / 2;
            if skips_expected(previous, diagonal) {
                let to = previous[diagonal];
                (to, to + y - x - 1)
            } else {
                let to = previous[diagonal - 1];
                (to, to + 1 + y - x)
            }
        });
        let (from_x, from_y) = step.unwrap_or((0, 0));
        while x > from_x && y > from_y {
            x -= 1;
            y -= 1;
            // Of two lines that differ in the comma, the one that has it.
            lines.push(Line::Both(if commas && !actual[x].ends_with(',') {
                expected[y]
            } else {
                actual[x]
            }));
        }
        if step.is_some() {
            if x > from_x {
                x -= 1;
                lines.push(Line::Actual(actual[x]));
            } else {
                y -= 1;
                lines.push(Line::Expected(expected[y]));
            }
        }
    }
    lines.reverse();
    Ok(lines)
}

/// Whether the best way to `diagonal` goes past a line of `expected`, which
/// comes from the diagonal above, or past one of `actual`, from the one below.
fn skips_expected(previous: &[usize], diagonal: usize) -> bool {
    diagonal == 0 || diagonal < previous.len() && previous[diagonal - 1] < previous[diagonal]
}

fn push_line(text: &mut String, sign: char, line: &str) {
    text.push(sign);
    text.push(' ');
    text.push_str(line);
    text.push('\n');
}

/// The comparison as Node prints it, and whether lines were left out of it.
fn print_lines(lines: &[Line<'_>]) -> (String, bool) {
    let mut text = String::new();
    let mut skipped = false;
    let mut equal = 0usize;
    for (index, line) in lines.iter().enumerate() {
        let (sign, line) = match *line {
            Line::Both(line) => {
                if equal < EQUAL_LINES_SHOWN {
                    push_line(&mut text, ' ', line);
                }
                equal += 1;
                continue;
            }
            Line::Actual(line) => ('+', line),
            Line::Expected(line) => ('-', line),
        };
        // A single line is not worth leaving out, nor are two.
        let left_out = equal.saturating_sub(EQUAL_LINES_SHOWN);
        let printed = match left_out {
            0..=2 => left_out,
            _ => 1,
        };
        if printed < left_out {
            skipped = true;
            text.push_str("...\n");
        }
        for before in &lines[index - printed..index] {
            if let Line::Both(line) = before {
                push_line(&mut text, ' ', line);
            }
        }
        equal = 0;
        push_line(&mut text, sign, line);
    }
    (text, skipped)
}

/// What the tokens of a line are, as far as finding a call needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Name,
    /// A string or a number, which `[ ]` may contain in a member access.
    Literal,
    /// `.`, `?.`, `[` or `]`
    Access,
    Open,
    Close,
    Semicolon,
    Other,
}

/// What a `}` closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Brace {
    Block,
    Object,
    /// `${`: the template goes on after it.
    Template,
}

/// Splits one line of a program into tokens. The line may start and end
/// anywhere, so nothing here is an error.
struct LineTokens<'t> {
    line: &'t str,
    at: usize,
    /// A `/` here divides; otherwise it starts a regular expression.
    after_operand: bool,
    /// A `{` here opens a block.
    after_statement: bool,
    after_dot: bool,
    /// `if`, `for`, `while` or `with`: no operand ends at their `)`.
    after_condition_keyword: bool,
    parentheses: Vec<bool>,
    braces: Vec<Brace>,
}

impl<'t> LineTokens<'t> {
    fn new(line: &'t str) -> Self {
        Self {
            line,
            at: 0,
            after_operand: false,
            after_statement: true,
            after_dot: false,
            after_condition_keyword: false,
            parentheses: Vec::new(),
            braces: Vec::new(),
        }
    }

    fn rest(&self) -> &'t str {
        &self.line[self.at..]
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.rest().chars().nth(ahead)
    }

    /// Go on to the end of the first `end` from here, or to the line's.
    fn skip_past(&mut self, end: &str) {
        self.at = self
            .rest()
            .find(end)
            .map_or(self.line.len(), |found| self.at + found + end.len());
    }

    fn skip_while(&mut self, part: impl Fn(char) -> bool) -> &'t str {
        let start = self.at;
        let rest = self.rest();
        self.at += rest.find(|c| !part(c)).unwrap_or(rest.len());
        &self.line[start..self.at]
    }

    /// From after an opening quote or slash to after `end`. A backslash
    /// takes the next character with it, and a class of a regular expression
    /// may contain the slash.
    fn skip_quoted(&mut self, end: char) {
        let mut in_class = false;
        let mut escaped = false;
        let rest = self.rest();
        for (offset, c) in rest.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '[' if end == '/' => in_class = true,
                ']' if end == '/' => in_class = false,
                _ if c == end && !in_class => {
                    self.at += offset + c.len_utf8();
                    return;
                }
                _ => {}
            }
        }
        self.at = self.line.len();
    }

    /// The characters of a template up to its end or to the next `${`.
    fn skip_template(&mut self) {
        let mut escaped = false;
        let rest = self.rest();
        for (offset, c) in rest.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '`' => {
                    self.at += offset + 1;
                    self.after_operand = true;
                    return;
                }
                '$' if rest[offset..].starts_with("${") => {
                    self.at += offset + 2;
                    self.after_operand = false;
                    self.braces.push(Brace::Template);
                    return;
                }
                _ => {}
            }
        }
        self.at = self.line.len();
    }

    fn skip_number(&mut self) {
        let prefixed =
            self.rest().starts_with('0') && self.peek(1).is_some_and(|c| c.is_ascii_alphabetic());
        loop {
            let digits = self.skip_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'));
            let exponent = !prefixed && digits.ends_with(['e', 'E']);
            if !(exponent && self.rest().starts_with(['+', '-'])) {
                return;
            }
            self.at += 1;
        }
    }
}

impl Iterator for LineTokens<'_> {
    /// A token and where it starts.
    type Item = (Token, usize);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.skip_while(primitive_conversion::is_js_whitespace);
            if self.rest().starts_with("//") || self.rest().starts_with("<!--") {
                self.at = self.line.len();
            } else if self.rest().starts_with("/*") {
                self.at += 2;
                self.skip_past("*/");
            } else {
                break;
            }
        }
        let start = self.at;
        let c = self.peek(0)?;
        let after_dot = std::mem::take(&mut self.after_dot);
        let after_condition_keyword = std::mem::take(&mut self.after_condition_keyword);
        let after_statement = std::mem::take(&mut self.after_statement);
        if is_word(c) && !c.is_ascii_digit() {
            let word = self.skip_while(is_word);
            let keyword = is_keyword(word);
            self.after_operand = after_dot
                || !keyword
                || matches!(word, "this" | "super" | "null" | "true" | "false");
            self.after_condition_keyword =
                !after_dot && matches!(word, "if" | "for" | "while" | "with");
            self.after_statement = !after_dot && matches!(word, "do" | "else" | "try" | "finally");
            return Some((if keyword { Token::Other } else { Token::Name }, start));
        }
        if c.is_ascii_digit() || c == '.' && self.peek(1).is_some_and(|c| c.is_ascii_digit()) {
            self.skip_number();
            self.after_operand = true;
            return Some((Token::Literal, start));
        }
        self.at += c.len_utf8();
        let token = match c {
            '"' | '\'' => {
                self.skip_quoted(c);
                self.after_operand = true;
                Token::Literal
            }
            '`' => {
                self.skip_template();
                Token::Other
            }
            '#' => {
                self.skip_while(is_word);
                self.after_operand = true;
                Token::Other
            }
            '/' if !self.after_operand => {
                self.skip_quoted('/');
                self.skip_while(is_word);
                self.after_operand = true;
                Token::Other
            }
            '.' if self.rest().starts_with("..") => {
                self.at += 2;
                self.after_operand = false;
                Token::Other
            }
            '?' if self.rest().starts_with('.')
                && !self.peek(1).is_some_and(|c| c.is_ascii_digit()) =>
            {
                self.at += 1;
                self.after_dot = true;
                self.after_operand = false;
                Token::Access
            }
            '.' => {
                self.after_dot = true;
                self.after_operand = false;
                Token::Access
            }
            '[' | ']' => {
                self.after_operand = c == ']';
                Token::Access
            }
            '(' => {
                self.parentheses.push(after_condition_keyword);
                self.after_operand = false;
                Token::Open
            }
            ')' => {
                self.after_operand = self.parentheses.pop() == Some(false);
                self.after_statement = true;
                Token::Close
            }
            '{' => {
                self.braces.push(if after_statement {
                    Brace::Block
                } else {
                    Brace::Object
                });
                self.after_operand = false;
                self.after_statement = after_statement;
                Token::Other
            }
            '}' => {
                let closed = self.braces.pop();
                self.after_operand = closed == Some(Brace::Object);
                self.after_statement = closed != Some(Brace::Object);
                if closed == Some(Brace::Template) {
                    self.skip_template();
                }
                Token::Other
            }
            ';' => {
                self.after_operand = false;
                self.after_statement = true;
                Token::Semicolon
            }
            '+' | '-' if self.rest().starts_with(c) => {
                // `x++ / 2` divides, as `x / 2` does.
                self.at += 1;
                Token::Other
            }
            '=' if self.rest().starts_with('>') => {
                self.at += 1;
                self.after_operand = false;
                self.after_statement = true;
                Token::Other
            }
            _ => {
                self.after_operand = false;
                Token::Other
            }
        };
        Some((token, start))
    }
}

/// A character of an identifier; one with an escape counts as well.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '$' | '_' | '\\' | '\u{200c}' | '\u{200d}')
}

/// The words that no variable can have as its name. `await`, `yield`, `let`
/// and the like are names to a tokenizer.
fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
    )
}

/// The call at a column (1-based, in UTF-16 units) of a line: from the start
/// of its callee to its closing parenthesis, or to the end of the line if it
/// goes on after that. The column of `o.a.ok(x)` is the one of `ok`.
fn call_expression(line: &str, column: u32) -> Option<&str> {
    let mut units = column.checked_sub(1)? as usize;
    let mut position = 0;
    for c in line.chars() {
        if units == 0 {
            break;
        }
        units = units.checked_sub(c.len_utf16())?;
        position += c.len_utf8();
    }
    let mut callee = None;
    let mut last_name = None;
    let mut depth = 0i64;
    let mut end = line.len();
    for (token, start) in LineTokens::new(line) {
        if start < position {
            match token {
                Token::Semicolon => {
                    callee = None;
                    continue;
                }
                Token::Access => callee = callee.or(last_name),
                Token::Name | Token::Literal => {}
                _ => callee = None,
            }
            last_name = (token == Token::Name).then_some(start);
            continue;
        }
        match token {
            Token::Open => depth += 1,
            Token::Close => {
                depth -= 1;
                if depth == 0 {
                    end = start + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    line.get(callee.unwrap_or(position)..end)
        .filter(|call| !call.is_empty())
}

/// Control characters as escapes, but for a tab and the ends of lines.
fn escape_controls(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\t' | '\n' | '\r' => escaped.push(c),
            '\u{8}' => escaped.push_str("\\b"),
            '\u{c}' => escaped.push_str("\\f"),
            '\0'..='\u{1f}' => escaped.push_str(&format!("\\u{:04x}", u32::from(c))),
            _ => escaped.push(c),
        }
    }
    escaped
}

/// A line (1-based) of a program, without its end.
fn line_of(text: &str, number: u32) -> Option<&str> {
    let mut rest = text;
    for _ in 1..number {
        let end = rest.find(['\n', '\r', '\u{2028}', '\u{2029}'])?;
        let after = &rest[end..];
        rest = after.strip_prefix("\r\n").unwrap_or_else(|| {
            let mut chars = after.chars();
            chars.next();
            chars.as_str()
        });
    }
    let end = rest.find(['\n', '\r', '\u{2028}', '\u{2029}']);
    Some(&rest[..end.unwrap_or(rest.len())])
}

impl InterpreterCore {
    /// args = (printed actual, printed expected, whether commas at the ends of
    /// lines count for nothing). Gives the part of the message below its
    /// header: a note if equal lines are left out, then the lines.
    pub(super) fn assert_line_diff(&mut self, args: RegRange) -> ResultOf<Value> {
        let mut texts = [JsString::from(""), JsString::from("")];
        for (index, text) in (0u32..).zip(&mut texts) {
            if let Value::Str(given) = self.arg_or_undefined(args, index)? {
                *text = given;
            }
        }
        let commas = self.arg_or_undefined(args, 2)?.is_truthy();
        let [actual, expected] = texts.each_ref().map(|text| text.as_utf8_projection());
        let bytes = actual.len().saturating_add(expected.len());
        self.charge_crypto_work(Self::crypto_byte_work(bytes))?;
        let split = |text: &'_ str| text.matches('\n').count().saturating_add(1);
        let tables = split(actual)
            .saturating_add(split(expected))
            .saturating_mul(std::mem::size_of::<Line<'_>>().saturating_mul(2))
            .saturating_add(bytes.saturating_mul(2)) as u64;
        self.check_temporary_memory_budget(tables)?;
        let actual: Vec<&str> = actual.split('\n').collect();
        let expected: Vec<&str> = expected.split('\n').collect();
        let lines = compare_lines(&actual, &expected, commas, |work, kept| {
            self.charge_crypto_work(work)?;
            self.check_temporary_memory_budget(kept.saturating_add(tables))
        })?;
        let (text, skipped) = print_lines(&lines);
        let text = text.trim_end_matches(primitive_conversion::is_js_whitespace);
        let note = if skipped { "\n... Skipped lines" } else { "" };
        Ok(Value::str(format!("{note}\n\n{text}\n")))
    }

    /// args = (the function of `assert` that was called). Gives the text of
    /// the call, or undefined where the program's text is not known: in a
    /// generated function, a call by a native function, or a file that is not
    /// the entry and contains no function.
    pub(super) fn assert_call_expression(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> ResultOf<Value> {
        let function = self.arg_or_undefined(args, 0)?;
        let Some(below) = self.stack_start(module, &function)? else {
            return Ok(Value::Undefined);
        };
        let caller = self
            .capture_stack_frames(&StackTraceConfig {
                include_async_frames: false,
                below: Some(below),
                ..StackTraceConfig::first(1)
            })
            .first()
            .and_then(|frame| frame.call_site());
        let Some(caller) = caller.filter(|caller| caller.line > 0) else {
            return Ok(Value::Undefined);
        };
        let Some(text) = self.program_text(&caller.file_name) else {
            return Ok(Value::Undefined);
        };
        let Some(line) = line_of(&text, caller.line) else {
            return Ok(Value::Undefined);
        };
        let through = (line.as_ptr() as usize - text.as_ptr() as usize).saturating_add(line.len());
        self.charge_crypto_work(Self::crypto_byte_work(through.saturating_add(line.len())))?;
        self.check_temporary_memory_budget((line.len() as u64).saturating_mul(6))?;
        Ok(call_expression(line, caller.column)
            .map_or(Value::Undefined, |call| Value::str(escape_controls(call))))
    }

    /// The text of a program that is loaded. Its functions keep it for
    /// `toString`; for an entry without any the embedder hands it over.
    fn program_text(&self, file: &str) -> Option<Arc<str>> {
        let functions = self
            .resolve_stack_trace_module(Some(file), None)
            .into_iter()
            .flat_map(|program| program.function_sources.values());
        functions
            .max_by_key(|source| source.retained_backing_len())
            .map(|source| source.shared_backing())
            .or_else(|| {
                let (entry, text) = self.config.entry_source.as_ref()?;
                (entry == file).then(|| Arc::clone(text))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admit(_: u64, _: u64) -> ResultOf<()> {
        Ok(())
    }

    fn compared(actual: &str, expected: &str, commas: bool) -> (String, bool) {
        let actual: Vec<&str> = actual.split(' ').collect();
        let expected: Vec<&str> = expected.split(' ').collect();
        print_lines(&compare_lines(&actual, &expected, commas, admit).unwrap())
    }

    #[test]
    fn lines_are_compared_as_in_node() {
        // Among edits of equal length Node prints the missing line first.
        assert_eq!(compared("a", "b", false).0, "+ a\n- b\n");
        assert_eq!(compared("a b c", "a x c", false).0, "  a\n+ b\n- x\n  c\n");
        assert_eq!(compared("a c", "a b c", false).0, "  a\n- b\n  c\n");
        assert_eq!(compared("a b c", "a c", false).0, "  a\n+ b\n  c\n");
        assert_eq!(compared("a b", "a b", false).0, "  a\n  b\n");
        assert_eq!(
            compared("a b c a b b a", "c b a b a c", false).0,
            "+ a\n+ b\n  c\n- b\n  a\n  b\n+ b\n  a\n- c\n"
        );
    }

    #[test]
    fn a_comma_is_no_difference_between_objects() {
        assert_eq!(compared("a b", "a, b", false).0, "+ a\n- a,\n  b\n");
        // The line that has the comma is the one printed.
        assert_eq!(compared("a b", "a, b", true).0, "  a,\n  b\n");
        assert_eq!(compared("a, b", "a b", true).0, "  a,\n  b\n");
    }

    #[test]
    fn long_runs_of_equal_lines_are_shortened() {
        let run = |count: usize| {
            let equal: Vec<String> = (0..count).map(|line| line.to_string()).collect();
            let equal = equal.join(" ");
            compared(&format!("{equal} x"), &format!("{equal} y"), false)
        };
        let all = |count: usize| {
            let equal: String = (0..count).map(|line| format!("  {line}\n")).collect();
            format!("{equal}+ x\n- y\n")
        };
        for count in [1, 5, 6, 7] {
            assert_eq!(run(count), (all(count), false), "{count}");
        }
        assert_eq!(
            run(8),
            (
                "  0\n  1\n  2\n  3\n  4\n...\n  7\n+ x\n- y\n".to_string(),
                true
            )
        );
        // Nothing marks the equal lines that are left out at the end.
        assert_eq!(
            compared("x 1 2 3 4 5 6 7 8 9", "y 1 2 3 4 5 6 7 8 9", false),
            ("+ x\n- y\n  1\n  2\n  3\n  4\n  5\n".to_string(), false)
        );
    }

    #[test]
    fn rounds_are_admitted_before_they_are_held() {
        let actual: Vec<String> = (0..100).map(|line| format!("a{line}")).collect();
        let actual: Vec<&str> = actual.iter().map(String::as_str).collect();
        let expected = vec!["b"; 100];
        let mut rounds = 0;
        let refused = compare_lines(&actual, &expected, false, |work, kept| {
            assert!(work > 0);
            rounds += 1;
            assert_eq!(kept, rounds * (rounds + 1) / 2 * 8);
            if rounds == 20 {
                Err(InterpreterError::InternalError {
                    details: "refused".to_string(),
                })
            } else {
                Ok(())
            }
        });
        assert!(refused.is_err());
        assert_eq!(rounds, 20);
    }

    /// The call whose column is that of `^` in the second line.
    fn call(line: &str, marker: &str) -> Option<String> {
        let column = marker.chars().map(char::len_utf16).sum::<usize>();
        call_expression(line, u32::try_from(column).unwrap()).map(escape_controls)
    }

    #[test]
    fn the_failed_call_is_quoted_as_in_node() {
        for (line, marker, expected) in [
            ("assert(0)", "^", "assert(0)"),
            ("  assert.ok(1 === 2);", "         ^", "assert.ok(1 === 2)"),
            ("return o.a.ok(x)", "           ^", "o.a.ok(x)"),
            ("o['a']['ok'](x)", "            ^", "o['a']['ok'](x)"),
            ("assert?.ok?.(x)", "        ^", "assert?.ok?.(x)"),
            ("let y = 1; assert(y - 1)", "           ^", "assert(y - 1)"),
            ("(ok(1), assert(x))", "        ^", "assert(x)"),
            ("new o.b(x);", "^", "new o.b(x)"),
            ("this.assert(x)", "     ^", "assert(x)"),
            ("ok(assert.ok(true))", "^", "ok(assert.ok(true))"),
            ("[assert][0](x)", "           ^", "assert][0](x)"),
            ("f.default(x)", "         ^", "(x)"),
            ("assert(')' === '(')", "^", "assert(')' === '(')"),
            (
                "assert(/[)/]\\)/.test('x'))",
                "^",
                "assert(/[)/]\\)/.test('x'))",
            ),
            ("assert(x / 2 / 3) /* ) */", "^", "assert(x / 2 / 3)"),
            ("assert(x // y )", "^", "assert(x // y )"),
            ("assert(x /* ) */, 1)", "^", "assert(x /* ) */, 1)"),
            (
                "assert(`a${f(`)`)}b)` === x)",
                "^",
                "assert(`a${f(`)`)}b)` === x)",
            ),
            (
                "assert(`${{ b: ')' }.b}`)",
                "^",
                "assert(`${{ b: ')' }.b}`)",
            ),
            ("assert.ok(", "       ^", "assert.ok("),
            ("assert(x) <!-- )", "^", "assert(x)"),
            ("assert(...[0])", "^", "assert(...[0])"),
            ("f(...assert.ok(0))", "            ^", "assert.ok(0)"),
            (
                "assert(0x1f === .5e+3 + 1_000n)",
                "^",
                "assert(0x1f === .5e+3 + 1_000n)",
            ),
            (
                "ä = '😀'; assert.ok(ä)",
                "ä = '😀'; assert.^",
                "assert.ok(ä)",
            ),
            (
                "assert('\t\u{1}\u{8}' === x)",
                "^",
                "assert('\t\\u0001\\b' === x)",
            ),
        ] {
            assert_eq!(call(line, marker).as_deref(), Some(expected), "{line}");
        }
    }

    #[test]
    fn a_line_that_node_gives_up_on_is_quoted() {
        for (line, expected) in [
            // Node throws "Unterminated template" and "Unterminated comment".
            ("assert(`a", "assert(`a"),
            ("assert(x /* a", "assert(x /* a"),
            // Node reports `0 == true`.
            (
                "assert((() => { return 0; })());",
                "assert((() => { return 0; })())",
            ),
        ] {
            assert_eq!(call(line, "^").as_deref(), Some(expected), "{line}");
        }
        assert_eq!(call_expression("ok()", 0), None);
        assert_eq!(call_expression("ok()", 9), None);
    }

    #[test]
    fn a_slash_divides_after_an_operand() {
        for (line, divides) in [
            ("x / 1)/", true),
            ("x++ / 1)/", true),
            ("f() / 1)/", true),
            ("a[0] / 1)/", true),
            ("this / 1)/", true),
            ("o.if / 1)/", true),
            ("`t` / 1)/", true),
            ("({}) / 1)/", true),
            ("= {} / 1)/", true),
            ("if (x) / 1)/", false),
            ("return / 1)/", false),
            ("x = / 1)/", false),
            ("=> {} / 1)/", false),
            ("; {} / 1)/", false),
        ] {
            let mut tokens = LineTokens::new(line);
            let mut last = None;
            while let Some((token, _)) = tokens.next() {
                if token == Token::Close {
                    last = Some(tokens.at);
                }
            }
            assert_eq!(last == Some(line.len() - 1), divides, "{line}");
        }
    }

    #[test]
    fn lines_end_where_the_language_says() {
        let text = "a\r\nb\rc\nd\u{2028}e\u{2029}\nf";
        let lines: Vec<Option<&str>> = (1..=8).map(|line| line_of(text, line)).collect();
        let expected = ["a", "b", "c", "d", "e", "", "f"].map(Some);
        assert_eq!(lines[..7], expected);
        assert_eq!(lines[7], None);
    }
}
