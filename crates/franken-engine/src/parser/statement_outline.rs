//! Where a compound statement (`if`, `for`, `while`, `with`, `do`, `try`,
//! `switch`) ends and what may still continue it, read from its keywords and
//! brackets.
//!
//! The parser joins physical lines into logical ones before it parses them.
//! Without semicolons only the statement's own structure tells whether the
//! next line belongs to it: in
//!
//! ```js
//! if (a)
//!   b = 1
//! else if (c)
//!   b = 2
//! ```
//!
//! the third line continues the `if` and the fourth is the body of the
//! `else if`. The line break before a clause that ends an expression
//! statement is therefore kept when the lines are joined: `b = 1`, line
//! break, `else if (c)` is two parts, and `b = 1 else if (c)` on one line is a
//! SyntaxError (ES2020 11.9.1, bd-635mg).
//!
//! The same outline splits a line into its statements and separates the
//! parts of an `if` and a `do` statement, so all of them agree.

use super::{
    QuoteState, class_body_brace, extract_balanced, is_ecmascript_line_terminator,
    starts_with_keyword, strip_leading_labels,
};

const COMPOUND_KEYWORDS: [&str; 7] = ["if", "for", "while", "with", "do", "try", "switch"];

/// A statement around the one being read that a later keyword continues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Open {
    /// An `if` whose consequent is being read: `else` continues it.
    If,
    /// A `do` whose body is being read: `while` continues it.
    Do,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Awaited {
    /// The statement can end here.
    Nothing,
    /// A body, a block or the rest of a header.
    Rest,
    /// `catch` or `finally`, after the block of a `try`.
    Handler,
}

/// The first statement of a text, or as much of it as the text has.
#[derive(Clone, Debug)]
pub(super) struct StatementOutline {
    /// Its length without the `;` that ends it. An empty statement keeps its
    /// `;`: `while (f());` is `while (f());`.
    pub(super) text_len: usize,
    /// Its length with that `;`.
    pub(super) len: usize,
    /// Where the innermost statement read last starts: the body of the last
    /// header, or the statement itself.
    pub(super) innermost: usize,
    awaited: Awaited,
    open: Vec<Open>,
    /// Whether the last statement is a `try` that may take a `finally`.
    takes_finally: bool,
    /// Whether the last statement has no body and no `;` of its own yet, so
    /// the next line can extend it.
    unterminated: bool,
    /// Whether a `;` at the start of the next line belongs to the last
    /// statement: an unterminated one, or a do statement without its `;`.
    takes_semicolon: bool,
}

/// One statement without the statements in its body.
enum Part {
    /// A header whose body starts at `body`.
    Header {
        body: usize,
        opens: Option<Open>,
    },
    Statement {
        text_end: usize,
        end: usize,
        takes_finally: bool,
        unterminated: bool,
    },
    Incomplete(Awaited),
}

impl StatementOutline {
    /// The compound statement at the start of `text`, after any labels;
    /// `None` for any other statement. Comments must have been blanked.
    pub(super) fn of_compound(text: &str) -> Option<Self> {
        let statement = strip_leading_labels(text);
        COMPOUND_KEYWORDS
            .iter()
            .any(|keyword| starts_with_keyword(statement, keyword))
            .then(|| Self::of(text))
    }

    /// The statement at the start of `text`, whatever it is.
    pub(super) fn of(text: &str) -> Self {
        let mut open = Vec::new();
        let mut at = 0;
        loop {
            at = text.len() - strip_leading_labels(&text[at..]).len();
            let innermost = at;
            let (mut text_end, mut end, mut takes_finally, mut unterminated) =
                match read_part(text, at) {
                    Part::Header { body, opens } => {
                        open.extend(opens);
                        at = body;
                        continue;
                    }
                    Part::Incomplete(awaited) => {
                        return Self::unfinished(text, innermost, awaited, open);
                    }
                    Part::Statement {
                        text_end,
                        end,
                        takes_finally,
                        unterminated,
                    } => (text_end, end, takes_finally, unterminated),
                };
            let mut takes_semicolon = unterminated;
            loop {
                let rest = text[end..].trim_start();
                let next = text.len() - rest.len();
                if starts_with_keyword(rest, "else") && open.last() == Some(&Open::If) {
                    open.pop();
                    at = next + "else".len();
                    break;
                }
                if starts_with_keyword(rest, "while")
                    && let Some(do_statement) = open.iter().rposition(|kind| *kind == Open::Do)
                {
                    open.truncate(do_statement);
                    let Some(condition) = group_end(text, next + "while".len(), '(', ')') else {
                        return Self::unfinished(text, innermost, Awaited::Rest, open);
                    };
                    // The `;` after a do statement is inserted where it is
                    // missing, on the same line too (ES2020 11.9.1).
                    let after = text[condition..].trim_start();
                    text_end = condition;
                    takes_semicolon = !after.starts_with(';');
                    end = if takes_semicolon {
                        condition
                    } else {
                        text.len() - after.len() + 1
                    };
                    takes_finally = false;
                    unterminated = false;
                    continue;
                }
                return Self {
                    text_len: text_end,
                    len: end,
                    innermost,
                    awaited: Awaited::Nothing,
                    open,
                    takes_finally,
                    unterminated,
                    takes_semicolon,
                };
            }
        }
    }

    fn unfinished(text: &str, innermost: usize, awaited: Awaited, open: Vec<Open>) -> Self {
        Self {
            text_len: text.len(),
            len: text.len(),
            innermost,
            awaited,
            open,
            takes_finally: false,
            unterminated: false,
            takes_semicolon: false,
        }
    }

    /// Whether the text ends in an expression or a declaration without its
    /// `;`, which the next line can still extend.
    pub(super) fn ends_open_expression(&self) -> bool {
        self.unterminated
    }

    /// Whether the text ends where a body, a block or the rest of a header
    /// has to follow.
    pub(super) fn awaits_body(&self) -> bool {
        self.awaited == Awaited::Rest
    }

    /// Whether a line starting with `line` continues the statement, which
    /// must be the last of the lines before it. Lines that continue its last
    /// expression (`.then(f)`, `? a`) are not this function's concern.
    pub(super) fn continues_with(&self, line: &str) -> bool {
        match self.awaited {
            Awaited::Rest => return true,
            Awaited::Handler => {
                return starts_with_keyword(line, "catch") || starts_with_keyword(line, "finally");
            }
            Awaited::Nothing => {}
        }
        if self.takes_finally && starts_with_keyword(line, "finally") {
            return true;
        }
        let takes_clause = |line: &str| {
            (starts_with_keyword(line, "else") && self.open.last() == Some(&Open::If))
                || (starts_with_keyword(line, "while") && self.open.contains(&Open::Do))
        };
        // `if (a) continue` then `; else {}`: the `;` ends the consequent.
        takes_clause(line)
            || (self.takes_semicolon
                && line.strip_prefix(';').is_some_and(|after| {
                    let after = after.trim_start();
                    takes_clause(after) || (after.is_empty() && !self.open.is_empty())
                }))
    }
}

/// The end of the `open`…`close` group that starts at or after `at`, or
/// `None` when something else or nothing is there.
fn group_end(text: &str, at: usize, open: char, close: char) -> Option<usize> {
    let (_, tail) = extract_balanced(text[at..].trim_start(), open, close)?;
    Some(text.len() - tail.len())
}

/// The start of `keyword` when it is the next token at or after `at`.
fn after_keyword(text: &str, at: usize, keyword: &str) -> Option<usize> {
    let rest = text[at..].trim_start();
    starts_with_keyword(rest, keyword).then(|| text.len() - rest.len() + keyword.len())
}

fn read_part(text: &str, at: usize) -> Part {
    let ends_at = |end: usize| Part::Statement {
        text_end: end,
        end,
        takes_finally: false,
        unterminated: false,
    };
    let block_or_rest =
        |block: Option<usize>| block.map_or(Part::Incomplete(Awaited::Rest), ends_at);
    let rest = &text[at..];
    if rest.is_empty() {
        return Part::Incomplete(Awaited::Rest);
    }
    if rest.starts_with('{') {
        return block_or_rest(group_end(text, at, '{', '}'));
    }
    if rest.starts_with(';') {
        return ends_at(at + 1);
    }
    let keyword = |keyword| after_keyword(text, at, keyword);
    if let Some(body) = keyword("do") {
        return Part::Header {
            body,
            opens: Some(Open::Do),
        };
    }
    for (name, opens) in [
        ("if", Some(Open::If)),
        ("for", None),
        ("while", None),
        ("with", None),
    ] {
        if let Some(header) = keyword(name) {
            let header = if name == "for" {
                after_keyword(text, header, "await").unwrap_or(header)
            } else {
                header
            };
            return match group_end(text, header, '(', ')') {
                Some(body) => Part::Header { body, opens },
                None => Part::Incomplete(Awaited::Rest),
            };
        }
    }
    if let Some(block) = keyword("try") {
        return read_try(text, block);
    }
    if let Some(value) = keyword("switch") {
        return block_or_rest(
            group_end(text, value, '(', ')').and_then(|cases| group_end(text, cases, '{', '}')),
        );
    }
    let function = keyword("function").or_else(|| {
        let name = keyword("async")?;
        let function = after_keyword(text, name, "function")?;
        (!text[name..function].contains('\n')).then_some(function)
    });
    if let Some(name) = function {
        let body = text[name..]
            .find('(')
            .and_then(|parameters| group_end(text, name + parameters, '(', ')'));
        return block_or_rest(body.and_then(|body| group_end(text, body, '{', '}')));
    }
    if keyword("class").is_some() {
        return block_or_rest(
            class_body_brace(rest).and_then(|body| group_end(text, at + body, '{', '}')),
        );
    }
    read_simple(text, at)
}

/// `try {…}` with the clauses after it; `at` is after the keyword.
fn read_try(text: &str, at: usize) -> Part {
    let Some(mut end) = group_end(text, at, '{', '}') else {
        return Part::Incomplete(Awaited::Rest);
    };
    let mut takes_finally = false;
    if let Some(after) = after_keyword(text, end, "catch") {
        let block = group_end(text, after, '(', ')').unwrap_or(after);
        match group_end(text, block, '{', '}') {
            Some(after) => end = after,
            None => return Part::Incomplete(Awaited::Rest),
        }
        takes_finally = true;
    }
    if let Some(after) = after_keyword(text, end, "finally") {
        match group_end(text, after, '{', '}') {
            Some(after) => end = after,
            None => return Part::Incomplete(Awaited::Rest),
        }
        takes_finally = false;
    } else if !takes_finally && text[end..].trim().is_empty() {
        return Part::Incomplete(Awaited::Handler);
    }
    Part::Statement {
        text_end: end,
        end,
        takes_finally,
        unterminated: false,
    }
}

/// A statement without a body: an expression, a declaration, `return`, …
fn read_simple(text: &str, at: usize) -> Part {
    let rest = &text[at..];
    let mut depth = 0i64;
    let mut quotes = QuoteState::default();
    let mut significant = ' ';
    let mut after_line_break = false;
    for (index, ch) in rest.char_indices() {
        if quotes.active() {
            quotes.advance_char(ch, rest, index);
            continue;
        }
        if ch == '/' && quotes.open_regex_at(rest, index) {
            significant = ch;
            after_line_break = false;
            continue;
        }
        match ch {
            '\'' | '"' | '`' => {
                quotes.open_char(ch);
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ';' if depth == 0 => {
                return Part::Statement {
                    text_end: at + index,
                    end: at + index + 1,
                    takes_finally: false,
                    unterminated: false,
                };
            }
            // A clause of a statement around this one, unless the word is a
            // property name (`a.else`).
            'e' | 'w'
                if depth == 0
                    && after_line_break
                    && !matches!(significant, '.' | '#' | '\\')
                    && (starts_with_keyword(&rest[index..], "else")
                        || starts_with_keyword(&rest[index..], "while")) =>
            {
                let end = at + rest[..index].trim_end().len();
                return Part::Statement {
                    text_end: end,
                    end,
                    takes_finally: false,
                    unterminated: true,
                };
            }
            _ => {}
        }
        if is_ecmascript_line_terminator(ch) {
            after_line_break = true;
        } else if !ch.is_whitespace() {
            after_line_break = false;
            significant = ch;
        }
    }
    let end = at + rest.trim_end().len();
    Part::Statement {
        text_end: end,
        end,
        takes_finally: false,
        unterminated: true,
    }
}
