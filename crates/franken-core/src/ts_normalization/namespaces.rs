//! Lower TypeScript namespaces at their declaration sites.
//!
//! Exported variables are properties, not copied lexical locals. A binding
//! resolver distinguishes those references from parameters, private locals,
//! property names and literal text. The caller supplies its annotation eraser;
//! this pass is shared by both ingestion paths without an external parser dependency.

use std::collections::{BTreeMap, BTreeSet};

pub(super) mod bindings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TokenKind {
    Word,
    Literal,
    Punct,
    TemplateHead,
    TemplateMiddle,
    TemplateTail,
}

#[derive(Clone, Debug)]
pub(super) struct Token {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) text: String,
    pub(super) kind: TokenKind,
}

#[derive(Debug)]
pub(super) struct Lexed {
    pub(super) tokens: Vec<Token>,
    pub(super) pairs: Vec<Option<usize>>,
}

#[derive(Clone, Debug)]
pub(super) struct Edit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) replacement: String,
}

const INVALID_NAMESPACE: &str = "unsupported namespace declaration form";
const INVALID_EXPORT: &str = "unsupported namespace export form";
const MAX_NESTING: usize = 256;

fn word_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || matches!(ch, '_' | '$') || (!ch.is_ascii() && !ch.is_whitespace())
}

fn word_part(ch: char) -> bool {
    word_start(ch) || ch.is_ascii_digit()
}

struct Lexer<'a> {
    source: &'a str,
    cursor: usize,
    tokens: Vec<Token>,
    pairs: Vec<Option<usize>>,
    groups: Vec<(usize, char, bool)>,
    expression_expected: bool,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            cursor: 0,
            tokens: Vec::new(),
            pairs: Vec::new(),
            groups: Vec::new(),
            expression_expected: true,
        }
    }

    fn push(&mut self, start: usize, kind: TokenKind, text: String) -> usize {
        let index = self.tokens.len();
        self.tokens.push(Token {
            start,
            end: self.cursor,
            text,
            kind,
        });
        self.pairs.push(None);
        index
    }

    fn previous(&self) -> &str {
        self.tokens.last().map_or("", |token| token.text.as_str())
    }

    fn identifier(&mut self) -> Result<String, &'static str> {
        let mut decoded = String::new();
        while self.cursor < self.source.len() {
            let ch = self.source[self.cursor..].chars().next().unwrap();
            if ch == '\\' {
                let rest = &self.source[self.cursor..];
                if !rest.starts_with("\\u") {
                    return Err("invalid escape in namespace identifier");
                }
                let begin = self.cursor + 2;
                let (digits, end) = if self.source[begin..].starts_with('{') {
                    let close = self.source[begin + 1..]
                        .find('}')
                        .map(|offset| begin + 1 + offset)
                        .ok_or("invalid escape in namespace identifier")?;
                    (&self.source[begin + 1..close], close + 1)
                } else {
                    let end = begin + 4;
                    (
                        self.source
                            .get(begin..end)
                            .ok_or("invalid escape in namespace identifier")?,
                        end,
                    )
                };
                let code = u32::from_str_radix(digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or("invalid escape in namespace identifier")?;
                if !(if decoded.is_empty() {
                    word_start(code)
                } else {
                    word_part(code)
                }) {
                    return Err("invalid escape in namespace identifier");
                }
                decoded.push(code);
                self.cursor = end;
            } else if if decoded.is_empty() {
                word_start(ch)
            } else {
                word_part(ch)
            } {
                decoded.push(ch);
                self.cursor += ch.len_utf8();
            } else {
                break;
            }
        }
        Ok(decoded)
    }

    fn quoted(&mut self, quote: u8) -> Result<(), &'static str> {
        self.cursor += 1;
        let bytes = self.source.as_bytes();
        while self.cursor < bytes.len() {
            match bytes[self.cursor] {
                b'\\' => {
                    self.cursor += 1;
                    let ch = self.source[self.cursor..]
                        .chars()
                        .next()
                        .ok_or("unterminated namespace string")?;
                    self.cursor += ch.len_utf8();
                }
                byte if byte == quote => {
                    self.cursor += 1;
                    return Ok(());
                }
                _ => {
                    self.cursor += self.source[self.cursor..]
                        .chars()
                        .next()
                        .unwrap()
                        .len_utf8();
                }
            }
        }
        Err("unterminated namespace string")
    }

    fn regexp_end(&self) -> Option<usize> {
        let mut escaped = false;
        let mut in_class = false;
        for (offset, ch) in self.source[self.cursor + 1..].char_indices() {
            match ch {
                '\n' | '\r' | '\u{2028}' | '\u{2029}' => return None,
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '[' => in_class = true,
                ']' => in_class = false,
                '/' if !in_class => {
                    let mut end = self.cursor + 1 + offset + 1;
                    while let Some(ch) = self.source[end..].chars().next() {
                        if !word_part(ch) {
                            break;
                        }
                        end += ch.len_utf8();
                    }
                    return Some(end);
                }
                _ => {}
            }
        }
        None
    }

    fn template(&mut self, depth: usize) -> Result<(), &'static str> {
        if depth > MAX_NESTING {
            return Err("namespace template nesting limit");
        }
        let mut start = self.cursor;
        self.cursor += 1;
        let mut first = true;
        loop {
            match self.source.as_bytes().get(self.cursor).copied() {
                None => return Err("unterminated namespace template"),
                Some(b'\\') => {
                    self.cursor += 1;
                    let ch = self.source[self.cursor..]
                        .chars()
                        .next()
                        .ok_or("unterminated namespace template")?;
                    self.cursor += ch.len_utf8();
                }
                Some(b'\x60') => {
                    self.cursor += 1;
                    self.push(
                        start,
                        if first {
                            TokenKind::Literal
                        } else {
                            TokenKind::TemplateTail
                        },
                        String::new(),
                    );
                    self.expression_expected = false;
                    return Ok(());
                }
                Some(b'$') if self.source[self.cursor..].starts_with("\x24{") => {
                    self.push(
                        start,
                        if first {
                            TokenKind::TemplateHead
                        } else {
                            TokenKind::TemplateMiddle
                        },
                        String::new(),
                    );
                    let open = self.cursor;
                    self.cursor += 2;
                    let token = self.push(open, TokenKind::Punct, "\x24{".to_string());
                    let level = self.groups.len();
                    self.groups.push((token, '{', false));
                    self.expression_expected = true;
                    while self.groups.len() > level {
                        if self.cursor >= self.source.len() {
                            return Err("unterminated namespace template substitution");
                        }
                        self.step(depth + 1)?;
                    }
                    first = false;
                    start = self.cursor;
                }
                Some(_) => {
                    self.cursor += self.source[self.cursor..]
                        .chars()
                        .next()
                        .unwrap()
                        .len_utf8();
                }
            }
        }
    }

    fn step(&mut self, depth: usize) -> Result<(), &'static str> {
        let start = self.cursor;
        let ch = self.source[start..].chars().next().unwrap();
        if ch.is_whitespace() {
            self.cursor += ch.len_utf8();
            return Ok(());
        }
        if self.source[start..].starts_with("//") {
            self.cursor = self.source[start..]
                .find(['\n', '\r', '\u{2028}', '\u{2029}'])
                .map_or(self.source.len(), |offset| start + offset);
            return Ok(());
        }
        if self.source[start..].starts_with("/*") {
            self.cursor = self.source[start + 2..]
                .find("*/")
                .map(|offset| start + 2 + offset + 2)
                .ok_or("unterminated namespace comment")?;
            return Ok(());
        }
        if matches!(ch, '\'' | '"') {
            self.quoted(ch as u8)?;
            self.push(start, TokenKind::Literal, String::new());
            self.expression_expected = false;
            return Ok(());
        }
        if ch == '\x60' {
            return self.template(depth);
        }
        if ch == '/'
            && self.expression_expected
            && let Some(end) = self.regexp_end()
        {
            self.cursor = end;
            self.push(start, TokenKind::Literal, String::new());
            self.expression_expected = false;
            return Ok(());
        }
        if word_start(ch) || ch == '\\' {
            let property_name = matches!(self.previous(), "." | "?.");
            let name = self.identifier()?;
            self.expression_expected = !property_name
                && matches!(
                    name.as_str(),
                    "return"
                        | "throw"
                        | "case"
                        | "delete"
                        | "void"
                        | "typeof"
                        | "new"
                        | "in"
                        | "instanceof"
                        | "yield"
                        | "await"
                        | "else"
                        | "do"
                        | "of"
                );
            self.push(start, TokenKind::Word, name);
            return Ok(());
        }
        if ch.is_ascii_digit()
            || (ch == '.'
                && self
                    .source
                    .as_bytes()
                    .get(start + 1)
                    .is_some_and(u8::is_ascii_digit))
        {
            self.cursor += ch.len_utf8();
            while let Some(byte) = self.source.as_bytes().get(self.cursor).copied() {
                if byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b'.')
                    || (matches!(byte, b'+' | b'-')
                        && matches!(self.source.as_bytes()[self.cursor - 1], b'e' | b'E'))
                {
                    self.cursor += 1;
                } else {
                    break;
                }
            }
            self.push(start, TokenKind::Literal, String::new());
            self.expression_expected = false;
            return Ok(());
        }
        let operator = [
            ">>>=", "===", "!==", "**=", "&&=", "||=", "??=", ">>>", "<<=", ">>=", "...", "=>",
            "?.", "++", "--", "**", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "??", "+=",
            "-=", "*=", "/=", "%=", "&=", "|=", "^=",
        ]
        .into_iter()
        .find(|operator| self.source[start..].starts_with(operator));
        let text = operator.map_or_else(|| ch.to_string(), str::to_owned);
        self.cursor += text.len();
        let previous = self.previous().to_owned();
        if matches!(text.as_str(), "(" | "[" | "{") {
            let statement_end = if text == "(" {
                matches!(
                    previous.as_str(),
                    "if" | "while" | "for" | "with" | "switch" | "catch"
                )
            } else if text == "{" {
                matches!(
                    previous.as_str(),
                    "" | ")" | "=>" | ";" | "}" | "else" | "try" | "finally" | "do"
                ) || self
                    .tokens
                    .iter()
                    .rev()
                    .take_while(|token| !matches!(token.text.as_str(), ";" | "{" | "}"))
                    .any(|token| matches!(token.text.as_str(), "class" | "namespace"))
            } else {
                false
            };
            let index = self.push(start, TokenKind::Punct, text.clone());
            if self.groups.len() >= MAX_NESTING {
                return Err("namespace delimiter nesting limit");
            }
            self.groups.push((index, ch, statement_end));
            self.expression_expected = true;
        } else if matches!(text.as_str(), ")" | "]" | "}") {
            let (open, delimiter, statement_end) =
                self.groups.pop().ok_or("unbalanced namespace delimiter")?;
            if !matches!((delimiter, ch), ('(', ')') | ('[', ']') | ('{', '}')) {
                return Err("unbalanced namespace delimiter");
            }
            let close = self.push(start, TokenKind::Punct, text);
            self.pairs[open] = Some(close);
            self.pairs[close] = Some(open);
            self.expression_expected = statement_end;
        } else {
            self.expression_expected = !matches!(text.as_str(), "." | "?." | "++" | "--");
            self.push(start, TokenKind::Punct, text);
        }
        Ok(())
    }
}

pub(super) fn lex(source: &str) -> Result<Lexed, &'static str> {
    let mut lexer = Lexer::new(source);
    while lexer.cursor < source.len() {
        lexer.step(0)?;
    }
    if !lexer.groups.is_empty() {
        return Err("unbalanced namespace delimiter");
    }
    Ok(Lexed {
        tokens: lexer.tokens,
        pairs: lexer.pairs,
    })
}

fn text(lexed: &Lexed, index: usize) -> &str {
    lexed
        .tokens
        .get(index)
        .map_or("", |token| token.text.as_str())
}

fn has_line_terminator(source: &str, start: usize, end: usize) -> bool {
    source
        .get(start..end)
        .is_some_and(|gap| gap.contains(['\n', '\r', '\u{2028}', '\u{2029}']))
}

fn is_namespace(source: &str, lexed: &Lexed, index: usize) -> bool {
    text(lexed, index) == "namespace"
        && !matches!(
            index.checked_sub(1).map(|i| text(lexed, i)),
            Some("." | "?.")
        )
        && !index.checked_sub(1).is_some_and(|prev| {
            text(lexed, prev) == "declare"
                && !has_line_terminator(source, lexed.tokens[prev].end, lexed.tokens[index].start)
        })
        && (text(lexed, index + 1) == "{"
            || (lexed
                .tokens
                .get(index + 1)
                .is_some_and(|token| token.kind == TokenKind::Word)
                && !matches!(text(lexed, index + 1), "in" | "instanceof")
                && matches!(text(lexed, index + 2), "{" | "." | "")))
}

fn ambient_block_end(source: &str, lexed: &Lexed, cursor: usize) -> Option<usize> {
    if cursor > 0 && matches!(text(lexed, cursor - 1), "." | "?.") {
        return None;
    }
    let exported = text(lexed, cursor) == "export";
    let declare = cursor + usize::from(exported);
    if text(lexed, declare) != "declare" {
        return None;
    }
    if exported
        && has_line_terminator(
            source,
            lexed.tokens[cursor].end,
            lexed.tokens.get(declare)?.start,
        )
    {
        return None;
    }
    let kind = lexed.tokens.get(declare + 1)?;
    if has_line_terminator(source, lexed.tokens[declare].end, kind.start) {
        return None;
    }
    let mut body = match kind.text.as_str() {
        "global" => declare + 2,
        "module" | "namespace" => {
            if !lexed
                .tokens
                .get(declare + 2)
                .is_some_and(|token| matches!(token.kind, TokenKind::Word | TokenKind::Literal))
            {
                return None;
            }
            let mut next = declare + 3;
            while text(lexed, next) == "."
                && lexed
                    .tokens
                    .get(next + 1)
                    .is_some_and(|token| token.kind == TokenKind::Word)
            {
                next += 2;
            }
            next
        }
        _ => return None,
    };
    if text(lexed, body) != "{" {
        return None;
    }
    body = lexed.pairs[body]? + 1;
    Some(body + usize::from(text(lexed, body) == ";"))
}

#[derive(Debug)]
struct Variable {
    name: String,
    token: usize,
    initializer: Option<(usize, usize)>,
}

#[derive(Debug)]
enum Export {
    Variables {
        start: usize,
        end: usize,
        declarations: Vec<Variable>,
    },
    /// Functions and classes keep a local declaration binding; publication
    /// happens only after the declaration itself has completed successfully.
    Declaration {
        start: usize,
        keyword_end: usize,
        end: usize,
        name: String,
    },
    /// A lowered decorated class keeps its local binding and publishes only
    /// after member and class decoration has completed.
    Publication {
        start: usize,
        end: usize,
        name: String,
    },
}

#[derive(Debug)]
struct Body {
    source: String,
    lexed: Lexed,
    exports: Vec<Export>,
    namespaces: Vec<Site>,
    enums: Vec<(super::enums::Site, usize)>,
    bindings: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NamespaceKey {
    Root(String),
    Exported(usize, String),
    Private(usize, String),
}

#[derive(Default)]
struct Lowering {
    groups: BTreeMap<NamespaceKey, usize>,
    members: Vec<BTreeSet<String>>,
    identifiers: BTreeSet<String>,
    next_alias: usize,
    next_scope: usize,
    enum_constants: BTreeMap<usize, super::enums::Constants>,
    enum_members: BTreeMap<usize, BTreeSet<String>>,
    enum_budget: super::enums::EnumEmissionBudget,
}

impl Lowering {
    fn group(&mut self, key: NamespaceKey) -> usize {
        if let Some(group) = self.groups.get(&key) {
            return *group;
        }
        let group = self.members.len();
        self.members.push(BTreeSet::new());
        self.groups.insert(key, group);
        group
    }

    fn observe_identifiers(&mut self, lexed: &Lexed) {
        self.identifiers.extend(
            lexed
                .tokens
                .iter()
                .filter(|token| token.kind == TokenKind::Word)
                .map(|token| token.text.clone()),
        );
    }

    fn alias(&mut self) -> String {
        loop {
            let candidate = format!("__franken_namespace_{}", self.next_alias);
            self.next_alias += 1;
            if self.identifiers.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

fn declaration_binding(lexed: &Lexed, cursor: usize) -> Option<(&str, bool)> {
    let exported = text(lexed, cursor) == "export";
    let mut head = cursor + usize::from(exported);
    if text(lexed, head) == "async" {
        head += 1;
    }
    if !matches!(
        text(lexed, head),
        "class" | "function" | "const" | "let" | "var" | "enum"
    ) {
        return None;
    }
    let name = head + 1 + usize::from(text(lexed, head + 1) == "*");
    lexed
        .tokens
        .get(name)
        .filter(|token| token.kind == TokenKind::Word)
        .map(|token| (token.text.as_str(), exported))
}

fn namespace_site(
    source: &str,
    lexed: &Lexed,
    cursor: usize,
    erase_types: fn(&str) -> String,
    lowering: &mut Lowering,
    parent: Option<(usize, usize)>,
    depth: usize,
) -> Result<Option<(Site, usize)>, &'static str> {
    let exported = text(lexed, cursor) == "export";
    let declaration = cursor + usize::from(exported);
    if !is_namespace(source, lexed, declaration) {
        return Ok(None);
    }
    if depth >= MAX_NESTING {
        return Err("namespace declaration nesting limit");
    }
    let mut path = Vec::new();
    let mut name_token = declaration + 1;
    loop {
        let name = lexed
            .tokens
            .get(name_token)
            .filter(|token| token.kind == TokenKind::Word)
            .ok_or(INVALID_NAMESPACE)?;
        path.push(name.text.clone());
        if path.len().saturating_add(depth) > MAX_NESTING {
            return Err("namespace declaration nesting limit");
        }
        if text(lexed, name_token + 1) != "." {
            break;
        }
        name_token += 2;
    }
    let open = name_token + 1;
    if text(lexed, open) != "{" {
        return Err(INVALID_NAMESPACE);
    }
    let close = lexed.pairs[open].ok_or(INVALID_NAMESPACE)?;
    let finish = close + 1 + usize::from(text(lexed, close + 1) == ";");
    let name = path[0].clone();
    let key = match parent {
        None => NamespaceKey::Root(name.clone()),
        Some((group, _)) if exported => NamespaceKey::Exported(group, name.clone()),
        Some((_, scope)) => NamespaceKey::Private(scope, name.clone()),
    };
    let group = lowering.group(key);
    let content = &source[lexed.tokens[open].end..lexed.tokens[close].start];
    // A.B.C is the same declaration tree as A { export namespace B.C { ... } }.
    // Keep the original body intact, including its line terminators and trivia.
    let expanded;
    let content = if path.len() > 1 {
        expanded = format!("export namespace {} {{{content}}}", path[1..].join("."));
        expanded.as_str()
    } else {
        content
    };
    let body = body(content, erase_types, lowering, group, depth + 1)?;
    let members = &mut lowering.members[group];
    for export in &body.exports {
        match export {
            Export::Variables { declarations, .. } => {
                members.extend(declarations.iter().map(|item| item.name.clone()));
            }
            Export::Declaration { name, .. } | Export::Publication { name, .. } => {
                members.insert(name.clone());
            }
        }
    }
    members.extend(
        body.namespaces
            .iter()
            .filter(|site| site.exported)
            .map(|site| site.name.clone()),
    );
    Ok(Some((
        Site {
            start: lexed.tokens[cursor].start,
            end: lexed.tokens[finish - 1].end,
            name,
            exported,
            group,
            body,
        },
        finish,
    )))
}

fn statement_end(lexed: &Lexed, source: &str, mut cursor: usize) -> usize {
    let first = cursor;
    while cursor < lexed.tokens.len() {
        if text(lexed, cursor) == ";" {
            return cursor + 1;
        }
        if cursor > first {
            let token = &lexed.tokens[cursor];
            let previous = &lexed.tokens[cursor - 1];
            let newline = source[previous.end..token.start].contains(['\n', '\r']);
            let prior_complete = (previous.kind != TokenKind::Punct
                || matches!(previous.text.as_str(), ")" | "]" | "}" | "++" | "--"))
                && !matches!(
                    previous.text.as_str(),
                    "await"
                        | "yield"
                        | "new"
                        | "typeof"
                        | "delete"
                        | "void"
                        | "in"
                        | "instanceof"
                        | "of"
                        | "function"
                        | "async"
                );
            if newline
                && prior_complete
                && token.kind == TokenKind::Word
                && !matches!(token.text.as_str(), "in" | "instanceof" | "of")
            {
                return cursor;
            }
        }
        if matches!(text(lexed, cursor), "(" | "[" | "{" | "\x24{") {
            cursor = lexed.pairs[cursor].unwrap() + 1;
        } else {
            cursor += 1;
        }
    }
    cursor
}

fn variable_exports(
    lexed: &Lexed,
    source: &str,
    start: usize,
) -> Result<(Export, usize), &'static str> {
    let end = statement_end(lexed, source, start + 2);
    let content_end = if end > 0 && text(lexed, end - 1) == ";" {
        end - 1
    } else {
        end
    };
    let mut declarations = Vec::new();
    let mut cursor = start + 2;
    while cursor < content_end {
        let name = lexed
            .tokens
            .get(cursor)
            .filter(|token| token.kind == TokenKind::Word)
            .ok_or(INVALID_EXPORT)?;
        let token = cursor;
        cursor += 1;
        let initializer = if text(lexed, cursor) == "=" {
            cursor += 1;
            let expression_start = cursor;
            while cursor < content_end && text(lexed, cursor) != "," {
                if matches!(text(lexed, cursor), "(" | "[" | "{" | "\x24{") {
                    cursor = lexed.pairs[cursor].unwrap() + 1;
                } else {
                    cursor += 1;
                }
            }
            if cursor == expression_start {
                return Err(INVALID_EXPORT);
            }
            Some((
                lexed.tokens[expression_start].start,
                lexed.tokens[cursor - 1].end,
            ))
        } else {
            if text(lexed, start + 1) == "const" {
                return Err(INVALID_EXPORT);
            }
            None
        };
        declarations.push(Variable {
            name: name.text.clone(),
            token,
            initializer,
        });
        if cursor < content_end {
            if text(lexed, cursor) != "," {
                return Err(INVALID_EXPORT);
            }
            cursor += 1;
            if cursor == content_end {
                return Err(INVALID_EXPORT);
            }
        }
    }
    if declarations.is_empty() {
        return Err(INVALID_EXPORT);
    }
    Ok((
        Export::Variables {
            start: lexed.tokens[start].start,
            end: lexed.tokens[end - 1].end,
            declarations,
        },
        end,
    ))
}

fn body(
    source: &str,
    erase_types: fn(&str) -> String,
    lowering: &mut Lowering,
    group: usize,
    depth: usize,
) -> Result<Body, &'static str> {
    let source = erase_types(source);
    let lexed = lex(&source)?;
    lowering.observe_identifiers(&lexed);
    let scope = lowering.next_scope;
    lowering.next_scope += 1;
    let mut exports = Vec::new();
    let mut namespaces = Vec::new();
    let mut enums = Vec::new();
    let mut bindings = BTreeSet::new();
    let mut cursor = 0;
    while cursor < lexed.tokens.len() {
        if let Some(finish) = ambient_block_end(&source, &lexed, cursor) {
            cursor = finish;
            continue;
        }
        if let Some((site, finish)) = namespace_site(
            &source,
            &lexed,
            cursor,
            str::to_owned,
            lowering,
            Some((group, scope)),
            depth,
        )? {
            namespaces.push(site);
            cursor = finish;
            continue;
        }
        if let Some((site, finish)) = super::enums::site(&source, &lexed, cursor)? {
            if !site.ambient {
                let key = if site.exported {
                    NamespaceKey::Exported(group, site.name.clone())
                } else {
                    NamespaceKey::Private(scope, site.name.clone())
                };
                let enum_group = lowering.group(key);
                lowering
                    .enum_members
                    .entry(enum_group)
                    .or_default()
                    .extend(site.members.iter().map(|member| member.name.clone()));
                if site.exported {
                    lowering.members[group].insert(site.name.clone());
                }
                enums.push((site, enum_group));
            } else {
                enums.push((site, group));
            }
            cursor = finish;
            continue;
        }
        if let Some((name, _)) = declaration_binding(&lexed, cursor) {
            bindings.insert(name.to_owned());
        }
        if text(&lexed, cursor) == "export" {
            let next = text(&lexed, cursor + 1);
            if let Some((name, end)) = local_publication(&lexed, cursor) {
                exports.push(Export::Publication {
                    start: lexed.tokens[cursor].start,
                    end: lexed.tokens[end - 1].end,
                    name,
                });
                cursor = end;
                continue;
            }
            if matches!(next, "const" | "let" | "var") {
                let (export, end) = variable_exports(&lexed, &source, cursor)?;
                exports.push(export);
                cursor = end;
                continue;
            }
            if next == "class" {
                let name = cursor + 2;
                if lexed
                    .tokens
                    .get(name)
                    .is_none_or(|token| token.kind != TokenKind::Word)
                    || matches!(text(&lexed, name), "extends" | "implements")
                {
                    return Err(INVALID_EXPORT);
                }
                let end = bindings::class_declaration_end(&source, &lexed, cursor + 1)?;
                exports.push(Export::Declaration {
                    start: lexed.tokens[cursor].start,
                    keyword_end: lexed.tokens[cursor].end,
                    end: lexed.tokens[end - 1].end,
                    name: lexed.tokens[name].text.clone(),
                });
                cursor = end;
                continue;
            }
            let mut function = cursor + 1;
            if text(&lexed, function) == "async" {
                function += 1;
            }
            if text(&lexed, function) != "function" {
                return Err(INVALID_EXPORT);
            }
            let mut name = function + 1;
            if text(&lexed, name) == "*" {
                name += 1;
            }
            if lexed
                .tokens
                .get(name)
                .is_none_or(|token| token.kind != TokenKind::Word)
                || text(&lexed, name + 1) != "("
            {
                return Err(INVALID_EXPORT);
            }
            let params_end = lexed.pairs[name + 1].ok_or(INVALID_EXPORT)?;
            let open = params_end + 1;
            if text(&lexed, open) != "{" {
                return Err(INVALID_EXPORT);
            }
            let end = lexed.pairs[open].ok_or(INVALID_EXPORT)? + 1;
            exports.push(Export::Declaration {
                start: lexed.tokens[cursor].start,
                keyword_end: lexed.tokens[cursor].end,
                end: lexed.tokens[end - 1].end,
                name: lexed.tokens[name].text.clone(),
            });
            cursor = end;
            continue;
        }
        if matches!(text(&lexed, cursor), "(" | "[" | "{" | "\x24{") {
            let end = lexed.pairs[cursor].unwrap();
            if (cursor + 1..end).any(|index| is_namespace(&source, &lexed, index)) {
                return Err("namespace declarations require module or namespace scope");
            }
            cursor = end + 1;
        } else {
            cursor += 1;
        }
    }
    Ok(Body {
        source,
        lexed,
        exports,
        namespaces,
        enums,
        bindings,
    })
}

fn local_publication(lexed: &Lexed, start: usize) -> Option<(String, usize)> {
    if text(lexed, start) != "export"
        || text(lexed, start + 1) != "{"
        || lexed.tokens.get(start + 2)?.kind != TokenKind::Word
        || text(lexed, start + 3) != "}"
    {
        return None;
    }
    let end = start + 4 + usize::from(text(lexed, start + 4) == ";");
    Some((lexed.tokens[start + 2].text.clone(), end))
}

#[derive(Debug)]
struct Site {
    start: usize,
    end: usize,
    name: String,
    exported: bool,
    group: usize,
    body: Body,
}

pub(super) fn apply(
    source: &str,
    edits: &[Edit],
    start: usize,
    end: usize,
) -> Result<String, &'static str> {
    let mut out = String::new();
    let mut cursor = start;
    for edit in edits
        .iter()
        .filter(|edit| edit.start >= start && edit.end <= end)
    {
        if edit.start < cursor {
            return Err("overlapping namespace source edits");
        }
        out.push_str(&source[cursor..edit.start]);
        out.push_str(&edit.replacement);
        cursor = edit.end;
    }
    out.push_str(&source[cursor..end]);
    Ok(out)
}

fn render_body_exports(
    body: &Body,
    name: &str,
    members: &BTreeSet<String>,
    alias: &str,
) -> Result<String, &'static str> {
    let mut replacements = BTreeMap::from([(name.to_owned(), alias.to_owned())]);
    for member in members {
        replacements.insert(member.clone(), format!("{alias}.{member}"));
    }
    let ignored = body
        .exports
        .iter()
        .flat_map(|export| match export {
            Export::Variables { declarations, .. } => {
                declarations.iter().map(|item| item.token).collect()
            }
            Export::Declaration { .. } | Export::Publication { .. } => Vec::new(),
        })
        .collect::<BTreeSet<_>>();
    let references = bindings::rewrite(&body.source, &body.lexed, &replacements, &ignored)?;
    let mut edits = references.iter().filter(|edit| !body.exports.iter().any(|export| {
        matches!(export, Export::Variables { start, end, .. } | Export::Publication { start, end, .. } if edit.start >= *start && edit.end <= *end)
    })).cloned().collect::<Vec<_>>();
    for export in &body.exports {
        match export {
            Export::Variables {
                start,
                end,
                declarations,
            } => {
                let mut replacement = String::new();
                for declaration in declarations {
                    if let Some((begin, finish)) = declaration.initializer {
                        let expression = apply(&body.source, &references, begin, finish)?;
                        replacement
                            .push_str(&format!("{alias}.{} = {expression};", declaration.name));
                    }
                }
                // Keep erased declarations' original line terminators even
                // when an uninitialized export has no runtime assignment.
                let original_lines = body.source[*start..*end].matches('\n').count();
                let generated_lines = replacement.matches('\n').count();
                replacement.extend(std::iter::repeat_n(
                    '\n',
                    original_lines.saturating_sub(generated_lines),
                ));
                edits.push(Edit {
                    start: *start,
                    end: *end,
                    replacement,
                });
            }
            Export::Declaration {
                start,
                keyword_end,
                end,
                name,
            } => {
                edits.push(Edit {
                    start: *start,
                    end: *keyword_end,
                    replacement: String::new(),
                });
                edits.push(Edit {
                    start: *end,
                    end: *end,
                    replacement: format!(" {alias}.{name} = {name};"),
                });
            }
            Export::Publication { start, end, name } => {
                edits.push(Edit {
                    start: *start,
                    end: *end,
                    replacement: format!("{alias}.{name} = {name};"),
                });
            }
        }
    }
    edits.sort_by_key(|edit| (edit.start, edit.end));
    apply(&body.source, &edits, 0, body.source.len())
}

fn render_body(site: &Site, alias: &str, lowering: &mut Lowering) -> Result<String, &'static str> {
    let flattened;
    let parsed = if site.body.namespaces.is_empty()
        && site.body.enums.is_empty()
        && !site.body.source.contains("enum")
    {
        &site.body
    } else {
        enum Child<'a> {
            Namespace(&'a Site),
            Enum(&'a super::enums::Site, usize),
        }

        let mut children = site
            .body
            .namespaces
            .iter()
            .map(Child::Namespace)
            .chain(
                site.body
                    .enums
                    .iter()
                    .map(|(declaration, group)| Child::Enum(declaration, *group)),
            )
            .collect::<Vec<_>>();
        children.sort_by_key(|child| match child {
            Child::Namespace(site) => site.start,
            Child::Enum(site, _) => site.start,
        });
        let mut bindings = site.body.bindings.clone();
        let mut edits = Vec::new();
        for child in children {
            let edit = match child {
                Child::Namespace(child) => Edit {
                    start: child.start,
                    end: child.end,
                    replacement: render_namespace(
                        child,
                        Some(alias),
                        &mut bindings,
                        None,
                        lowering,
                    )?,
                },
                Child::Enum(declaration, group) => {
                    let binding =
                        if declaration.ambient || !bindings.insert(declaration.name.clone()) {
                            ""
                        } else {
                            "let"
                        };
                    Edit {
                        start: declaration.start,
                        end: declaration.end,
                        replacement: super::enums::render(
                            &site.body.source,
                            declaration,
                            super::enums::Emission {
                                members: lowering.enum_members.entry(group).or_default(),
                                constants: lowering.enum_constants.entry(group).or_default(),
                                parent: declaration.exported.then_some(alias),
                                declaration: binding,
                                export: false,
                                identifiers: &mut lowering.identifiers,
                                serial: &mut lowering.next_alias,
                                namespace_scope: true,
                                budget: &mut lowering.enum_budget,
                            },
                        )?,
                    }
                }
            };
            edits.push(edit);
        }
        let source = apply(&site.body.source, &edits, 0, site.body.source.len())?;
        // Function and block scopes can still contain enums. Lower those
        // declarations before resolving references to this namespace's exports.
        let source = super::enums::lower_with_budget(&source, &mut lowering.enum_budget)?;
        // Resolve the enclosing scope over the generated JavaScript too. Its
        // references remain free inside child activations unless a child has
        // a real local binding, exactly as in ordinary nested functions.
        flattened = body(&source, str::to_owned, lowering, site.group, 0)?;
        &flattened
    };
    render_body_exports(parsed, &site.name, &lowering.members[site.group], alias)
}

fn render_namespace(
    site: &Site,
    parent: Option<&str>,
    bindings: &mut BTreeSet<String>,
    named_exports: Option<&mut BTreeSet<String>>,
    lowering: &mut Lowering,
) -> Result<String, &'static str> {
    let alias = lowering.alias();
    let body = render_body(site, &alias, lowering)?;
    let mut out = String::new();
    if bindings.insert(site.name.clone()) {
        let declaration = if parent.is_some() { "let" } else { "var" };
        out.push_str(&format!("{declaration} {}; ", site.name));
    }
    if site.exported
        && let Some(exports) = named_exports
        && exports.insert(site.name.clone())
    {
        out.push_str(&format!("export {{ {} }}; ", site.name));
    }
    let initializer = if site.exported
        && let Some(parent) = parent
    {
        // A nested namespace has a local binding in this parent fragment.
        // Publish the shared object before the body runs, while preserving
        // that binding if a guest later replaces the exported property.
        format!(
            "{name} = {parent}.{name} || ({parent}.{name} = {{}})",
            name = site.name,
        )
    } else {
        format!("{name} || ({name} = {{}})", name = site.name)
    };
    out.push_str(&format!(
        "(function ({alias}) {{{body}\n}})({initializer});"
    ));
    Ok(out)
}

/// Lower supported namespaces using the caller's real annotation eraser.
///
/// A new function activation at each declaration site preserves private
/// locals and evaluation order. Only exported variable references become
/// namespace properties; function, class and nested namespace declarations
/// retain their local bindings. Exported descendants merge by their parent
/// namespace identity; private descendants belong to one parent activation.
pub fn lower(source: &str, erase_types: fn(&str) -> String) -> Result<String, &'static str> {
    if !source.contains("namespace") {
        return Ok(source.to_owned());
    }
    let lexed = lex(source)?;
    let mut sites = Vec::new();
    let mut bindings = BTreeSet::new();
    let mut named_exports = BTreeSet::new();
    let mut lowering = Lowering::default();
    lowering.observe_identifiers(&lexed);
    let mut cursor = 0;
    while cursor < lexed.tokens.len() {
        if let Some((name, _)) = local_publication(&lexed, cursor) {
            named_exports.insert(name);
        }
        if let Some(finish) = ambient_block_end(source, &lexed, cursor) {
            cursor = finish;
            continue;
        }
        if let Some((site, finish)) =
            namespace_site(source, &lexed, cursor, erase_types, &mut lowering, None, 0)?
        {
            sites.push(site);
            cursor = finish;
            continue;
        }
        if let Some((declaration, finish)) = super::enums::site(source, &lexed, cursor)? {
            if !declaration.ambient {
                lowering.group(NamespaceKey::Root(declaration.name.clone()));
                bindings.insert(declaration.name.clone());
                if declaration.exported {
                    named_exports.insert(declaration.name.clone());
                }
            }
            cursor = finish;
            continue;
        }
        if let Some((name, exported)) = declaration_binding(&lexed, cursor) {
            bindings.insert(name.to_owned());
            if exported {
                named_exports.insert(name.to_owned());
            }
        }
        if matches!(text(&lexed, cursor), "(" | "[" | "{" | "\x24{") {
            let end = lexed.pairs[cursor].unwrap();
            if (cursor + 1..end).any(|index| is_namespace(source, &lexed, index)) {
                return Err("namespace declarations require module or namespace scope");
            }
            cursor = end + 1;
        } else {
            cursor += 1;
        }
    }
    if sites.is_empty() {
        return Ok(source.to_owned());
    }
    let mut out = String::with_capacity(source.len());
    let mut copied = 0;
    for site in sites {
        out.push_str(&source[copied..site.start]);
        out.push_str(&render_namespace(
            &site,
            None,
            &mut bindings,
            Some(&mut named_exports),
            &mut lowering,
        )?);
        copied = site.end;
    }
    out.push_str(&source[copied..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_stay_at_their_original_sites() {
        let source = "namespace N { export let x = first(); }\nstep();\nnamespace N { export const y = x + last(); }";
        let actual = lower(source, str::to_owned).unwrap();
        assert_eq!(actual.matches("var N;").count(), 1);
        assert_eq!(actual.matches("(function (").count(), 2);
        assert!(actual.find("first()").unwrap() < actual.find("step()").unwrap());
        assert!(actual.find("step()").unwrap() < actual.find("last()").unwrap());
        assert!(actual.contains("__franken_namespace_1.y = __franken_namespace_1.x + last();"));
    }

    #[test]
    fn uninitialized_exports_do_not_reset_existing_properties() {
        let actual = lower(
            "namespace N { export let x = 1; } namespace N { export let x; export var y; }",
            str::to_owned,
        )
        .unwrap();
        assert_eq!(actual.matches(".x =").count(), 1);
        assert!(!actual.contains(".y ="));
        assert_eq!(actual.matches("(function (").count(), 2);
        assert_eq!(
            lower("namespace N { export const x; }", str::to_owned),
            Err(INVALID_EXPORT)
        );
    }

    #[test]
    fn identifiers_are_hygienic_even_when_unicode_escaped() {
        let actual = lower("const __franken_namespace_\\u0030 = 9; namespace N { export const x = __franken_namespace_0; }", str::to_owned).unwrap();
        assert!(actual.contains("(function (__franken_namespace_1)"));
        assert!(actual.contains(".x = __franken_namespace_0;"));
    }

    #[test]
    fn same_site_functions_remain_local_and_cross_site_functions_use_properties() {
        let actual = lower("namespace N { export function self() { return self; } export function read() { return later(); } } namespace N { export function later() { return 2; } }", str::to_owned).unwrap();
        assert!(actual.contains("return self;"));
        assert!(actual.contains("return __franken_namespace_0.later();"));
        assert!(actual.contains("__franken_namespace_0.self = self;"));
    }

    #[test]
    fn classes_keep_local_names_and_publish_after_their_complete_declarations() {
        let actual = lower(
            "namespace N { export const value = 3; export class C { static self() { return C; } read() { return value; } } observe(C); } namespace N { export class D extends C { read() { return super.read() + value; } } }",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("class C { static self() { return C; }"));
        assert!(actual.contains("return __franken_namespace_0.value;"));
        assert!(actual.contains("__franken_namespace_0.C = C; observe(C);"));
        assert!(actual.contains("class D extends __franken_namespace_1.C"));
        assert!(actual.contains("return super.read() + __franken_namespace_1.value;"));
        assert!(actual.contains("__franken_namespace_1.D = D;"));
    }

    #[test]
    fn class_heritage_braces_and_literal_text_are_not_declaration_boundaries() {
        let actual = lower(
            "namespace N { export class C extends (class { read() { return 'export class Wrong {}'; } }) { ['{']() { return C; } } step(); }",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("return 'export class Wrong {}';"));
        assert!(actual.contains("['{']() { return C; } } __franken_namespace_0.C = C; step();"));
        assert_eq!(actual.matches("__franken_namespace_0.C = C;").count(), 1);
    }

    #[test]
    fn class_exports_require_named_valid_declarations() {
        for source in [
            "namespace N { export class {} }",
            "namespace N { export class extends Base {} }",
            "namespace N { export default class C {} }",
            "namespace N { export class C extends (Base, ) {} }",
            "namespace N { export class C { method() { return; extra extra; } } }",
        ] {
            assert!(lower(source, str::to_owned).is_err(), "{source}");
        }
    }

    #[test]
    fn exported_namespace_reuses_class_binding() {
        let actual = lower("export class Box {} export namespace Box { export const value = 1; } export namespace Box { export const other = value; }", str::to_owned).unwrap();
        assert!(!actual.contains("var Box;"));
        assert!(!actual.contains("export { Box };"));
        assert!(actual.contains("__franken_namespace_1.other = __franken_namespace_1.value;"));
    }

    #[test]
    fn nested_and_dotted_fragments_share_only_their_exported_namespace_groups() {
        let actual = lower(
            "namespace App { export let offset = 2; export namespace Model { export function read() { return offset + value; } } } namespace App.Model { export let value = 3; } namespace Other.Model { export function read() { return value; } }",
            str::to_owned,
        )
        .unwrap();
        assert!(
            actual.contains("return __franken_namespace_0.offset + __franken_namespace_1.value;")
        );
        assert!(
            actual.contains(
                "Model = __franken_namespace_0.Model || (__franken_namespace_0.Model = {})"
            )
        );
        assert!(actual.contains("__franken_namespace_3.value = 3;"));
        assert!(actual.contains("return value;"));
        assert_eq!(actual.matches("var App;").count(), 1);
    }

    #[test]
    fn private_nested_groups_belong_to_one_parent_fragment() {
        let actual = lower(
            "const value = 7; namespace App { namespace Hidden { export const value = 1; } export function first() { return Hidden.value; } } namespace App { namespace Hidden { export function read() { return value; } } export function second() { return Hidden.read(); } }",
            str::to_owned,
        )
        .unwrap();
        assert_eq!(actual.matches("let Hidden;").count(), 2);
        assert!(actual.contains("return Hidden.value;"));
        assert!(actual.contains("return Hidden.read();"));
        assert!(actual.contains("return value;"));
        assert!(!actual.contains(".Hidden ="));
    }

    #[test]
    fn nested_namespace_bindings_survive_export_property_replacement() {
        let actual = lower(
            "namespace App { export namespace Child { export let x = 1; } export function local() { return Child.x; } } namespace App { export function shared() { return Child.x; } }",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("return Child.x;"));
        assert!(actual.contains("return __franken_namespace_2.Child.x;"));
        assert_eq!(actual.matches("let Child;").count(), 1);
    }

    #[test]
    fn function_local_enums_resolve_enclosing_namespace_exports() {
        let actual = lower(
            "namespace Factory { export let base = 3; export function make(offset) { enum Result { A = base + offset, B = A + 1 } return Result; } }",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("let Result;"));
        assert!(!actual.contains("enum Result"));
        assert!(actual.contains("__franken_namespace_0.base + offset"));
        assert!(actual.contains("return Result;"));
        assert!(actual.contains("__franken_namespace_0.make = make;"));
    }

    #[test]
    fn nested_namespace_bindings_are_lexical_at_the_declaration_site() {
        let actual = lower(
            "namespace Outer { observe(typeof Child); export namespace Child { export const value = 3; } export function read() { return Child; } }",
            str::to_owned,
        )
        .unwrap();
        assert_eq!(actual.matches("let Child;").count(), 1);
        assert!(!actual.contains("var Child;"));
        assert!(actual.contains("observe(typeof Child);"));
        let observation = actual.find("observe(typeof Child);").unwrap();
        let declaration = actual.find("let Child;").unwrap();
        assert!(observation < declaration);
        assert!(
            actual.contains(
                "Child = __franken_namespace_0.Child || (__franken_namespace_0.Child = {})"
            )
        );
        assert!(actual.contains("return Child;"));
    }

    #[test]
    fn enum_and_namespace_merges_share_the_first_lexical_binding() {
        let actual = lower(
            "namespace Api { export namespace First { export const tag = 1; } export enum First { A = 2 } export namespace First { export const tail = 3; } export enum First { B = A + 1 } export enum Second { A = 4 } export namespace Second { export const tag = 5; } export enum Second { B = A + 1 } }",
            str::to_owned,
        )
        .unwrap();
        for name in ["First", "Second"] {
            assert_eq!(actual.matches(&format!("let {name};")).count(), 1);
            assert!(!actual.contains(&format!("var {name};")));
        }
        assert!(actual.find("let First;").unwrap() < actual.find(".tag = 1;").unwrap());
        let first_namespace = actual.find(".tag = 1;").unwrap();
        let first_enum = actual.find("(2); __enum[\"A\"]").unwrap();
        let second_enum = actual.find("(4); __enum[\"A\"]").unwrap();
        let second_namespace = actual.find(".tag = 5;").unwrap();
        assert!(first_namespace < first_enum);
        assert!(second_enum < second_namespace);
        assert!(actual.contains("(3); __enum[\"B\"]"));
        assert!(actual.contains("(5); __enum[\"B\"]"));
    }

    #[test]
    fn exported_dotted_namespace_exports_only_its_root_binding() {
        let actual = lower(
            "export namespace Api.V1.Models { export const value = 1; } export namespace Api.V1.Models { export const next = value + 1; }",
            str::to_owned,
        )
        .unwrap();
        assert_eq!(actual.matches("export { Api };").count(), 1);
        assert!(!actual.contains("export { V1 }"));
        assert!(!actual.contains("export { Models }"));
        assert!(actual.contains("__franken_namespace_5.next = __franken_namespace_5.value + 1;"));
    }

    #[test]
    fn nested_namespace_paths_and_declaration_scopes_are_validated() {
        for source in [
            "namespace A. { export let x = 1; }",
            "namespace A..B { export let x = 1; }",
            "namespace A { export namespace {} }",
            "namespace A { if (true) { namespace B {} } }",
            "namespace A { function f() { namespace B {} } }",
        ] {
            assert!(lower(source, str::to_owned).is_err(), "{source}");
        }
        let source = format!("namespace {} {{}}", vec!["N"; MAX_NESTING + 1].join("."));
        assert_eq!(
            lower(&source, str::to_owned),
            Err("namespace declaration nesting limit")
        );
    }

    #[test]
    fn literal_and_comment_namespace_text_is_not_replaced() {
        let source = "const text = '/*__namespace:N__*/'; namespace N { export const value = /namespace N/.source; }";
        let actual = lower(source, str::to_owned).unwrap();
        assert!(actual.contains("'/*__namespace:N__*/'"));
        assert!(actual.contains("/namespace N/.source"));
    }

    #[test]
    fn multiline_declarations_keep_initializer_boundaries() {
        let actual = lower(
            "namespace N { export let\nx =\n1\nexport const y =\nx + 1\n}",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("__franken_namespace_0.x = 1;"));
        assert!(actual.contains("__franken_namespace_0.y = __franken_namespace_0.x + 1;"));
        let actual = lower(
            "namespace N { export const read = async () => await\nPromise.resolve(2); }",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("async () => await\nPromise.resolve(2)"));
    }

    #[test]
    fn reserved_property_names_do_not_turn_division_into_a_regexp() {
        let actual = lower(
            "namespace N { export const divisor = 2; export const value = object.return / divisor / 3; export const optional = object?.in / divisor / 3; }",
            str::to_owned,
        )
        .unwrap();
        assert!(actual.contains("object.return / __franken_namespace_0.divisor / 3"));
        assert!(actual.contains("object?.in / __franken_namespace_0.divisor / 3"));
    }

    #[test]
    fn ambient_namespace_and_global_blocks_stay_untouched_for_type_erasure() {
        let ambient = "declare global {\n  namespace NodeJS {\n    const env: string;\n  }\n}\ndeclare namespace NS.Inner {\n  const v: number;\n}\nexport declare namespace PublicNS {\n  export const x: number;\n}\n";
        assert_eq!(lower(ambient, str::to_owned).unwrap(), ambient);

        let newline_after_declare = "declare\nnamespace Runtime {\n  export const x = 1;\n}\n";
        let lowered = lower(newline_after_declare, str::to_owned).unwrap();
        assert!(lowered.contains("__franken_namespace_0.x = 1;"));
    }
}
