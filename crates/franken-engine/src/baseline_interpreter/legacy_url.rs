//! The parser, serializer and resolver behind `url.parse`, `url.format` and
//! `url.resolve` (bd-9vouw.538).
//!
//! This is not the WHATWG URL algorithm: it accepts any string, keeps relative
//! references relative, and splits at the first `/`, `?` or `#` after a host.
//! Programs depend on the details (`url.parse(req.url).pathname`), so each step
//! follows the documented behavior of Node's `lib/url.js`, checked against Node
//! on random input. Text only: no engine state, no authority.

/// Longest host name Node keeps; a longer one is dropped.
const MAX_HOSTNAME_UNITS: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LegacyUrlError {
    /// `ERR_INVALID_URL`
    InvalidUrl,
    /// `ERR_INVALID_ARG_VALUE`: a colon in the host with no port after it.
    /// Older Node versions moved the rest of the host into the path.
    InvalidPort,
    /// The `user:password` part holds a malformed percent escape (`URIError`).
    MalformedAuth,
}

/// The fields of Node's `Url` object. `None` is JavaScript's `null`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct LegacyUrl {
    pub(super) protocol: Option<String>,
    pub(super) slashes: bool,
    pub(super) auth: Option<String>,
    pub(super) host: Option<String>,
    pub(super) port: Option<String>,
    pub(super) hostname: Option<String>,
    pub(super) hash: Option<String>,
    pub(super) search: Option<String>,
    pub(super) query: Option<String>,
    pub(super) pathname: Option<String>,
    pub(super) path: Option<String>,
    pub(super) href: String,
}

/// A field as JavaScript's `||` sees it: null and the empty string are absent.
fn filled(field: &Option<String>) -> Option<&str> {
    field.as_deref().filter(|text| !text.is_empty())
}

fn or_empty(field: &Option<String>) -> &str {
    field.as_deref().unwrap_or_default()
}

/// Protocols written with `//` whether or not the input had it.
fn is_slashed(protocol: &str) -> bool {
    matches!(
        protocol.strip_suffix(':').unwrap_or(protocol),
        "http" | "https" | "ftp" | "gopher" | "file" | "ws" | "wss"
    )
}

fn is_hostless(protocol: &str) -> bool {
    matches!(protocol, "javascript" | "javascript:")
}

/// JavaScript's `\s`.
fn is_js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// A path with at most a query, no host and no white space: kept as written.
fn is_simple_path(text: &str) -> bool {
    text.starts_with('/') && !text.starts_with("///") && !text.contains(is_js_space)
}

/// The leading `scheme:` including its colon.
fn leading_protocol(text: &str) -> Option<&str> {
    let end = text.find(':')?;
    let name = &text[..end];
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-')))
    .then(|| &text[..=end])
}

/// `//user@host` names a host even where slashes alone would not.
fn has_user_and_host(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("//") else {
        return false;
    };
    let Some(at) = rest.find(['@', '/']) else {
        return false;
    };
    at > 0
        && rest.as_bytes()[at] == b'@'
        && rest[at + 1..]
            .chars()
            .next()
            .is_some_and(|c| !matches!(c, '@' | '/'))
}

fn is_bracketed(hostname: &str) -> bool {
    hostname.starts_with('[') && hostname.ends_with(']')
}

fn push_escaped(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(byte >> 4)]));
    out.push(char::from(HEX[usize::from(byte & 15)]));
}

/// Escape the characters Node never leaves bare after the host.
fn escape_unwise(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\t' | '\n' | '\r' | ' ' | '"' | '\'' | '<' | '>' | '\\' | '^' | '`' | '{' | '|'
            | '}' => push_escaped(&mut out, c as u8),
            _ => out.push(c),
        }
    }
    out
}

fn escape_auth(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'\'' | b'(' | b')' | b'*' | b'-' | b'.' | b':' | b'_' | b'~'
            )
        {
            out.push(char::from(byte));
        } else {
            push_escaped(&mut out, byte);
        }
    }
    out
}

/// `decodeURIComponent`
fn decode_component(text: &str) -> Result<String, LegacyUrlError> {
    let digit = |byte: Option<&u8>| {
        byte.and_then(|b| char::from(*b).to_digit(16))
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(LegacyUrlError::MalformedAuth)
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            out.push(digit(bytes.get(at + 1))? * 16 + digit(bytes.get(at + 2))?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).map_err(|_| LegacyUrlError::MalformedAuth)
}

/// `url.parse(input, _, slashes_denote_host)`. `to_ascii` maps a host name to
/// its ASCII form, or to `None` if it has none.
pub(super) fn parse(
    input: &str,
    slashes_denote_host: bool,
    to_ascii: &dyn Fn(&str) -> Option<String>,
) -> Result<LegacyUrl, LegacyUrlError> {
    let trimmed = input.trim_matches(|c| c < '!' || c == '\u{a0}' || c == '\u{feff}');
    // Browsers read a backslash before the query as a slash.
    let split = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
    let (before, after) = trimmed.split_at(split);
    let has_at = before.contains('@');
    let mut rest = before.replace('\\', "/");
    rest.push_str(after);

    let mut url = LegacyUrl::default();
    if !slashes_denote_host && !has_at && !after.contains('#') && is_simple_path(&rest) {
        let (pathname, search) = rest.split_at(rest.find('?').unwrap_or(rest.len()));
        url.pathname = Some(pathname.to_string());
        if let Some(query) = search.strip_prefix('?') {
            url.query = Some(query.to_string());
            url.search = Some(search.to_string());
        }
        url.path = Some(rest.clone());
        url.href = rest;
        return Ok(url);
    }

    // Node looks the protocol up as written here, so `HTTP:a` has a host.
    let mut written_slashed = false;
    if let Some(protocol) = leading_protocol(&rest) {
        written_slashed = is_slashed(protocol);
        url.protocol = Some(protocol.to_ascii_lowercase());
        rest = rest[protocol.len()..].to_string();
    }
    let hostless = url.protocol.as_deref().is_some_and(is_hostless);
    let mut slashes = false;
    if slashes_denote_host || url.protocol.is_some() || has_user_and_host(&rest) {
        slashes = rest.starts_with("//");
        if slashes && !hostless {
            rest = rest[2..].to_string();
            url.slashes = true;
        }
    }
    if !hostless && (slashes || (url.protocol.is_some() && !written_slashed)) {
        rest = split_host(&mut url, rest, to_ascii)?;
    }
    if !hostless {
        rest = escape_unwise(&rest);
    }

    let (before_hash, hash) = rest.split_at(rest.find('#').unwrap_or(rest.len()));
    let (pathname, search) =
        before_hash.split_at(before_hash.find('?').unwrap_or(before_hash.len()));
    let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
    url.hash = some(hash);
    url.search = some(search);
    url.query = search.strip_prefix('?').map(str::to_string);
    url.pathname = some(pathname);
    if url.pathname.is_none()
        && filled(&url.hostname).is_some()
        && url.protocol.as_deref().is_some_and(is_slashed)
    {
        url.pathname = Some("/".to_string());
    }
    if url.pathname.is_some() || url.search.is_some() {
        url.path = Some(format!(
            "{}{}",
            or_empty(&url.pathname),
            or_empty(&url.search)
        ));
    }
    url.href = url.format();
    Ok(url)
}

/// Take `auth@host:port` off the front of `rest` and return what follows it.
fn split_host(
    url: &mut LegacyUrl,
    rest: String,
    to_ascii: &dyn Fn(&str) -> Option<String>,
) -> Result<String, LegacyUrlError> {
    // Tabs and line ends inside the host vanish. An `@` allows characters to
    // its left that no host may hold, and the last `@` wins.
    let mut kept = String::with_capacity(rest.len());
    let mut at_sign = None;
    let mut non_host = None;
    let mut tail = "";
    for (index, c) in rest.char_indices() {
        match c {
            '\t' | '\n' | '\r' => continue,
            '#' | '/' | '?' => {
                non_host.get_or_insert(kept.len());
                tail = &rest[index..];
                break;
            }
            ' ' | '"' | '%' | '\'' | ';' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}' => {
                non_host.get_or_insert(kept.len());
            }
            '@' => {
                at_sign = Some(kept.len());
                non_host = None;
            }
            _ => {}
        }
        kept.push(c);
    }
    kept.push_str(tail);
    let mut start = 0;
    if let Some(at) = at_sign {
        url.auth = Some(decode_component(&kept[..at])?);
        start = at + 1;
    }
    let host_end = non_host.unwrap_or(kept.len());
    let host = &kept[start..host_end];
    let mut rest = kept[host_end..].to_string();

    let mut hostname = host;
    if let Some(colon) = host.rfind(':')
        && host[colon + 1..].bytes().all(|b| b.is_ascii_digit())
    {
        hostname = &host[..colon];
        if colon + 1 < host.len() {
            url.port = Some(host[colon + 1..].to_string());
        }
    }
    let ipv6 = is_bracketed(hostname);
    if !ipv6 && hostname.contains(':') {
        return Err(LegacyUrlError::InvalidPort);
    }
    let mut hostname = if hostname.encode_utf16().count() > MAX_HOSTNAME_UNITS {
        String::new()
    } else {
        hostname.to_lowercase()
    };
    if !hostname.is_empty() {
        let forbidden: &[char] = if ipv6 {
            &[
                '\0', '\t', '\n', '\r', ' ', '#', '%', '/', '<', '>', '?', '@', '\\', '^', '|',
            ]
        } else {
            hostname = to_ascii(&hostname).unwrap_or_default();
            &[
                '\0', '\t', '\n', '\r', ' ', '#', '%', '/', ':', '<', '>', '?', '@', '[', '\\',
                ']', '^', '|',
            ]
        };
        if hostname.is_empty() || hostname.contains(forbidden) {
            return Err(LegacyUrlError::InvalidUrl);
        }
    }
    url.host = Some(match filled(&url.port) {
        Some(port) => format!("{hostname}:{port}"),
        None => hostname.clone(),
    });
    if ipv6 && !hostname.is_empty() {
        // `host` keeps the brackets.
        hostname = hostname[1..hostname.len() - 1].to_string();
        if !rest.starts_with('/') {
            rest.insert(0, '/');
        }
    }
    url.hostname = Some(hostname);
    Ok(rest)
}

impl LegacyUrl {
    /// `url.format(this)`. A `query` object arrives already serialized in
    /// `search`; a `query` string is ignored, as in Node.
    pub(super) fn format(&self) -> String {
        let auth = filled(&self.auth)
            .map(|auth| escape_auth(auth) + "@")
            .unwrap_or_default();
        let mut protocol = or_empty(&self.protocol).to_string();
        if !protocol.is_empty() && !protocol.ends_with(':') {
            protocol.push(':');
        }
        let mut host = String::new();
        if let Some(given) = filled(&self.host) {
            host = auth + given;
        } else if let Some(hostname) = filled(&self.hostname) {
            host = if hostname.contains(':') && !is_bracketed(hostname) {
                format!("{auth}[{hostname}]")
            } else {
                auth + hostname
            };
            if let Some(port) = filled(&self.port) {
                host.push(':');
                host.push_str(port);
            }
        }
        let mut pathname = or_empty(&self.pathname)
            .replace('#', "%23")
            .replace('?', "%3F");
        if self.slashes || is_slashed(&protocol) {
            if self.slashes || !host.is_empty() {
                if !pathname.is_empty() && !pathname.starts_with('/') {
                    pathname.insert(0, '/');
                }
                host.insert_str(0, "//");
            } else if protocol.starts_with("file") {
                host = "//".to_string();
            }
        }
        let mut search = or_empty(&self.search).replace('#', "%23");
        if !search.is_empty() && !search.starts_with('?') {
            search.insert(0, '?');
        }
        let mut hash = or_empty(&self.hash).to_string();
        if !hash.is_empty() && !hash.starts_with('#') {
            hash.insert(0, '#');
        }
        protocol + &host + &pathname + &search + &hash
    }

    fn finish(mut self) -> Self {
        self.href = self.format();
        self
    }

    fn set_path(&mut self) {
        self.path = (self.pathname.is_some() || self.search.is_some())
            .then(|| format!("{}{}", or_empty(&self.pathname), or_empty(&self.search)));
    }

    /// The host of a non-slashed protocol is its first path part, which may
    /// hold the user too: `mailto:me@here`.
    fn adopt_host(&mut self, host: String) {
        self.host = Some(host.clone());
        self.hostname = Some(host.clone());
        if host.find('@').is_some_and(|at| at > 0) {
            let mut parts = host.split('@').map(str::to_string);
            self.auth = parts.next();
            self.host = parts.next();
            self.hostname = self.host.clone();
        }
    }
}

/// `url.resolveObject(source, relative)` for two URLs parsed with
/// `slashes_denote_host`.
pub(super) fn resolve(source: &LegacyUrl, relative: &LegacyUrl) -> LegacyUrl {
    let mut relative = relative.clone();
    let mut result = source.clone();
    result.hash = relative.hash.clone();
    if relative.href.is_empty() {
        return result.finish();
    }

    // `//host/path` keeps only the protocol.
    if relative.slashes && filled(&relative.protocol).is_none() {
        let protocol = result.protocol.take();
        result = LegacyUrl {
            protocol,
            ..relative
        };
        if result.protocol.as_deref().is_some_and(is_slashed)
            && filled(&result.hostname).is_some()
            && filled(&result.pathname).is_none()
        {
            result.pathname = Some("/".to_string());
            result.path = result.pathname.clone();
        }
        return result.finish();
    }

    if let Some(protocol) = filled(&relative.protocol)
        && relative.protocol != result.protocol
    {
        if !is_slashed(protocol) {
            return relative.finish();
        }
        let is_file = protocol == "file:";
        result.protocol = relative.protocol.clone();
        if filled(&relative.host).is_none() && !is_file {
            // `http:a/b` names the host in its path.
            let mut parts: Vec<&str> = match filled(&relative.pathname) {
                Some(pathname) => pathname.split('/').collect(),
                None => vec![""],
            };
            let host_at = parts.iter().position(|part| !part.is_empty());
            let host = host_at.map_or("", |at| parts[at]).to_string();
            parts.drain(..host_at.map_or(parts.len(), |at| at + 1));
            relative.host = Some(host);
            relative.hostname.get_or_insert_default();
            if parts.first() != Some(&"") {
                parts.insert(0, "");
            }
            if parts.len() < 2 {
                parts.insert(0, "");
            }
            result.pathname = Some(parts.join("/"));
        } else {
            result.pathname = relative.pathname;
        }
        result.search = relative.search;
        result.query = relative.query;
        result.auth = relative.auth;
        result.hostname = match filled(&relative.hostname) {
            Some(_) => relative.hostname,
            None => relative.host.clone(),
        };
        result.host = Some(relative.host.unwrap_or_default());
        result.port = relative.port;
        if filled(&result.pathname).is_some() || filled(&result.search).is_some() {
            result.set_path();
        }
        result.slashes |= relative.slashes;
        return result.finish();
    }

    let is_absolute_path =
        |pathname: &Option<String>| pathname.as_deref().is_some_and(|p| p.starts_with('/'));
    let relative_absolute =
        filled(&relative.host).is_some() || is_absolute_path(&relative.pathname);
    let mut must_end_absolute = relative_absolute
        || is_absolute_path(&result.pathname)
        || (filled(&result.host).is_some() && filled(&relative.pathname).is_some());
    let remove_all_dots = must_end_absolute;
    let split = |pathname: &Option<String>| -> Vec<String> {
        filled(pathname)
            .map(|text| text.split('/').map(str::to_string).collect())
            .unwrap_or_default()
    };
    let mut parts = split(&result.pathname);
    let mut relative_parts = split(&relative.pathname);
    let no_leading_slashes = filled(&result.protocol).is_some_and(|p| !is_slashed(p));

    // Without `//` a relative path may climb over the host, so the host is a
    // path part until the end.
    if no_leading_slashes {
        let put_first = |parts: &mut Vec<String>, host: &str| match parts.first_mut() {
            Some(first) if first.is_empty() => *first = host.to_string(),
            _ => parts.insert(0, host.to_string()),
        };
        result.hostname = Some(String::new());
        result.port = None;
        if let Some(host) = filled(&result.host) {
            put_first(&mut parts, host);
        }
        result.host = Some(String::new());
        if filled(&relative.protocol).is_some() {
            relative.hostname = None;
            relative.port = None;
            result.auth = None;
            if let Some(host) = filled(&relative.host) {
                put_first(&mut relative_parts, host);
            }
            relative.host = None;
        }
        let starts_empty = |parts: &[String]| parts.first().is_some_and(String::is_empty);
        must_end_absolute &= starts_empty(&relative_parts) || starts_empty(&parts);
    }

    if relative_absolute {
        if relative.host.is_some() {
            if result.host != relative.host {
                result.auth = None;
            }
            result.host = relative.host.clone();
            result.port = relative.port.clone();
        }
        if relative.hostname.is_some() {
            if result.hostname != relative.hostname {
                result.auth = None;
            }
            result.hostname = relative.hostname.clone();
        }
        result.search = relative.search;
        result.query = relative.query;
        parts = relative_parts;
    } else if !relative_parts.is_empty() {
        parts.pop();
        parts.append(&mut relative_parts);
        result.search = relative.search;
        result.query = relative.query;
    } else if relative.search.is_some() {
        if no_leading_slashes {
            if parts.is_empty() {
                result.host = None;
                result.hostname = None;
            } else {
                result.adopt_host(parts.remove(0));
            }
        }
        result.search = relative.search;
        result.query = relative.query;
        result.set_path();
        return result.finish();
    }

    let Some(last) = parts.last() else {
        result.pathname = None;
        result.path = filled(&result.search).map(|search| format!("/{search}"));
        return result.finish();
    };
    // A path that ends in `.` or `..` names a directory.
    let trailing_slash = last.is_empty()
        || ((filled(&result.host).is_some()
            || filled(&relative.host).is_some()
            || parts.len() > 1)
            && matches!(last.as_str(), "." | ".."));
    let mut up = 0_usize;
    let mut kept = Vec::with_capacity(parts.len());
    for part in parts.into_iter().rev() {
        match part.as_str() {
            "." => {}
            ".." => up += 1,
            _ if up > 0 => up -= 1,
            _ => kept.push(part),
        }
    }
    if !must_end_absolute && !remove_all_dots {
        kept.extend(std::iter::repeat_n("..".to_string(), up));
    }
    if must_end_absolute && !kept.last().is_some_and(|first| first.is_empty()) {
        kept.push(String::new());
    }
    let mut parts: std::collections::VecDeque<String> = kept.into_iter().rev().collect();
    // The joined path ends in `/` exactly if it has two parts or more and the
    // last one is empty.
    if trailing_slash && !(parts.len() > 1 && parts.back().is_some_and(String::is_empty)) {
        parts.push_back(String::new());
    }
    let absolute = parts.front().is_some_and(String::is_empty);
    if no_leading_slashes {
        let host = if absolute {
            String::new()
        } else {
            parts.pop_front().unwrap_or_default()
        };
        result.adopt_host(host);
    }
    must_end_absolute |= filled(&result.host).is_some() && !parts.is_empty();
    if must_end_absolute && !absolute {
        parts.push_front(String::new());
    }
    result.pathname = (!parts.is_empty()).then(|| Vec::from(parts).join("/"));
    result.path = None;
    result.set_path();
    if filled(&relative.auth).is_some() {
        result.auth = relative.auth;
    }
    result.slashes |= relative.slashes;
    result.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// Node's own answers, written by Node (its version is in the file).
    const NODE: &str = include_str!("../../tests/fixtures/legacy_url_node.json");

    fn ascii(host: &str) -> Option<String> {
        idna::domain_to_ascii_cow(host.as_bytes(), idna::AsciiDenyList::EMPTY)
            .ok()
            .map(|text| text.into_owned())
    }

    fn thrown(error: LegacyUrlError) -> Value {
        json!({ "throws": match error {
            LegacyUrlError::InvalidUrl => "ERR_INVALID_URL",
            LegacyUrlError::InvalidPort => "ERR_INVALID_ARG_VALUE",
            LegacyUrlError::MalformedAuth => "URIError",
        } })
    }

    fn parsed(input: &str, slashes_denote_host: bool) -> Value {
        match parse(input, slashes_denote_host, &ascii) {
            Ok(url) => json!({
                "protocol": url.protocol,
                "slashes": url.slashes.then_some(true),
                "auth": url.auth,
                "host": url.host,
                "port": url.port,
                "hostname": url.hostname,
                "hash": url.hash,
                "search": url.search,
                "query": url.query,
                "pathname": url.pathname,
                "path": url.path,
                "href": url.href,
            }),
            Err(error) => thrown(error),
        }
    }

    #[test]
    fn parsing_and_resolving_match_node_bd_9vouw_538() {
        let node: Value = serde_json::from_str(NODE).expect("the fixture is JSON");
        let rows = |key: &str| node[key].as_array().expect("a list of cases").clone();
        let text = |value: &Value| value.as_str().expect("a string input").to_string();
        let parse_rows = rows("parse");
        assert!(parse_rows.len() > 100, "{} cases", parse_rows.len());
        for row in parse_rows {
            let input = text(&row[0]);
            // One answer where both settings of the flag agree.
            let with_host = if row[2].is_null() { &row[1] } else { &row[2] };
            assert_eq!(parsed(&input, false), row[1], "parse {input:?}");
            assert_eq!(&parsed(&input, true), with_host, "parse {input:?}, true");
        }
        let resolve_rows = rows("resolve");
        assert!(resolve_rows.len() > 80, "{} cases", resolve_rows.len());
        for row in resolve_rows {
            let (from, to) = (text(&row[0]), text(&row[1]));
            let resolved = parse(&from, true, &ascii)
                .and_then(|source| Ok(resolve(&source, &parse(&to, true, &ascii)?)))
                .map_or_else(thrown, |url| json!(url.href));
            assert_eq!(resolved, row[2], "resolve {from:?} {to:?}");
        }
    }

    /// Work must grow with the input, not with its square.
    #[test]
    fn long_inputs_stay_linear_bd_9vouw_538() {
        let tabs = format!("http://{}a/x", "\t".repeat(2_000_000));
        let url = parse(&tabs, false, &ascii).expect("tabs in a host vanish");
        assert_eq!(url.href, "http://a/x");
        let climb = parse(&"../".repeat(500_000), true, &ascii).expect("a relative path");
        let base = parse("http://h/a/b", true, &ascii).expect("a base");
        assert_eq!(resolve(&base, &climb).href, "http://h/");
    }
}
