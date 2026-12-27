//! Byte-oriented multipart/form-data codec for Fetch's native body bridge.
//!
//! Callers admit temporary storage and charge input/output work before entering
//! this module. Encoding borrows native Blob bytes; parsing borrows part bodies
//! so constructing a File does not require an intermediate copy of its payload.
//! No user callbacks, runtime values, or randomness are involved here.

use std::fmt;

#[derive(Clone, Copy, Debug)]
pub(super) struct FormEntryRef<'a> {
    pub name: &'a str,
    pub value: FormValueRef<'a>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum FormValueRef<'a> {
    Text(&'a str),
    File {
        filename: &'a str,
        content_type: &'a str,
        bytes: &'a [u8],
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedPart<'a> {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FormParseError {
    InvalidBoundary,
    MissingBoundary,
    InvalidHeaders,
    InvalidHeaderName,
    MissingColon,
    MissingDisposition,
    InvalidDisposition,
    UnclosedQuote,
    MissingName,
    MissingClosingBoundary,
}

impl fmt::Display for FormParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidBoundary => "invalid multipart boundary",
            Self::MissingBoundary => "no boundary found in multipart body",
            Self::InvalidHeaders => "expected CRLF",
            Self::InvalidHeaderName => "header name does not match the field-name token production",
            Self::MissingColon => "expected :",
            Self::MissingDisposition => "header name is null",
            Self::InvalidDisposition => "expected form-data for content-disposition header",
            Self::UnclosedQuote => "Closing quote not found",
            Self::MissingName => "name attribute is required in content-disposition header",
            Self::MissingClosingBoundary => "expected boundary after body",
        })
    }
}

impl std::error::Error for FormParseError {}

fn valid_boundary(boundary: &str) -> bool {
    // Do not impose the generated-boundary length requirements on incoming
    // bodies. In particular, existing clients commonly send short boundaries.
    !boundary.is_empty() && boundary.bytes().all(|byte| byte >= b' ' && byte != 0x7f)
}

/// Emit text without allocating a normalized copy. Names and text values use
/// CRLF normalization; filenames only escape their existing CR/LF/quote bytes.
fn emit_text(text: &str, normalize_newlines: bool, escape: bool, emit: &mut impl FnMut(&[u8])) {
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        let replacement: &[u8] = match bytes[index] {
            b'\r' | b'\n' if normalize_newlines => {
                emit(&bytes[start..index]);
                if bytes[index] == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
                    index += 1;
                }
                if escape { b"%0D%0A" } else { b"\r\n" }
            }
            b'\r' if escape => {
                emit(&bytes[start..index]);
                b"%0D"
            }
            b'\n' if escape => {
                emit(&bytes[start..index]);
                b"%0A"
            }
            b'"' if escape => {
                emit(&bytes[start..index]);
                b"%22"
            }
            _ => {
                index += 1;
                continue;
            }
        };
        emit(replacement);
        index += 1;
        start = index;
    }
    emit(&bytes[start..]);
}

fn file_content_type(content_type: &str) -> &str {
    // Native Blob types are already normalized. Keep this boundary safe even
    // if an internal caller supplies a type that a Blob would have discarded.
    if content_type.is_empty()
        || !content_type
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte))
    {
        "application/octet-stream"
    } else {
        content_type
    }
}

fn emit_multipart(entries: &[FormEntryRef<'_>], boundary: &str, mut emit: impl FnMut(&[u8])) {
    for entry in entries {
        emit(b"--");
        emit(boundary.as_bytes());
        emit(b"\r\nContent-Disposition: form-data; name=\"");
        emit_text(entry.name, true, true, &mut emit);
        match entry.value {
            FormValueRef::Text(value) => {
                emit(b"\"\r\n\r\n");
                emit_text(value, true, false, &mut emit);
            }
            FormValueRef::File {
                filename,
                content_type,
                bytes,
            } => {
                emit(b"\"; filename=\"");
                emit_text(filename, false, true, &mut emit);
                emit(b"\"\r\nContent-Type: ");
                emit(file_content_type(content_type).as_bytes());
                emit(b"\r\n\r\n");
                emit(bytes);
            }
        }
        emit(b"\r\n");
    }
    emit(b"--");
    emit(boundary.as_bytes());
    emit(b"--\r\n");
}

/// Exact allocation size, including UTF-8 bytes, escaping, and line endings.
/// `None` denotes an invalid boundary or arithmetic overflow.
pub(super) fn encoded_size(entries: &[FormEntryRef<'_>], boundary: &str) -> Option<usize> {
    if !valid_boundary(boundary) {
        return None;
    }
    let mut size = Some(0usize);
    emit_multipart(entries, boundary, |bytes| {
        size = size.and_then(|size| size.checked_add(bytes.len()));
    });
    size
}

/// The caller must successfully admit `encoded_size` before calling this.
pub(super) fn encode(entries: &[FormEntryRef<'_>], boundary: &str) -> Vec<u8> {
    let size = encoded_size(entries, boundary).expect("multipart encoding was pre-admitted");
    let mut output = Vec::with_capacity(size);
    emit_multipart(entries, boundary, |bytes| output.extend_from_slice(bytes));
    output
}

/// A reusable Knuth-Morris-Pratt matcher. Boundary length is input-controlled;
/// a window-by-window equality scan would make repeated prefixes quadratic.
struct ByteMatcher {
    needle: Vec<u8>,
    prefix: Vec<usize>,
}

impl ByteMatcher {
    fn new(needle: Vec<u8>) -> Self {
        debug_assert!(!needle.is_empty());
        let mut prefix = vec![0; needle.len()];
        let mut matched = 0;
        for index in 1..needle.len() {
            while matched > 0 && needle[index] != needle[matched] {
                matched = prefix[matched - 1];
            }
            if needle[index] == needle[matched] {
                matched += 1;
            }
            prefix[index] = matched;
        }
        Self { needle, prefix }
    }

    fn find<T>(
        &self,
        input: &[u8],
        start: usize,
        mut accept: impl FnMut(usize) -> Option<T>,
    ) -> Option<(usize, T)> {
        let mut matched = 0;
        for (index, &byte) in input.iter().enumerate().skip(start) {
            while matched > 0 && byte != self.needle[matched] {
                matched = self.prefix[matched - 1];
            }
            if byte == self.needle[matched] {
                matched += 1;
            }
            if matched == self.needle.len() {
                let end = index + 1;
                if let Some(value) = accept(end) {
                    return Some((end - self.needle.len(), value));
                }
                matched = self.prefix[matched - 1];
            }
        }
        None
    }
}

/// Conservatively check all raw values, not just already-delimited matches.
/// CRLF normalization cannot introduce the non-control boundary bytes, so this
/// also catches collisions in normalized text without allocating another copy.
pub(super) fn boundary_collides(entries: &[FormEntryRef<'_>], boundary: &str) -> bool {
    if !valid_boundary(boundary) {
        return true;
    }
    let matcher = ByteMatcher::new(boundary.as_bytes().to_vec());
    entries.iter().any(|entry| {
        let bytes = match entry.value {
            FormValueRef::Text(text) => text.as_bytes(),
            FormValueRef::File { bytes, .. } => bytes,
        };
        matcher.find(bytes, 0, |_| Some(())).is_some()
    })
}

#[derive(Clone, Copy)]
struct DelimiterEnd {
    next: usize,
    closing: bool,
}

fn delimiter_end(input: &[u8], mut index: usize) -> Option<DelimiterEnd> {
    let closing = input.get(index..)?.starts_with(b"--");
    if closing {
        index += 2;
    }
    // MIME permits transport padding after a delimiter. Require an actual
    // line end: --boundaryX and --boundary--X remain part of a file's bytes.
    while matches!(input.get(index), Some(b' ' | b'\t')) {
        index += 1;
    }
    if input.get(index..)?.starts_with(b"\r\n") {
        Some(DelimiterEnd {
            next: index + 2,
            closing,
        })
    } else if closing && index == input.len() {
        Some(DelimiterEnd {
            next: index,
            closing,
        })
    } else {
        None
    }
}

fn trim_ows(mut input: &[u8]) -> &[u8] {
    while matches!(input.first(), Some(b' ' | b'\t')) {
        input = &input[1..];
    }
    while matches!(input.last(), Some(b' ' | b'\t')) {
        input = &input[..input.len() - 1];
    }
    input
}

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn disposition_name(bytes: &[u8], quoted: bool) -> String {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if quoted && bytes[index] == b'%' && index + 2 < bytes.len() {
            let escaped = match (bytes[index + 1], bytes[index + 2]) {
                (b'0', b'a' | b'A') => Some(b'\n'),
                (b'0', b'd' | b'D') => Some(b'\r'),
                (b'2', b'2') => Some(b'"'),
                _ => None,
            };
            if let Some(byte) = escaped {
                decoded.push(byte);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    // Disposition parameters use UTF-8 decoding; body text is returned as
    // bytes because Fetch's body decoder must instead preserve a leading BOM.
    let decoded = decoded.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&decoded);
    String::from_utf8_lossy(decoded).into_owned()
}

fn parse_disposition(input: &[u8]) -> Result<(String, Option<String>), FormParseError> {
    let mut remaining = trim_ows(input);
    let end = remaining
        .iter()
        .position(|&byte| !token(byte))
        .unwrap_or(remaining.len());
    if !remaining[..end].eq_ignore_ascii_case(b"form-data") {
        return Err(FormParseError::InvalidDisposition);
    }
    remaining = trim_ows(&remaining[end..]);
    let mut name = None;
    let mut filename = None;
    while !remaining.is_empty() {
        if remaining[0] != b';' {
            return Err(FormParseError::InvalidDisposition);
        }
        remaining = trim_ows(&remaining[1..]);
        let end = remaining
            .iter()
            .position(|&byte| !token(byte))
            .unwrap_or(remaining.len());
        if end == 0 {
            return Err(FormParseError::InvalidDisposition);
        }
        let attribute = &remaining[..end];
        remaining = trim_ows(&remaining[end..]);
        if remaining.first() != Some(&b'=') {
            return Err(FormParseError::InvalidDisposition);
        }
        remaining = trim_ows(&remaining[1..]);
        let quoted = remaining.first() == Some(&b'"');
        let value;
        if quoted {
            // HTML's multipart serializer escapes quotes as %22 and leaves
            // backslashes literal. Treating them as MIME quoted-pair escapes
            // would corrupt round-tripped field names and Windows filenames.
            let end = remaining[1..]
                .iter()
                .position(|&byte| byte == b'"')
                .ok_or(FormParseError::UnclosedQuote)?
                + 1;
            value = disposition_name(&remaining[1..end], true);
            remaining = trim_ows(&remaining[end + 1..]);
        } else {
            let end = remaining
                .iter()
                .position(|&byte| !token(byte))
                .unwrap_or(remaining.len());
            if end == 0 {
                return Err(FormParseError::InvalidDisposition);
            }
            value = disposition_name(&remaining[..end], false);
            remaining = trim_ows(&remaining[end..]);
        }
        if attribute.eq_ignore_ascii_case(b"name") {
            name = Some(value);
        } else if attribute.eq_ignore_ascii_case(b"filename") {
            filename = Some(value);
        }
    }
    Ok((name.ok_or(FormParseError::MissingName)?, filename))
}

struct PartHeaders {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    body_start: usize,
}

fn parse_headers(input: &[u8], mut index: usize) -> Result<PartHeaders, FormParseError> {
    let mut disposition = None;
    let mut content_type = None;
    loop {
        let remaining = &input[index..];
        let end = remaining
            .windows(2)
            .position(|bytes| bytes == b"\r\n")
            .ok_or(FormParseError::InvalidHeaders)?;
        let line = &remaining[..end];
        index += end + 2;
        if line.is_empty() {
            let (name, filename) = disposition.ok_or(FormParseError::MissingDisposition)?;
            return Ok(PartHeaders {
                name,
                filename,
                content_type,
                body_start: index,
            });
        }
        let colon = line.iter().position(|&byte| byte == b':');
        let header = trim_ows(&line[..colon.unwrap_or(line.len())]);
        if header.is_empty() || !header.iter().all(|&byte| token(byte)) {
            return Err(FormParseError::InvalidHeaderName);
        }
        let colon = colon.ok_or(FormParseError::MissingColon)?;
        let value = trim_ows(&line[colon + 1..]);
        if !value
            .iter()
            .all(|&byte| byte == b'\t' || (byte >= b' ' && byte != 0x7f))
        {
            return Err(FormParseError::InvalidHeaders);
        }
        if header.eq_ignore_ascii_case(b"content-disposition") {
            disposition = Some(parse_disposition(value)?);
        } else if header.eq_ignore_ascii_case(b"content-type") {
            // HTTP header values are isomorphically decoded, not UTF-8 decoded.
            content_type = Some(value.iter().map(|&byte| char::from(byte)).collect());
        }
    }
}

pub(super) fn parse_multipart<'a>(
    input: &'a [u8],
    boundary: &str,
) -> Result<Vec<ParsedPart<'a>>, FormParseError> {
    if !valid_boundary(boundary) {
        return Err(FormParseError::InvalidBoundary);
    }
    let mut delimiter = Vec::with_capacity(boundary.len().saturating_add(4));
    delimiter.extend_from_slice(b"\r\n--");
    delimiter.extend_from_slice(boundary.as_bytes());
    let matcher = ByteMatcher::new(delimiter);
    let first = if input.starts_with(&matcher.needle[2..]) {
        delimiter_end(input, matcher.needle.len() - 2)
    } else {
        None
    };
    // Preamble is ignored, but its first boundary must start a MIME line.
    let mut end = first
        .or_else(|| {
            matcher
                .find(input, 0, |end| delimiter_end(input, end))
                .map(|(_, end)| end)
        })
        .ok_or(FormParseError::MissingBoundary)?;
    let mut parts = Vec::new();
    loop {
        if end.closing {
            // RFC 2046 permits an epilogue after the closing delimiter line.
            return Ok(parts);
        }
        let headers = parse_headers(input, end.next)?;
        let (body_end, next) = matcher
            .find(input, headers.body_start, |end| delimiter_end(input, end))
            .ok_or(FormParseError::MissingClosingBoundary)?;
        parts.push(ParsedPart {
            name: headers.name,
            filename: headers.filename,
            content_type: headers.content_type,
            bytes: &input[headers.body_start..body_end],
        });
        end = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(name: &'a str, value: &'a str) -> FormEntryRef<'a> {
        FormEntryRef {
            name,
            value: FormValueRef::Text(value),
        }
    }

    #[test]
    fn encoding_normalizes_text_and_preserves_binary_and_filename_newlines() {
        let entries = [
            text("a\nb\rc\r\nd\"", "one\ntwo\rthree\r\nfour"),
            FormEntryRef {
                name: "upload",
                value: FormValueRef::File {
                    filename: "a\nb\rc\".bin",
                    content_type: "",
                    bytes: b"\0\xff\r\n",
                },
            },
        ];
        let expected = b"--CaseBoundary\r\nContent-Disposition: form-data; name=\"a%0D%0Ab%0D%0Ac%0D%0Ad%22\"\r\n\r\none\r\ntwo\r\nthree\r\nfour\r\n--CaseBoundary\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a%0Ab%0Dc%22.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\0\xff\r\n\r\n--CaseBoundary--\r\n";
        assert_eq!(encoded_size(&entries, "CaseBoundary"), Some(expected.len()));
        assert_eq!(encode(&entries, "CaseBoundary"), expected);
        let parts = parse_multipart(expected, "CaseBoundary").unwrap();
        assert_eq!(parts[0].name, "a\r\nb\r\nc\r\nd\"");
        assert_eq!(parts[0].bytes, b"one\r\ntwo\r\nthree\r\nfour");
        assert_eq!(parts[1].filename.as_deref(), Some("a\nb\rc\".bin"));
        assert_eq!(parts[1].bytes, b"\0\xff\r\n");
    }

    #[test]
    fn empty_form_and_empty_file_are_distinct() {
        assert_eq!(encoded_size(&[], "x"), Some(7));
        assert_eq!(encode(&[], "x"), b"--x--\r\n");
        assert!(parse_multipart(b"--x--", "x").unwrap().is_empty());
        let input =
            b"--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n\r\n--x--";
        let parts = parse_multipart(input, "x").unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].filename.as_deref(), Some(""));
        assert_eq!(parts[0].content_type, None);
        assert!(parts[0].bytes.is_empty());
        let encoded = encode(
            &[FormEntryRef {
                name: "f",
                value: FormValueRef::File {
                    filename: "",
                    content_type: "",
                    bytes: b"",
                },
            }],
            "x",
        );
        let part = parse_multipart(&encoded, "x").unwrap().remove(0);
        assert_eq!(part.filename.as_deref(), Some(""));
        assert_eq!(
            part.content_type.as_deref(),
            Some("application/octet-stream")
        );
    }

    #[test]
    fn duplicate_names_remain_ordered_and_bodies_are_borrowed() {
        let body = encode(&[text("dup", "first"), text("dup", "second")], "B");
        let parts = parse_multipart(&body, "B").unwrap();
        assert_eq!(
            parts
                .iter()
                .map(|part| part.name.as_str())
                .collect::<Vec<_>>(),
            ["dup", "dup"]
        );
        assert_eq!(parts[0].bytes, b"first");
        assert_eq!(parts[1].bytes, b"second");
        let first_offset = body.windows(5).position(|bytes| bytes == b"first").unwrap();
        assert_eq!(parts[0].bytes.as_ptr(), body[first_offset..].as_ptr());
    }

    #[test]
    fn parser_accepts_mime_preamble_epilogue_padding_and_case_insensitive_headers() {
        let body = b"preamble\r\n--MiXeD \t\r\nCoNtEnT-DiSpOsItIoN: FORM-DATA; NAME = token; FILENAME=\"f.bin\"\r\nCONTENT-TYPE: Application/Binary \t\r\nX-Unknown: ignored\r\n\r\nDATA\r\n--MiXeD-- \t\r\nepilogue";
        let parts = parse_multipart(body, "MiXeD").unwrap();
        assert_eq!(parts[0].name, "token");
        assert_eq!(parts[0].filename.as_deref(), Some("f.bin"));
        assert_eq!(parts[0].content_type.as_deref(), Some("Application/Binary"));
        assert_eq!(parts[0].bytes, b"DATA");
        assert_eq!(
            parse_multipart(body, "mixed"),
            Err(FormParseError::MissingBoundary)
        );
    }

    #[test]
    fn boundary_like_payload_bytes_do_not_truncate_a_file() {
        let payload = b"raw-Boundary\r\n--BoundaryX\r\n--Boundary--X\r\n--Boundary \tX\r\n\0\xff";
        let entries = [FormEntryRef {
            name: "f",
            value: FormValueRef::File {
                filename: "f",
                content_type: "a/b",
                bytes: payload,
            },
        }];
        let body = encode(&entries, "Boundary");
        assert_eq!(
            parse_multipart(&body, "Boundary").unwrap()[0].bytes,
            payload
        );
    }

    #[test]
    fn names_decode_utf8_and_escapes_without_decoding_arbitrary_percent_sequences() {
        let body = b"--B\r\nContent-Disposition: form-data; name=\"caf\xc3\xa9%0a%0D%22%25\xff\"; filename=\"quoted\\%22name\"\r\n\r\n\xef\xbb\xbftext\r\n--B--\r\n";
        let part = parse_multipart(body, "B").unwrap().remove(0);
        assert_eq!(part.name, "caf\u{e9}\n\r\"%25\u{fffd}");
        assert_eq!(part.filename.as_deref(), Some("quoted\\\"name"));
        assert_eq!(part.bytes, b"\xef\xbb\xbftext");
    }

    #[test]
    fn serializer_measures_unicode_as_bytes_and_rejects_header_injection_types() {
        let entries = [
            text("\u{1f980}", "\u{4e2d}\u{6587}"),
            FormEntryRef {
                name: "file",
                value: FormValueRef::File {
                    filename: "\u{e9}.txt",
                    content_type: "text/plain\r\nInjected: yes",
                    bytes: b"a",
                },
            },
        ];
        let body = encode(&entries, "boundary");
        assert_eq!(encoded_size(&entries, "boundary"), Some(body.len()));
        let parts = parse_multipart(&body, "boundary").unwrap();
        assert_eq!(parts[0].name, "\u{1f980}");
        assert_eq!(parts[0].bytes, "\u{4e2d}\u{6587}".as_bytes());
        assert_eq!(
            parts[1].content_type.as_deref(),
            Some("application/octet-stream")
        );
    }

    #[test]
    fn collisions_include_binary_values_and_normalized_text() {
        assert!(boundary_collides(
            &[text("n", "prefix\n--Boundary\nsuffix")],
            "Boundary"
        ));
        assert!(boundary_collides(
            &[FormEntryRef {
                name: "f",
                value: FormValueRef::File {
                    filename: "f",
                    content_type: "",
                    bytes: b"\xffBoundary\0"
                },
            }],
            "Boundary"
        ));
        assert!(!boundary_collides(
            &[text("Boundary", "different")],
            "Boundary"
        ));
    }

    #[test]
    fn invalid_boundaries_and_truncated_messages_fail_closed() {
        for boundary in ["", "a\rb", "a\nb", "a\0b"] {
            assert_eq!(encoded_size(&[], boundary), None);
            assert!(boundary_collides(&[], boundary));
            assert_eq!(
                parse_multipart(b"", boundary),
                Err(FormParseError::InvalidBoundary)
            );
        }
        for body in [
            b"--B\r\n".as_slice(),
            b"--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nno close",
            b"--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\ndata\r\n--B--garbage",
            b"--B\r\nContent-Disposition: form-data; name=\"x\"\n\nvalue\r\n--B--",
        ] {
            assert!(parse_multipart(body, "B").is_err(), "accepted {body:?}");
        }
    }

    #[test]
    fn malformed_dispositions_and_headers_do_not_create_partial_forms() {
        for header in [
            "Content-Disposition: attachment; name=\"x\"",
            "Content-Disposition: form-data; filename=\"f\"",
            "Content-Disposition: form-data; name=\"unterminated",
            "Content-Disposition: form-data; name=\"x\"junk",
            "Content-Disposition: form-data; name=",
            "Bad Header: value",
            "Content-Disposition: form-data; name=\"x\"\r\nX-Test: bad\0value",
        ] {
            let body = format!("--B\r\n{header}\r\n\r\ndata\r\n--B--\r\n");
            assert!(
                parse_multipart(body.as_bytes(), "B").is_err(),
                "accepted {header:?}"
            );
        }
    }

    #[test]
    fn delimiter_scanning_handles_long_repeated_prefixes() {
        let boundary = format!("{}b", "a".repeat(4096));
        let payload = "a".repeat(131_072);
        let entries = [text("n", &payload)];
        assert!(!boundary_collides(&entries, &boundary));
        let body = encode(&entries, &boundary);
        assert_eq!(
            parse_multipart(&body, &boundary).unwrap()[0].bytes,
            payload.as_bytes()
        );
    }
}
