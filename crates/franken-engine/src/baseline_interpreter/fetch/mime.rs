//! Fetch's forgiving Content-Type extraction and MIME serialization.
//!
//! https://fetch.spec.whatwg.org/#concept-header-extract-mime-type
//! https://mimesniff.spec.whatwg.org/#parsing-a-mime-type
//!
//! The caller admits temporary storage and meters the complete header input
//! before entering this parser. Parameters preserve insertion order; a tree
//! prevents quadratic duplicate-name scans on adversarial header values.

use std::collections::BTreeSet;

use super::http_token;

pub(super) struct MimeType {
    pub essence: String,
    pub parameters: Vec<(String, String)>,
}

fn http_whitespace(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' ')
}

pub(super) fn parse_mime_type(input: &str) -> Option<MimeType> {
    let input = input.trim_matches(http_whitespace);
    let (kind, remaining) = input.split_once('/')?;
    if !http_token(kind) {
        return None;
    }
    let (subtype, mut remaining) = remaining.split_once(';').unwrap_or((remaining, ""));
    let subtype = subtype.trim_end_matches(http_whitespace);
    if !http_token(subtype) {
        return None;
    }
    let mut mime = MimeType {
        essence: format!(
            "{}/{}",
            kind.to_ascii_lowercase(),
            subtype.to_ascii_lowercase()
        ),
        parameters: Vec::new(),
    };
    let mut names = BTreeSet::new();
    while !remaining.is_empty() {
        remaining = remaining.trim_start_matches(http_whitespace);
        let end = remaining.find([';', '=']).unwrap_or(remaining.len());
        let name = &remaining[..end];
        remaining = &remaining[end..];
        if remaining.starts_with(';') {
            remaining = &remaining[1..];
            continue;
        }
        if remaining.is_empty() {
            break;
        }
        remaining = &remaining[1..];
        if remaining.is_empty() {
            break;
        }
        let value = if let Some(quoted) = remaining.strip_prefix('"') {
            let mut value = String::new();
            let mut characters = quoted.char_indices();
            let mut consumed = quoted.len();
            while let Some((position, character)) = characters.next() {
                if character == '"' {
                    consumed = position + 1;
                    break;
                }
                if character == '\\' {
                    value.push(characters.next().map_or('\\', |(_, escaped)| escaped));
                } else {
                    value.push(character);
                }
            }
            remaining = &quoted[consumed..];
            // Ignore trailing characters after a closing quote until the next
            // parameter, as required by MIME Sniffing (not strict HTTP syntax).
            remaining = remaining
                .split_once(';')
                .map_or("", |(_, remaining)| remaining);
            value
        } else {
            let (value, tail) = remaining.split_once(';').unwrap_or((remaining, ""));
            remaining = tail;
            let value = value.trim_end_matches(http_whitespace);
            if value.is_empty() {
                continue;
            }
            value.to_string()
        };
        if !http_token(name)
            || !value.chars().all(
                |character| matches!(character, '\t' | '\u{20}'..='\u{7e}' | '\u{80}'..='\u{ff}'),
            )
        {
            continue;
        }
        let name = name.to_ascii_lowercase();
        if names.insert(name.clone()) {
            mime.parameters.push((name, value));
        }
    }
    Some(mime)
}

fn select_mime_type(input: &str, selected: &mut Option<MimeType>, charset: &mut Option<String>) {
    let Some(mut mime) = parse_mime_type(input) else {
        return;
    };
    if mime.essence == "*/*" {
        return;
    }
    let current_charset = mime
        .parameters
        .iter()
        .find(|(name, _)| name == "charset")
        .map(|(_, value)| value);
    if selected
        .as_ref()
        .is_none_or(|previous| previous.essence != mime.essence)
    {
        *charset = current_charset.cloned();
    } else if current_charset.is_none()
        && let Some(charset) = charset.as_ref()
    {
        mime.parameters
            .push(("charset".to_string(), charset.clone()));
    }
    *selected = Some(mime);
}

pub(super) fn serialize_mime_type(mime: MimeType) -> String {
    let mut output = mime.essence;
    for (name, value) in mime.parameters {
        output.push(';');
        output.push_str(&name);
        output.push('=');
        if http_token(&value) {
            output.push_str(&value);
        } else {
            output.push('"');
            for character in value.chars() {
                if matches!(character, '"' | '\\') {
                    output.push('\\');
                }
                output.push(character);
            }
            output.push('"');
        }
    }
    output
}

/// An invalid or absent Content-Type produces the empty type. Repeated fields
/// are combined before quoted-string-aware splitting, including the unusual
/// case where a quoted parameter spans two field values.
pub(super) fn extract_mime_type(fields: &[(String, String)]) -> String {
    let mut combined = String::new();
    let mut found = false;
    for (name, value) in fields {
        if name.eq_ignore_ascii_case("content-type") {
            if found {
                combined.push_str(", ");
            }
            combined.push_str(value);
            found = true;
        }
    }
    let mut selected = None;
    let mut charset = None;
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (position, character) in combined.char_indices() {
        if quoted {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                quoted = false;
            }
        } else if character == '"' {
            quoted = true;
        } else if character == ',' {
            select_mime_type(&combined[start..position], &mut selected, &mut charset);
            start = position + 1;
        }
    }
    select_mime_type(&combined[start..], &mut selected, &mut charset);
    selected.map_or_else(String::new, serialize_mime_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract(values: &[&str]) -> String {
        extract_mime_type(
            &values
                .iter()
                .map(|value| ("Content-Type".to_string(), (*value).to_string()))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn extraction_selects_last_valid_type_and_carries_only_the_matching_charset() {
        for (input, expected) in [
            ("text/plain;charset=gbk, text/html", "text/html"),
            (
                "text/html;charset=gbk;a=b, text/html;x=y",
                "text/html;x=y;charset=gbk",
            ),
            ("text/html;charset=gbk, x/x, text/html;x=y", "text/html;x=y"),
            ("text/html, cannot-parse, */*, ", "text/html"),
            (
                "text/html;charset=first, text/html;charset=second, text/html",
                "text/html;charset=first",
            ),
        ] {
            assert_eq!(extract(&[input]), expected, "{input}");
        }
        assert_eq!(
            extract(&["text/html;charset=gbk;a=b", "text/html;x=y"]),
            "text/html;x=y;charset=gbk"
        );
    }

    #[test]
    fn quoted_parameters_preserve_delimiters_escapes_order_and_first_duplicate() {
        for (input, expected) in [
            (
                "Text/PLAIN ; CHARSET=UTF-8; charset=ignored; a=b",
                "text/plain;charset=UTF-8;a=b",
            ),
            (
                r#"text/plain;a="x,y;z";b="a\"b\\c";empty="""#,
                r#"text/plain;a="x,y;z";b="a\"b\\c";empty="""#,
            ),
            (
                r#"text/html;charset="shift_jis"iso-2022-jp;x=1"#,
                "text/html;charset=shift_jis;x=1",
            ),
            (
                "text/plain;bad name=x;good=ok;missing;empty=;last=yes",
                "text/plain;good=ok;last=yes",
            ),
            ("text/plain;x=\"unterminated", "text/plain;x=unterminated"),
            ("text/plain;x=é", "text/plain;x=\"é\""),
            ("text/plain;x=€", "text/plain"),
            ("text/plain;x=\u{7f};y=z", "text/plain;y=z"),
        ] {
            assert_eq!(extract(&[input]), expected, "{input}");
        }
        assert_eq!(
            extract(&["text/plain;x=\"one", "two\""]),
            "text/plain;x=\"one, two\""
        );
    }

    #[test]
    fn absent_and_invalid_mime_types_do_not_turn_into_a_fabricated_type() {
        for input in [
            "",
            "plain",
            "/plain",
            "text/",
            "text /plain",
            "text/ plain",
            "*/*",
        ] {
            assert_eq!(extract(&[input]), "", "{input}");
        }
        assert_eq!(extract(&[]), "");
        assert_eq!(
            extract_mime_type(&[("x-content-type".into(), "text/plain".into())]),
            ""
        );
        assert_eq!(extract(&["\tAPPLICATION/JSON \t"]), "application/json");
    }

    #[test]
    fn duplicate_parameters_remain_bounded_and_keep_the_first_value() {
        let mut input = "text/plain".to_string();
        for index in 0..2_000 {
            input.push_str(&format!(";p{index}={index};P{index}=ignored"));
        }
        let actual = extract(&[&input]);
        assert_eq!(actual.matches('=').count(), 2_000);
        assert!(actual.starts_with("text/plain;p0=0;p1=1;"));
        assert!(actual.ends_with(";p1999=1999"));
        assert!(!actual.contains("ignored"));
    }
}
