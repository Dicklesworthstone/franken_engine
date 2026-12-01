//! Byte-oriented data URL decoding and single-range selection for native Fetch.
//! Callers admit storage and meter the complete input before using this codec.

use super::super::forgiving_base64_decode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DecodeError {
    InvalidUrl,
    InvalidBase64,
    Allocation,
}

pub(super) struct DataUrlParts<'a> {
    pub media_type: &'a str,
    pub payload: &'a str,
    pub base64: bool,
}

fn ascii_whitespace(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\u{c}' | '\r' | ' ')
}

/// Use the complete serialization without its fragment. In particular, a
/// question mark is payload data; taking only Url::path() would lose it.
pub(super) fn split_data_url(serialized: &str) -> Result<DataUrlParts<'_>, DecodeError> {
    let (media_type, payload) = serialized
        .strip_prefix("data:")
        .and_then(|input| input.split_once(','))
        .ok_or(DecodeError::InvalidUrl)?;
    let media_type = media_type.trim_matches(ascii_whitespace);
    let (media_type, base64) = match media_type.rsplit_once(';') {
        Some((before, marker))
            if marker
                .trim_start_matches(' ')
                .eq_ignore_ascii_case("base64") =>
        {
            (before, true)
        }
        _ => (media_type, false),
    };
    Ok(DataUrlParts {
        media_type,
        payload,
        base64,
    })
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent decoding preserves arbitrary bytes and literal plus signs. The
/// subsequent Base64 step uses the same forgiving decoder as native atob.
pub(super) fn decode_data_body(payload: &str, base64: bool) -> Result<Vec<u8>, DecodeError> {
    let input = payload.as_bytes();
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(input.len())
        .map_err(|_| DecodeError::Allocation)?;
    let mut position = 0;
    while position < input.len() {
        if input[position] == b'%'
            && let (Some(high), Some(low)) = (
                input.get(position + 1).and_then(|byte| hex(*byte)),
                input.get(position + 2).and_then(|byte| hex(*byte)),
            )
        {
            bytes.push(high * 16 + low);
            position += 3;
        } else {
            bytes.push(input[position]);
            position += 1;
        }
    }
    if !base64 {
        return Ok(bytes);
    }
    let mut units = Vec::new();
    units
        .try_reserve_exact(bytes.len())
        .map_err(|_| DecodeError::Allocation)?;
    units.extend(bytes.iter().map(|byte| u16::from(*byte)));
    drop(bytes);
    let decoded = forgiving_base64_decode(&units).map_err(|_| DecodeError::InvalidBase64)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(decoded.len())
        .map_err(|_| DecodeError::Allocation)?;
    bytes.extend(decoded.into_iter().map(|unit| unit as u8));
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ByteRange {
    pub start: usize,
    pub end: usize,
    pub content_start: i128,
    pub content_end: i128,
}

fn range_integer(input: &str) -> Option<i128> {
    if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    input.bytes().try_fold(0i128, |value, byte| {
        value.checked_mul(10)?.checked_add(i128::from(byte - b'0'))
    })
}

fn trim_range(input: &str) -> &str {
    input.trim_matches([' ', '\t'])
}

pub(super) fn parse_blob_range(input: &str, length: usize) -> Option<ByteRange> {
    let after_unit = trim_range(input).strip_prefix("bytes")?;
    let (start, end) = trim_range(after_unit).strip_prefix('=')?.split_once('-')?;
    let start = trim_range(start);
    let end = trim_range(end);
    if start.is_empty() {
        let suffix = range_integer(end)?;
        let content_start = (length as i128).checked_sub(suffix)?;
        // Fetch computes the raw suffix start, then passes it to Blob.slice.
        // A negative raw start is interpreted relative to the Blob's end;
        // Content-Range retains that raw start, not the selected byte index.
        let start = if content_start < 0 {
            (length as i128 + content_start).max(0) as usize
        } else {
            content_start.min(length as i128) as usize
        };
        return Some(ByteRange {
            start,
            end: length,
            content_start,
            content_end: length as i128 - 1,
        });
    }
    let start = range_integer(start)?;
    if start >= length as i128 {
        return None;
    }
    let end = if end.is_empty() {
        length
    } else {
        let end = range_integer(end)?;
        if start > end {
            return None;
        }
        end.min(length as i128 - 1) as usize + 1
    };
    Some(ByteRange {
        start: start as usize,
        end,
        content_start: start,
        content_end: end as i128 - 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_percent_decoding_preserves_query_plus_and_invalid_sequences() {
        let parts = split_data_url("data:application/octet-stream,%ff%00+?x%2520%zz").unwrap();
        assert_eq!(parts.media_type, "application/octet-stream");
        assert_eq!(
            decode_data_body(parts.payload, parts.base64).unwrap(),
            b"\xff\0+?x%20%zz"
        );
    }

    #[test]
    fn forgiving_base64_is_applied_only_after_percent_decoding() {
        let parts = split_data_url("data:text/plain; BASE64,SGV%73bG8%3D%20").unwrap();
        assert!(parts.base64);
        assert_eq!(parts.media_type, "text/plain");
        assert_eq!(decode_data_body(parts.payload, true).unwrap(), b"Hello");
        assert_eq!(decode_data_body("SGVsbG8", true).unwrap(), b"Hello");
        assert_eq!(
            decode_data_body("%%", true),
            Err(DecodeError::InvalidBase64)
        );
        assert!(matches!(
            split_data_url("data:"),
            Err(DecodeError::InvalidUrl)
        ));
    }

    #[test]
    fn ranges_use_exclusive_bounds_and_reject_multiple_or_unsatisfiable_ranges() {
        for (input, expected) in [
            ("bytes= 1 - 3 ", (1, 4, 1, 3)),
            ("bytes = 2-", (2, 6, 2, 5)),
            ("bytes=-2", (4, 6, 4, 5)),
            ("bytes=-10", (2, 6, -4, 5)),
            ("bytes=-12", (0, 6, -6, 5)),
            ("bytes=-0", (6, 6, 6, 5)),
            ("bytes=0-99999999999999999999999999", (0, 6, 0, 5)),
        ] {
            let range = parse_blob_range(input, 6).unwrap();
            assert_eq!(
                (
                    range.start,
                    range.end,
                    range.content_start,
                    range.content_end
                ),
                expected,
                "{input}"
            );
        }
        for input in [
            "bytes=6-",
            "bytes=3-1",
            "bytes=-",
            "BYTES=0-1",
            "bytes=0-1,3-4",
            "bytes=1 2-3",
        ] {
            assert_eq!(parse_blob_range(input, 6), None, "{input}");
        }
    }
}
