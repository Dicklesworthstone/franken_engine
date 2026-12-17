//! Lexical Windows paths for both interpreters. Device names, separators and
//! dot segments are matched on code units. No ambient drive or filesystem I/O.

use crate::js_string::JsString;

// ASCII paths can borrow the original bytes. Other paths retain every UTF-16
// code unit, including unpaired surrogates in server, share and file names.
trait Unit: Copy + Eq + From<u8> + Into<u16> {}
impl Unit for u8 {}
impl Unit for u16 {}

fn separator<T: Unit>(c: T) -> bool {
    c == T::from(b'/') || c == T::from(b'\\')
}

fn drive<T: Unit>(path: &[T]) -> bool {
    if path.len() < 2 || path[1] != T::from(b':') {
        return false;
    }
    let first: u16 = path[0].into();
    u8::try_from(first).is_ok_and(|c| c.is_ascii_alphabetic())
}

/// A leading separator, or a drive followed by a separator, is absolute.
pub fn is_absolute(path: &str) -> bool {
    let path = path.as_bytes();
    path.first().is_some_and(|&c| separator(c))
        || (drive(path) && path.get(2).is_some_and(|&c| separator(c)))
}

fn reserved<T: Unit>(name: &[T]) -> bool {
    if !matches!(name.len(), 3 | 4) {
        return false;
    }
    let mut prefix = [0; 3];
    for (out, &c) in prefix.iter_mut().zip(name) {
        let unit: u16 = c.into();
        let Ok(ascii) = u8::try_from(unit) else {
            return false;
        };
        *out = ascii.to_ascii_uppercase();
    }
    match &prefix {
        b"CON" | b"PRN" | b"AUX" | b"NUL" => name.len() == 3,
        b"COM" | b"LPT" if name.len() == 4 => {
            let digit: u16 = name[3].into();
            matches!(digit, 49..=57 | 0xb9 | 0xb2 | 0xb3)
        }
        _ => false,
    }
}

// Bounded by the longest device name plus its colon.
fn reserved_end<T: Unit>(path: &[T]) -> Option<usize> {
    let index = path.iter().take(5).position(|&c| c == T::from(b':'))?;
    reserved(&path[..index]).then_some(index + 1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Normalize,
    Resolve,
}

fn normalize_units<T: Unit>(path: &[T], operation: Operation) -> Vec<T> {
    let slash = T::from(b'\\');
    let dot = T::from(b'.');
    let colon = T::from(b':');
    let question = T::from(b'?');
    let Some(&first) = path.first() else {
        return vec![dot];
    };
    let mut out = Vec::with_capacity(path.len().saturating_add(4));
    let mut absolute = separator(first);
    let mut start = usize::from(absolute);
    let normalizing = operation == Operation::Normalize;
    if absolute {
        if path.len() > 2
            && separator(path[1])
            && !separator(path[2])
            && let Some(server_end) = path[2..].iter().position(|&c| separator(c)).map(|n| n + 2)
            && let Some(share_start) = path[server_end..]
                .iter()
                .position(|&c| !separator(c))
                .map(|n| n + server_end)
        {
            let server = &path[2..server_end];
            if server == [question] || server == [dot] {
                // In a namespace the first component belongs to the tail,
                // except for protected devices during normalization.
                start = 4;
                if normalizing && let Some(end) = reserved_end(&path[start..]) {
                    out.extend([slash, slash, question, slash]);
                    out.extend_from_slice(&path[start..start + end]);
                    start += end;
                } else {
                    out.extend([slash, slash, server[0]]);
                }
            } else {
                // Ordinary UNC roots keep both server and share under "..".
                start = path[share_start..]
                    .iter()
                    .position(|&c| separator(c))
                    .map_or(path.len(), |n| n + share_start);
                out.extend([slash, slash]);
                out.extend_from_slice(server);
                out.push(slash);
                out.extend_from_slice(&path[share_start..start]);
            }
        }
        out.push(slash);
    } else if drive(path) {
        out.extend_from_slice(&path[..2]);
        start = 2;
        if path.get(2).is_some_and(|&c| separator(c)) {
            absolute = true;
            out.push(slash);
            start += 1;
        }
    } else if normalizing && let Some(end) = reserved_end(path) {
        out.extend([dot, slash]);
        out.extend_from_slice(&path[..end]);
        start = end;
    }

    // The output itself is the segment stack. Each removed unit is scanned
    // at most once and dot segments cannot consume the root.
    let root = out.len();
    for segment in path[start..].split(|&c| separator(c)) {
        if segment.is_empty() || segment == [dot] {
            continue;
        }
        if segment == [dot, dot] {
            if out.len() > root {
                let boundary = out[root..].iter().rposition(|&c| c == slash);
                let last = boundary.map_or(root, |index| root + index + 1);
                if out[last..] != [dot, dot] {
                    out.truncate(boundary.map_or(root, |index| root + index));
                    continue;
                }
            }
            if absolute {
                continue;
            }
        }
        if out.len() > root {
            out.push(slash);
        }
        out.extend_from_slice(segment);
    }
    if !absolute && out.len() == root {
        out.push(dot);
    }
    if normalizing && out.len() > root && separator(path[path.len() - 1]) {
        out.push(slash);
    }

    // Never turn a relative input into a drive or device by collapsing dots.
    // The no-colon case follows Node's end-exclusive device-name check.
    if normalizing
        && root == 0
        && (drive(&out)
            || path.last() == Some(&colon)
            || path.windows(2).any(|s| s[0] == colon && separator(s[1]))
            || (matches!(path.len(), 4 | 5) && reserved(&path[..path.len() - 1])))
    {
        out.splice(..0, [dot, slash]);
    }
    out
}

fn ascii_result(bytes: &[u8]) -> JsString {
    JsString::from_well_formed_ascii(std::str::from_utf8(bytes).expect("ASCII path units"))
}

/// Normalize one Windows path, retaining a trailing separator on a nonempty tail.
pub fn normalize(path: &JsString) -> JsString {
    if path.is_ascii() {
        ascii_result(&normalize_units(path.as_bytes(), Operation::Normalize))
    } else {
        JsString::from_code_units(&normalize_units(
            &path.code_units_vec(),
            Operation::Normalize,
        ))
    }
}

/// Resolve a Windows path already anchored at the runtime's logical cwd.
/// The URL adapter supplies valid UTF-8. Only ASCII delimiters are changed.
pub fn resolve_absolute(path: &str) -> String {
    debug_assert!(is_absolute(path));
    String::from_utf8(normalize_units(path.as_bytes(), Operation::Resolve))
        .expect("Windows resolution retains complete UTF-8 components")
}

fn join_units<T: Unit>(mut joined: Vec<T>, first_len: usize) -> Vec<T> {
    let slash = T::from(b'\\');
    // A join seam must never manufacture a UNC prefix.
    if !(first_len > 2 && separator(joined[0]) && separator(joined[1]) && !separator(joined[2])) {
        let leading = joined.iter().take_while(|&&c| separator(c)).count();
        if leading > 1 {
            joined.drain(1..leading);
        }
    }
    // A reserved component separated by a backslash suppresses dot folding.
    // Forward slashes become backslashes only after this check.
    if joined
        .split(|&c| c == slash)
        .any(|part| reserved_end(part).is_some())
    {
        for c in &mut joined {
            if *c == T::from(b'/') {
                *c = slash;
            }
        }
        return joined;
    }
    normalize_units(&joined, Operation::Normalize)
}

/// Join validated segments using Windows separators and UNC rules.
pub fn join(parts: &[JsString]) -> JsString {
    let Some(first) = parts.iter().find(|p| !p.is_empty()) else {
        return JsString::from(".");
    };
    if parts.iter().all(|p| p.is_ascii()) {
        let mut joined = Vec::new();
        for part in parts.iter().filter(|p| !p.is_empty()) {
            if !joined.is_empty() {
                joined.push(b'\\');
            }
            joined.extend_from_slice(part.as_bytes());
        }
        ascii_result(&join_units(joined, first.len()))
    } else {
        let mut joined = Vec::new();
        for part in parts.iter().filter(|p| !p.is_empty()) {
            if !joined.is_empty() {
                joined.push(u16::from(b'\\'));
            }
            joined.extend(part.encode_utf16());
        }
        JsString::from_code_units(&join_units(joined, first.utf16_len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_protects_device_roots_and_relative_colons() {
        for (input, expected) in [
            ("", "."),
            ("//server//share/../", r"\\server\share\"),
            ("//?/UNC/server/share/../../..", r"\\?\"),
            ("//./NUL:/../x", r"\\?\NUL:\x"),
            ("//.//NUL:/../x", r"\\.\x"),
            ("//./", r"\"),
            ("//?/", r"\?\"),
            ("C:/a/..//", r"C:\"),
            ("C:foo/../../bar/", r"C:..\bar\"),
            ("LPT²:/a/../b", r".\LPT²:b"),
            ("LPT0:abc", "LPT0:abc"),
            ("AUX/", r".\AUX\"),
            ("data:stream", "data:stream"),
            ("a/../C:X", r".\C:X"),
            ("../A:/..", r".\.."),
            ("../..//..", r"..\..\.."),
        ] {
            assert_eq!(normalize(&JsString::from(input)), expected, "{input:?}");
        }
        assert_eq!(resolve_absolute("//./NUL:/../x"), r"\\.\x");
        assert_eq!(resolve_absolute("//?/C:/x/.."), r"\\?\C:");
        assert_eq!(resolve_absolute("//host/共享/é/.."), r"\\host\共享\");
    }

    #[test]
    fn only_a_first_segment_can_introduce_a_share() {
        for (parts, expected) in [
            (vec!["/", "/server", "share"], r"\server\share"),
            (vec!["//", "server", "share"], r"\server\share"),
            (vec!["", "//server", "share"], r"\\server\share\"),
            (vec!["x", "NUL:", "a", ".."], r"x\NUL:\a\.."),
            (vec!["x/NUL:/a/.."], r".\x\NUL:"),
            (vec!["", "//?/COM1:", ".."], r"\\?\COM1:\"),
        ] {
            let inputs: Vec<_> = parts.iter().copied().map(JsString::from).collect();
            assert_eq!(join(&inputs), expected, "{parts:?}");
        }
        let high = JsString::from_code_units(&[0xd800]);
        let low = JsString::from_code_units(&[0xdfff]);
        let joined = join(&[high, low]);
        assert_eq!(joined.code_units_vec(), [0xd800, 92, 0xdfff]);
        assert_eq!(normalize(&joined), joined);
    }
}
