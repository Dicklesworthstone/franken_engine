//! Shared Content-Type parsing and serialization for Fetch and node:util.
//!
//! https://fetch.spec.whatwg.org/#concept-header-extract-mime-type
//! https://mimesniff.spec.whatwg.org/#parsing-a-mime-type
//!
//! The caller admits temporary storage and meters the complete header input
//! before entering this parser. Parameters preserve insertion order; a tree
//! prevents quadratic duplicate-name scans on adversarial header values.

use std::collections::BTreeSet;

use super::{InterpreterCore, InterpreterError, RegRange, Value, http_token};

pub(super) struct MimeType {
    pub essence: String,
    pub parameters: Vec<(String, String)>,
}

fn http_whitespace(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' ')
}

pub(super) fn parse_mime_type(input: &str) -> Option<MimeType> {
    parse_record(input, Recovery::Standard)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Standard,
    // Node 22/24 preserve trailing whitespace inside an unterminated quote
    // and consume only one code unit after a closed quoted value.
    LegacyNode,
}

fn parameter_value(value: &str) -> bool {
    value
        .chars()
        .all(|character| matches!(character, '\t' | '\u{20}'..='\u{7e}' | '\u{80}'..='\u{ff}'))
}

fn parse_record(input: &str, recovery: Recovery) -> Option<MimeType> {
    let input = match recovery {
        Recovery::Standard => input.trim_matches(http_whitespace),
        Recovery::LegacyNode => input.trim_start_matches(http_whitespace),
    };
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
            remaining = match recovery {
                Recovery::Standard => remaining
                    .split_once(';')
                    .map_or("", |(_, remaining)| remaining),
                Recovery::LegacyNode => {
                    // A non-BMP separator leaves a lone surrogate. Let the
                    // installer's exact UTF-16 path handle that whole record.
                    if let Some(first) = remaining.chars().next() {
                        if first.len_utf16() != 1 {
                            return None;
                        }
                        &remaining[first.len_utf8()..]
                    } else {
                        remaining
                    }
                }
            };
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
        if !http_token(name) || !parameter_value(&value) {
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
        append_parameter(&mut output, &name, &value);
    }
    output
}

fn append_parameter(output: &mut String, name: &str, value: &str) {
    output.push_str(name);
    output.push('=');
    if http_token(value) {
        output.push_str(value);
        return;
    }
    output.push('"');
    let mut start = 0;
    for (at, _) in value.match_indices(['"', '\\']) {
        output.push_str(&value[start..at]);
        output.push('\\');
        start = at;
    }
    output.push_str(&value[start..]);
    output.push('"');
}

fn invalid_mime_arguments() -> InterpreterError {
    InterpreterError::type_error("invalid internal MIME operands")
}

impl InterpreterCore {
    /// Only primitive strings reach this call. Coercion, including any
    /// user code and its exceptions, has already run in the public class.
    pub(in crate::baseline_interpreter) fn node_mime_parse(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let Some(Value::Str(input)) = self.builtin_arg(args, 0)? else {
            return Err(invalid_mime_arguments());
        };
        if args.count != 1 {
            return Err(invalid_mime_arguments());
        }
        let bytes = input.len();
        let depth = bytes.checked_ilog2().unwrap_or(0) as usize + 1;
        self.fetch_charge_bytes(bytes.saturating_mul(depth))?;
        // Same scratch allowance as Fetch extraction, including the ordered
        // parameter list, duplicate tree and any rope flattening.
        let scratch = (bytes as u64).saturating_mul(64).saturating_add(1024);
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            let recovery = if self.config.node_builtins.major() >= 26 {
                Recovery::Standard
            } else {
                Recovery::LegacyNode
            };
            let Some(record) = input.as_str().and_then(|text| parse_record(text, recovery)) else {
                // Preserve exact code units and the distinction between
                // invalid type and subtype in the public error path.
                return Ok(Value::Undefined);
            };
            let (kind, subtype) = record
                .essence
                .split_once('/')
                .ok_or_else(invalid_mime_arguments)?;
            let (map, _) = self.alloc_empty_map()?;
            let label = self.join_arg_range_label(args)?;
            self.join_object_mutation_label(map, &label)?;
            for (key, value) in record.parameters {
                self.json_charge_work()?;
                self.map_collection_set(map, Value::str(key), Value::str(value))?;
            }
            let state = self.alloc_object_with_properties(&[
                ("type", Value::str(kind)),
                ("subtype", Value::str(subtype)),
                ("params", Value::Object(map)),
            ])?;
            self.join_object_mutation_label(state, &label)?;
            Ok(Value::Object(state))
        })();
        self.json_release_temporary(scratch);
        result
    }

    pub(in crate::baseline_interpreter) fn node_mime_parameter_error(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (Some(Value::Str(key)), Some(Value::Str(value))) =
            (self.builtin_arg(args, 0)?, self.builtin_arg(args, 1)?)
        else {
            return Err(invalid_mime_arguments());
        };
        if args.count != 2 {
            return Err(invalid_mime_arguments());
        }
        let bytes = key.len().saturating_add(value.len());
        self.fetch_charge_bytes(bytes)?;
        let scratch = (bytes as u64).saturating_mul(2);
        self.json_reserve_temporary(scratch)?;
        let error = if !key.as_str().is_some_and(http_token) {
            Value::str("parameter name")
        } else if !value.as_str().is_some_and(parameter_value) {
            Value::str("parameter value")
        } else {
            Value::Null
        };
        self.json_release_temporary(scratch);
        Ok(error)
    }

    /// Read the actual ordered storage. No iterator objects, entry arrays,
    /// public methods, guest coercions or intermediate escaped strings.
    pub(in crate::baseline_interpreter) fn node_mime_parameters_string(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let Some(Value::Object(map)) = self.builtin_arg(args, 0)? else {
            return Err(invalid_mime_arguments());
        };
        if args.count != 1 {
            return Err(invalid_mime_arguments());
        }
        let storage = self
            .collection_storage_id(map, "Map")
            .ok_or_else(invalid_mime_arguments)?;
        self.publish_collection_read_label(map)?;
        let index = storage.0 as usize;
        let count = self.heap[index].properties.len();
        self.fetch_charge_bytes(count.saturating_mul(64))?;
        let mut bytes = 0usize;
        for (key, value) in self.heap[index].properties.iter() {
            let Value::Str(text) = value else {
                return Err(invalid_mime_arguments());
            };
            bytes = bytes.saturating_add(key.len()).saturating_add(text.len());
        }
        self.fetch_charge_bytes(bytes)?;
        // The key representation includes the two bytes for '=' and ';'.
        // Account for quotes, worst-case escaping, flattened inputs and the
        // returned JS string while the output builder is still live.
        let capacity = bytes.saturating_add(count).saturating_mul(2);
        let scratch = (capacity as u64).saturating_mul(3);
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            let mut output = String::with_capacity(capacity);
            for (repr, value) in self.heap[index].properties.iter() {
                let Value::Str(text) = value else {
                    return Err(invalid_mime_arguments());
                };
                let name = repr.strip_prefix("s:").ok_or_else(invalid_mime_arguments)?;
                let text = text.as_str().ok_or_else(invalid_mime_arguments)?;
                if !output.is_empty() {
                    output.push(';');
                }
                append_parameter(&mut output, name, text);
            }
            self.check_string_limit(output.encode_utf16().count())?;
            Ok(Value::str(output))
        })();
        self.json_release_temporary(scratch);
        result
    }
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
    use crate::baseline_interpreter::{CancellationToken, InterpreterConfig, Label};
    use crate::capability::RuntimeCapability;
    use crate::runtime_config::NodeBuiltinTarget;

    const ONE: RegRange = RegRange { start: 0, count: 1 };
    const TWO: RegRange = RegRange { start: 0, count: 2 };

    fn interpreter(input: &str) -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        let mut core = InterpreterCore::new(config, "util-mime");
        core.seed_register(0, Value::str(input)).unwrap();
        core
    }

    #[test]
    fn node_mime_parse_requires_heap_authority_before_publishing_a_record() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "util-mime");
        core.seed_register(0, Value::str("text/plain;a=b")).unwrap();
        let before = core.heap.len();
        assert!(matches!(
            core.node_mime_parse(ONE),
            Err(InterpreterError::CapabilityDenied { capability }) if capability == "HeapAllocate"
        ));
        assert_eq!(core.heap.len(), before);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn node_mime_recovery_keeps_fetch_and_target_rules_distinct() {
        let header = " Text/PLAIN;A=\"v\" junk=x;A=ignored;q=\"tail ";
        assert_eq!(extract(&[header]), "text/plain;a=v;q=tail");
        for (target, expected) in [
            (NodeBuiltinTarget::Node22, "a=v;junk=x;q=\"tail \""),
            (NodeBuiltinTarget::Node24, "a=v;junk=x;q=\"tail \""),
            (NodeBuiltinTarget::Node26, "a=v;q=tail"),
        ] {
            let mut core = interpreter(header);
            core.config.node_builtins = target;
            core.set_register_label(0, Label::Secret).unwrap();
            let Value::Object(state) = core.node_mime_parse(ONE).unwrap() else {
                panic!("valid header must take the native path");
            };
            let fields = &core.heap[state.0 as usize].properties;
            assert_eq!(fields.get("type"), Some(&Value::str("text")));
            assert_eq!(fields.get("subtype"), Some(&Value::str("plain")));
            let Some(Value::Object(map)) = fields.get("params").cloned() else {
                panic!("expected live parameter Map");
            };
            assert_eq!(core.object_mutation_labels.get(&map), Some(&Label::Secret));
            core.seed_register(0, Value::Object(map)).unwrap();
            core.set_register_label(0, Label::Public).unwrap();
            core.clear_pending_hostcall_result_label();
            assert_eq!(
                core.node_mime_parameters_string(ONE).unwrap(),
                Value::str(expected)
            );
            assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }
    }

    #[test]
    fn node_mime_validation_and_escaping_cover_the_complete_octet_range() {
        let mut core = interpreter("title");
        for unit in 0..=256 {
            let ch = char::from_u32(unit).unwrap();
            core.seed_register(1, Value::str(ch.to_string())).unwrap();
            let expected = match unit {
                9 | 32..=126 | 128..=255 => Value::Null,
                _ => Value::str("parameter value"),
            };
            assert_eq!(core.node_mime_parameter_error(TWO).unwrap(), expected);
        }
        core.seed_register(0, Value::str("bad name")).unwrap();
        assert_eq!(
            core.node_mime_parameter_error(TWO).unwrap(),
            Value::str("parameter name")
        );
        let mut output = String::new();
        append_parameter(&mut output, "q", "é\"\\\";");
        assert_eq!(output, r#"q="é\"\\\";""#);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn node_mime_serialization_limits_leave_map_and_scratch_intact() {
        let mut core = interpreter("");
        let (map, _) = core.alloc_empty_map().unwrap();
        core.seed_register(0, Value::Object(map)).unwrap();
        assert_eq!(
            core.node_mime_parameters_string(ONE).unwrap(),
            Value::str("")
        );
        core.map_collection_set(map, Value::str("q"), Value::str("a\"b"))
            .unwrap();
        core.json_reserve_temporary(97).unwrap();
        core.config.max_string_size = 7;
        assert!(matches!(
            core.node_mime_parameters_string(ONE),
            Err(InterpreterError::StringLimitExceeded { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 97);
        core.config.max_string_size = 8;
        assert_eq!(
            core.node_mime_parameters_string(ONE).unwrap(),
            Value::str(r#"q="a\"b""#)
        );
        assert_eq!(core.json_parse_temporary_bytes, 97);
        core.json_release_temporary(97);
    }

    #[test]
    fn node_mime_refusals_restore_outer_scratch_and_never_request_fallback() {
        let input = "text/plain;a=first;b=two";
        let mut core = interpreter(input);
        core.json_reserve_temporary(97).unwrap();
        let limit = core.config.max_total_memory_bytes;
        core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 256;
        assert!(matches!(
            core.node_mime_parse(ONE),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        core.config.max_total_memory_bytes = limit;
        // Exhaust the budget while publishing entries, after admission.
        let work = input.len() * (input.len().ilog2() as usize + 1);
        core.config.instruction_budget = core.instructions_executed + work.div_ceil(64) as u64;
        let refused = core.node_mime_parse(ONE);
        assert!(
            matches!(refused, Err(InterpreterError::BudgetExhausted { .. })),
            "unexpected refusal: {refused:?}"
        );
        assert_eq!(core.json_parse_temporary_bytes, 97);
        let token = CancellationToken::new();
        token.cancel();
        core.config.cancellation_token = Some(token);
        assert!(matches!(
            core.node_mime_parse(ONE),
            Err(InterpreterError::Cancelled)
        ));
        assert_eq!(core.json_parse_temporary_bytes, 97);
        core.json_release_temporary(97);
    }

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
