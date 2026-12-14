//! Exact Unicode input through the real backtracking and byte-automaton APIs.
//! ES2020 21.2.2.2 decodes UTF-16 to code points, including unpaired surrogates.

use super::*;

fn compiled(pattern: &str, flags: &str) -> CompiledRegExp {
    CompiledRegExp::Backtracking(Rc::new(BacktrackRegExp::new(pattern, flags).unwrap()))
}

fn captures(
    regexp: &CompiledRegExp,
    units: &[u16],
    start: usize,
    sticky: bool,
) -> Option<Captures> {
    let subject = JsString::from_code_units(units);
    let input = RegExpInput::new(&subject, true);
    regexp
        .captures_at_input(&subject, &input, input.byte_index(start), sticky)
        .expect("within native resource limits")
        .map(|spans| input.unit_spans(&spans))
}

#[test]
fn unicode_backreferences_do_not_alias_different_surrogates_or_scalars() {
    for flags in ["u", "iu", "v", "iv"] {
        for pattern in [r"^(.)\1$", r"^(?<unit>.)\k<unit>$", r"(?<=\1(.))$"] {
            let regexp = compiled(pattern, flags);
            for (units, expected) in [
                (&[0xD800, 0xD800][..], true),
                (&[0xDC00, 0xDC00][..], true),
                (&[0xD800, 0xD801][..], false),
                (&[0xDC00, 0xDC01][..], false),
                (&[0xD800, 0xFFFD][..], false),
                (&[0xFFFD, 0xD800][..], false),
                (&[0xD800, 0xDB80, 0xDC00][..], false),
                (&[0xDB80, 0xDC00, 0xD800][..], false),
                (&[0xD83D, 0xDE00, 0xD83D, 0xDE00][..], true),
                (&[0xD800, 0xDC00][..], false),
            ] {
                assert_eq!(
                    captures(&regexp, units, 0, false).is_some(),
                    expected,
                    "/{pattern}/{flags} {units:04X?}"
                );
            }
        }
    }
}

#[test]
fn escaped_surrogates_and_ranges_work_inside_forward_and_backward_assertions() {
    for flags in ["u", "iu", "v", "iv"] {
        for unit in [0xD800_u16, 0xD801, 0xDBFF, 0xDC00, 0xDC01, 0xDFFF] {
            for escape in [format!(r"\u{unit:04X}"), format!(r"\u{{{unit:X}}}")] {
                for pattern in [
                    format!(r"^(?=.){escape}$"),
                    format!(r"^(?={escape})[^\uFFFD]$"),
                    format!(r"^(?![^{escape}]).$"),
                    format!(r"(?<=^{escape})$"),
                ] {
                    let regexp = compiled(&pattern, flags);
                    assert!(captures(&regexp, &[unit], 0, false).is_some());
                    assert!(captures(&regexp, &[0xFFFD], 0, false).is_none());
                    assert!(captures(&regexp, &[0xDB80, 0xDC00], 0, false).is_none());
                    let other = if unit == 0xD800 { 0xD801 } else { 0xD800 };
                    assert!(captures(&regexp, &[other], 0, false).is_none());
                }
            }
        }
        let range = compiled(r"^(?=.)[\uD800-\uDFFF]$", flags);
        let inverse = compiled(r"^(?=.)[^\uD800-\uDFFF]$", flags);
        for unit in [0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 0xFFFD] {
            let surrogate = (0xD800..=0xDFFF).contains(&unit);
            assert_eq!(captures(&range, &[unit], 0, false).is_some(), surrogate);
            assert_eq!(captures(&inverse, &[unit], 0, false).is_some(), !surrogate);
        }
        let pair = compiled(r"^(?=.)\uD800\uDC00$", flags);
        assert!(captures(&pair, &[0xD800, 0xDC00], 0, false).is_some());
        assert!(captures(&pair, &[0xD800], 0, false).is_none());
    }
}

#[test]
fn every_lone_surrogate_has_exact_property_membership_in_backtracking() {
    for flags in ["u", "iu"] {
        for (property, expected) in [
            (r"\p{Cs}", true),
            (r"\p{General_Category=Surrogate}", true),
            (r"\p{C}", true),
            (r"\p{Assigned}", true),
            (r"\p{Any}", true),
            (r"\p{Script=Unknown}", true),
            (r"\p{scx=Zzzz}", true),
            (r"\P{L}", true),
            (r"\P{Co}", true),
            (r"\P{Cs}", false),
            (r"\P{Assigned}", false),
            (r"\P{Script=Unknown}", false),
            (r"\p{Co}", false),
            (r"\p{So}", false),
            (r"\p{L}", false),
        ] {
            let regexp = compiled(&format!("^(?=.){property}$"), flags);
            for unit in 0xD800..=0xDFFF {
                assert_eq!(
                    captures(&regexp, &[unit], 0, true).is_some(),
                    expected,
                    "{property}/{flags}, U+{unit:04X}"
                );
            }
        }
    }
}

#[test]
fn exact_input_preserves_offsets_across_compact_checkpoints() {
    // Nine code points / eleven UTF-16 units / twenty-five WTF-8 bytes.
    let chunk = [
        0x61, 0xD800, 0xD801, 0x62, 0xDC00, 0xDC01, 0xFFFD, 0xD83D, 0xDE00, 0xDB80, 0xDC00,
    ];
    let units = chunk.repeat(5);
    let subject = JsString::from_code_units(&units);
    let input = RegExpInput::new(&subject, true);
    let regexp = compiled(r"(?=.)()", "u");
    let byte_offsets = [0, 1, 4, 7, 8, 11, 14, 17, 21];
    let unit_offsets = [0, 1, 2, 3, 4, 5, 6, 7, 9];
    for repeat in 0..5 {
        for (point, (&byte, &unit)) in byte_offsets.iter().zip(&unit_offsets).enumerate() {
            let byte = repeat * 25 + byte;
            let unit = repeat * 11 + unit;
            let spans = regexp
                .captures_at_input(&subject, &input, byte, true)
                .unwrap()
                .unwrap();
            assert_eq!(spans, vec![Some((byte, byte)); 2], "point {point}");
            assert_eq!(input.unit_spans(&spans), vec![Some((unit, unit)); 2]);
        }
    }
    assert!(
        regexp
            .captures_at_input(&subject, &input, input.byte_len(), true)
            .unwrap()
            .is_none()
    );
}

#[test]
fn sticky_lookbehind_and_empty_global_matches_use_utf16_boundaries() {
    let units = [0x61, 0xD800, 0xD83D, 0xDE00, 0xDC00, 0x62];
    let lookbehind = compiled(r"(?<=a)(\uD800)", "uy");
    assert_eq!(
        captures(&lookbehind, &units, 1, true),
        Some(vec![Some((1, 2)); 2])
    );
    assert!(captures(&lookbehind, &units, 2, true).is_none());

    let subject = JsString::from_code_units(&units);
    let input = RegExpInput::new(&subject, true);
    let regexp = compiled(r"(?=\p{Cs})|$", "u");
    let mut budget = RetentionBudget::new(u64::MAX);
    let all = regexp
        .all_captures_input(&subject, &input, CaptureRetention::AllGroups, &mut budget)
        .unwrap();
    assert_eq!(
        all.iter()
            .map(|spans| input.unit_spans(spans))
            .collect::<Vec<_>>(),
        vec![vec![Some((1, 1))], vec![Some((4, 4))], vec![Some((6, 6))]]
    );
    assert_eq!(budget.used(), 3 * RetentionBudget::captures_bytes(1));
}

#[test]
fn exact_global_matching_preserves_capture_retention_limits() {
    let subject = JsString::from_code_units(&[0xD800, 0xD801, 0xD802]);
    let input = RegExpInput::new(&subject, true);
    let regexp = compiled(r"(\p{Cs})(?=.)", "u");
    let full = RetentionBudget::captures_bytes(2);
    let whole = RetentionBudget::captures_bytes(1);
    let mut budget = RetentionBudget::new(full + whole);
    let all = regexp
        .all_captures_input(
            &subject,
            &input,
            CaptureRetention::WholeMatchExceptLast,
            &mut budget,
        )
        .unwrap();
    assert_eq!(all, vec![vec![Some((0, 3))], vec![Some((3, 6)); 2]]);
    assert_eq!(budget.used(), full + whole);

    let mut insufficient = RetentionBudget::new(2 * full - 1);
    assert!(matches!(
        regexp.all_captures_input(&subject, &input, CaptureRetention::AllGroups, &mut insufficient),
        Err(GlobalMatchError::Retention { requested_bytes }) if requested_bytes == 2 * full
    ));
}

#[test]
fn byte_automaton_failures_are_errors_instead_of_lossy_matches() {
    let subject = JsString::from_code_units(&[0xD800]);
    let input = RegExpInput::new(&subject, true);
    // Inject a cached native compilation refusal without allocating a huge
    // pattern. Both callers must propagate its type; neither may match U+FFFD.
    let automaton = AutomatonRegExp::new(
        Regex::new(".").unwrap(),
        ".".to_string(),
        "u".to_string(),
        None,
    );
    assert!(
        automaton
            .alternate
            .wtf8
            .set(Err(Wtf8CompileError::SizeLimit(1)))
            .is_ok()
    );
    let regexp = CompiledRegExp::Automaton(Rc::new(automaton));
    assert!(matches!(
        regexp.captures_at_input(&subject, &input, 0, false),
        Err(InterpreterError::RangeError { .. })
    ));
    assert!(matches!(
        regexp.all_captures_input(
            &subject,
            &input,
            CaptureRetention::AllGroups,
            &mut RetentionBudget::new(u64::MAX)
        ),
        Err(GlobalMatchError::Interpreter(
            InterpreterError::RangeError { .. }
        ))
    ));
    assert!(matches!(
        wtf8_compile_error(&Wtf8CompileError::TranslationRejected),
        InterpreterError::InternalError { .. }
    ));
}
