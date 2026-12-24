//! bd-i08nh — receiver-aware `Number.prototype` methods on number primitives.
//!
//! Before this, `(3.14).toFixed(2)` / `n.toString(16)` faulted with
//! "expected object, got number" because there was no number-primitive
//! prototype-method seam (the numeric analog of the String seam in bd-9a8cz /
//! the Array seam in bd-962ev). Adds `number_property_value` + receiver-aware
//! toFixed/toString/valueOf and Int/Float branches at the member-access sites.

use frankenengine_engine::HybridRouter;

fn eval(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERR:{err}"),
    }
}

// ---- toFixed (variable receiver — the bead's REPRO form) -----------------

#[test]
fn to_fixed_rounds_to_digits() {
    assert_eq!(eval("let n = 3.14159; n.toFixed(2);"), "3.14");
}

#[test]
fn to_fixed_truncates_fractional_digits() {
    assert_eq!(eval("(1.5).toFixed(2.9);"), "1.50");
    assert_eq!(eval("(1.5).toFixed('2.9');"), "1.50");
}

#[test]
fn to_fixed_keeps_nan_digits_at_zero() {
    assert_eq!(eval("(1.5).toFixed(0 / 0);"), "2");
}

#[test]
fn to_fixed_zero_digits_rounds_to_integer() {
    assert_eq!(eval("let n = 3.7; n.toFixed(0);"), "4");
}

#[test]
fn to_fixed_default_digits_is_zero() {
    // Default fractionDigits is 0. 2.5 is an exact dyadic tie: per ES2023
    // 21.1.3.3 the tie breaks toward the larger n ("3"), NOT to-even ("2").
    assert_eq!(eval("let n = 2.5; n.toFixed();"), "3");
}

// ---- exact-dyadic-tie rounding (round-half-up, not banker's) -------------

#[test]
fn to_fixed_ties_round_half_up() {
    assert_eq!(eval("(0.5).toFixed(0);"), "1");
    assert_eq!(eval("(1.5).toFixed(0);"), "2");
    assert_eq!(eval("(2.5).toFixed(0);"), "3");
    assert_eq!(eval("(0.25).toFixed(1);"), "0.3");
    assert_eq!(eval("(0.125).toFixed(2);"), "0.13");
}

#[test]
fn to_fixed_rounding_carry_and_negatives() {
    assert_eq!(eval("(9.5).toFixed(0);"), "10");
    assert_eq!(eval("(-2.5).toFixed(0);"), "-3");
    // 1.005 is really 1.00499999...; the exact value rounds down.
    assert_eq!(eval("(1.005).toFixed(2);"), "1.00");
}

// ---- toString (optional radix) -------------------------------------------

#[test]
fn to_string_radix_16() {
    assert_eq!(eval("let n = 255; n.toString(16);"), "ff");
}

#[test]
fn to_string_default_radix_10() {
    assert_eq!(eval("let n = 255; n.toString();"), "255");
}

#[test]
fn to_string_radix_2() {
    assert_eq!(eval("let n = 5; n.toString(2);"), "101");
}

// ---- valueOf -------------------------------------------------------------

#[test]
fn value_of_returns_the_number() {
    assert_eq!(eval("let n = 42; n.valueOf();"), "42");
}

// ---- unknown member is undefined, not a TypeError ------------------------

#[test]
fn unknown_number_member_is_undefined_not_error() {
    assert_eq!(eval("let n = 1; n.nope;"), "undefined");
}

// ---- parenthesized number-literal receivers (bead pins) ------------------

#[test]
fn paren_literal_to_fixed() {
    assert_eq!(eval("(3.14159).toFixed(2);"), "3.14");
}

#[test]
fn paren_literal_to_string_radix() {
    assert_eq!(eval("(255).toString(16);"), "ff");
}

// ---- out-of-range RangeError fidelity (bd-cxmtb) -------------------------

#[test]
fn to_fixed_digits_above_100_is_range_error_bd_cxmtb() {
    // ES2020 20.1.3.3: digits > 100 throws RangeError; the IR path previously
    // clamped to 100 and returned a 100-digit string.
    let out = eval("(1).toFixed(101);");
    assert!(
        out.contains("RangeError: toFixed() digits argument must be between 0 and 100"),
        "toFixed(101) should be a RangeError, got {out:?}"
    );
}

#[test]
fn to_fixed_negative_digits_is_range_error_bd_cxmtb() {
    // digits < 0 throws RangeError; the IR path previously clamped to 0 -> "1".
    let out = eval("(1).toFixed(-1);");
    assert!(
        out.contains("RangeError: toFixed() digits argument must be between 0 and 100"),
        "toFixed(-1) should be a RangeError, got {out:?}"
    );
}

#[test]
fn to_string_invalid_radix_is_range_error_bd_cxmtb() {
    // ES2020 20.1.3.6: radix outside 2..=36 throws RangeError; the IR path
    // previously returned the literal string "RangeError" as the value.
    let out = eval("(255).toString(99);");
    assert!(
        out.contains("RangeError: toString() radix argument must be between 2 and 36"),
        "toString(99) should be a RangeError (not the string \"RangeError\"), got {out:?}"
    );
}

// ---- full binary64 radix range ------------------------------------------

#[test]
fn to_string_radix_preserves_integers_above_u64() {
    assert_eq!(eval("(2 ** 64).toString(16);"), "10000000000000000");
    assert_eq!(
        eval("(-(2 ** 100)).toString(16);"),
        "-10000000000000000000000000"
    );
    assert_eq!(
        eval("Number.MAX_VALUE.toString(2);"),
        format!("{}{}", "1".repeat(53), "0".repeat(971))
    );
}

#[test]
fn to_string_radix_preserves_small_normal_and_subnormal_numbers() {
    assert_eq!(
        eval("(2 ** -100).toString(2);"),
        format!("0.{}1", "0".repeat(99))
    );
    assert_eq!(
        eval("Number.MIN_VALUE.toString(2);"),
        format!("0.{}1", "0".repeat(1073))
    );
    assert_eq!(
        eval("(-Number.MIN_VALUE).toString(16);"),
        format!("-0.{}4", "0".repeat(268))
    );
}

#[test]
fn to_string_radix_rounds_fractions_and_uses_lowercase_digits() {
    assert_eq!(eval("(0.1).toString(16);"), "0.1999999999999a");
    assert_eq!(
        eval("(0.5).toString(3);"),
        "0.1111111111111111111111111111111112"
    );
    assert_eq!(eval("(1.5).toString(36);"), "1.i");
    assert_eq!(eval("(35).toString(36);"), "z");
}

#[test]
fn to_string_preserves_special_values_and_decimal_formatting() {
    for radix in [2, 3, 10, 16, 36] {
        assert_eq!(eval(&format!("(-0).toString({radix});")), "0");
        assert_eq!(eval(&format!("NaN.toString({radix});")), "NaN");
        assert_eq!(eval(&format!("Infinity.toString({radix});")), "Infinity");
        assert_eq!(
            eval(&format!("(-Infinity).toString({radix});")),
            "-Infinity"
        );
    }
    assert_eq!(eval("(1e21).toString();"), "1e+21");
    assert_eq!(eval("(1e-7).toString(10);"), "1e-7");
}

#[test]
fn to_string_radix_conversion_runs_once_and_truncates() {
    assert_eq!(
        eval(
            "let calls = 0; let radix = { valueOf() { calls++; return 16.9; } }; \
             let result = (2 ** 64).toString(radix); result + ':' + calls;"
        ),
        "10000000000000000:1"
    );
    assert_eq!(eval("(255).toString('16.9');"), "ff");
    assert_eq!(eval("(255).toString(undefined);"), "255");
}

#[test]
fn to_string_checks_receiver_before_observing_radix_and_keeps_throws() {
    assert_eq!(
        eval(
            "let calls = 0; let radix = { valueOf() { calls++; return 16; } }; \
             let name = ''; try { Number.prototype.toString.call('x', radix); } \
             catch (e) { name = e.name; } name + ':' + calls;"
        ),
        "TypeError:0"
    );
    assert_eq!(
        eval(
            "let token = {}; let result = false; \
             try { (1).toString({ valueOf() { throw token; } }); } \
             catch (e) { result = e === token; } result;"
        ),
        "true"
    );
}

#[test]
fn to_string_rejects_invalid_radices_even_for_special_values() {
    for receiver in ["1", "0", "-0", "NaN", "Infinity"] {
        for radix in ["1", "37", "0", "-1", "NaN", "Infinity", "-Infinity"] {
            assert_eq!(
                eval(&format!(
                    "let name = ''; try {{ ({receiver}).toString({radix}); }} \
                     catch (e) {{ name = e.name; }} name;"
                )),
                "RangeError",
                "receiver={receiver}, radix={radix}"
            );
        }
    }
    assert_eq!(
        eval(
            "let name = ''; try { (1).toString(Symbol('radix')); } \
             catch (e) { name = e.name; } name;"
        ),
        "TypeError"
    );
}

#[test]
fn public_to_string_keeps_string_limit_refusal_out_of_guest_catch() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterCore, InterpreterError,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    // An extracted method goes through public builtin-function dispatch,
    // where a blanket error mapping used to turn host refusals into RangeError.
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "number-radix-limit.js".into(),
                text: "const format = Number.prototype.toString; \
                       let output; try { output = format.call(5e-324, 2); } \
                       catch (error) { output = 'caught'; } output;"
                    .into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("number radix limit source must parse");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "number-radix-limit.js"),
        &LoweringContext::new("radix-trace", "radix-decision", "radix-policy"),
    )
    .expect("number radix limit source must lower")
    .ir3;

    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.max_string_size = 64;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "number-radix-limit");
        assert!(matches!(
            core.execute(&module),
            Err(InterpreterError::StringLimitExceeded {
                length: 1076,
                max: 64
            })
        ));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
