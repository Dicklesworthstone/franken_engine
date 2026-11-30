//! Regression coverage for bd-bl591: `String.raw` was unwired — the bare
//! `String` global has no eval-scope binding, so `String.raw` resolved to
//! `undefined` and faulted ("expected object, got undefined"). It is now routed
//! through the slot-0 static-builtin lowering interception to a `builtin:StringRaw`
//! handler that reads the template's `.raw` array and interleaves substitutions.

use frankenengine_engine::HybridRouter;

fn eval(src: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(src) {
        Ok(outcome) => outcome.value.to_string(),
        Err(err) => format!("ERR={err}"),
    }
}

#[test]
fn string_raw_tag_preserves_escapes_without_substitution() {
    // Raw form keeps the backslash literal (does NOT cook \n into a newline).
    assert_eq!(eval("String.raw`Hi\\n`;"), "Hi\\n");
    assert_eq!(eval("String.raw`a\\tb`;"), "a\\tb");
}

#[test]
fn string_raw_tag_interleaves_substitutions() {
    assert_eq!(eval("String.raw`a${1 + 1}b`;"), "a2b");
    assert_eq!(eval("String.raw`\\t${1}x${2}`;"), "\\t1x2");
    assert_eq!(eval("let n = 7; String.raw`v=${n}`;"), "v=7");
}

#[test]
fn string_raw_direct_call_reads_raw_property() {
    assert_eq!(
        eval("String.raw({ raw: [\"a\", \"b\", \"c\"] }, \"-\", \"+\");"),
        "a-b+c"
    );
    assert_eq!(eval("String.raw({ raw: [\"x\", \"y\"] }, \"Z\");"), "xZy");
}

/// An empty `raw` yields the empty string; a missing one is ToObject(undefined),
/// a TypeError (ES2020 21.1.2.4 step 3; Node v22.2.0: `TypeError ""` for
/// `String.raw({})` and `String.raw({ raw: [] })`). This test asserted ""
/// for the missing case too, the old lenient answer b98fb79d4 replaced.
#[test]
fn string_raw_empty_raw_is_empty_and_missing_raw_is_a_type_error() {
    assert!(
        eval("String.raw({});").contains("TypeError: Cannot convert undefined or null to object")
    );
    assert_eq!(eval("String.raw({ raw: [] });"), "");
}

#[test]
fn string_raw_is_shadowable() {
    // A user binding named `String` suppresses the static interception, so the
    // user's own `raw` is invoked instead of the builtin.
    assert_eq!(
        eval("let String = { raw: () => 9 }; String.raw`anything`;"),
        "9"
    );
}

#[test]
fn string_raw_preserves_exact_utf16_segments_substitutions_and_pair_healing() {
    let source = r#"
        const high = '\uD800';
        const low = '\uDC00';
        const segment = String.raw({ raw: [high] });
        const substitution = String.raw({ raw: ['a', 'b'] }, low);
        const healed = String.raw({ raw: [high, low] }, '');
        const rawString = String.raw({ raw: high + low }, '-');
        [segment.length, segment.charCodeAt(0), substitution.length,
         substitution.charCodeAt(1), healed.length, healed.charCodeAt(0),
         healed.charCodeAt(1), rawString.length, rawString.charCodeAt(0),
         rawString.charCodeAt(1), rawString.charCodeAt(2)].join(' ');
    "#;
    assert_eq!(
        eval(source),
        "1 55296 3 56320 2 55296 56320 3 55296 45 56320"
    );
}

#[test]
fn string_raw_accepts_callable_template_and_raw_objects_with_original_receivers() {
    let source = r#"
        const log = [];
        function template() {}
        function raw() {}
        Object.defineProperty(template, 'raw', {
            get() { log.push('raw:' + (this === template)); return raw; }
        });
        Object.defineProperty(raw, 'length', {
            get() { log.push('length:' + (this === raw)); return 2; }
        });
        Object.defineProperty(raw, '0', {
            get() { log.push('0:' + (this === raw)); return 'left'; }
        });
        Object.defineProperty(raw, '1', {
            get() { log.push('1:' + (this === raw)); return 'right'; }
        });
        [String.raw(template, '/'), log.join('|')].join(' ');
    "#;
    assert_eq!(
        eval(source),
        "left/right raw:true|length:true|0:true|1:true"
    );
}

#[test]
fn string_raw_callable_proxy_gets_are_ordered_and_keep_the_proxy_receiver() {
    let source = r#"
        const log = [];
        const templateTarget = () => 0;
        const rawTarget = (one, two) => 0;
        let raw;
        raw = new Proxy(rawTarget, { get(t, key, receiver) {
            log.push('get:' + key + ':' + (receiver === raw));
            if (key === '0') return 'a';
            if (key === '1') return 'b';
            return Reflect.get(t, key, receiver);
        } });
        let template;
        template = new Proxy(templateTarget, { get(t, key, receiver) {
            log.push('template:' + key + ':' + (receiver === template));
            return raw;
        } });
        [String.raw(template, '-'), log.join('|')].join(' ');
    "#;
    assert_eq!(
        eval(source),
        "a-b template:raw:true|get:length:true|get:0:true|get:1:true"
    );
}

#[test]
fn string_raw_reads_virtual_builtin_function_properties() {
    assert_eq!(eval("String.raw(String);"), "undefined");
    assert_eq!(eval("String.raw({ raw: String.raw });"), "undefined");
    assert_eq!(eval("String.raw({ raw: Object }, 'unused');"), "undefined");
}

#[test]
fn string_raw_boxes_primitive_template_and_raw_before_observable_gets() {
    let source = r#"
        const log = [];
        Object.defineProperty(Number.prototype, 'raw', {
            configurable: true,
            get: function () {
                'use strict';
                log.push('template:' + typeof this + ':' + this.valueOf());
                return true;
            }
        });
        Object.defineProperty(Boolean.prototype, 'length', {
            configurable: true,
            get: function () {
                'use strict';
                log.push('raw:' + typeof this + ':' + this.valueOf());
                return 2;
            }
        });
        Boolean.prototype[0] = 'a';
        Boolean.prototype[1] = 'b';
        [String.raw(7, '/'), log.join('|')].join(' ');
    "#;
    assert_eq!(eval(source), "a/b template:object:7|raw:object:true");
}

#[test]
fn string_raw_conversions_follow_get_order_and_ignore_surplus_substitutions() {
    let source = r#"
        const log = [];
        const template = { get raw() {
            log.push('raw');
            return {
                get length() { log.push('length'); return {
                    valueOf() { log.push('length-value'); return 2.9; }
                }; },
                get 0() { log.push('0'); return {
                    toString() { log.push('segment-0'); return 'a'; }
                }; },
                get 1() { log.push('1'); return {
                    toString() { log.push('segment-1'); return 'b'; }
                }; }
            };
        } };
        const middle = { toString() { log.push('substitution'); return '-'; } };
        const surplus = { toString() { throw new Error('must not convert'); } };
        const result = String.raw(template, middle, surplus);
        [result, log.join('|'), String.raw({ raw: ['a', 'b', 'c'] }),
         String.raw({ raw: ['a', 'b', 'c'] }, undefined)].join(' ');
    "#;
    assert_eq!(
        eval(source),
        "a-b raw|length|length-value|0|segment-0|substitution|1|segment-1 abc aundefinedbc"
    );
}

#[test]
fn string_raw_stops_at_abrupt_get_or_conversion_and_preserves_exception_identity() {
    let source = r#"
        const marker = {};
        const log = [];
        const template = { raw: {
            length: 2,
            get 0() { log.push('0'); return '\uD800'; },
            get 1() { log.push('1'); throw marker; }
        } };
        const substitution = { toString() { log.push('substitution'); return '-'; } };
        let exact = false;
        try { String.raw(template, substitution); } catch (error) { exact = error === marker; }
        let symbol = 'none';
        try { String.raw({ raw: [Symbol('bad')] }); } catch (error) { symbol = error.name; }
        const second = { raw: ['a', { toString() { throw marker; } }, 'c'] };
        let conversion = false;
        try { String.raw(second); } catch (error) { conversion = error === marker; }
        [exact, log.join('|'), symbol, conversion,
         String.raw({ raw: ['x', 'y'] }, '-')].join(' ');
    "#;
    assert_eq!(eval(source), "true 0|substitution|1 TypeError true x-y");
}

#[test]
fn string_raw_releases_partial_output_after_getter_failures_in_both_profiles() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let source = r#"
        const marker = {};
        const template = { raw: {
            length: 2, 0: '\uD800'.repeat(128), get 1() { throw marker; }
        } };
        let caught = 0;
        for (let index = 0; index < 64; index++) {
            try { String.raw(template); }
            catch (error) { if (error === marker) caught++; }
        }
        caught === 64 && String.raw({ raw: ['a', 'b'] }, '\uDC00').charCodeAt(1) === 56320;
    "#;
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "string-raw-memory.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("String.raw memory source must parse");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "string-raw-memory.js"),
        &LoweringContext::new("raw-trace", "raw-decision", "raw-policy"),
    )
    .expect("String.raw memory source must lower")
    .ir3;
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "string-raw-memory");
        let result = core.execute(&module).expect("String.raw must recover");
        assert_eq!(result.value, Value::Bool(true));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "failed String.raw calls must release their partial output admission"
        );
    }
}

#[test]
fn string_raw_preserves_an_early_segment_label_after_later_public_reads() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{CapabilityTag, Ir0Module, Ir3Instruction, RegRange};
    use frankenengine_engine::js_string::JsString;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "string-raw-labels.js".into(),
                text: "0;".into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap();
    let mut module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "string-raw-labels.js"),
        &LoweringContext::new("raw-trace", "raw-decision", "raw-policy"),
    )
    .unwrap()
    .ir3;
    module.instructions = vec![
        Ir3Instruction::SetProperty {
            obj: 1,
            key: 3,
            val: 2,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("builtin:StringRaw".into()),
            args: RegRange { start: 0, count: 1 },
            dst: 4,
        },
        Ir3Instruction::Return { value: 4 },
    ];
    for label in [Label::Public, Label::Secret] {
        for mut config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "string-raw-labels");
            let raw = core.alloc_object_with_prototype(None).unwrap();
            core.set_object_property(raw, "length".into(), Value::Int(2))
                .unwrap();
            core.set_object_property(raw, "1".into(), Value::str("b"))
                .unwrap();
            let template = core.alloc_object_with_prototype(None).unwrap();
            core.set_object_property(template, "raw".into(), Value::Object(raw))
                .unwrap();
            for (register, value) in [
                (0, Value::Object(template)),
                (1, Value::Object(raw)),
                (2, Value::Str(JsString::from_code_units(&[0xd800]))),
                (3, Value::str("0")),
            ] {
                core.seed_register(register, value).unwrap();
            }
            core.set_register_label(2, label.clone()).unwrap();
            let result = core.execute(&module).unwrap();
            assert_eq!(
                result.value,
                Value::Str(JsString::from_code_units(&[0xd800, 0x62]))
            );
            assert_eq!(result.completion_label, label);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }
}
