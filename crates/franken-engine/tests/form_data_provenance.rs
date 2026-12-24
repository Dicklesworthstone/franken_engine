//! Private FormData entries, native body parsing and their Promise settlements
//! retain IFC labels, GC roots and the caller's resource limits.

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    ConsoleEntry, InterpreterConfig, InterpreterCore, InterpreterError, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

fn lower(source: &str) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "form-data-provenance.js".into(),
                text: source.to_string(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("FormData provenance fixture parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "form-data-provenance.js"),
        &LoweringContext::new("form-data-provenance", "decision", "policy"),
    )
    .expect("FormData provenance fixture lowers")
    .ir3
}

fn configurations() -> [InterpreterConfig; 2] {
    [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ]
    .map(|mut config| {
        config.instruction_budget = 2_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        config
    })
}

fn messages(output: &[ConsoleEntry]) -> Vec<&str> {
    output.iter().map(|entry| entry.message.as_str()).collect()
}

fn assert_accounting(core: &InterpreterCore) {
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "FormData memory accounting drift"
    );
}

fn labelled_source(source: &str, input_register: u32) -> Ir3Module {
    let mut module = lower(source);
    let mut replaced = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str()
                == Some("__form_data_private_input__")
        {
            *instruction = Ir3Instruction::Move {
                dst,
                src: input_register,
            };
            replaced += 1;
        }
    }
    assert_eq!(replaced, 1, "replace only the top-level input literal");
    module
}

fn assert_labelled_result(source: &str, input: &str, expected: &str, collect: bool) {
    for config in configurations() {
        let input_register = config.max_registers - 1;
        let module = labelled_source(source, input_register);
        for label in [Label::Public, Label::Secret] {
            let mut core = InterpreterCore::new(config.clone(), "form-data-provenance");
            core.seed_register(input_register, Value::str(input))
                .unwrap();
            core.set_register_label(input_register, label.clone())
                .unwrap();
            if collect {
                core.set_gc_stress_interval(Some(17));
            }
            let result = core.execute(&module);
            if label == Label::Public {
                let result = result.expect("public FormData conversion completes");
                assert_eq!(
                    messages(&result.console_output),
                    [expected],
                    "source:\n{source}"
                );
                if collect {
                    assert!(core.gc_stats().collections > 0, "collection actually ran");
                }
            } else {
                assert!(
                    matches!(result, Err(InterpreterError::CapabilityDenied { .. })),
                    "private FormData data reached a public sink: {result:?}\nsource:\n{source}"
                );
                assert!(core.console_output().is_empty());
            }
            assert_accounting(&core);
        }
    }
}

#[test]
fn private_entries_classify_multipart_bytes_parsed_entries_and_settlement() {
    for (consume, expected) in [
        (
            "source.text().then(text => console.log(text.includes('private-value')))",
            "true",
        ),
        (
            "source.formData().then(form => console.log(form.get('field')))",
            "private-value",
        ),
        (
            "source.formData().then(() => console.log('settled'))",
            "settled",
        ),
    ] {
        let source = format!(
            r#"
            const input = "__form_data_private_input__";
            const form = new FormData();
            form.append('field', input);
            const source = new Response(form);
            {consume}.catch(() => console.log('caught'));
            "#
        );
        assert_labelled_result(&source, "private-value", expected, false);
    }
}

#[test]
fn private_entry_names_and_file_metadata_classify_multipart_headers() {
    for append in [
        "form.append(input, 'public')",
        "form.append('file', new Blob(['public']), input)",
    ] {
        let source = format!(
            r#"
            const input = "__form_data_private_input__";
            const form = new FormData();
            {append};
            new Response(form).text().then(text => console.log(text.includes('private-name')))
              .catch(() => console.log('caught'));
            "#
        );
        assert_labelled_result(&source, "private-name", "true", false);
    }
}

#[test]
fn raw_form_bytes_classify_first_use_initialization_entries_and_promise() {
    for (sink, expected) in [
        ("form => console.log(form.get('field'))", "private value"),
        ("() => console.log('settled')", "settled"),
    ] {
        // No global FormData or Buffer access precedes parsing. The result
        // factory must preserve the body label across its first module load.
        let source = format!(
            r#"
            const input = "__form_data_private_input__";
            const source = new Response(input, {{
              headers: {{'content-type': 'application/x-www-form-urlencoded'}}
            }});
            source.formData().then({sink}).catch(() => console.log('caught'));
            "#
        );
        assert_labelled_result(&source, "field=private+value", expected, true);
    }
}

#[test]
fn late_private_headers_classify_form_entries_and_already_registered_observers() {
    for constructor in [
        r#"new Response('field=value', {headers: {
          'content-type': 'application/x-www-form-urlencoded'
        }})"#,
        r#"new Request('https://example.test/form', {
          method: 'POST', body: 'field=value',
          headers: {'content-type': 'application/x-www-form-urlencoded'}
        })"#,
    ] {
        for (sink, expected) in [
            ("form => console.log(form.get('field'))", "value"),
            ("() => console.log('settled')", "settled"),
        ] {
            let source = format!(
                r#"
                const privateType = "__form_data_private_input__";
                const source = {constructor};
                const pending = source.formData();
                pending.then({sink}).catch(() => console.log('caught'));
                Promise.resolve().then(() => {{
                  source.headers.set('content-type', privateType);
                }});
                "#
            );
            assert_labelled_result(
                &source,
                "application/x-www-form-urlencoded; charset=private",
                expected,
                false,
            );
        }
    }
}

const LARGE_FORM_SETUP: &str = r#"
const source = new Response('field=' + 'x'.repeat(262144), {
  headers: {'content-type': 'application/x-www-form-urlencoded'}
});
"#;

fn large_form_conversion() -> Ir3Module {
    lower(&format!(
        r#"
        {LARGE_FORM_SETUP}
        source.formData().then(
          form => console.log(form.get('field').length),
          () => console.log('rejected')
        );
        console.log('queued');
        "#
    ))
}

#[test]
fn deferred_form_parsing_cannot_convert_fuel_refusal_into_promise_rejection() {
    let setup = lower(&format!("{LARGE_FORM_SETUP}\nconsole.log('queued');"));
    let module = large_form_conversion();
    for config in configurations() {
        let mut setup_core = InterpreterCore::new(config.clone(), "form-data-fuel-setup");
        let setup_result = setup_core
            .execute(&setup)
            .expect("public body construction");
        assert_eq!(messages(&setup_result.console_output), ["queued"]);
        assert_accounting(&setup_core);

        let mut control = InterpreterCore::new(config.clone(), "form-data-fuel-control");
        let parsed = control
            .execute(&module)
            .expect("normal budget parses the same body");
        assert_eq!(messages(&parsed.console_output), ["queued", "262144"]);
        assert_accounting(&control);

        let mut limited = config;
        limited.instruction_budget = setup_result.instructions_executed + 1024;
        let mut core = InterpreterCore::new(limited, "form-data-fuel-refusal");
        let result = core.execute(&module);
        assert!(
            matches!(result, Err(InterpreterError::BudgetExhausted { .. })),
            "form parsing must retain the host fuel failure: {result:?}"
        );
        assert_eq!(
            messages(core.console_output()),
            ["queued"],
            "no rejection handler may run"
        );
        assert_accounting(&core);
    }
}

#[test]
fn deferred_form_parsing_cannot_convert_memory_refusal_into_promise_rejection() {
    let setup = lower(&format!("{LARGE_FORM_SETUP}\nconsole.log('queued');"));
    let module = large_form_conversion();
    for config in configurations() {
        let mut setup_core = InterpreterCore::new(config.clone(), "form-data-memory-setup");
        setup_core
            .execute(&setup)
            .expect("public body construction");
        assert_accounting(&setup_core);

        let mut limited = config;
        limited.max_total_memory_bytes = setup_core.estimated_memory_bytes() + 2 * 1024 * 1024;
        // Prove the same limit admits the whole body construction. The
        // rejection must occur during queued work, not before its Promise.
        let mut setup_control = InterpreterCore::new(limited.clone(), "form-data-memory-control");
        let constructed = setup_control
            .execute(&setup)
            .expect("construction fits the reduced memory limit");
        assert_eq!(messages(&constructed.console_output), ["queued"]);
        assert_accounting(&setup_control);

        let mut core = InterpreterCore::new(limited, "form-data-memory-refusal");
        let result = core.execute(&module);
        assert!(
            matches!(result, Err(InterpreterError::MemoryBudgetExceeded { .. })),
            "form parsing must retain the host memory failure: {result:?}"
        );
        assert_eq!(
            messages(core.console_output()),
            ["queued"],
            "no rejection handler may run"
        );
        assert_accounting(&core);
    }
}
