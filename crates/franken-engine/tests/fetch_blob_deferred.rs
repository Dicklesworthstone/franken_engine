//! Deferred Fetch Body conversion retains bytes, roots, provenance, and the
//! execution's resource limits across the native I/O task boundary.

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
                label: "fetch-blob-deferred.js".into(),
                text: format!(
                    "function check(value, message) {{ if (!value) throw new Error(message); }}\n{source}"
                ),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("deferred Blob fixture parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "fetch-blob-deferred.js"),
        &LoweringContext::new("fetch-blob-deferred", "decision", "policy"),
    )
    .expect("deferred Blob fixture lowers")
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

fn assert_accounting(core: &InterpreterCore) {
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "deferred Blob memory accounting drift"
    );
}

fn entry_messages(entries: &[ConsoleEntry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.message.as_str()).collect()
}

fn messages(core: &InterpreterCore) -> Vec<&str> {
    entry_messages(core.console_output())
}

fn labelled_source(source: &str, input_register: u32) -> Ir3Module {
    let mut module = lower(source);
    let mut replaced = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str()
                == Some("__deferred_blob_private_input__")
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

const CONSTRUCTORS: &[&str] = &[
    r#"new Response("public", {headers: {"content-type": "text/plain"}})"#,
    r#"new Request("https://example.test/body", {
        method: "POST", body: "public", headers: {"content-type": "text/plain"}
    })"#,
];

#[test]
fn private_call_context_survives_deferred_blob_completion() {
    for constructor in CONSTRUCTORS {
        let source = format!(
            r#"
            const gate = "__deferred_blob_private_input__";
            const source = {constructor};
            let pending;
            if (gate) pending = source.blob();
            else pending = source.blob();
            pending.then(blob => console.log(blob.type))
                .catch(() => console.log("caught"));
            "#
        );
        for config in configurations() {
            let input_register = config.max_registers - 1;
            let module = labelled_source(&source, input_register);
            for label in [Label::Public, Label::Secret] {
                let mut core = InterpreterCore::new(config.clone(), "fetch-blob-call-label");
                core.seed_register(input_register, Value::str("selected"))
                    .unwrap();
                core.set_register_label(input_register, label.clone())
                    .unwrap();
                core.set_gc_stress_interval(Some(1));
                let result = core.execute(&module);
                if label == Label::Public {
                    let output = result.expect("public caller completes deferred conversion");
                    assert_eq!(entry_messages(&output.console_output), ["text/plain"]);
                } else {
                    assert!(
                        matches!(result, Err(InterpreterError::CapabilityDenied { .. })),
                        "private call context reached a public sink: {result:?}"
                    );
                    assert!(core.console_output().is_empty());
                }
                assert_accounting(&core);
            }
        }
    }
}

#[test]
fn checkpoint_header_mutations_classify_both_the_blob_and_its_settlement() {
    for constructor in CONSTRUCTORS {
        for (sink, expected) in [
            ("blob => console.log(blob.type)", "application/private"),
            ("() => console.log(\"settled\")", "settled"),
        ] {
            let source = format!(
                r#"
                const privateType = "__deferred_blob_private_input__";
                const source = {constructor};
                const pending = source.blob();
                // Register the public observer before the private mutation.
                pending.then({sink}).catch(() => console.log("caught"));
                Promise.resolve().then(() => {{
                    source.headers.set("content-type", privateType);
                }});
                "#
            );
            for config in configurations() {
                let input_register = config.max_registers - 1;
                let module = labelled_source(&source, input_register);
                for label in [Label::Public, Label::Secret] {
                    let mut core = InterpreterCore::new(config.clone(), "fetch-blob-header-label");
                    core.seed_register(input_register, Value::str("application/private"))
                        .unwrap();
                    core.set_register_label(input_register, label.clone())
                        .unwrap();
                    let result = core.execute(&module);
                    if label == Label::Public {
                        let output = result.expect("public checkpoint mutation settles normally");
                        assert_eq!(entry_messages(&output.console_output), [expected]);
                    } else {
                        assert!(
                            matches!(result, Err(InterpreterError::CapabilityDenied { .. })),
                            "private checkpoint mutation reached a public sink: {result:?}"
                        );
                        assert!(core.console_output().is_empty());
                    }
                    assert_accounting(&core);
                }
            }
        }
    }
}

#[test]
fn queued_sources_and_settled_blobs_survive_collection_with_exact_bytes() {
    let source = r#"
        function start(index) {
            const bytes = new Uint8Array([index, 255, 128]);
            const init = {headers: {"content-type": "text/plain"}};
            let source;
            if (index % 2 === 0) source = new Response(bytes, init);
            else {
                init.method = "POST";
                init.body = bytes;
                source = new Request("https://example.test/body", init);
            }
            const headers = source.headers;
            const pending = source.blob();
            check(source.bodyUsed, "body disturbed before queued task");
            bytes.fill(7);
            Promise.resolve().then(() => {
                headers.set("content-type", "application/x-" + index);
            });
            // No guest closure retains source after this function returns.
            source = null;
            return pending;
        }
        (async () => {
            const pending = [];
            for (let index = 0; index < 8; index++) pending.push(start(index));
            const blobs = await Promise.all(pending);
            for (let index = 0; index < 64; index++) {
                const temporary = {value: [index]};
                check(temporary.value[0] === index, "allocation pressure");
            }
            for (let index = 0; index < blobs.length; index++) {
                const blob = blobs[index];
                check(blob instanceof Blob, "native Blob result retained");
                check(blob.type === "application/x-" + index, "live native headers retained");
                const bytes = new Uint8Array(await blob.arrayBuffer());
                check(bytes.length === 3 && bytes[0] === index &&
                      bytes[1] === 255 && bytes[2] === 128, "exact original bytes retained");
            }
            console.log("ok");
        })().catch(error => console.log("failed: " + error.name + ": " + error.message));
    "#;
    let module = lower(source);
    for config in configurations() {
        for stress_interval in [None, Some(1), Some(7)] {
            let mut core = InterpreterCore::new(config.clone(), "fetch-blob-gc");
            core.set_gc_stress_interval(stress_interval);
            let output = core
                .execute(&module)
                .expect("queued body conversion survives collection");
            assert_eq!(
                entry_messages(&output.console_output),
                ["ok"],
                "stress {stress_interval:?}"
            );
            if stress_interval.is_some() {
                assert!(core.gc_stats().collections > 0, "collection actually ran");
            }
            assert_accounting(&core);
        }
    }
}

#[test]
fn deferred_byte_and_mime_work_share_the_budget_and_do_not_become_rejections() {
    for setup in [
        "const source = new Response(new Uint8Array(262144));",
        r#"const source = new Response("x", {headers: {
            "content-type": "text/plain;note=" + "a".repeat(131072)
        }});"#,
    ] {
        let setup_module = lower(&format!("{setup}\nconsole.log(\"queued\");"));
        let module = lower(&format!(
            r#"
            {setup}
            source.blob().then(
                () => console.log("resolved"),
                () => console.log("rejected")
            );
            console.log("queued");
            "#
        ));
        for config in configurations() {
            // Measure identical construction so this allowance constrains the
            // deferred conversion, independently of either profile's setup cost.
            let mut setup_core = InterpreterCore::new(config.clone(), "fetch-blob-budget-setup");
            let setup_result = setup_core
                .execute(&setup_module)
                .expect("constructor setup fits the normal budget");
            assert_eq!(entry_messages(&setup_result.console_output), ["queued"]);
            assert_accounting(&setup_core);

            let mut success_core =
                InterpreterCore::new(config.clone(), "fetch-blob-budget-control");
            let success_result = success_core
                .execute(&module)
                .expect("normal budget completes the same conversion");
            assert_eq!(
                entry_messages(&success_result.console_output),
                ["queued", "resolved"]
            );
            assert_accounting(&success_core);

            let mut limited = config;
            limited.instruction_budget = setup_result.instructions_executed + 1024;
            let mut core = InterpreterCore::new(limited, "fetch-blob-budget-refusal");
            let result = core.execute(&module);
            assert!(
                matches!(result, Err(InterpreterError::BudgetExhausted { .. })),
                "deferred conversion escaped its execution budget: {result:?}"
            );
            assert_eq!(
                messages(&core),
                ["queued"],
                "refusal must occur after scheduling and cannot run Promise handlers"
            );
            assert_accounting(&core);
        }
    }
}
