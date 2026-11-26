#![forbid(unsafe_code)]

//! End-to-end integration tests for the JS `WebAssembly` global wired to
//! `crate::wasm_numeric_vm::WasmNumericVm` (`g2vrp.20` / `ADR-0013`).

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    InterpreterConfig, InterpreterCore, InterpreterError, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
use frankenengine_engine::security_epoch::SecurityEpoch;

fn wasm_test_config() -> InterpreterConfig {
    let mut config = InterpreterConfig::quickjs_defaults();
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
}

fn eval_js(source: &str) -> Result<Value, InterpreterError> {
    eval_js_with_core(source, |_| {})
}

fn eval_js_with_core(
    source: &str,
    configure: impl FnOnce(&mut InterpreterCore),
) -> Result<Value, InterpreterError> {
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
        .expect("JS parse should succeed");
    let ir0 =
        frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(tree, "wasm_global_test.js");
    let ctx = LoweringContext::new(
        "trace-wasm-global",
        "decision-wasm-global",
        "policy-wasm-global",
    );
    let output = lower_ir0_to_ir3(&ir0, &ctx).expect("lowering should succeed");
    let mut core = InterpreterCore::new(wasm_test_config(), "wasm-global-test");
    configure(&mut core);
    let result = core.execute(&output.ir3)?;
    Ok(result.value)
}

/// Minimal valid Wasm module: `(module (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))`
fn wasm_add_i32_js_array() -> &'static str {
    "[0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,\
      0x01,0x07,0x01,0x60,0x02,0x7f,0x7f,0x01,0x7f,\
      0x03,0x02,0x01,0x00,\
      0x07,0x07,0x01,0x03,0x61,0x64,0x64,0x00,0x00,\
      0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x6a,0x0b]"
}

/// Wasm module with i64 addition: `(func (export "add64") (param i64 i64) (result i64) local.get 0 local.get 1 i64.add)`
fn wasm_add_i64_js_array() -> &'static str {
    "[0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,\
      0x01,0x07,0x01,0x60,0x02,0x7e,0x7e,0x01,0x7e,\
      0x03,0x02,0x01,0x00,\
      0x07,0x09,0x01,0x05,0x61,0x64,0x64,0x36,0x34,0x00,0x00,\
      0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x7c,0x0b]"
}

/// Wasm module exporting memory (1..2 pages), mutable i32 global `g` (= 10),
/// `inc()` that increments `g` and returns it, and `sum2(off)` that reads two
/// i32s from linear memory at `off` and `off+4`, writes their sum to `off+8`,
/// and returns the sum.
fn wasm_memory_and_global_js_array() -> String {
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: type 0 = () -> i32; type 1 = (i32) -> i32
    let types = [2u8, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f];
    bytes.push(1);
    bytes.push(types.len() as u8);
    bytes.extend_from_slice(&types);
    // Function section: func 0 -> type 0, func 1 -> type 1
    bytes.extend_from_slice(&[3, 3, 2, 0, 1]);
    // Memory section: 1 memory, flags=1 (has max), min=1, max=2
    bytes.extend_from_slice(&[5, 4, 1, 1, 1, 2]);
    // Global section: 1 mutable i32 = 10
    bytes.extend_from_slice(&[6, 6, 1, 0x7f, 1, 0x41, 10, 0x0b]);
    // Export section: 4 exports: "inc" (func 0), "sum2" (func 1), "memory" (mem 0), "g" (global 0)
    let mut exports = vec![4u8];
    exports.extend_from_slice(&[3, b'i', b'n', b'c', 0, 0]);
    exports.extend_from_slice(&[4, b's', b'u', b'm', b'2', 0, 1]);
    exports.extend_from_slice(&[6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0]);
    exports.extend_from_slice(&[1, b'g', 3, 0]);
    bytes.push(7);
    bytes.push(exports.len() as u8);
    bytes.extend_from_slice(&exports);
    // Code section:
    // func 0 (inc): global.get 0, i32.const 1, i32.add, global.set 0, global.get 0, end
    let body0 = [0u8, 0x23, 0, 0x41, 1, 0x6a, 0x24, 0, 0x23, 0, 0x0b];
    // func 1 (sum2(off)):
    //   local.get 0, local.get 0, i32.load 2 0, local.get 0, i32.load 2 4, i32.add, i32.store 2 8,
    //   local.get 0, i32.load 2 8, end
    let body1 = [
        0u8, 0x20, 0, 0x20, 0, 0x28, 2, 0, 0x20, 0, 0x28, 2, 4, 0x6a, 0x36, 2, 8, 0x20, 0, 0x28, 2,
        8, 0x0b,
    ];
    let mut code = vec![2u8];
    code.push(body0.len() as u8);
    code.extend_from_slice(&body0);
    code.push(body1.len() as u8);
    code.extend_from_slice(&body1);
    bytes.push(10);
    bytes.push(code.len() as u8);
    bytes.extend_from_slice(&code);
    format!(
        "[{}]",
        bytes
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Wasm module exporting `div(a, b) -> i32` (i32.div_s) to test trapping into RuntimeError.
fn wasm_div_i32_js_array() -> &'static str {
    "[0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,\
      0x01,0x07,0x01,0x60,0x02,0x7f,0x7f,0x01,0x7f,\
      0x03,0x02,0x01,0x00,\
      0x07,0x07,0x01,0x03,0x64,0x69,0x76,0x00,0x00,\
      0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x6d,0x0b]"
}

/// Wasm module declaring an import `(import "env" "host_fn" (func))` to verify fail-closed LinkError.
fn wasm_with_import_js_array() -> &'static str {
    "[0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,\
      0x01,0x04,0x01,0x60,0x00,0x00,\
      0x02,0x0f,0x01,0x03,0x65,0x6e,0x76,0x07,0x68,0x6f,0x73,0x74,0x5f,0x66,0x6e,0x00,0x00]"
}

#[test]
fn webassembly_global_validate_module_instance_and_exports_work() {
    let add_bytes = wasm_add_i32_js_array();
    let add64_bytes = wasm_add_i64_js_array();
    let js = format!(
        r#"
        const valid = new Uint8Array({add_bytes});
        const bad = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0xff]);
        if (typeof WebAssembly !== "object") throw new Error("missing WebAssembly");
        if (Object.prototype.toString.call(WebAssembly) !== "[object WebAssembly]") {{
            throw new Error("bad toStringTag: " + Object.prototype.toString.call(WebAssembly));
        }}
        if (WebAssembly.validate(valid) !== true) throw new Error("expected valid");
        if (WebAssembly.validate(bad) !== false) throw new Error("expected invalid");

        const mod = new WebAssembly.Module(valid);
        if (!(mod instanceof WebAssembly.Module)) throw new Error("not Module");
        const exps = WebAssembly.Module.exports(mod);
        if (exps.length !== 1 || exps[0].name !== "add" || exps[0].kind !== "function") {{
            throw new Error("bad exports");
        }}
        if (WebAssembly.Module.imports(mod).length !== 0) throw new Error("expected 0 imports");

        const inst = new WebAssembly.Instance(mod);
        if (!(inst instanceof WebAssembly.Instance)) throw new Error("not Instance");
        const sum32 = inst.exports.add(19, 23);

        const mod64 = new WebAssembly.Module(new Uint8Array({add64_bytes}));
        const inst64 = new WebAssembly.Instance(mod64);
        const sum64 = inst64.exports.add64(1000000000000n, 234567890123n);

        sum32 + ":" + sum64.toString();
        "#
    );
    let result = eval_js(&js).expect("WebAssembly sync API should succeed");
    assert_eq!(result, Value::str("42:1234567890123"));
}

#[test]
fn webassembly_memory_and_global_bidirectional_sync_and_grow() {
    let wasm_bytes = wasm_memory_and_global_js_array();
    let js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({wasm_bytes}));
        const inst = new WebAssembly.Instance(mod);

        // Bidirectional global sync (JS <-> Wasm)
        const g0 = inst.exports.g.value;
        const g1 = inst.exports.inc();
        inst.exports.g.value = 100;
        const g2 = inst.exports.inc();

        // Bidirectional linear memory sync (JS writes -> Wasm sums -> JS reads)
        const view = new Int32Array(inst.exports.memory.buffer);
        view[0] = 17;
        view[1] = 25;
        const s = inst.exports.sum2(0);
        const writtenBack = new Int32Array(inst.exports.memory.buffer)[2];

        // Grow memory from 1 page to 2 pages (and fail past max=2)
        const prevPages = inst.exports.memory.grow(1);
        const newByteLen = inst.exports.memory.buffer.byteLength;
        let growFailed = false;
        try {{
            inst.exports.memory.grow(1);
        }} catch (e) {{
            growFailed = e instanceof RangeError;
        }}

        // Standalone Memory and Global
        const standaloneMem = new WebAssembly.Memory({{ initial: 1, maximum: 2 }});
        const standalonePrev = standaloneMem.grow(1);
        const standaloneGlobal = new WebAssembly.Global({{ value: "i32", mutable: false }}, 77);
        let immutFailed = false;
        try {{
            standaloneGlobal.value = 88;
        }} catch (e) {{
            immutFailed = e instanceof TypeError;
        }}

        [g0, g1, g2, s, writtenBack, prevPages, newByteLen, growFailed, standalonePrev, standaloneGlobal.valueOf(), immutFailed].join(",");
        "#
    );
    let result = eval_js(&js).expect("WebAssembly memory & global sync should succeed");
    assert_eq!(
        result,
        Value::str("10,11,101,42,42,1,131072,true,1,77,true")
    );
}

#[test]
fn webassembly_error_classes_compile_link_runtime_and_async_promises() {
    let add_bytes = wasm_add_i32_js_array();
    let div_bytes = wasm_div_i32_js_array();
    let import_bytes = wasm_with_import_js_array();
    let js = format!(
        r#"
        let compileErrOk = false;
        try {{
            new WebAssembly.Module(new Uint8Array([1, 2, 3, 4]));
        }} catch (e) {{
            compileErrOk = (e instanceof WebAssembly.CompileError) && (e instanceof Error);
        }}

        let linkErrOk = false;
        try {{
            const m = new WebAssembly.Module(new Uint8Array({import_bytes}));
            new WebAssembly.Instance(m);
        }} catch (e) {{
            linkErrOk = (e instanceof WebAssembly.LinkError) && (e instanceof Error);
        }}

        let runtimeErrOk = false;
        try {{
            const divInst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array({div_bytes})));
            divInst.exports.div(10, 0);
        }} catch (e) {{
            runtimeErrOk = (e instanceof WebAssembly.RuntimeError) && (e instanceof Error);
        }}

        let asyncSum = 0;
        let asyncRejectedCompile = false;
        WebAssembly.instantiate(new Uint8Array({add_bytes})).then((res) => {{
            asyncSum = res.instance.exports.add(30, 12);
        }});
        WebAssembly.compile(new Uint8Array([0, 1, 2])).catch((err) => {{
            asyncRejectedCompile = err instanceof WebAssembly.CompileError;
        }});

        [compileErrOk, linkErrOk, runtimeErrOk].join(",");
        "#
    );
    let result = eval_js(&js).expect("WebAssembly error classes & async promises should succeed");
    assert_eq!(result, Value::str("true,true,true"));
}

#[test]
fn webassembly_async_instantiate_and_compile_promises_settle() {
    let add_bytes = wasm_add_i32_js_array();
    let js = format!(
        r#"
        WebAssembly.compile(new Uint8Array({add_bytes}))
            .then((mod) => WebAssembly.instantiate(mod))
            .then((inst) => {{
                const a = inst.exports.add(100, 23);
                return WebAssembly.compile(new Uint8Array([9, 9, 9])).then(
                    () => "unexpected-ok",
                    (err) => a + ":" + (err instanceof WebAssembly.CompileError)
                );
            }})
            .then((finalVal) => {{
                console.log(finalVal);
            }});
        "#
    );
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse_with_options(js.as_str(), ParseGoal::Script, &ParserOptions::default())
        .expect("parse");
    let ir0 = frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(
        tree,
        "wasm_async_settle.js",
    );
    let ctx = LoweringContext::new(
        "trace-wasm-async",
        "decision-wasm-async",
        "policy-wasm-async",
    );
    let output = lower_ir0_to_ir3(&ir0, &ctx).expect("lower");
    let mut core = InterpreterCore::new(wasm_test_config(), "wasm-async-settle");
    let result = core.execute(&output.ir3).expect("execute");
    let messages: Vec<String> = result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect();
    assert_eq!(messages, vec!["123:true".to_string()]);
}

#[test]
fn webassembly_adversarial_ifc_prevents_secret_taint_laundering() {
    use frankenengine_engine::ir_contract::Ir3Instruction;

    let add_bytes = wasm_add_i32_js_array();
    let js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({add_bytes}));
        const inst = new WebAssembly.Instance(mod);
        inst.exports.add("__wasm_secret_operand__", 1);
        "#
    );
    let _epoch = SecurityEpoch::from_raw(1);
    let run_with_operand_label = |label: Label| {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse_with_options(js.as_str(), ParseGoal::Script, &ParserOptions::default())
            .expect("parse");
        let ir0 = frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(
            tree,
            "wasm_global_ifc_test.js",
        );
        let ctx = LoweringContext::new("trace-wasm-ifc", "decision-wasm-ifc", "policy-wasm-ifc");
        let mut module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower").ir3;
        let mut patched = 0usize;
        for instruction in &mut module.instructions {
            if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
                && module.constant_pool[pool_index as usize].as_str()
                    == Some("__wasm_secret_operand__")
            {
                *instruction = Ir3Instruction::Move { dst, src: 255 };
                patched += 1;
            }
        }
        assert_eq!(patched, 1, "must patch the single Wasm argument sentinel");
        let mut core = InterpreterCore::new(wasm_test_config(), "wasm-global-ifc-test");
        core.seed_register(255, Value::Int(41)).unwrap();
        core.set_register_label(255, label).unwrap();
        let result = core.execute(&module).expect("execution should succeed");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "WebAssembly runtime state must maintain exact memory accounting"
        );
        (result.value, result.completion_label)
    };

    let (pub_val, pub_label) = run_with_operand_label(Label::Public);
    assert_eq!(pub_val, Value::Int(42));
    assert_eq!(pub_label, Label::Public);

    let (sec_val, sec_label) = run_with_operand_label(Label::Secret);
    assert_eq!(sec_val, Value::Int(42));
    assert_eq!(
        sec_label,
        Label::Secret,
        "WebAssembly export must preserve Secret IFC label (no taint laundering)"
    );
}
