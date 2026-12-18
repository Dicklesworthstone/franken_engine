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

        [compileErrOk, linkErrOk, runtimeErrOk].join(",");
        "#
    );
    let result = eval_js(&js).expect("WebAssembly error classes should succeed");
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

/// Wasm module exporting memory 0 under TWO names (`m1`, `m2`), plus a `burn_trap`
/// export that loops 200 times and then executes `unreachable`.
fn wasm_dual_memory_and_burn_trap_js_array() -> String {
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: type 0 = () -> ()
    bytes.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
    // Function section: func 0 -> type 0
    bytes.extend_from_slice(&[3, 2, 1, 0]);
    // Memory section: 1 memory, min=1, max=3
    bytes.extend_from_slice(&[5, 4, 1, 1, 1, 3]);
    // Export section: m1 (mem 0), m2 (mem 0), burn_trap (func 0)
    let mut exports = vec![3u8];
    exports.extend_from_slice(&[2, b'm', b'1', 2, 0]);
    exports.extend_from_slice(&[2, b'm', b'2', 2, 0]);
    exports.extend_from_slice(&[
        9, b'b', b'u', b'r', b'n', b'_', b't', b'r', b'a', b'p', 0, 0,
    ]);
    bytes.push(7);
    bytes.push(exports.len() as u8);
    bytes.extend_from_slice(&exports);
    // Code section: func 0 has 1 i32 local (counter = 200), decrements to 0, then traps (`unreachable`).
    // locals: 1 group of (1 x i32)
    // i32.const 200 (0x41 0xc8 0x01), local.set 0,
    // loop (0x03 0x40), local.get 0, i32.const 1, i32.sub, local.tee 0, br_if 0, end,
    // unreachable (0x00), end (0x0b)
    let body = [
        1u8, 1, 0x7f, 0x41, 0xc8, 0x01, 0x21, 0, 0x03, 0x40, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d,
        0, 0x0b, 0x00, 0x0b,
    ];
    let mut code = vec![1u8];
    code.push(body.len() as u8);
    code.extend_from_slice(&body);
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

#[test]
fn webassembly_fresh_eyes_regressions_buffer_writes_grow_zero_inheritance_coercion_and_alias() {
    let mem_bytes = wasm_memory_and_global_js_array();
    let add_bytes = wasm_add_i32_js_array();
    let add64_bytes = wasm_add_i64_js_array();
    let dual_bytes = wasm_dual_memory_and_burn_trap_js_array();
    let js = format!(
        r#"
        // W5: Inherited access via Object.create(WebAssembly) before materialization
        // must return the real Module constructor and keep WebAssembly.Module intact.
        const child = Object.create(WebAssembly);
        const modCtorFromChild = child.Module;
        if (typeof modCtorFromChild !== "function" || modCtorFromChild !== WebAssembly.Module) {{
            throw new Error("W5 regression: inherited WebAssembly.Module failed");
        }}

        // W1: Repeated reads of `inst.exports.memory.buffer` must NOT clobber JS writes.
        const mod = new WebAssembly.Module(new Uint8Array({mem_bytes}));
        const inst = new WebAssembly.Instance(mod, () => {{}});
        const firstBuf = inst.exports.memory.buffer;
        new Uint8Array(firstBuf)[0] = 99;
        const secondBuf = inst.exports.memory.buffer;
        const preservedBeforeCall = new Uint8Array(secondBuf)[0];
        if (firstBuf !== secondBuf || preservedBeforeCall !== 99) {{
            throw new Error("W1 regression: buffer read clobbered JS write: " + preservedBeforeCall);
        }}

        // W3: `grow(0)` on InstanceBacked AND Standalone memories must detach old ArrayBuffer.
        const prev0 = inst.exports.memory.grow(0);
        const oldDetached = firstBuf.byteLength === 0;
        const afterGrow0Byte = new Uint8Array(inst.exports.memory.buffer)[0];
        if (prev0 !== 1 || !oldDetached || afterGrow0Byte !== 99) {{
            throw new Error("W3 regression: grow(0) failed: " + [prev0, oldDetached, afterGrow0Byte]);
        }}

        // W7 & W8: Dual memory exports alias the exact same WebAssembly.Memory object
        // and `inst.exports` is frozen.
        const dualMod = new WebAssembly.Module(new Uint8Array({dual_bytes}));
        const dualInst = new WebAssembly.Instance(dualMod);
        const aliasSame = dualInst.exports.m1 === dualInst.exports.m2;
        const exportsFrozen = Object.isFrozen(dualInst.exports);
        if (!aliasSame || !exportsFrozen) {{
            throw new Error("W7/W8 regression: " + [aliasSame, exportsFrozen]);
        }}

        // W9: Real ToNumber (`valueOf`, hex string), ToBigInt (string/bool/object),
        // and WebIDL [EnforceRange] `-0.5` truncation to 0.
        const addInst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array({add_bytes})));
        const coerced32 = addInst.exports.add({{ valueOf() {{ return 26; }} }}, "0x10");
        const add64Inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array({add64_bytes})));
        const coerced64 = add64Inst.exports.add64("40", true);
        const negZeroMem = new WebAssembly.Memory({{ initial: -0.5, maximum: 1 }});
        const negZeroBytes = negZeroMem.buffer.byteLength;

        [preservedBeforeCall, oldDetached, afterGrow0Byte, aliasSame, exportsFrozen, coerced32, coerced64.toString(), negZeroBytes].join(",");
        "#
    );
    let result = eval_js(&js).expect("fresh-eyes regression checks should succeed");
    assert_eq!(result, Value::str("99,true,99,true,true,42,41,0"));
}

#[test]
fn webassembly_trapping_wasm_loop_cannot_bypass_instruction_budget() {
    let dual_bytes = wasm_dual_memory_and_burn_trap_js_array();
    let js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({dual_bytes}));
        const inst = new WebAssembly.Instance(mod);
        for (let i = 0; i < 200; i++) {{
            try {{
                inst.exports.burn_trap();
            }} catch (e) {{
                if (!(e instanceof WebAssembly.RuntimeError)) throw e;
            }}
        }}
        "should-not-finish";
        "#
    );
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse_with_options(js.as_str(), ParseGoal::Script, &ParserOptions::default())
        .expect("parse");
    let ir0 = frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(
        tree,
        "wasm_trap_budget_test.js",
    );
    let ctx = LoweringContext::new("trace-wasm-budget", "decision-wasm-budget", "policy-budget");
    let output = lower_ir0_to_ir3(&ir0, &ctx).expect("lower");
    let mut cfg = wasm_test_config();
    // Enough to instantiate + run a handful of trap iterations, far below 200 * ~1200 wasm ops.
    cfg.instruction_budget = 25_000;
    let mut core = InterpreterCore::new(cfg, "wasm-trap-budget");
    let err = core
        .execute(&output.ir3)
        .expect_err("trapping wasm loop must exhaust instruction budget");
    assert!(
        matches!(err, InterpreterError::BudgetExhausted { .. }),
        "expected BudgetExhausted, got {err:?}"
    );
}

#[test]
fn webassembly_memory_grow_preserves_secret_ifc_taint_without_laundering() {
    use frankenengine_engine::ir_contract::Ir3Instruction;

    let mem_bytes = wasm_memory_and_global_js_array();
    // Test BOTH Standalone and InstanceBacked `Memory.prototype.grow`:
    // write a Secret byte into `mem.buffer`, call `mem.grow(1)` (which allocates
    // a new ArrayBuffer and copies the bytes), and read the byte back from the
    // new buffer — the result MUST retain `Label::Secret`.
    let standalone_js = r#"
        const mem = new WebAssembly.Memory({ initial: 1, maximum: 2 });
        new Uint8Array(mem.buffer)[0] = "__wasm_secret_byte__";
        mem.grow(1);
        new Uint8Array(mem.buffer)[0];
    "#;
    let instance_js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({mem_bytes}));
        const inst = new WebAssembly.Instance(mod);
        new Uint8Array(inst.exports.memory.buffer)[0] = "__wasm_secret_byte__";
        inst.exports.memory.grow(1);
        new Uint8Array(inst.exports.memory.buffer)[0];
        "#
    );

    for (name, src) in [
        ("standalone", standalone_js),
        ("instance", instance_js.as_str()),
    ] {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse_with_options(src, ParseGoal::Script, &ParserOptions::default())
            .expect("parse");
        let ir0 = frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(
            tree,
            "wasm_grow_ifc_test.js",
        );
        let ctx = LoweringContext::new("trace-wasm-grow-ifc", "dec-grow-ifc", "pol-grow-ifc");
        let mut module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower").ir3;
        let mut patched = 0usize;
        for instruction in &mut module.instructions {
            if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
                && module.constant_pool[pool_index as usize].as_str()
                    == Some("__wasm_secret_byte__")
            {
                *instruction = Ir3Instruction::Move { dst, src: 255 };
                patched += 1;
            }
        }
        assert_eq!(patched, 1, "{name}: must patch secret byte sentinel");
        let mut core = InterpreterCore::new(wasm_test_config(), "wasm-grow-ifc");
        core.seed_register(255, Value::Int(77)).unwrap();
        core.set_register_label(255, Label::Secret).unwrap();
        let result = core.execute(&module).expect("execution should succeed");
        assert_eq!(result.value, Value::Int(77), "{name}: value preserved");
        assert_eq!(
            result.completion_label,
            Label::Secret,
            "{name}: Memory.prototype.grow must not launder Secret taint"
        );
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    let mut len = payload.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(payload);
}

/// Build a Wasm module exporting:
/// - `(table (export "tbl") 2 4 funcref)` initialized via active elem `[func 0, func 1]`
/// - `(table (export "tbl_alias") ...)` aliasing table 0
/// - `func 0` (internal, NOT exported directly): `(param i32) (result i32) => arg + 10`
/// - `func 1` (`export "mul2"`): `(param i32) (result i32) => arg * 2`
/// - `func 2` (`export "dispatch"`): `(param i32 i32) (result i32) => call_indirect(type 0, arg=p1, idx=p0)`
fn wasm_table_indirect_dispatch_js_array() -> String {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    // Section 1 (Type):
    //   type 0: (i32) -> (i32)
    //   type 1: (i32, i32) -> (i32)
    push_section(
        &mut bytes,
        1,
        &[2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f],
    );
    // Section 3 (Function): [type 0, type 0, type 1]
    push_section(&mut bytes, 3, &[3, 0, 0, 1]);
    // Section 4 (Table): 1 funcref table, limits flags=1 (min=2, max=4)
    push_section(&mut bytes, 4, &[1, 0x70, 1, 2, 4]);
    // Section 7 (Export):
    //   "tbl" -> table 0
    //   "tbl_alias" -> table 0
    //   "mul2" -> func 1
    //   "dispatch" -> func 2
    let mut exports = vec![4];
    exports.push(3);
    exports.extend_from_slice(b"tbl");
    exports.extend_from_slice(&[1, 0]);
    exports.push(9);
    exports.extend_from_slice(b"tbl_alias");
    exports.extend_from_slice(&[1, 0]);
    exports.push(4);
    exports.extend_from_slice(b"mul2");
    exports.extend_from_slice(&[0, 1]);
    exports.push(8);
    exports.extend_from_slice(b"dispatch");
    exports.extend_from_slice(&[0, 2]);
    push_section(&mut bytes, 7, &exports);
    // Section 9 (Element): 1 active segment at table 0, offset 0, funcs [0, 1]
    push_section(&mut bytes, 9, &[1, 0, 0x41, 0, 0x0b, 2, 0, 1]);
    // Section 10 (Code):
    //   func 0: local.get 0; i32.const 10; i32.add; end
    let f0 = [0u8, 0x20, 0, 0x41, 10, 0x6a, 0x0b];
    //   func 1: local.get 0; i32.const 2; i32.mul; end
    let f1 = [0u8, 0x20, 0, 0x41, 2, 0x6c, 0x0b];
    //   func 2: local.get 1; local.get 0; call_indirect type=0 table=0; end
    let f2 = [0u8, 0x20, 1, 0x20, 0, 0x11, 0, 0, 0x0b];
    let mut code = vec![3];
    for body in [&f0[..], &f1[..], &f2[..]] {
        code.push(body.len() as u8);
        code.extend_from_slice(body);
    }
    push_section(&mut bytes, 10, &code);
    format!(
        "[{}]",
        bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    )
}

#[test]
fn webassembly_table_standalone_and_instance_backed_dispatch_and_ifc() {
    use frankenengine_engine::ir_contract::Ir3Instruction;

    let tbl_bytes = wasm_table_indirect_dispatch_js_array();
    let js = format!(
        r#"
        // 1. Standalone funcref + externref WebAssembly.Table semantics.
        const st = new WebAssembly.Table({{ element: "anyfunc", initial: 2, maximum: 4 }});
        const isInst = st instanceof WebAssembly.Table;
        const tag = Object.prototype.toString.call(st);
        const initNull = st.get(0) === null && st.get(1) === null;
        const oldStLen = st.grow(1);
        const newStLen = st.length;
        let badElemType = false;
        try {{ st.set(0, function() {{}}); }} catch (e) {{ badElemType = e instanceof TypeError; }}
        let oobRange = false;
        try {{ st.get(99); }} catch (e) {{ oobRange = e instanceof RangeError; }}
        let negType = false;
        try {{ st.get(-1); }} catch (e) {{ negType = e instanceof TypeError; }}
        let overMaxRange = false;
        try {{ st.grow(5); }} catch (e) {{ overMaxRange = e instanceof RangeError; }}
        let noNewType = false;
        try {{ WebAssembly.Table({{ element: "funcref", initial: 1 }}); }} catch (e) {{ noNewType = e instanceof TypeError; }}

        const ext = new WebAssembly.Table({{ element: "externref", initial: 1, maximum: 3 }});
        const extDefault = ext.get(0) === undefined;
        ext.set(0, "hello");
        ext.grow(1, "world");
        const extPair = ext.get(0) + "-" + ext.get(1);

        // 2. Instance-backed exported table with live Wasm call_indirect + non-exported funcref.
        const mod = new WebAssembly.Module(new Uint8Array({tbl_bytes}));
        const inst = new WebAssembly.Instance(mod);
        const inst2 = new WebAssembly.Instance(mod);
        const aliasSame = inst.exports.tbl === inst.exports.tbl_alias;
        const f0 = inst.exports.tbl.get(0);
        const f1 = inst.exports.tbl.get(1);
        const identityMatch = f1 === inst.exports.mul2;
        const directCallF0 = f0(5); // non-exported internal Wasm func 0: 5 + 10 = 15
        const ind0 = inst.exports.dispatch(0, 5); // 15
        const ind1 = inst.exports.dispatch(1, 5); // 10
        const prevLen = inst.exports.tbl.grow(1, f0); // slot 2 initialized to f0
        const ind2 = inst.exports.dispatch(2, 7); // 7 + 10 = 17
        inst.exports.tbl.set(0, f1); // overwrite slot 0 with mul2
        const ind0AfterSet = inst.exports.dispatch(0, 7); // 14
        inst.exports.tbl.set(0, null);
        let nullTrap = false;
        try {{ inst.exports.dispatch(0, 7); }} catch (e) {{ nullTrap = e instanceof WebAssembly.RuntimeError; }}
        let crossInstReject = false;
        try {{ inst.exports.tbl.set(1, inst2.exports.mul2); }} catch (e) {{ crossInstReject = e instanceof TypeError; }}

        [
            isInst, tag, initNull, oldStLen, newStLen,
            badElemType, oobRange, negType, overMaxRange, noNewType,
            extDefault, extPair, aliasSame, identityMatch,
            directCallF0, ind0, ind1, prevLen, ind2, ind0AfterSet,
            nullTrap, crossInstReject
        ].join(",");
        "#
    );
    let result = eval_js(&js).expect("WebAssembly.Table integration checks should succeed");
    assert_eq!(
        result,
        Value::str(
            "true,[object WebAssembly.Table],true,2,3,true,true,true,true,true,true,hello-world,true,true,15,15,10,2,17,14,true,true"
        )
    );

    // 3. IFC non-laundering through WebAssembly.Table: Secret value stored in
    // externref table MUST stay Secret when read back.
    let ifc_js = r#"
        const t = new WebAssembly.Table({ element: "externref", initial: 1 });
        t.set(0, "__wasm_table_secret__");
        t.get(0);
    "#;
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse_with_options(ifc_js, ParseGoal::Script, &ParserOptions::default())
        .expect("parse");
    let ir0 = frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(
        tree,
        "wasm_table_ifc_test.js",
    );
    let ctx = LoweringContext::new("trace-wasm-tbl-ifc", "dec-tbl-ifc", "pol-tbl-ifc");
    let mut module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower").ir3;
    let mut patched = 0usize;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str() == Some("__wasm_table_secret__")
        {
            *instruction = Ir3Instruction::Move { dst, src: 255 };
            patched += 1;
        }
    }
    assert_eq!(patched, 1);
    let mut core = InterpreterCore::new(wasm_test_config(), "wasm-table-ifc");
    core.seed_register(255, Value::Int(1337)).unwrap();
    core.set_register_label(255, Label::Secret).unwrap();
    let exec = core.execute(&module).expect("execution should succeed");
    assert_eq!(exec.value, Value::Int(1337));
    assert_eq!(
        exec.completion_label,
        Label::Secret,
        "WebAssembly.Table.get must preserve Secret IFC taint"
    );
}

/// Build a Wasm module exporting:
/// - `(global (mut i32) (i32.const 7))` exported twice as `"g1"` and `"g2"`
/// - two tables `(table 2 7 funcref)` exported as `"t1"` and `"t2"` (for multi-table cap test)
fn wasm_dual_global_and_multi_table_bytes() -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    // Section 4 (Table): 2 funcref tables, each min=2, max=7
    push_section(&mut bytes, 4, &[2, 0x70, 1, 2, 7, 0x70, 1, 2, 7]);
    // Section 6 (Global): 1 mutable i32 global initialized to 7
    push_section(&mut bytes, 6, &[1, 0x7f, 1, 0x41, 7, 0x0b]);
    // Section 7 (Export): "g1"->global 0, "g2"->global 0, "t1"->table 0, "t2"->table 1
    let mut exports = vec![4];
    for (name, kind, idx) in [("g1", 3u8, 0u8), ("g2", 3, 0), ("t1", 1, 0), ("t2", 1, 1)] {
        exports.push(name.len() as u8);
        exports.extend_from_slice(name.as_bytes());
        exports.push(kind);
        exports.push(idx);
    }
    push_section(&mut bytes, 7, &exports);
    bytes
}

#[test]
fn webassembly_table_explicit_undefined_dual_global_alias_and_multi_table_cap() {
    use frankenengine_engine::wasm_runtime_lane::numeric::{
        WasmNumericLimits, WasmNumericVm, WasmNumericVmError, WasmStateError,
    };
    use std::sync::Arc;

    let tbl_bytes = wasm_table_indirect_dispatch_js_array();
    let dual_bytes_raw = wasm_dual_global_and_multi_table_bytes();
    let dual_bytes_js = format!(
        "[{}]",
        dual_bytes_raw
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );

    let js = format!(
        r#"
        // 1. Constructor treats explicit `undefined` as omitted (null for funcref),
        //    whereas Table.prototype.set(i, undefined) and .grow(d, undefined) MUST
        //    throw TypeError on funcref/anyfunc (matching WebAssembly JS API §5.3 & V8).
        const ctorUndef = new WebAssembly.Table({{ element: "anyfunc", initial: 1, maximum: 4 }}, undefined);
        const ctorUndefIsNull = ctorUndef.get(0) === null;
        ctorUndef.set(0); // omitted 2nd arg -> null
        const setOmittedIsNull = ctorUndef.get(0) === null;
        let setUndefThrows = false;
        try {{ ctorUndef.set(0, undefined); }} catch (e) {{ setUndefThrows = e instanceof TypeError; }}
        const growOmittedOld = ctorUndef.grow(1); // omitted 2nd arg -> fills with null
        const growOmittedIsNull = ctorUndef.get(1) === null;
        let growUndefThrows = false;
        try {{ ctorUndef.grow(1, undefined); }} catch (e) {{ growUndefThrows = e instanceof TypeError; }}

        // externref accepts both omitted and explicit undefined.
        const ext = new WebAssembly.Table({{ element: "externref", initial: 1, maximum: 4 }});
        ext.set(0, "x");
        ext.set(0, undefined);
        const extSetUndef = ext.get(0) === undefined;
        ext.grow(1, undefined);
        const extGrowUndef = ext.get(1) === undefined;

        // Instance-backed funcref table: same omitted vs explicit undefined rules.
        const mod = new WebAssembly.Module(new Uint8Array({tbl_bytes}));
        const inst = new WebAssembly.Instance(mod);
        inst.exports.tbl.set(0); // omitted -> null
        const instSetOmittedNull = inst.exports.tbl.get(0) === null;
        let instSetUndefThrows = false;
        try {{ inst.exports.tbl.set(0, undefined); }} catch (e) {{ instSetUndefThrows = e instanceof TypeError; }}
        inst.exports.tbl.grow(1); // omitted -> null
        const instGrowOmittedNull = inst.exports.tbl.get(2) === null;
        let instGrowUndefThrows = false;
        try {{ inst.exports.tbl.grow(1, undefined); }} catch (e) {{ instGrowUndefThrows = e instanceof TypeError; }}

        // 2. Dual global export aliasing: two export names for global 0 share identity.
        const gMod = new WebAssembly.Module(new Uint8Array({dual_bytes_js}));
        const gInst = new WebAssembly.Instance(gMod);
        const globalAliasSame = gInst.exports.g1 === gInst.exports.g2;
        gInst.exports.g1.value = 99;
        const globalAliasSynced = gInst.exports.g2.value === 99;

        [
            ctorUndefIsNull, setOmittedIsNull, setUndefThrows,
            growOmittedOld, growOmittedIsNull, growUndefThrows,
            extSetUndef, extGrowUndef,
            instSetOmittedNull, instSetUndefThrows,
            instGrowOmittedNull, instGrowUndefThrows,
            globalAliasSame, globalAliasSynced
        ].join(",");
        "#
    );
    let result = eval_js(&js).expect("explicit-undefined and dual-global checks should succeed");
    assert_eq!(
        result,
        Value::str("true,true,true,1,true,true,true,true,true,true,true,true,true,true")
    );

    // 3. InstanceTables::grow enforces instance-wide total_slots() + delta <= max_state_entries
    //    across multiple tables (t1 has 2 + t2 has 2 = 4; growing t1 by 3 hits 7 == max_state_entries;
    //    growing t1 by 1 more would leave t1 at 6 <= 7 individually, yet push total_slots to 8 > 7).
    let limits = WasmNumericLimits {
        max_state_entries: 7,
        ..WasmNumericLimits::default()
    };
    let vm = Arc::new(WasmNumericVm::parse(&dual_bytes_raw, limits).expect("parse multi-table"));
    let (inst_res, _) = vm.instantiate_owned_with_budget(10_000);
    let mut owned = inst_res.expect("instantiate multi-table with 4 total slots");
    assert_eq!(
        owned
            .grow_table_export("t1", 3, None)
            .expect("growing t1 by 3 reaches 7 total slots == max_state_entries"),
        2
    );
    let grow_err = owned
        .grow_table_export("t1", 1, None)
        .expect_err("growing t1 by 1 would reach 8 total slots > max_state_entries=7");
    assert!(
        matches!(
            grow_err,
            WasmNumericVmError::State(WasmStateError::LimitExceeded {
                actual: 8,
                max: 7,
                ..
            })
        ),
        "expected instance-wide LimitExceeded(actual=8, max=7), got {grow_err:?}"
    );
}

#[test]
fn webassembly_ifc_preserves_taint_across_funcref_table_and_descriptor_getters() {
    use frankenengine_engine::ir_contract::Ir3Instruction;

    fn run_with_secret_placeholder(
        js: &str,
        placeholder: &str,
        secret_val: Value,
    ) -> (Value, Label) {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse_with_options(js, ParseGoal::Script, &ParserOptions::default())
            .expect("parse");
        let ir0 = frankenengine_engine::ir_contract::Ir0Module::from_syntax_tree(
            tree,
            "wasm_ifc_audit.js",
        );
        let ctx = LoweringContext::new("trace-wasm-ifc-audit", "dec-ifc-audit", "pol-ifc-audit");
        let mut module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower").ir3;
        let mut patched = 0usize;
        for instruction in &mut module.instructions {
            if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
                && module.constant_pool[pool_index as usize].as_str() == Some(placeholder)
            {
                *instruction = Ir3Instruction::Move { dst, src: 255 };
                patched += 1;
            }
        }
        assert_eq!(patched, 1, "expected exactly 1 secret placeholder patch");
        let mut core = InterpreterCore::new(wasm_test_config(), "wasm-ifc-audit");
        core.seed_register(255, secret_val).unwrap();
        core.set_register_label(255, Label::Secret).unwrap();
        let exec = core.execute(&module).expect("execution should succeed");
        (exec.value, exec.completion_label)
    }

    // A. Funcref extracted BEFORE an instance becomes Secret (so the JS register
    //    holding `fnRef` is still Public), then stored into a Public standalone
    //    WebAssembly.Table AFTER the instance becomes Secret, MUST still taint
    //    that table via `wasm_observe_input_label` inspecting `WebAssemblyExportCall`.
    let tbl_bytes = wasm_table_indirect_dispatch_js_array();
    let funcref_js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({tbl_bytes}));
        const inst = new WebAssembly.Instance(mod);
        const fnRef = inst.exports.mul2; // Public register at extraction time
        const s = "__secret_num__";
        // Taint `inst` after extracting `fnRef`.
        inst.exports.mul2(s);
        const publicTable = new WebAssembly.Table({{ element: "anyfunc", initial: 1 }});
        publicTable.set(0, fnRef);
        publicTable.length;
        "#
    );
    let (val_a, label_a) =
        run_with_secret_placeholder(&funcref_js, "__secret_num__", Value::Int(7));
    assert_eq!(val_a, Value::Int(1));
    assert_eq!(
        label_a,
        Label::Secret,
        "storing a funcref from a Secret Wasm instance into a Public Table must propagate Secret"
    );

    // B. Secret returned by a descriptor getter (`{ get initial() { return secret; } }`)
    //    must taint the constructed WebAssembly.Memory.
    let mem_getter_js = r#"
        const s = "__secret_pages__";
        const mem = new WebAssembly.Memory({ get initial() { return s; } });
        mem.buffer.byteLength;
    "#;
    let (val_b, label_b) =
        run_with_secret_placeholder(mem_getter_js, "__secret_pages__", Value::Int(1));
    assert_eq!(val_b, Value::Int(65_536));
    assert_eq!(
        label_b,
        Label::Secret,
        "WebAssembly.Memory descriptor getter returning Secret must taint Memory"
    );

    // C. Secret returned by `valueOf()` during `Global.prototype.setValue` must taint Global.
    let global_setter_js = r#"
        const s = "__secret_global__";
        const g = new WebAssembly.Global({ value: "i32", mutable: true }, 0);
        g.value = { valueOf() { return s; } };
        g.value;
    "#;
    let (val_c, label_c) =
        run_with_secret_placeholder(global_setter_js, "__secret_global__", Value::Int(42));
    assert_eq!(val_c, Value::Int(42));
    assert_eq!(
        label_c,
        Label::Secret,
        "WebAssembly.Global setter coercing Secret via valueOf must taint Global"
    );

    // D. Multi-step descriptor getters: a Secret earlier getter (`element` / `initial` / `value`)
    //    MUST NOT be clobbered when a later getter (`initial` / `maximum` / `mutable`) runs and
    //    produces a Public value.
    let multi_getter_mem_js = r#"
        const s = "__secret_mem_init__";
        const mem = new WebAssembly.Memory({
            get initial() { return s; },
            get maximum() { return 4; },
        });
        mem.buffer.byteLength;
    "#;
    let (val_d, label_d) =
        run_with_secret_placeholder(multi_getter_mem_js, "__secret_mem_init__", Value::Int(1));
    assert_eq!(val_d, Value::Int(65_536));
    assert_eq!(
        label_d,
        Label::Secret,
        "subsequent Public maximum getter must not clobber earlier Secret initial getter"
    );

    let multi_getter_table_js = r#"
        const s = "__secret_tbl_elem__";
        const t = new WebAssembly.Table({
            get element() { return s; },
            get initial() { return 1; },
            get maximum() { return 3; },
        });
        t.length;
    "#;
    let (val_e, label_e) = run_with_secret_placeholder(
        multi_getter_table_js,
        "__secret_tbl_elem__",
        Value::str("funcref"),
    );
    assert_eq!(val_e, Value::Int(1));
    assert_eq!(
        label_e,
        Label::Secret,
        "subsequent Public initial/maximum getters must not clobber earlier Secret element getter"
    );

    let multi_getter_global_js = r#"
        const s = "__secret_global_ty__";
        const g = new WebAssembly.Global({
            get value() { return s; },
            get mutable() { return true; },
        }, 7);
        g.value;
    "#;
    let (val_f, label_f) = run_with_secret_placeholder(
        multi_getter_global_js,
        "__secret_global_ty__",
        Value::str("i32"),
    );
    assert_eq!(val_f, Value::Int(7));
    assert_eq!(
        label_f,
        Label::Secret,
        "subsequent Public mutable getter must not clobber earlier Secret value-type getter"
    );

    let error_to_string_js = r#"
        const s = "__secret_err_msg__";
        const err = new WebAssembly.RuntimeError({ toString() { return s; } });
        err.message;
    "#;
    let (val_g, label_g) =
        run_with_secret_placeholder(error_to_string_js, "__secret_err_msg__", Value::str("boom"));
    assert_eq!(val_g, Value::str("boom"));
    assert_eq!(
        label_g,
        Label::Secret,
        "WebAssembly.RuntimeError message coercion via toString() must preserve Secret taint"
    );

    // H. Validation RangeError thrown after a later Public descriptor getter must
    //    NOT launder an earlier Secret getter's taint when caught by guest code.
    let multi_getter_err_js = r#"
        const s = "__secret_mem_bad_init__";
        let caught = "none";
        try {
            new WebAssembly.Memory({
                get initial() { return s; },
                get maximum() { return 1; },
            });
        } catch (e) {
            caught = e.name;
        }
        caught;
    "#;
    let (val_h, label_h) = run_with_secret_placeholder(
        multi_getter_err_js,
        "__secret_mem_bad_init__",
        Value::Int(2),
    );
    assert_eq!(val_h, Value::str("RangeError"));
    assert_eq!(
        label_h,
        Label::Secret,
        "RangeError thrown after later Public maximum getter must retain earlier Secret initial taint"
    );

    // I. Out-of-bounds / max-exceeded RangeError on a Secret-sized Memory or Table
    //    must preserve Label::Secret on the caught exception (no length oracle).
    let secret_grow_err_js = r#"
        const s = "__secret_mem_grow_init__";
        const mem = new WebAssembly.Memory({ initial: s, maximum: 2 });
        let caught = "none";
        try {
            mem.grow(1);
        } catch (e) {
            caught = e.name;
        }
        caught;
    "#;
    let (val_i, label_i) = run_with_secret_placeholder(
        secret_grow_err_js,
        "__secret_mem_grow_init__",
        Value::Int(2),
    );
    assert_eq!(val_i, Value::str("RangeError"));
    assert_eq!(
        label_i,
        Label::Secret,
        "Memory.prototype.grow RangeError on Secret-sized Memory must retain Secret taint"
    );
}
