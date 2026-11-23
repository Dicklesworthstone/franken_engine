//! bd-9vouw.226: the WHATWG File API `Blob` global (Node v18+). sqids
//! refused every alphabet because `new Blob([alphabet]).size` threw "Blob is
//! not defined". The expected line is Node v22.2.0's output for the same
//! program (Bun 1.4.2 agrees).
//!
//! No-claim: `stream()`, `File`, `endings: 'native'`, structured
//! cloning and util.inspect of a blob.

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};

/// Runs `source` as a script on both lanes and returns its console lines.
fn run(source: &str) -> Vec<String> {
    let mut outputs = [LaneChoice::QuickJs, LaneChoice::V8].map(|lane| {
        let package = ExtensionPackage {
            extension_id: "blob".to_string(),
            source: source.to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec!["builtin".to_string()],
            version: "1.0.0".to_string(),
            metadata: Default::default(),
        };
        ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Script,
            ..OrchestratorConfig::default()
        })
        .execute(&package)
        .unwrap_or_else(|error| panic!("{lane:?}: {error}"))
        .console_output
        .into_iter()
        .map(|line| line.message)
        .collect::<Vec<_>>()
    });
    assert_eq!(outputs[0], outputs[1], "lanes disagree");
    std::mem::take(&mut outputs[0])
}

/// Parts of every kind (a multibyte string, a lone surrogate as U+FFFD, a
/// typed array view's range, a DataView, a blob, a number, an object), the
/// type lowercased or dropped when not printable ASCII, size / type
/// accessors on Blob.prototype with their brand check, slice with relative
/// indices and a type, text() and arrayBuffer() promises, `new` required and
/// a string is not a part sequence.
#[test]
fn blobs_hold_bytes_and_a_type() {
    let source = "function attempt(f) { try { return String(f()); } catch (e) { return e.constructor.name; } }\nvar u8 = new Uint8Array([104, 105, 33, 63]);\nvar parts = ['é', '\\ud800', u8.subarray(1, 3), new DataView(u8.buffer, 0, 1), new Blob(['xy']), 7, {}];\nvar b = new Blob(parts, { type: 'Text/Plain;Charset=UTF-8' });\nvar out = [b.size, b.type, Object.prototype.toString.call(b), b instanceof Blob, typeof Blob, Blob.length,\n  new Blob().size, new Blob([], { type: 'ä/b' }).type, attempt(() => Blob([])), attempt(() => new Blob('abc')),\n  typeof Object.getOwnPropertyDescriptor(Blob.prototype, 'size').get, attempt(() => Object.getOwnPropertyDescriptor(Blob.prototype, 'size').get.call({})),\n  b.slice(2, 5).size, b.slice(-3).size, b.slice(1, 2, 'A/B').type, new Blob(['multibyte: ü']).size, new Blob(['abc']).size === 'abc'.length];\nPromise.all([b.text(), b.slice(0, 2).arrayBuffer(), new Blob(['q']).text()]).then(([text, buffer, q]) => {\n  out.push(JSON.stringify(text), buffer instanceof ArrayBuffer, buffer.byteLength, new Uint8Array(buffer).join('-'), q);\n  console.log(out.join(' | '));\n});\n";
    assert_eq!(
        run(source),
        [
            "26 | text/plain;charset=utf-8 | [object Blob] | true | function | 0 | 0 |  | TypeError | TypeError | function | TypeError | 3 | 3 | a/b | 13 | true | \"é�i!hxy7[object Object]\" | true | 2 | 195-169 | q"
        ]
    );
}

/// New byte-read cases use independently checked Node 22.16.0 expectations,
/// not a regenerated output from either native lane. The two lane names are
/// internal native engine choices, not executions of upstream V8/QuickJS.
#[test]
fn blob_bytes_are_promised_exact_and_independently_mutable() {
    let source = r#"
const source = new Uint8Array([99, 0, 255, 65, 88]);
const blob = new Blob([source.subarray(1, 4)], {type:'APPLICATION/OCTET-STREAM'});
source.fill(7);
const pending = blob.bytes();
console.log(pending instanceof Promise);
(async function () {
  const first = await pending;
  const second = await blob.bytes();
  const raw = await blob.arrayBuffer();
  console.log(first instanceof Uint8Array, first.byteOffset, first.length, first.join(','));
  console.log(first !== second, first.buffer !== second.buffer, first.buffer !== raw);
  first.fill(8);
  console.log(second.join(','), new Uint8Array(raw).join(','), blob.size, blob.type);
  console.log((await blob.bytes()).join(','));
})();
"#;
    assert_eq!(
        run(source),
        [
            "true",
            "true 0 3 0,255,65",
            "true true true",
            "0,255,65 0,255,65 3 application/octet-stream",
            "0,255,65",
        ]
    );
}

#[test]
fn blob_binary_reads_preserve_bom_invalid_utf8_and_nested_slice_boundaries() {
    let source = r#"
const input = new Uint8Array([9, 239, 187, 191, 255, 0, 65, 8]);
const view = new DataView(input.buffer, 1, 6);
const inner = new Blob([view]);
const blob = new Blob([inner, 'é', '\ud800']);
input.fill(0);
(async function () {
  console.log((await blob.bytes()).join(','));
  console.log((await blob.slice(3, -2).bytes()).join(','));
  console.log(JSON.stringify(await inner.text()));
  console.log((await new Blob().bytes()).length, (await new Blob().arrayBuffer()).byteLength);
})();
"#;
    assert_eq!(
        run(source),
        [
            "239,187,191,255,0,65,195,169,239,191,189",
            "255,0,65,195,169,239",
            "\"�\\u0000A\"",
            "0 0",
        ]
    );
}

#[test]
fn borrowed_blob_bytes_keep_brand_checks_and_do_not_consume_source() {
    let source = r#"
const read = Blob.prototype.bytes;
(async function () {
  for (const receiver of [null, {}, new Uint8Array([1])]) {
    try { await read.call(receiver); console.log('wrong receiver accepted'); }
    catch (error) { console.log(error.name); }
  }
  const blob = new Blob(['AB']);
  console.log((await read.call(blob)).join(','));
  console.log((await blob.bytes()).join(','));
})();
"#;
    assert_eq!(
        run(source),
        ["TypeError", "TypeError", "TypeError", "65,66", "65,66"]
    );
}

#[test]
fn blob_binary_read_callbacks_are_not_synchronous_and_results_never_alias() {
    let source = r#"
const blob = new Blob(['ok']);
const order = ['start'];
const first = blob.bytes().then(bytes => { order.push('bytes'); return bytes; });
const second = blob.arrayBuffer().then(bytes => { order.push('buffer'); return bytes; });
order.push('sync');
Promise.all([first, second]).then(([bytes, buffer]) => {
  console.log(order.join(','));
  bytes[0] = 0;
  console.log(new Uint8Array(buffer).join(','), blob.size);
});
"#;
    assert_eq!(run(source), ["start,sync,buffer,bytes", "111,107 2"]);
}

#[test]
fn blob_snapshots_each_iterated_binary_part_before_next_mutates_it() {
    let source = r#"
const source = new Uint8Array([65]);
function* parts() {
  yield source;
  source[0] = 66;
  yield source;
  source[0] = 67;
  yield new Blob(['D']);
}
const blob = new Blob(parts());
blob.bytes().then(bytes => console.log(bytes.join(','), source[0], blob.size));
"#;
    assert_eq!(run(source), ["65,66,68 67 3"]);
}

#[test]
fn blob_and_collection_prototype_getters_preserve_secret_ifc_labels() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let run_seeded = |name: &str, source: &str, marker: &str, seed_value: Value, label: Label| {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: format!("{name}.js"),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .unwrap_or_else(|err| panic!("{name} parses: {err}"));
        let mut module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, format!("{name}.js")),
            &LoweringContext::new(name, "bd-9vouw.226", "builtin-only"),
        )
        .unwrap_or_else(|err| panic!("{name} lowers: {err}"))
        .ir3;
        let mut patched = 0;
        for instruction in &mut module.instructions {
            if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
                && module.constant_pool[pool_index as usize].as_str() == Some(marker)
            {
                *instruction = Ir3Instruction::Move { dst, src: 255 };
                patched += 1;
            }
        }
        assert_eq!(patched, 1, "{name}: seed marker must match once");
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, name);
        core.seed_register(255, seed_value).unwrap();
        core.set_register_label(255, label).unwrap();
        let outcome = core
            .execute(&module)
            .unwrap_or_else(|err| panic!("{name} executes: {err}"));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "{name} memory accounting drift"
        );
        (outcome.value, outcome.completion_label)
    };

    for (name, source, marker, seed, expected) in [
        (
            "map_size_getter",
            r#"
                const m = new Map();
                m.set('__secret_key__', 1);
                m.set('guess', 1);
                m.size;
            "#,
            "__secret_key__",
            Value::str("guess"),
            Value::Int(1),
        ),
        (
            "map_size_descriptor_call",
            r#"
                const m = new Map();
                m.set('__secret_key__', 1);
                Object.getOwnPropertyDescriptor(Map.prototype, 'size').get.call(m);
            "#,
            "__secret_key__",
            Value::str("secret"),
            Value::Int(1),
        ),
        (
            "set_size_getter",
            r#"
                const s = new Set();
                s.add('__secret_item__');
                s.add('guess');
                s.size;
            "#,
            "__secret_item__",
            Value::str("guess"),
            Value::Int(1),
        ),
        (
            "map_get_after_secret_set",
            r#"
                const m = new Map();
                m.set('k', '__secret_val__');
                m.get('k');
            "#,
            "__secret_val__",
            Value::str("classified"),
            Value::str("classified"),
        ),
        (
            "map_has_after_secret_set",
            r#"
                const m = new Map();
                m.set('__secret_key__', 1);
                m.has('guess');
            "#,
            "__secret_key__",
            Value::str("guess"),
            Value::Bool(true),
        ),
        (
            "map_delete_after_secret_set",
            r#"
                const m = new Map();
                m.set('__secret_key__', 1);
                m.delete('guess');
            "#,
            "__secret_key__",
            Value::str("guess"),
            Value::Bool(true),
        ),
        (
            "set_has_after_secret_add",
            r#"
                const s = new Set();
                s.add('__secret_item__');
                s.has('guess');
            "#,
            "__secret_item__",
            Value::str("guess"),
            Value::Bool(true),
        ),
        (
            "set_delete_after_secret_add",
            r#"
                const s = new Set();
                s.add('__secret_item__');
                s.delete('guess');
            "#,
            "__secret_item__",
            Value::str("guess"),
            Value::Bool(true),
        ),
        (
            "map_constructor_iterable_secret_size",
            r#"
                const m = new Map([['__secret_key__', 1], ['guess', 2]]);
                m.size;
            "#,
            "__secret_key__",
            Value::str("guess"),
            Value::Int(1),
        ),
        (
            "set_constructor_iterable_secret_size",
            r#"
                const s = new Set(['__secret_item__', 'guess']);
                s.size;
            "#,
            "__secret_item__",
            Value::str("guess"),
            Value::Int(1),
        ),
        (
            "map_live_iterator_after_secret_set",
            r#"
                const m = new Map();
                const it = m.values();
                m.set('k', '__secret_iter_val__');
                it.next().value;
            "#,
            "__secret_iter_val__",
            Value::str("live-secret"),
            Value::str("live-secret"),
        ),
        (
            "map_foreach_live_secret_mutation",
            r#"
                globalThis.__secretLater = '__secret_foreach_val__';
                const m = new Map([['a', 'first']]);
                let seen = '';
                m.forEach((v, k) => {
                    if (k === 'a') {
                        m.set('b', globalThis.__secretLater);
                    } else {
                        seen = v;
                    }
                });
                seen;
            "#,
            "__secret_foreach_val__",
            Value::str("second-secret"),
            Value::str("second-secret"),
        ),
        (
            "blob_from_tainted_uint8_storage",
            r#"
                const buf = new Uint8Array(2);
                buf[0] = '__secret_byte__';
                buf[1] = 0x42;
                const b = new Blob([buf]);
                b.size;
            "#,
            "__secret_byte__",
            Value::Int(0x41),
            Value::Int(2),
        ),
        (
            "blob_from_generator_yielding_secret_then_public",
            r#"
                globalThis.__secretPart = '__secret_part__';
                function* gen() {
                    yield globalThis.__secretPart;
                    yield 'pub';
                }
                const b = new Blob(gen());
                b.size;
            "#,
            "__secret_part__",
            Value::str("ab"),
            Value::Int(5),
        ),
        (
            "blob_options_type_getter",
            r#"
                globalThis.__secretType = '__secret_type__';
                const b = new Blob(['hi'], { get type() { return globalThis.__secretType; } });
                b.type;
            "#,
            "__secret_type__",
            Value::str("text/plain"),
            Value::str("text/plain"),
        ),
        (
            "blob_slice_valueof_hook",
            r#"
                globalThis.__secretEnd = '__secret_end__';
                const b = new Blob(['abcdef']);
                const sliced = b.slice(0, { valueOf() { return globalThis.__secretEnd; } });
                sliced.size;
            "#,
            "__secret_end__",
            Value::Int(3),
            Value::Int(3),
        ),
        (
            "buffer_from_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_byte__';
                const b = Buffer.from(u);
                b[0];
            "#,
            "__secret_byte__",
            Value::Int(65),
            Value::Int(65),
        ),
        (
            "buffer_from_secret_array_mutation",
            r#"
                const a = [1, 2];
                a[0] = '__secret_byte__';
                const b = Buffer.from(a);
                b[0];
            "#,
            "__secret_byte__",
            Value::Int(66),
            Value::Int(66),
        ),
        (
            "buffer_from_secret_valueof_then_public",
            r#"
                globalThis.__secretBufVal = '__secret_byte__';
                const b = Buffer.from([
                    { valueOf() { return globalThis.__secretBufVal; } },
                    { valueOf() { return 2; } },
                ]);
                b[1];
            "#,
            "__secret_byte__",
            Value::Int(67),
            Value::Int(2),
        ),
        (
            "buffer_alloc_secret_fill_typed_array",
            r#"
                const u = new Uint8Array(1);
                u[0] = '__secret_byte__';
                const b = Buffer.alloc(2, u);
                b[1];
            "#,
            "__secret_byte__",
            Value::Int(68),
            Value::Int(68),
        ),
        (
            "buffer_concat_secret_typed_array",
            r#"
                const u = new Uint8Array(1);
                u[0] = '__secret_byte__';
                const b = Buffer.concat([u, new Uint8Array([9])]);
                b[1];
            "#,
            "__secret_byte__",
            Value::Int(69),
            Value::Int(9),
        ),
        (
            "buffer_compare_secret_typed_array",
            r#"
                const u1 = new Uint8Array([0]);
                u1[0] = '__secret_byte__';
                const u2 = new Uint8Array([0]);
                Buffer.compare(u1, u2);
            "#,
            "__secret_byte__",
            Value::Int(1),
            Value::Int(1),
        ),
        (
            "buffer_byte_length_secret_typed_array",
            r#"
                const u = new Uint8Array([0, 0]);
                u[0] = '__secret_byte__';
                Buffer.byteLength(u);
            "#,
            "__secret_byte__",
            Value::Int(7),
            Value::Int(2),
        ),
        (
            "new_typed_array_from_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_byte__';
                const copy = new Uint8Array(u);
                copy[0];
            "#,
            "__secret_byte__",
            Value::Int(70),
            Value::Int(70),
        ),
        (
            "new_typed_array_from_secret_array_mutation",
            r#"
                const a = [1, 2];
                a[0] = '__secret_byte__';
                const copy = new Uint8Array(a);
                copy[0];
            "#,
            "__secret_byte__",
            Value::Int(71),
            Value::Int(71),
        ),
        (
            "new_typed_array_array_like_secret_then_public",
            r#"
                globalThis.__secretArrLike = '__secret_byte__';
                const copy = new Uint8Array({
                    length: 2,
                    0: { valueOf() { return globalThis.__secretArrLike; } },
                    1: { valueOf() { return 5; } },
                });
                copy[1];
            "#,
            "__secret_byte__",
            Value::Int(72),
            Value::Int(5),
        ),
        (
            "typed_array_from_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_byte__';
                const copy = Uint8Array.from(u);
                copy[0];
            "#,
            "__secret_byte__",
            Value::Int(73),
            Value::Int(73),
        ),
        (
            "typed_array_map_secret_then_public_callback",
            r#"
                globalThis.__secretMapVal = '__secret_byte__';
                const u = new Uint8Array([1, 2]);
                const mapped = u.map((x, i) => (i === 0 ? globalThis.__secretMapVal : 2));
                mapped[1];
            "#,
            "__secret_byte__",
            Value::Int(74),
            Value::Int(2),
        ),
        (
            "typed_array_filter_secret_then_public_callback",
            r#"
                globalThis.__secretFiltVal = '__secret_byte__';
                const u = new Uint8Array([1, 2]);
                const filtered = u.filter((x, i) => (i === 0 ? globalThis.__secretFiltVal > 0 : true));
                filtered[1];
            "#,
            "__secret_byte__",
            Value::Int(1),
            Value::Int(2),
        ),
        (
            "typed_array_with_secret_index_then_public_value",
            r#"
                globalThis.__secretWithIdx = '__secret_idx__';
                const u = new Uint8Array([1, 2]);
                const updated = u.with(
                    { valueOf() { return globalThis.__secretWithIdx; } },
                    { valueOf() { return 9; } },
                );
                updated[1];
            "#,
            "__secret_idx__",
            Value::Int(0),
            Value::Int(2),
        ),
        (
            "typed_array_slice_to_reversed_to_sorted_secret",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_byte__';
                const s = u.slice().toReversed().toSorted();
                s[0];
            "#,
            "__secret_byte__",
            Value::Int(1),
            Value::Int(1),
        ),
        (
            "typed_array_set_from_secret_typed_array",
            r#"
                const src = new Uint8Array([1, 2]);
                src[0] = '__secret_byte__';
                const dst = new Uint8Array(2);
                dst.set(src);
                dst[0];
            "#,
            "__secret_byte__",
            Value::Int(75),
            Value::Int(75),
        ),
        (
            "typed_array_set_from_secret_array_mutation",
            r#"
                const src = [1, 2];
                src[0] = '__secret_byte__';
                const dst = new Uint8Array(2);
                dst.set(src);
                dst[0];
            "#,
            "__secret_byte__",
            Value::Int(76),
            Value::Int(76),
        ),
        (
            "typed_array_set_from_array_like_secret_then_public",
            r#"
                globalThis.__secretSetElem = '__secret_byte__';
                const dst = new Uint8Array(2);
                dst.set({
                    length: 2,
                    0: { valueOf() { return globalThis.__secretSetElem; } },
                    1: { valueOf() { return 4; } },
                });
                dst[1];
            "#,
            "__secret_byte__",
            Value::Int(77),
            Value::Int(4),
        ),
        (
            "typed_array_slice_secret_start_then_public_end",
            r#"
                globalThis.__secretSliceStart = '__secret_idx__';
                const u = new Uint8Array([10, 20, 30]);
                const s = u.slice(
                    { valueOf() { return globalThis.__secretSliceStart; } },
                    { valueOf() { return 3; } },
                );
                s[0];
            "#,
            "__secret_idx__",
            Value::Int(1),
            Value::Int(20),
        ),
        (
            "weakmap_get_after_secret_set",
            r#"
                const wm = new WeakMap();
                const k = {};
                wm.set(k, '__secret_wm_val__');
                wm.get(k);
            "#,
            "__secret_wm_val__",
            Value::str("wm-secret"),
            Value::str("wm-secret"),
        ),
        (
            "weakmap_has_and_delete_after_secret_set",
            r#"
                const wm = new WeakMap();
                const k = {};
                wm.set(k, '__secret_wm_val__');
                const had = wm.has(k);
                const deleted = wm.delete(k);
                had && deleted;
            "#,
            "__secret_wm_val__",
            Value::Int(1),
            Value::Bool(true),
        ),
        (
            "weakmap_constructor_iterable_secret_get",
            r#"
                const k = {};
                const wm = new WeakMap([[k, '__secret_wm_val__']]);
                wm.get(k);
            "#,
            "__secret_wm_val__",
            Value::str("ctor-secret"),
            Value::str("ctor-secret"),
        ),
        (
            "buffer_equals_secret_target",
            r#"
                const sec = Buffer.from([0]);
                sec[0] = '__secret_byte__';
                Buffer.from([65]).equals(sec);
            "#,
            "__secret_byte__",
            Value::Int(65),
            Value::Bool(true),
        ),
        (
            "buffer_compare_method_secret_target",
            r#"
                const sec = Buffer.from([0]);
                sec[0] = '__secret_byte__';
                Buffer.from([65]).compare(sec);
            "#,
            "__secret_byte__",
            Value::Int(65),
            Value::Int(0),
        ),
        (
            "buffer_indexof_and_includes_secret_needle",
            r#"
                const needle = Buffer.from([0]);
                needle[0] = '__secret_byte__';
                const hay = Buffer.from([1, 65, 2]);
                hay.includes(needle) ? hay.indexOf(needle) : -1;
            "#,
            "__secret_byte__",
            Value::Int(65),
            Value::Int(1),
        ),
        (
            "data_view_secret_offset_then_public_length",
            r#"
                globalThis.__secretDvOff = '__secret_off__';
                const ab = new ArrayBuffer(8);
                const dv = new DataView(
                    ab,
                    { valueOf() { return globalThis.__secretDvOff; } },
                    { valueOf() { return 2; } },
                );
                dv.byteOffset;
            "#,
            "__secret_off__",
            Value::Int(2),
            Value::Int(2),
        ),
        (
            "array_spread_secret_set",
            r#"
                const s = new Set();
                s.add('__secret_spread_set__');
                const arr = [...s];
                arr[0];
            "#,
            "__secret_spread_set__",
            Value::str("spread-secret"),
            Value::str("spread-secret"),
        ),
        (
            "array_spread_secret_map",
            r#"
                const m = new Map();
                m.set('k', '__secret_spread_map__');
                const arr = [...m];
                arr[0][1];
            "#,
            "__secret_spread_map__",
            Value::str("map-spread-secret"),
            Value::str("map-spread-secret"),
        ),
        (
            "array_spread_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_spread_ta__';
                const arr = [...u];
                arr[0];
            "#,
            "__secret_spread_ta__",
            Value::Int(81),
            Value::Int(81),
        ),
        (
            "array_spread_secret_array_mutation",
            r#"
                const a = [1, 2];
                a[0] = '__secret_spread_arr__';
                const arr = [...a];
                arr[0];
            "#,
            "__secret_spread_arr__",
            Value::Int(82),
            Value::Int(82),
        ),
        (
            "collection_iterator_done_after_secret_delete",
            r#"
                const s = new Set(['a']);
                s.delete('__secret_del_key__');
                const it = s.values();
                it.next().done;
            "#,
            "__secret_del_key__",
            Value::str("a"),
            Value::Bool(true),
        ),
        (
            "set_union_secret_other_result_size",
            r#"
                const a = new Set(['x']);
                const b = new Set();
                b.add('__secret_union_item__');
                const u = a.union(b);
                u.size;
            "#,
            "__secret_union_item__",
            Value::str("y"),
            Value::Int(2),
        ),
        (
            "map_constructor_entry_getter_secret_key_public_value",
            r#"
                globalThis.__secretEntryKey = '__secret_entry_key__';
                const m = new Map([
                    {
                        get 0() { return globalThis.__secretEntryKey; },
                        get 1() { return 'pub'; },
                    },
                ]);
                m.has('guess');
            "#,
            "__secret_entry_key__",
            Value::str("guess"),
            Value::Bool(true),
        ),
        (
            "typed_array_foreach_aliased_sink_from_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_foreach_byte__';
                let leaked = 0;
                u.forEach((x) => {
                    if (x === 83) leaked = 1;
                });
                leaked;
            "#,
            "__secret_foreach_byte__",
            Value::Int(83),
            Value::Int(1),
        ),
        (
            "typed_array_fill_secret_value_then_public_bounds",
            r#"
                globalThis.__secretFillVal = '__secret_fill__';
                const u = new Uint8Array(2);
                u.fill(
                    { valueOf() { return globalThis.__secretFillVal; } },
                    { valueOf() { return 0; } },
                    { valueOf() { return 2; } },
                );
                u[0];
            "#,
            "__secret_fill__",
            Value::Int(84),
            Value::Int(84),
        ),
        (
            "typed_array_copy_within_secret_target_then_public_bounds",
            r#"
                globalThis.__secretCwTarget = '__secret_cw__';
                const u = new Uint8Array([10, 20, 30]);
                u.copyWithin(
                    { valueOf() { return globalThis.__secretCwTarget; } },
                    { valueOf() { return 2; } },
                    { valueOf() { return 3; } },
                );
                u[0];
            "#,
            "__secret_cw__",
            Value::Int(0),
            Value::Int(30),
        ),
        (
            "data_view_set_secret_offset_then_public_value",
            r#"
                globalThis.__secretDvSetOff = '__secret_dv_set__';
                const dv = new DataView(new ArrayBuffer(4));
                dv.setUint8(
                    { valueOf() { return globalThis.__secretDvSetOff; } },
                    { valueOf() { return 85; } },
                );
                dv.getUint8(0);
            "#,
            "__secret_dv_set__",
            Value::Int(0),
            Value::Int(85),
        ),
        (
            "array_buffer_slice_secret_start_then_public_end",
            r#"
                globalThis.__secretAbStart = '__secret_ab_start__';
                const ab = new ArrayBuffer(4);
                const view = new Uint8Array(ab);
                view[1] = 86;
                const sliced = ab.slice(
                    { valueOf() { return globalThis.__secretAbStart; } },
                    { valueOf() { return 4; } },
                );
                new Uint8Array(sliced)[0];
            "#,
            "__secret_ab_start__",
            Value::Int(1),
            Value::Int(86),
        ),
        (
            "string_concat_secret_first_then_public_second",
            r#"
                globalThis.__secretConcat = '__secret_concat__';
                ''.concat(
                    { toString() { return globalThis.__secretConcat; } },
                    { toString() { return '-pub'; } },
                );
            "#,
            "__secret_concat__",
            Value::str("sec"),
            Value::str("sec-pub"),
        ),
        (
            "date_utc_secret_year_then_public_month",
            r#"
                globalThis.__secretYear = '__secret_year__';
                Date.UTC(
                    { valueOf() { return globalThis.__secretYear; } },
                    { valueOf() { return 0; } },
                );
            "#,
            "__secret_year__",
            Value::Int(1970),
            Value::Int(0),
        ),
        (
            "regexp_to_string_secret_source_then_public_flags",
            r#"
                globalThis.__secretReSrc = '__secret_re_src__';
                RegExp.prototype.toString.call({
                    get source() { return globalThis.__secretReSrc; },
                    get flags() { return 'g'; },
                });
            "#,
            "__secret_re_src__",
            Value::str("abc"),
            Value::str("/abc/g"),
        ),
        (
            "object_group_by_secret_then_public_callback",
            r#"
                globalThis.__secretGrpKey = '__secret_grp_key__';
                const g = Object.groupBy([1, 2], (x) => (x === 1 ? globalThis.__secretGrpKey : 'pub'));
                Object.keys(g).length;
            "#,
            "__secret_grp_key__",
            Value::str("pub"),
            Value::Int(1),
        ),
        (
            "map_group_by_secret_then_public_callback",
            r#"
                globalThis.__secretMapGrpKey = '__secret_map_grp_key__';
                const m = Map.groupBy([1, 2], (x) => (x === 1 ? globalThis.__secretMapGrpKey : 'pub'));
                m.size;
            "#,
            "__secret_map_grp_key__",
            Value::str("pub"),
            Value::Int(1),
        ),
        (
            "object_group_by_secret_typed_array_sink",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_grp_ta__';
                let leaked = 0;
                Object.groupBy(u, (x) => {
                    if (x === 88) leaked = 1;
                    return 'k';
                });
                leaked;
            "#,
            "__secret_grp_ta__",
            Value::Int(88),
            Value::Int(1),
        ),
        (
            "object_from_entries_secret_map_then_public_entry",
            r#"
                const m = new Map();
                m.set('sec', '__secret_from_entries__');
                m.set('pub', 'ok');
                const obj = Object.fromEntries(m);
                obj.pub;
            "#,
            "__secret_from_entries__",
            Value::str("hidden"),
            Value::str("ok"),
        ),
        (
            "array_slice_secret_element",
            r#"
                const a = [1, 2];
                a[0] = '__secret_slice_elem__';
                a.slice(0, 2)[0];
            "#,
            "__secret_slice_elem__",
            Value::Int(91),
            Value::Int(91),
        ),
        (
            "array_concat_secret_element",
            r#"
                const a = [1, 2];
                a[0] = '__secret_concat_elem__';
                a.concat([3])[0];
            "#,
            "__secret_concat_elem__",
            Value::Int(92),
            Value::Int(92),
        ),
        (
            "array_to_reversed_secret_element",
            r#"
                const a = [1, 2];
                a[0] = '__secret_rev_elem__';
                a.toReversed()[1];
            "#,
            "__secret_rev_elem__",
            Value::Int(93),
            Value::Int(93),
        ),
        (
            "array_to_sorted_secret_element",
            r#"
                const a = [2, 1];
                a[0] = '__secret_sort_elem__';
                a.toSorted()[0];
            "#,
            "__secret_sort_elem__",
            Value::Int(0),
            Value::Int(0),
        ),
        (
            "array_with_secret_element",
            r#"
                const a = [1, 2];
                a[0] = '__secret_with_elem__';
                a.with(1, 9)[0];
            "#,
            "__secret_with_elem__",
            Value::Int(94),
            Value::Int(94),
        ),
        (
            "array_to_spliced_secret_element",
            r#"
                const a = [1, 2];
                a[0] = '__secret_splice_elem__';
                a.toSpliced(1, 0, 9)[0];
            "#,
            "__secret_splice_elem__",
            Value::Int(95),
            Value::Int(95),
        ),
        (
            "object_values_secret_property",
            r#"
                const o = { a: '__secret_obj_val__', b: 'pub' };
                Object.values(o)[0];
            "#,
            "__secret_obj_val__",
            Value::str("secret-val"),
            Value::str("secret-val"),
        ),
        (
            "object_entries_secret_property",
            r#"
                const o = { a: '__secret_obj_ent__', b: 'pub' };
                Object.entries(o)[0][1];
            "#,
            "__secret_obj_ent__",
            Value::str("secret-ent"),
            Value::str("secret-ent"),
        ),
        (
            "object_values_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_obj_ta__';
                Object.values(u)[0];
            "#,
            "__secret_obj_ta__",
            Value::Int(96),
            Value::Int(96),
        ),
        (
            "typed_array_from_mapper_aliased_sink_from_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_from_map__';
                let leaked = 0;
                Uint8Array.from(u, (x) => {
                    if (x === 97) leaked = 1;
                    return x;
                });
                leaked;
            "#,
            "__secret_ta_from_map__",
            Value::Int(97),
            Value::Int(1),
        ),
        (
            "typed_array_sort_comparator_aliased_sink_from_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_sort_sink__';
                let leaked = 0;
                u.sort((a, b) => {
                    if (a === 98 || b === 98) leaked = 1;
                    return a - b;
                });
                leaked;
            "#,
            "__secret_ta_sort_sink__",
            Value::Int(98),
            Value::Int(1),
        ),
        (
            "typed_array_sort_secret_comparator_taints_buffer",
            r#"
                const flag = '__secret_ta_sort_cmp__';
                const u = new Uint8Array([1, 2]);
                u.sort((a, b) => (flag ? b - a : a - b));
                u[0];
            "#,
            "__secret_ta_sort_cmp__",
            Value::Bool(true),
            Value::Int(2),
        ),
        (
            "typed_array_to_sorted_comparator_aliased_sink_from_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_tosorted_sink__';
                let leaked = 0;
                u.toSorted((a, b) => {
                    if (a === 99 || b === 99) leaked = 1;
                    return a - b;
                });
                leaked;
            "#,
            "__secret_ta_tosorted_sink__",
            Value::Int(99),
            Value::Int(1),
        ),
        (
            "typed_array_reverse_under_secret_branch",
            r#"
                const u = new Uint8Array([1, 2]);
                if ('__secret_ta_rev_branch__') {
                    u.reverse();
                }
                u[0];
            "#,
            "__secret_ta_rev_branch__",
            Value::Bool(true),
            Value::Int(2),
        ),
        (
            "array_sort_comparator_aliased_sink_from_secret_element",
            r#"
                const a = ['__secret_arr_sort_sink__', 1];
                let leaked = 0;
                a.sort((x, y) => {
                    if (x === 100 || y === 100) leaked = 1;
                    return x - y;
                });
                leaked;
            "#,
            "__secret_arr_sort_sink__",
            Value::Int(100),
            Value::Int(1),
        ),
        (
            "array_to_sorted_comparator_aliased_sink_from_secret_element",
            r#"
                const a = ['__secret_arr_tosorted_sink__', 1];
                let leaked = 0;
                a.toSorted((x, y) => {
                    if (x === 101 || y === 101) leaked = 1;
                    return x - y;
                });
                leaked;
            "#,
            "__secret_arr_tosorted_sink__",
            Value::Int(101),
            Value::Int(1),
        ),
        (
            "array_sort_call_on_secret_typed_array_comparator_sink",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_arr_sort_ta_sink__';
                let leaked = 0;
                Array.prototype.sort.call(u, (x, y) => {
                    if (x === 102 || y === 102) leaked = 1;
                    return x - y;
                });
                leaked;
            "#,
            "__secret_arr_sort_ta_sink__",
            Value::Int(102),
            Value::Int(1),
        ),
        (
            "object_values_secret_getter_before_public_getter",
            r#"
                globalThis.__secretObjValGet = '__secret_obj_val_get__';
                const o = {
                    get a() { return globalThis.__secretObjValGet; },
                    get b() { return 'pub'; },
                };
                Object.values(o)[0];
            "#,
            "__secret_obj_val_get__",
            Value::str("secret-get"),
            Value::str("secret-get"),
        ),
        (
            "object_entries_secret_getter_before_public_getter",
            r#"
                globalThis.__secretObjEntGet = '__secret_obj_ent_get__';
                const o = {
                    get a() { return globalThis.__secretObjEntGet; },
                    get b() { return 'pub'; },
                };
                Object.entries(o)[0][1];
            "#,
            "__secret_obj_ent_get__",
            Value::str("secret-ent-get"),
            Value::str("secret-ent-get"),
        ),
        (
            "object_values_proxy_secret_get_trap_before_public",
            r#"
                globalThis.__secretProxyVal = '__secret_proxy_val__';
                const p = new Proxy({ a: 1, b: 2 }, {
                    get(t, k) {
                        return k === 'a' ? globalThis.__secretProxyVal : 'pub';
                    },
                });
                Object.values(p)[0];
            "#,
            "__secret_proxy_val__",
            Value::str("proxy-secret"),
            Value::str("proxy-secret"),
        ),
        (
            "object_entries_proxy_secret_get_trap_before_public",
            r#"
                globalThis.__secretProxyEnt = '__secret_proxy_ent__';
                const p = new Proxy({ a: 1, b: 2 }, {
                    get(t, k) {
                        return k === 'a' ? globalThis.__secretProxyEnt : 'pub';
                    },
                });
                Object.entries(p)[0][1];
            "#,
            "__secret_proxy_ent__",
            Value::str("proxy-ent-secret"),
            Value::str("proxy-ent-secret"),
        ),
        (
            "object_values_function_backing_secret_property",
            r#"
                function f() {}
                f.a = '__secret_fn_val__';
                f.b = 'pub';
                Object.values(f)[0];
            "#,
            "__secret_fn_val__",
            Value::str("fn-secret"),
            Value::str("fn-secret"),
        ),
        (
            "object_entries_function_backing_secret_property",
            r#"
                function f() {}
                f.a = '__secret_fn_ent__';
                f.b = 'pub';
                Object.entries(f)[0][1];
            "#,
            "__secret_fn_ent__",
            Value::str("fn-ent-secret"),
            Value::str("fn-ent-secret"),
        ),
        (
            "buffer_from_inherited_secret_prototype_element",
            r#"
                const proto = { 0: '__secret_buf_proto__' };
                const src = Object.create(proto);
                src.length = 1;
                Buffer.from(src)[0];
            "#,
            "__secret_buf_proto__",
            Value::Int(103),
            Value::Int(103),
        ),
        (
            "array_push_under_secret_branch_taints_length",
            r#"
                const a = [];
                if ('__secret_push_len__') {
                    a.push(1);
                }
                a.length;
            "#,
            "__secret_push_len__",
            Value::Bool(true),
            Value::Int(1),
        ),
        (
            "array_push_under_secret_branch_taints_slice_length",
            r#"
                const a = [];
                if ('__secret_push_slice_len__') {
                    a.push(1);
                }
                a.slice().length;
            "#,
            "__secret_push_slice_len__",
            Value::Bool(true),
            Value::Int(1),
        ),
        (
            "array_pop_under_secret_branch_taints_length",
            r#"
                const a = [1, 2];
                if ('__secret_pop_len__') {
                    a.pop();
                }
                a.length;
            "#,
            "__secret_pop_len__",
            Value::Bool(true),
            Value::Int(1),
        ),
        (
            "typed_array_index_of_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_indexof__';
                u.indexOf(104);
            "#,
            "__secret_ta_indexof__",
            Value::Int(104),
            Value::Int(0),
        ),
        (
            "typed_array_last_index_of_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_lastindexof__';
                u.lastIndexOf(105);
            "#,
            "__secret_ta_lastindexof__",
            Value::Int(105),
            Value::Int(0),
        ),
        (
            "typed_array_includes_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_includes__';
                u.includes(106);
            "#,
            "__secret_ta_includes__",
            Value::Int(106),
            Value::Bool(true),
        ),
        (
            "typed_array_at_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_at__';
                u.at(0);
            "#,
            "__secret_ta_at__",
            Value::Int(107),
            Value::Int(107),
        ),
        (
            "typed_array_join_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_join__';
                u.join('-');
            "#,
            "__secret_ta_join__",
            Value::Int(108),
            Value::str("108-2"),
        ),
        (
            "typed_array_to_string_secret_storage",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_ta_tostr__';
                u.toString();
            "#,
            "__secret_ta_tostr__",
            Value::Int(109),
            Value::str("109,2"),
        ),
        (
            "array_some_secret_then_public_element_no_clobber",
            r#"
                const a = ['__secret_some_nc__', 'pub'];
                a.some((x) => x === 'missing');
            "#,
            "__secret_some_nc__",
            Value::str("secret"),
            Value::Bool(false),
        ),
        (
            "array_every_secret_then_public_element_no_clobber",
            r#"
                const a = ['__secret_every_nc__', 'pub'];
                a.every((x) => x !== 'missing');
            "#,
            "__secret_every_nc__",
            Value::str("secret"),
            Value::Bool(true),
        ),
        (
            "array_find_secret_then_public_match_no_clobber",
            r#"
                const a = ['__secret_find_nc__', 'pub'];
                a.find((x) => x === 'pub');
            "#,
            "__secret_find_nc__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "array_join_secret_then_public_to_string_no_clobber",
            r#"
                const a = ['__secret_join_nc__', { toString() { return 'pub'; } }];
                a.join(',');
            "#,
            "__secret_join_nc__",
            Value::str("sec"),
            Value::str("sec,pub"),
        ),
        (
            "object_spread_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_obj_spread_ta__';
                const copy = { ...u };
                copy[0];
            "#,
            "__secret_obj_spread_ta__",
            Value::Int(110),
            Value::Int(110),
        ),
        (
            "object_assign_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_obj_assign_ta__';
                const copy = Object.assign({}, u);
                copy[0];
            "#,
            "__secret_obj_assign_ta__",
            Value::Int(111),
            Value::Int(111),
        ),
        (
            "object_assign_secret_selected_source_object",
            r#"
                const t = {};
                const s = '__secret_assign_sel__' ? { a: 1 } : { a: 2 };
                Object.assign(t, s);
                t.a;
            "#,
            "__secret_assign_sel__",
            Value::Bool(true),
            Value::Int(1),
        ),
        (
            "object_assign_secret_string_source_property",
            r#"
                const t = {};
                Object.assign(t, '__secret_assign_str__');
                t[0];
            "#,
            "__secret_assign_str__",
            Value::str("xy"),
            Value::str("x"),
        ),
        (
            "object_get_own_property_descriptors_secret_property",
            r#"
                const o = { a: '__secret_gopd_prop__', b: 'pub' };
                Object.getOwnPropertyDescriptors(o).a.value;
            "#,
            "__secret_gopd_prop__",
            Value::str("desc-secret"),
            Value::str("desc-secret"),
        ),
        (
            "object_get_own_property_descriptors_secret_typed_array",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_gopd_ta__';
                Object.getOwnPropertyDescriptors(u)[0].value;
            "#,
            "__secret_gopd_ta__",
            Value::Int(112),
            Value::Int(112),
        ),
        (
            "array_slice_secret_getter_element_stays_secret",
            r#"
                globalThis.__secretSliceGet = '__secret_slice_get__';
                const a = ['pub', 'pub'];
                Object.defineProperty(a, '0', {
                    get() { return globalThis.__secretSliceGet; },
                    enumerable: true,
                    configurable: true,
                });
                a.slice(0, 2)[0];
            "#,
            "__secret_slice_get__",
            Value::str("secret"),
            Value::str("secret"),
        ),
    ] {
        for label in [Label::Public, Label::Secret] {
            assert_eq!(
                run_seeded(name, source, marker, seed.clone(), label.clone()),
                (expected.clone(), label),
                "{name}: prototype getter, Blob, Collection, Buffer, or TypedArray IFC label dropped"
            );
        }
    }

    // Verify precision: per-element/per-property IFC must NOT over-taint
    // independent Public sibling elements or properties.
    for (name, source, marker, seed, expected) in [
        (
            "object_values_public_sibling_stays_public",
            r#"
                globalThis.__secretPrecVal = '__secret_prec_val__';
                const o = {
                    get a() { return globalThis.__secretPrecVal; },
                    get b() { return 'pub'; },
                };
                Object.values(o)[1];
            "#,
            "__secret_prec_val__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "object_entries_public_sibling_stays_public",
            r#"
                globalThis.__secretPrecEnt = '__secret_prec_ent__';
                const o = {
                    get a() { return globalThis.__secretPrecEnt; },
                    get b() { return 'pub'; },
                };
                Object.entries(o)[1][1];
            "#,
            "__secret_prec_ent__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "array_slice_public_sibling_stays_public",
            r#"
                globalThis.__secretPrecSlice = '__secret_prec_slice__';
                const a = ['pub', 'pub'];
                Object.defineProperty(a, '0', {
                    get() { return globalThis.__secretPrecSlice; },
                    enumerable: true,
                    configurable: true,
                });
                a.slice(0, 2)[1];
            "#,
            "__secret_prec_slice__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "array_slice_last_secret_getter_does_not_taint_first",
            r#"
                globalThis.__secretPrecSliceLast = '__secret_prec_slice_last__';
                const a = ['pub', 'pub'];
                Object.defineProperty(a, '1', {
                    get() { return globalThis.__secretPrecSliceLast; },
                    enumerable: true,
                    configurable: true,
                });
                a.slice(0, 2)[0];
            "#,
            "__secret_prec_slice_last__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "array_push_public_sibling_stays_public",
            r#"
                const a = ['__secret_prec_push__'];
                a.push('pub');
                a[1];
            "#,
            "__secret_prec_push__",
            Value::str("secret"),
            Value::str("pub"),
        ),
    ] {
        assert_eq!(
            run_seeded(name, source, marker, seed, Label::Secret),
            (expected, Label::Public),
            "{name}: independent Public sibling was over-tainted by Secret peer"
        );
    }
}
