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

/// BlobPart conversion follows the same observable ToString used by Node's
/// Array.from mapper. Binary and Blob parts retain their branded byte path.
#[test]
fn blob_parts_observe_conversion_and_snapshot_each_yield() {
    let source = r#"
const log = [];
const binary = new Uint8Array([65]);
const existing = new Blob(['B']);
binary.toString = function () { throw 'binary must not stringify'; };
existing.toString = function () { throw 'blob must not stringify'; };
function* parts() {
  yield {
    get toString() {
      log.push('get');
      return function () { log.push('toString'); binary[0] = 67; return 'é'; };
    }
  };
  log.push('next');
  yield binary;
  yield existing;
  yield {
    toString() { log.push('fallback'); return {}; },
    valueOf() { log.push('valueOf'); return 'v'; }
  };
  yield { [Symbol.toPrimitive](hint) { log.push(hint); return '\ud800'; } };
}
const blob = new Blob(parts());
console.log(log.join(','));
blob.text().then(text => console.log(JSON.stringify(text), blob.size));
"#;
    assert_eq!(
        run(source),
        ["get,toString,next,fallback,valueOf,string", "\"éCBv�\" 8"]
    );
}

#[test]
fn blob_part_conversion_closes_iterator_and_preserves_the_original_throw() {
    let source = r#"
for (const mode of [0, 1, 2]) {
  const log = [];
  const original = {};
  let count = 0;
  const parts = {
    [Symbol.iterator]() { return this; },
    next() {
      log.push('next');
      if (count++ > 0) return {done:true};
      return {done:false, value:{
        toString() { log.push('convert'); throw original; }
      }};
    },
    get return() {
      log.push('get-return');
      if (mode === 0) throw 'return getter';
      return function () {
        log.push('return');
        if (mode === 1) throw 'return call';
        return 17;
      };
    }
  };
  try { new Blob(parts); console.log('missing throw'); }
  catch (error) { console.log(error === original, log.join(',')); }
}
"#;
    assert_eq!(
        run(source),
        [
            "true next,convert,get-return",
            "true next,convert,get-return,return",
            "true next,convert,get-return,return",
        ]
    );
}

#[test]
fn blob_step_failures_do_not_close_and_symbols_are_not_stringified() {
    let source = r#"
for (const stage of ['next', 'value']) {
  const original = {};
  let closed = 0;
  const parts = {
    [Symbol.iterator]() { return this; },
    next() {
      if (stage === 'next') throw original;
      return {done:false, get value() { throw original; }};
    },
    return() { closed++; return {}; }
  };
  try { new Blob(parts); console.log('missing throw'); }
  catch (error) { console.log(stage, error === original, closed); }
}
for (const attempt of [
  () => new Blob([Symbol('part')]),
  () => new Blob([], {type:Symbol('type')}),
  () => new Blob(['abc']).slice(0, 1, Symbol('type')),
  () => new Blob([{[Symbol.toPrimitive]() { return {}; }}])
]) {
  try { attempt(); console.log('symbol or object result accepted'); }
  catch (error) { console.log(error.name); }
}
"#;
    assert_eq!(
        run(source),
        [
            "next true 0",
            "value true 0",
            "TypeError",
            "TypeError",
            "TypeError",
            "TypeError",
        ]
    );
}

#[test]
fn blob_mime_types_use_observable_string_conversion_and_keep_defaults() {
    let source = r#"
const log = [];
const type = {
  [Symbol.toPrimitive](hint) { log.push('type:' + hint); return 'TEXT/PLAIN'; }
};
const blob = new Blob(['abcd'], {type});
const slice = blob.slice(
  {valueOf() { log.push('start'); return 1; }},
  {valueOf() { log.push('end'); return 3; }},
  {toString() { log.push('slice:type'); return 'APPLICATION/X-TEST'; }}
);
console.log(blob.type, slice.type, slice.size, log.join(','));
console.log(
  JSON.stringify(new Blob([], {type:undefined}).type),
  new Blob([], {type:{toString() { return undefined; }}}).type,
  new Blob([], {type:null}).type,
  JSON.stringify(new Blob([], {type:{toString() { return 'x/\ud800'; }}}).type)
);
const original = {};
for (const attempt of [
  () => new Blob([], {type:{toString() { throw original; }}}),
  () => blob.slice(0, 1, {toString() { throw original; }})
]) {
  try { attempt(); console.log('missing type throw'); }
  catch (error) { console.log(error === original); }
}
"#;
    assert_eq!(
        run(source),
        [
            "text/plain application/x-test 2 type:string,start,end,slice:type",
            "\"\" undefined null \"\"",
            "true",
            "true",
        ]
    );
}

#[test]
fn blob_string_hooks_can_reenter_construction_without_consuming_outer_bytes() {
    let source = r#"
const log = [];
const blob = new Blob(['outer:', {
  toString() {
    const inner = new Blob(['é', new Uint8Array([65])], {
      type: {toString() { log.push('inner:type'); return 'TEXT/PLAIN'; }}
    });
    log.push(inner.size + ':' + inner.type);
    return inner.size;
  }
}, ':end'], {
  type: {toString() { log.push('outer:type'); return 'APPLICATION/X-TEST'; }}
});
console.log(log.join(','));
blob.text().then(text => console.log(text, blob.size, blob.type));
"#;
    assert_eq!(
        run(source),
        [
            "inner:type,3:text/plain,outer:type",
            "outer:3:end 11 application/x-test",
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
    use frankenengine_engine::baseline_interpreter::{
        Float64, InterpreterConfig, InterpreterCore, Value,
    };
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
        // A sink checks what steered the run as well as the value.
        let label = outcome.completion_label.join(core.run_label());
        (outcome.value, label)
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
            "blob_part_tostring_hook",
            r#"
                globalThis.__secretPart = '__secret_part__';
                const b = new Blob([{ toString() { return globalThis.__secretPart; } }]);
                b.size;
            "#,
            "__secret_part__",
            Value::str("abc"),
            Value::Int(3),
        ),
        (
            "blob_part_to_primitive_hook",
            r#"
                globalThis.__secretPart = '__secret_part__';
                const b = new Blob([{ [Symbol.toPrimitive]() { return globalThis.__secretPart; } }]);
                b.size;
            "#,
            "__secret_part__",
            Value::str("abc"),
            Value::Int(3),
        ),
        (
            "blob_type_tostring_hook",
            r#"
                globalThis.__secretType = '__secret_type__';
                const b = new Blob(['hi'], { type: { toString() { return globalThis.__secretType; } } });
                b.type;
            "#,
            "__secret_type__",
            Value::str("TEXT/PLAIN"),
            Value::str("text/plain"),
        ),
        (
            "blob_slice_type_tostring_hook",
            r#"
                globalThis.__secretType = '__secret_type__';
                const b = new Blob(['abc']);
                b.slice(0, 1, { toString() { return globalThis.__secretType; } }).type;
            "#,
            "__secret_type__",
            Value::str("TEXT/PLAIN"),
            Value::str("text/plain"),
        ),
        (
            "blob_slice_type_conversion_error_label",
            r#"
                globalThis.__secretType = '__secret_type__';
                const b = new Blob(['abc']);
                let caught = false;
                try {
                    b.slice(0, 1, { toString() {
                        if (globalThis.__secretType) return Symbol('invalid');
                        return 'text/plain';
                    } });
                } catch (error) { caught = error instanceof TypeError; }
                caught;
            "#,
            "__secret_type__",
            Value::Bool(true),
            Value::Bool(true),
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
        (
            "object_create_properties_secret_value",
            r#"
                const o = Object.create(null, {
                    a: { value: '__secret_create_prop__', enumerable: true },
                });
                o.a;
            "#,
            "__secret_create_prop__",
            Value::str("secret-created"),
            Value::str("secret-created"),
        ),
        (
            "object_define_properties_nested_desc_secret_value",
            r#"
                const desc = { value: '__secret_def_props__', enumerable: true };
                const props = { a: desc };
                const o = {};
                Object.defineProperties(o, props);
                o.a;
            "#,
            "__secret_def_props__",
            Value::str("secret-def-props"),
            Value::str("secret-def-props"),
        ),
        (
            "object_define_property_getter_value_secret",
            r#"
                globalThis.__secretDefGet = '__secret_def_get__';
                const o = {};
                Object.defineProperty(o, 'a', {
                    get value() { return globalThis.__secretDefGet; },
                    enumerable: true,
                });
                o.a;
            "#,
            "__secret_def_get__",
            Value::str("secret-def-get"),
            Value::str("secret-def-get"),
        ),
        (
            "reflect_define_property_transparent_proxy_secret",
            r#"
                const t = {};
                const p = new Proxy(t, {});
                Reflect.defineProperty(p, 'a', {
                    value: '__secret_proxy_def__',
                    enumerable: true,
                });
                t.a;
            "#,
            "__secret_proxy_def__",
            Value::str("secret-proxy-def"),
            Value::str("secret-proxy-def"),
        ),
        (
            "object_define_property_typed_array_valueof_secret_alias",
            r#"
                globalThis.__secretTaDef = '__secret_ta_def__';
                const u = new Uint8Array(1);
                Object.defineProperty(u, '0', {
                    value: { valueOf() { return globalThis.__secretTaDef; } },
                });
                new Uint8Array(u.buffer)[0];
            "#,
            "__secret_ta_def__",
            Value::Int(117),
            Value::Int(117),
        ),
        (
            "object_get_own_property_descriptor_typed_array_alias_secret",
            r#"
                const u = new Uint8Array([1]);
                u[0] = '__secret_ta_gopd__';
                const v = new Uint8Array(u.buffer);
                Object.getOwnPropertyDescriptor(v, '0').value;
            "#,
            "__secret_ta_gopd__",
            Value::Int(118),
            Value::Int(118),
        ),
        (
            "object_get_own_property_descriptor_proxy_trap_secret",
            r#"
                globalThis.__secretProxyGopd = '__secret_proxy_gopd__';
                const p = new Proxy({}, {
                    getOwnPropertyDescriptor() {
                        return {
                            value: globalThis.__secretProxyGopd,
                            configurable: true,
                            enumerable: true,
                        };
                    },
                });
                Object.getOwnPropertyDescriptor(p, 'a').value;
            "#,
            "__secret_proxy_gopd__",
            Value::str("secret-proxy-gopd"),
            Value::str("secret-proxy-gopd"),
        ),
        (
            "reflect_define_property_proxy_trap_receives_secret_desc",
            r#"
                let leaked;
                const p = new Proxy({}, {
                    defineProperty(_t, _k, d) {
                        leaked = d.value;
                        return true;
                    },
                });
                Reflect.defineProperty(p, 'a', {
                    value: '__secret_proxy_trap_desc__',
                    configurable: true,
                });
                leaked;
            "#,
            "__secret_proxy_trap_desc__",
            Value::str("secret-trap-desc"),
            Value::str("secret-trap-desc"),
        ),
        (
            "object_freeze_secret_branch_taints_is_frozen",
            r#"
                const o = {};
                if ('__secret_freeze_branch__') {
                    Object.freeze(o);
                }
                Object.isFrozen(o);
            "#,
            "__secret_freeze_branch__",
            Value::Bool(true),
            Value::Bool(true),
        ),
        (
            "object_keys_secret_branch_mutation_taints_keys",
            r#"
                const o = {};
                if ('__secret_keys_branch__') {
                    o.added = 1;
                }
                Object.keys(o)[0];
            "#,
            "__secret_keys_branch__",
            Value::Bool(true),
            Value::str("added"),
        ),
        (
            "object_get_own_property_names_secret_branch_taints_names",
            r#"
                const o = {};
                if ('__secret_gopn_branch__') {
                    Object.defineProperty(o, 'hidden', { value: 1, enumerable: false });
                }
                Object.getOwnPropertyNames(o)[0];
            "#,
            "__secret_gopn_branch__",
            Value::Bool(true),
            Value::str("hidden"),
        ),
        (
            "object_seal_secret_branch_taints_is_sealed",
            r#"
                const o = {};
                if ('__secret_seal_branch__') {
                    Object.seal(o);
                }
                Object.isSealed(o);
            "#,
            "__secret_seal_branch__",
            Value::Bool(true),
            Value::Bool(true),
        ),
        (
            "object_prevent_extensions_secret_branch_taints_is_extensible",
            r#"
                const o = {};
                if ('__secret_prevext_branch__') {
                    Object.preventExtensions(o);
                }
                Object.isExtensible(o);
            "#,
            "__secret_prevext_branch__",
            Value::Bool(true),
            Value::Bool(false),
        ),
        (
            "object_set_prototype_of_secret_branch_taints_get_prototype_of",
            r#"
                const p = {};
                const o = {};
                if ('__secret_setproto_branch__') {
                    Object.setPrototypeOf(o, p);
                }
                Object.getPrototypeOf(o) === p;
            "#,
            "__secret_setproto_branch__",
            Value::Bool(true),
            Value::Bool(true),
        ),
        (
            "object_get_own_property_symbols_secret_branch_taints_result",
            r#"
                const s = Symbol('k');
                const o = {};
                if ('__secret_sym_branch__') {
                    o[s] = 1;
                }
                Object.getOwnPropertySymbols(o).length;
            "#,
            "__secret_sym_branch__",
            Value::Bool(true),
            Value::Int(1),
        ),
        (
            "reflect_set_secret_branch_overwrites_existing_public_prop",
            r#"
                const o = { a: 'pub', b: 'pub2' };
                if ('__secret_reflect_set_branch__') {
                    Reflect.set(o, 'a', 'changed');
                }
                o.a;
            "#,
            "__secret_reflect_set_branch__",
            Value::Bool(true),
            Value::str("changed"),
        ),
        (
            "reflect_set_secret_value_overwrites_existing_public_prop",
            r#"
                const o = { a: 'pub' };
                Reflect.set(o, 'a', '__secret_reflect_set_val__');
                o.a;
            "#,
            "__secret_reflect_set_val__",
            Value::str("secret-reflect-val"),
            Value::str("secret-reflect-val"),
        ),
        (
            "reflect_delete_property_secret_branch_taints_has_own",
            r#"
                const o = { a: 1 };
                if ('__secret_reflect_del_branch__') {
                    Reflect.deleteProperty(o, 'a');
                }
                Object.hasOwn(o, 'a');
            "#,
            "__secret_reflect_del_branch__",
            Value::Bool(true),
            Value::Bool(false),
        ),
        (
            "structured_clone_getter_then_public_getter_preserves_secret",
            r#"
                globalThis.__secretScGet = '__secret_sc_get__';
                const o = {
                    get a() { return globalThis.__secretScGet; },
                    get b() { return 'pub'; },
                };
                structuredClone(o).a;
            "#,
            "__secret_sc_get__",
            Value::str("secret-clone"),
            Value::str("secret-clone"),
        ),
        (
            "structured_clone_nested_map_secret_entry",
            r#"
                const m = new Map();
                m.set('k', '__secret_sc_map__');
                const c = structuredClone({ m });
                c.m.get('k');
            "#,
            "__secret_sc_map__",
            Value::str("secret-map-clone"),
            Value::str("secret-map-clone"),
        ),
        (
            "regexp_flags_secret_global_then_public_sticky",
            r#"
                globalThis.__secretReFlag = '__secret_re_flag__';
                const o = {
                    get global() { return globalThis.__secretReFlag; },
                    get sticky() { return false; },
                };
                Object.getOwnPropertyDescriptor(RegExp.prototype, 'flags').get.call(o);
            "#,
            "__secret_re_flag__",
            Value::Bool(true),
            Value::str("g"),
        ),
        (
            "custom_event_detail_secret",
            r#"
                const ev = new CustomEvent('ping', { detail: '__secret_ce_detail__' });
                ev.detail;
            "#,
            "__secret_ce_detail__",
            Value::str("secret-detail"),
            Value::str("secret-detail"),
        ),
        (
            "event_type_secret",
            r#"
                const ev = new Event('__secret_ev_type__', { bubbles: true });
                ev.type;
            "#,
            "__secret_ev_type__",
            Value::str("secret-type"),
            Value::str("secret-type"),
        ),
        (
            "event_init_flag_secret",
            r#"
                const ev = new Event('x', { bubbles: '__secret_ev_bubbles__' });
                ev.bubbles;
            "#,
            "__secret_ev_bubbles__",
            Value::Bool(true),
            Value::Bool(true),
        ),
        (
            "dom_exception_message_secret",
            r#"
                const err = new DOMException('__secret_dom_msg__', 'CustomError');
                err.message;
            "#,
            "__secret_dom_msg__",
            Value::str("secret-dom"),
            Value::str("secret-dom"),
        ),
        (
            "abort_controller_abort_secret_reason",
            r#"
                const ac = new AbortController();
                ac.abort('__secret_abort_reason__');
                ac.signal.reason;
            "#,
            "__secret_abort_reason__",
            Value::str("secret-abort"),
            Value::str("secret-abort"),
        ),
        (
            "abort_controller_abort_secret_branch_aborted",
            r#"
                const ac = new AbortController();
                if ('__secret_abort_branch__') {
                    ac.abort();
                }
                ac.signal.aborted;
            "#,
            "__secret_abort_branch__",
            Value::Bool(true),
            Value::Bool(true),
        ),
        (
            "abort_signal_any_dependent_inherits_secret_abort_reason",
            r#"
                const ac = new AbortController();
                const combined = AbortSignal.any([ac.signal]);
                ac.abort('__secret_any_reason__');
                combined.reason;
            "#,
            "__secret_any_reason__",
            Value::str("secret-any"),
            Value::str("secret-any"),
        ),
        (
            "abort_signal_any_already_aborted_secret_reason",
            r#"
                const s = AbortSignal.abort('__secret_any_pre__');
                AbortSignal.any([s]).reason;
            "#,
            "__secret_any_pre__",
            Value::str("secret-pre"),
            Value::str("secret-pre"),
        ),
        (
            "abort_signal_throw_if_aborted_preserves_secret_reason",
            r#"
                const ac = new AbortController();
                ac.abort('__secret_throw_aborted__');
                let caught;
                try {
                    ac.signal.throwIfAborted();
                } catch (e) {
                    caught = e;
                }
                caught;
            "#,
            "__secret_throw_aborted__",
            Value::str("secret-thrown"),
            Value::str("secret-thrown"),
        ),
        (
            "event_target_dispatch_secret_prevent_default_taints_return",
            r#"
                globalThis.__secretPrevDef = '__secret_prev_def__';
                const et = new EventTarget();
                et.addEventListener('x', (e) => {
                    if (globalThis.__secretPrevDef) {
                        e.preventDefault();
                    }
                });
                const ev = new Event('x', { cancelable: true });
                et.dispatchEvent(ev);
            "#,
            "__secret_prev_def__",
            Value::Bool(true),
            Value::Bool(false),
        ),
        (
            "event_target_dispatch_delivers_secret_custom_event_to_listener",
            r#"
                let leaked;
                const et = new EventTarget();
                et.addEventListener('x', (e) => {
                    leaked = e.detail;
                });
                et.dispatchEvent(new CustomEvent('x', { detail: '__secret_et_detail__' }));
                leaked;
            "#,
            "__secret_et_detail__",
            Value::str("secret-listener"),
            Value::str("secret-listener"),
        ),
        (
            "array_buffer_constructor_secret_length_byte_length",
            r#"
                const ab = new ArrayBuffer('__secret_ab_ctor__', { maxByteLength: 16 });
                ab.byteLength;
            "#,
            "__secret_ab_ctor__",
            Value::Int(6),
            Value::Int(6),
        ),
        (
            "array_buffer_resize_secret_length_taints_buffer_and_view",
            r#"
                const ab = new ArrayBuffer(2, { maxByteLength: 16 });
                const view = new Uint8Array(ab);
                ab.resize('__secret_ab_resize__');
                view.length;
            "#,
            "__secret_ab_resize__",
            Value::Int(8),
            Value::Int(8),
        ),
        (
            "array_buffer_resize_secret_branch_taints_byte_length",
            r#"
                const ab = new ArrayBuffer(2, { maxByteLength: 16 });
                if ('__secret_ab_resize_branch__') {
                    ab.resize(8);
                }
                ab.byteLength;
            "#,
            "__secret_ab_resize_branch__",
            Value::Bool(true),
            Value::Int(8),
        ),
        (
            "shared_array_buffer_grow_secret_length_taints_byte_length",
            r#"
                const sab = new SharedArrayBuffer(2, { maxByteLength: 16 });
                sab.grow('__secret_sab_grow__');
                sab.byteLength;
            "#,
            "__secret_sab_grow__",
            Value::Int(8),
            Value::Int(8),
        ),
        (
            "array_buffer_transfer_secret_branch_taints_detached",
            r#"
                const ab = new ArrayBuffer(4);
                if ('__secret_ab_transfer_branch__') {
                    ab.transfer();
                }
                ab.detached;
            "#,
            "__secret_ab_transfer_branch__",
            Value::Bool(true),
            Value::Bool(true),
        ),
        (
            "atomics_store_valueof_secret_taints_load",
            r#"
                globalThis.__secretAtomVal = '__secret_atom_val__';
                const ia = new Int32Array(new SharedArrayBuffer(4));
                Atomics.store(ia, 0, { valueOf() { return globalThis.__secretAtomVal; } });
                Atomics.load(ia, 0);
            "#,
            "__secret_atom_val__",
            Value::Int(42),
            Value::Int(42),
        ),
        (
            "atomics_store_secret_branch_taints_load",
            r#"
                const ia = new Int32Array(new SharedArrayBuffer(4));
                if ('__secret_atom_branch__') {
                    Atomics.store(ia, 0, 9);
                }
                Atomics.load(ia, 0);
            "#,
            "__secret_atom_branch__",
            Value::Bool(true),
            Value::Int(9),
        ),
        (
            "atomics_is_lock_free_valueof_secret",
            r#"
                globalThis.__secretAtomLock = '__secret_atom_lock__';
                Atomics.isLockFree({ valueOf() { return globalThis.__secretAtomLock; } });
            "#,
            "__secret_atom_lock__",
            Value::Int(4),
            Value::Bool(true),
        ),
        (
            "iterator_from_to_array_preserves_secret_element",
            r#"
                Iterator.from(['__secret_iter_arr__']).toArray()[0];
            "#,
            "__secret_iter_arr__",
            Value::str("secret-iter"),
            Value::str("secret-iter"),
        ),
        (
            "iterator_map_preserves_secret_callback_arg_and_result",
            r#"
                Iterator.from(['__secret_iter_map__']).map((x) => x).next().value;
            "#,
            "__secret_iter_map__",
            Value::str("secret-map"),
            Value::str("secret-map"),
        ),
        (
            "iterator_filter_secret_predicate_taints_output_length",
            r#"
                globalThis.__secretIterFilt = '__secret_iter_filt__';
                Iterator.from([1, 2, 3]).filter((x) => x === globalThis.__secretIterFilt).toArray().length;
            "#,
            "__secret_iter_filt__",
            Value::Int(2),
            Value::Int(1),
        ),
        (
            "iterator_take_secret_limit_taints_output_length",
            r#"
                Iterator.from([1, 2, 3]).take('__secret_iter_take__').toArray().length;
            "#,
            "__secret_iter_take__",
            Value::Int(2),
            Value::Int(2),
        ),
        (
            "iterator_some_secret_predicate_taints_result",
            r#"
                globalThis.__secretIterSome = '__secret_iter_some__';
                Iterator.from([1, 2]).some((x) => x === globalThis.__secretIterSome);
            "#,
            "__secret_iter_some__",
            Value::Int(2),
            Value::Bool(true),
        ),
        (
            "iterator_reduce_secret_initial_taints_result",
            r#"
                Iterator.from([1]).reduce((a, b) => a + b, '__secret_iter_reduce__');
            "#,
            "__secret_iter_reduce__",
            Value::Int(10),
            Value::Int(11),
        ),
        (
            "regexp_string_iterator_match_all_preserves_secret_subject",
            r#"
                const s = '__secret_match_all__';
                s.matchAll(/a/g).next().value[0];
            "#,
            "__secret_match_all__",
            Value::str("ab"),
            Value::str("a"),
        ),
        (
            "structured_clone_array_buffer_secret_branch_byte_length",
            r#"
                let out;
                if ('__secret_sc_ab__' === 's') {
                    out = structuredClone(new ArrayBuffer(8));
                } else {
                    out = structuredClone(new ArrayBuffer(8));
                }
                out.byteLength;
            "#,
            "__secret_sc_ab__",
            Value::str("s"),
            Value::Int(8),
        ),
        (
            "structured_clone_typed_array_view_secret_byte_length",
            r#"
                const src = new Uint8Array(4);
                src[0] = '__secret_sc_ta__'.length;
                structuredClone(src).byteLength;
            "#,
            "__secret_sc_ta__",
            Value::str("abcd"),
            Value::Int(4),
        ),
        (
            "structured_clone_array_secret_length",
            r#"
                const a = [];
                a.length = '__secret_sc_arrlen__'.length;
                structuredClone(a).length;
            "#,
            "__secret_sc_arrlen__",
            Value::str("abc"),
            Value::Int(3),
        ),
        (
            "structured_clone_date_secret_branch_preserves_label",
            r#"
                let d;
                if ('__secret_sc_date__' === 's') {
                    d = structuredClone(new Date(1000));
                } else {
                    d = structuredClone(new Date(1000));
                }
                d.getTime();
            "#,
            "__secret_sc_date__",
            Value::str("s"),
            Value::Float(Float64(1000.0)),
        ),
        (
            "regexp_protocol_match_secret_first_then_null_preserves_label",
            r#"
                globalThis.__secretRxMatch = '__secret_rx_match__';
                let n = 0;
                const rx = {
                    flags: 'g',
                    lastIndex: 0,
                    exec() {
                        if (n === 0) {
                            n += 1;
                            return [globalThis.__secretRxMatch];
                        }
                        return null;
                    },
                };
                RegExp.prototype[Symbol.match].call(rx, 'ab')[0];
            "#,
            "__secret_rx_match__",
            Value::str("hit"),
            Value::str("hit"),
        ),
        (
            "regexp_protocol_search_secret_exec_survives_last_index_restore",
            r#"
                globalThis.__secretRxSearch = '__secret_rx_search__';
                const rx = {
                    lastIndex: 5,
                    exec() {
                        return globalThis.__secretRxSearch === 'hit' ? { index: 1 } : null;
                    },
                };
                RegExp.prototype[Symbol.search].call(rx, 'ab');
            "#,
            "__secret_rx_search__",
            Value::str("hit"),
            Value::Int(1),
        ),
        (
            "regexp_protocol_replace_secret_first_callback_then_public",
            r#"
                globalThis.__secretRxRepCb = '__secret_rx_rep_cb__';
                let n = 0;
                const rx = {
                    flags: 'g',
                    lastIndex: 0,
                    exec() {
                        if (n === 0) {
                            n += 1;
                            return Object.assign(['a'], { index: 0 });
                        }
                        if (n === 1) {
                            n += 1;
                            return Object.assign(['b'], { index: 1 });
                        }
                        return null;
                    },
                };
                let c = 0;
                RegExp.prototype[Symbol.replace].call(rx, 'ab', () => {
                    c += 1;
                    return c === 1 ? globalThis.__secretRxRepCb : 'Z';
                });
            "#,
            "__secret_rx_rep_cb__",
            Value::str("X"),
            Value::str("XZ"),
        ),
        (
            "regexp_protocol_replace_named_group_secret_followed_by_public",
            r#"
                globalThis.__secretRxNamed = '__secret_rx_named__';
                let done = false;
                const rx = {
                    flags: 'g',
                    lastIndex: 0,
                    exec() {
                        if (done) {
                            return null;
                        }
                        done = true;
                        return Object.assign(['a'], {
                            index: 0,
                            groups: { sec: globalThis.__secretRxNamed, pub: 'P' },
                        });
                    },
                };
                RegExp.prototype[Symbol.replace].call(rx, 'a', '$<sec>$<pub>');
            "#,
            "__secret_rx_named__",
            Value::str("S"),
            Value::str("SP"),
        ),
        (
            "regexp_protocol_split_secret_capture_followed_by_null",
            r#"
                globalThis.__secretRxSplit = '__secret_rx_split__';
                let step = 0;
                const rx = {
                    flags: 'y',
                    lastIndex: 0,
                    constructor: {
                        [Symbol.species]: function () {
                            return {
                                lastIndex: 0,
                                exec() {
                                    if (step === 0) {
                                        step += 1;
                                        this.lastIndex = 1;
                                        return ['-', globalThis.__secretRxSplit];
                                    }
                                    return null;
                                },
                            };
                        },
                    },
                };
                RegExp.prototype[Symbol.split].call(rx, '-b')[1];
            "#,
            "__secret_rx_split__",
            Value::str("cap"),
            Value::str("cap"),
        ),
        (
            "string_match_all_created_regexp_secret_to_string",
            r#"
                globalThis.__secretMatchAllPat = '__secret_match_all_pat__';
                const pat = {
                    toString() {
                        return globalThis.__secretMatchAllPat;
                    },
                };
                'aba'.matchAll(pat).next().value[0];
            "#,
            "__secret_match_all_pat__",
            Value::str("a"),
            Value::str("a"),
        ),
        (
            "string_replace_pristine_regexp_secret_callback",
            r#"
                globalThis.__secretPristineRepCb = '__secret_pristine_rep_cb__';
                'ab'.replace(/a/, () => globalThis.__secretPristineRepCb);
            "#,
            "__secret_pristine_rep_cb__",
            Value::str("X"),
            Value::str("Xb"),
        ),
        (
            "string_replace_pristine_string_secret_to_string_replacement",
            r#"
                globalThis.__secretPristineRepObj = '__secret_pristine_rep_obj__';
                'ab'.replace('a', {
                    toString() {
                        return globalThis.__secretPristineRepObj;
                    },
                });
            "#,
            "__secret_pristine_rep_obj__",
            Value::str("X"),
            Value::str("Xb"),
        ),
        (
            "regexp_compile_secret_pattern_preserves_source_label",
            r#"
                const r = /a/;
                r.compile('__secret_rx_compile__');
                r.source;
            "#,
            "__secret_rx_compile__",
            Value::str("b"),
            Value::str("b"),
        ),
        (
            "regexp_exec_secret_last_index_preserves_match_label",
            r#"
                const r = /a/g;
                r.lastIndex = '__secret_rx_last_idx__'.length;
                r.exec('aaa').index;
            "#,
            "__secret_rx_last_idx__",
            Value::str("x"),
            Value::Int(1),
        ),
        (
            "object_group_by_secret_array_element_preserves_label",
            r#"
                Object.groupBy(['__secret_group_by__'], () => 'k').k[0];
            "#,
            "__secret_group_by__",
            Value::str("val"),
            Value::str("val"),
        ),
        (
            "map_group_by_secret_array_element_preserves_label",
            r#"
                Map.groupBy(['__secret_map_group_by__'], () => 'k').get('k')[0];
            "#,
            "__secret_map_group_by__",
            Value::str("val"),
            Value::str("val"),
        ),
        (
            "intl_segmenter_containing_segment_preserves_secret",
            r#"
                new Intl.Segmenter('en', { granularity: 'word' })
                    .segment('__secret_seg_cont__')
                    .containing(0).segment;
            "#,
            "__secret_seg_cont__",
            Value::str("hello"),
            Value::str("hello"),
        ),
        (
            "intl_segmenter_containing_input_preserves_secret",
            r#"
                new Intl.Segmenter('en')
                    .segment('__secret_seg_inp__')
                    .containing(0).input;
            "#,
            "__secret_seg_inp__",
            Value::str("ab"),
            Value::str("ab"),
        ),
        (
            "intl_segmenter_iterator_next_preserves_secret",
            r#"
                new Intl.Segmenter('en')
                    .segment('__secret_seg_iter__')[Symbol.iterator]()
                    .next().value.segment;
            "#,
            "__secret_seg_iter__",
            Value::str("xy"),
            Value::str("x"),
        ),
        (
            "intl_segmenter_secret_granularity_option_preserves_label",
            r#"
                new Intl.Segmenter('en', { granularity: '__secret_seg_gran__' })
                    .segment('ab')
                    .containing(0).segment;
            "#,
            "__secret_seg_gran__",
            Value::str("word"),
            Value::str("ab"),
        ),
        (
            "intl_list_format_secret_element_preserves_label",
            r#"
                new Intl.ListFormat('en').format(['__secret_lf_elem__', 'b']);
            "#,
            "__secret_lf_elem__",
            Value::str("a"),
            Value::str("a and b"),
        ),
        (
            "intl_list_format_to_parts_secret_element_preserves_label",
            r#"
                new Intl.ListFormat('en').formatToParts(['__secret_lf_parts__', 'b'])[0].value;
            "#,
            "__secret_lf_parts__",
            Value::str("a"),
            Value::str("a"),
        ),
        (
            "intl_number_format_secret_currency_option_preserves_label",
            r#"
                new Intl.NumberFormat('en-US', {
                    style: 'currency',
                    currency: '__secret_nf_cur__',
                }).format(12);
            "#,
            "__secret_nf_cur__",
            Value::str("USD"),
            Value::str("$12.00"),
        ),
        (
            "intl_number_format_resolved_options_secret_currency_preserves_label",
            r#"
                new Intl.NumberFormat('en-US', {
                    style: 'currency',
                    currency: '__secret_nf_res__',
                }).resolvedOptions().currency;
            "#,
            "__secret_nf_res__",
            Value::str("EUR"),
            Value::str("EUR"),
        ),
        (
            "intl_date_time_format_to_parts_secret_date_preserves_label",
            r#"
                new Intl.DateTimeFormat('en-US', { year: 'numeric' })
                    .formatToParts('__secret_dtf_parts__'.length * 1000)[0].value;
            "#,
            "__secret_dtf_parts__",
            Value::str("a"),
            Value::str("1970"),
        ),
        (
            "intl_collator_secret_sensitivity_option_preserves_label",
            r#"
                new Intl.Collator('en-US', { sensitivity: '__secret_col_sens__' }).compare('a', 'A');
            "#,
            "__secret_col_sens__",
            Value::str("base"),
            Value::Int(0),
        ),
        (
            "intl_plural_rules_secret_type_option_preserves_label",
            r#"
                new Intl.PluralRules('en-US', { type: '__secret_pr_type__' }).select(1);
            "#,
            "__secret_pr_type__",
            Value::str("ordinal"),
            Value::str("one"),
        ),
        (
            "intl_relative_time_format_to_parts_secret_value_preserves_label",
            r#"
                new Intl.RelativeTimeFormat('en-US')
                    .formatToParts('__secret_rtf_val__'.length, 'day')[1].value;
            "#,
            "__secret_rtf_val__",
            Value::str("ab"),
            Value::str("2"),
        ),
        (
            "intl_get_canonical_locales_secret_array_element_preserves_label",
            r#"
                Intl.getCanonicalLocales(['__secret_canon_loc__'])[0];
            "#,
            "__secret_canon_loc__",
            Value::str("en-us"),
            Value::str("en-US"),
        ),
        (
            "intl_supported_values_of_secret_key_preserves_label",
            r#"
                Intl.supportedValuesOf('__secret_values_key__')[0];
            "#,
            "__secret_values_key__",
            Value::str("unit"),
            Value::str("acre"),
        ),
        (
            "text_decoder_secret_encoding_getter_preserves_label",
            r#"
                new TextDecoder('__secret_td_enc__').encoding;
            "#,
            "__secret_td_enc__",
            Value::str("utf-8"),
            Value::str("utf-8"),
        ),
        (
            "text_decoder_secret_fatal_option_preserves_label",
            r#"
                new TextDecoder('utf-8', { fatal: '__secret_td_fatal__' === 'yes' }).fatal;
            "#,
            "__secret_td_fatal__",
            Value::str("yes"),
            Value::Bool(true),
        ),
        (
            "text_decoder_secret_encoding_non_streaming_decode_preserves_label",
            r#"
                new TextDecoder('__secret_td_dec__').decode(new Uint8Array([65]));
            "#,
            "__secret_td_dec__",
            Value::str("utf-8"),
            Value::str("A"),
        ),
        (
            "text_encoder_encode_into_secret_written_preserves_label",
            r#"
                new TextEncoder().encodeInto('__secret_te_into__', new Uint8Array(8)).written;
            "#,
            "__secret_te_into__",
            Value::str("hi"),
            Value::Int(2),
        ),
        (
            "blob_constructor_secret_options_type_preserves_label",
            r#"
                new Blob(['x'], { type: '__secret_blob_type__' }).type;
            "#,
            "__secret_blob_type__",
            Value::str("text/plain"),
            Value::str("text/plain"),
        ),
        (
            "blob_slice_secret_start_value_of_not_clobbered_by_public_end",
            r#"
                globalThis.__secretBlobSliceStart = '__secret_blob_slice_start__';
                new Blob(['abcd']).slice(
                    { valueOf() { return globalThis.__secretBlobSliceStart.length; } },
                    { valueOf() { return 4; } },
                ).size;
            "#,
            "__secret_blob_slice_start__",
            Value::str("x"),
            Value::Int(3),
        ),
        (
            "set_algebra_union_secret_branch_preserves_size_label",
            r#"
                const a = new Set([1]);
                const b = new Set([2]);
                let u;
                if ('__secret_set_alg__' === 's') {
                    u = a.union(b);
                } else {
                    u = a.union(b);
                }
                u.size;
            "#,
            "__secret_set_alg__",
            Value::str("s"),
            Value::Int(2),
        ),
        (
            "new_set_from_public_array_holding_secret_element_preserves_label",
            r#"
                const a = [];
                a[0] = '__secret_set_arr__';
                const s = new Set(a);
                [...s][0];
            "#,
            "__secret_set_arr__",
            Value::str("val"),
            Value::str("val"),
        ),
        (
            "new_weakset_from_public_array_with_secret_length_preserves_label",
            r#"
                const k = {};
                const a = [k];
                if ('__secret_ws_arr__' === 's') {
                    a.length = 1;
                }
                const ws = new WeakSet(a);
                ws.has(k);
            "#,
            "__secret_ws_arr__",
            Value::str("s"),
            Value::Bool(true),
        ),
        (
            "new_map_from_public_array_with_secret_length_preserves_label",
            r#"
                const a = [['k', 'v']];
                if ('__secret_map_len__' === 's') {
                    a.length = 1;
                }
                const m = new Map(a);
                m.has('k');
            "#,
            "__secret_map_len__",
            Value::str("s"),
            Value::Bool(true),
        ),
        (
            "subclass_set_seeded_from_secret_array_preserves_label",
            r#"
                class MySet extends Set {}
                const a = [];
                a[0] = '__secret_sub_set__';
                const s = new MySet(a);
                [...s][0];
            "#,
            "__secret_sub_set__",
            Value::str("sub"),
            Value::str("sub"),
        ),
        (
            "subclass_map_seeded_from_secret_entry_preserves_label",
            r#"
                class MyMap extends Map {}
                const m = new MyMap([['k', '__secret_sub_map__']]);
                m.get('k');
            "#,
            "__secret_sub_map__",
            Value::str("sub"),
            Value::str("sub"),
        ),
        (
            "generic_array_join_secret_first_not_clobbered_by_public_to_string",
            r#"
                Array.prototype.join.call(
                    { length: 2, 0: '__secret_gjoin__', 1: { toString() { return 'ok'; } } },
                    ',',
                );
            "#,
            "__secret_gjoin__",
            Value::str("sec"),
            Value::str("sec,ok"),
        ),
        (
            "array_join_object_separator_secret_element_not_clobbered_by_public_to_string",
            r#"
                const a = ['__secret_ajoin_sep__', { toString() { return 'ok'; } }];
                a.join({ toString() { return '-'; } });
            "#,
            "__secret_ajoin_sep__",
            Value::str("sec"),
            Value::str("sec-ok"),
        ),
        (
            "array_to_locale_string_secret_first_not_clobbered_by_public_second",
            r#"
                globalThis.__secretToLoc = '__secret_toloc__';
                const a = [
                    { toLocaleString() { return globalThis.__secretToLoc; } },
                    { toLocaleString() { return 'ok'; } },
                ];
                a.toLocaleString();
            "#,
            "__secret_toloc__",
            Value::str("sec"),
            Value::str("sec,ok"),
        ),
        (
            "generic_array_includes_secret_getter_not_clobbered_by_public_getter",
            r#"
                globalThis.__secretGInc = '__secret_ginc__';
                Array.prototype.includes.call(
                    {
                        length: 2,
                        get 0() { return globalThis.__secretGInc; },
                        get 1() { return 'pub'; },
                    },
                    'pub',
                );
            "#,
            "__secret_ginc__",
            Value::str("sec"),
            Value::Bool(true),
        ),
        (
            "generic_array_index_of_secret_length_not_clobbered_by_public_from_index",
            r#"
                globalThis.__secretGIdx = '__secret_gidx__';
                Array.prototype.indexOf.call(
                    {
                        get length() { return globalThis.__secretGIdx.length; },
                        0: 'a',
                        1: 'b',
                    },
                    'b',
                    { valueOf() { return 0; } },
                );
            "#,
            "__secret_gidx__",
            Value::str("ab"),
            Value::Int(1),
        ),
        (
            "generic_array_reduce_secret_element_propagates_to_callback",
            r#"
                globalThis.__secretGRed = '__secret_gred__';
                let seen = '';
                Array.prototype.reduce.call(
                    {
                        length: 2,
                        get 0() { return globalThis.__secretGRed; },
                        1: 'pub',
                    },
                    (acc, x) => {
                        seen = acc + ':' + x;
                        return 'done';
                    },
                );
                seen;
            "#,
            "__secret_gred__",
            Value::str("sec"),
            Value::str("sec:pub"),
        ),
        (
            "generic_array_map_secret_getter_propagates_to_callback",
            r#"
                globalThis.__secretGMap = '__secret_gmap__';
                let captured = '';
                Array.prototype.map.call(
                    {
                        length: 1,
                        get 0() { return globalThis.__secretGMap; },
                    },
                    (x) => {
                        captured = x;
                        return 'ok';
                    },
                );
                captured;
            "#,
            "__secret_gmap__",
            Value::str("sec"),
            Value::str("sec"),
        ),
        (
            "buffer_mutated_with_secret_byte_string_concat_preserves_label",
            r#"
                const b = Buffer.from('ab');
                b[0] = '__secret_buf_cat__'.charCodeAt(0);
                '' + b;
            "#,
            "__secret_buf_cat__",
            Value::str("Z"),
            Value::str("Zb"),
        ),
        (
            "uint8array_mutated_with_secret_byte_array_join_preserves_label",
            r#"
                const u = new Uint8Array([1, 2]);
                u[0] = '__secret_u8_join__'.charCodeAt(0);
                [u].join(',');
            "#,
            "__secret_u8_join__",
            Value::str("A"),
            Value::str("65,2"),
        ),
        (
            "error_mutated_message_string_concat_preserves_label",
            r#"
                const e = new Error('pub');
                e.message = '__secret_err_cat__';
                '' + e;
            "#,
            "__secret_err_cat__",
            Value::str("sec"),
            Value::str("Error: sec"),
        ),
        (
            "error_constructor_secret_cause_property_preserves_label",
            r#"
                const opts = { cause: '__secret_err_cause__' };
                const e = new Error('pub', opts);
                e.cause;
            "#,
            "__secret_err_cause__",
            Value::str("sec"),
            Value::str("sec"),
        ),
        (
            "error_subclass_secret_message_preserves_message_label",
            r#"
                let leaked;
                class MyError extends Error {
                    constructor(m) {
                        super(m);
                        leaked = this;
                    }
                }
                new MyError('__secret_sub_err__');
                leaked.message;
            "#,
            "__secret_sub_err__",
            Value::str("sec"),
            Value::str("sec"),
        ),
        (
            "aggregate_error_secret_message_coercion_not_clobbered_by_public_errors",
            r#"
                globalThis.__secretAggMsg = '__secret_agg_msg__';
                const e = new AggregateError(
                    [1],
                    { toString() { return globalThis.__secretAggMsg; } },
                );
                e.message;
            "#,
            "__secret_agg_msg__",
            Value::str("sec"),
            Value::str("sec"),
        ),
        (
            "object_prototype_to_string_secret_to_string_tag_preserves_label",
            r#"
                const o = { [Symbol.toStringTag]: '__secret_tag__' };
                Object.prototype.toString.call(o);
            "#,
            "__secret_tag__",
            Value::str("SecretTag"),
            Value::str("[object SecretTag]"),
        ),
        (
            "string_concat_secret_to_string_tag_preserves_label",
            r#"
                const o = { [Symbol.toStringTag]: '__secret_tag_cat__' };
                '' + o;
            "#,
            "__secret_tag_cat__",
            Value::str("SecretTag"),
            Value::str("[object SecretTag]"),
        ),
        (
            "array_constructor_per_element_secret_preserves_label",
            r#"
                const a = Array('__secret_arr_ctor__', 'pub');
                a[0];
            "#,
            "__secret_arr_ctor__",
            Value::str("sec"),
            Value::str("sec"),
        ),
        (
            "error_constructor_defined_secret_cause_preserves_cause_label",
            r#"
                const secretCauseRead = '__secret_prec_cause_read__';
                const opts = Object.defineProperty({}, 'cause', {
                    get value() { return secretCauseRead; },
                    enumerable: true,
                });
                const e = new Error('pub', opts);
                e.cause;
            "#,
            "__secret_prec_cause_read__",
            Value::str("secret"),
            Value::str("secret"),
        ),
        (
            "plain_object_defined_secret_prop_preserves_prop_label",
            r#"
                const secretObjProp = '__secret_prec_obj_cat_read__';
                const o = Object.defineProperty({}, 'secret', {
                    get value() { return secretObjProp; },
                    enumerable: true,
                });
                o.secret;
            "#,
            "__secret_prec_obj_cat_read__",
            Value::str("secret"),
            Value::str("secret"),
        ),
        (
            "object_get_own_property_descriptors_secret_string_preserves_value_label",
            r#"
                Object.getOwnPropertyDescriptors('__secret_gopds__')[0].value;
            "#,
            "__secret_gopds__",
            Value::str("S"),
            Value::str("S"),
        ),
        (
            "array_of_custom_constructor_secret_element_preserves_label",
            r#"
                let leaked;
                class MyArr extends Array {
                    constructor(n) {
                        super(n);
                        leaked = this;
                    }
                }
                MyArr.of('__secret_arr_of__', 'pub');
                leaked[0];
            "#,
            "__secret_arr_of__",
            Value::str("sec"),
            Value::str("sec"),
        ),
        (
            "array_from_custom_constructor_secret_branch_preserves_length_label",
            r#"
                let leaked;
                class MyArr extends Array {
                    constructor(n) {
                        super(n);
                        leaked = this;
                    }
                }
                if ('__secret_arr_from_ctor__' === 's') {
                    MyArr.from([]);
                }
                leaked.length;
            "#,
            "__secret_arr_from_ctor__",
            Value::str("s"),
            Value::Int(0),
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
        (
            "object_create_public_sibling_stays_public",
            r#"
                const o = Object.create(null, {
                    a: { value: '__secret_prec_create__', enumerable: true },
                    b: { value: 'pub', enumerable: true },
                });
                o.b;
            "#,
            "__secret_prec_create__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "object_create_public_first_trailing_secret_stays_public",
            r#"
                const o = Object.create(null, {
                    b: { value: 'pub', enumerable: true },
                    a: { value: '__secret_prec_create_trail__', enumerable: true },
                });
                o.b;
            "#,
            "__secret_prec_create_trail__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "object_define_property_public_sibling_after_secret_stays_public",
            r#"
                const o = { sec: '__secret_prec_defprop__' };
                Object.defineProperty(o, 'pub', { value: 'pub', enumerable: true });
                o.pub;
            "#,
            "__secret_prec_defprop__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "object_define_property_return_value_public_sibling_stays_public",
            r#"
                const r = Object.defineProperty(
                    { pub: 'pub' },
                    'sec',
                    { value: '__secret_prec_defprop_ret__', enumerable: true },
                );
                r.pub;
            "#,
            "__secret_prec_defprop_ret__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "iterator_to_array_custom_public_sibling_stays_public",
            r#"
                globalThis.__secretIterPrec = '__secret_iter_prec__';
                let i = 0;
                const it = {
                    next() {
                        if (i === 0) {
                            i += 1;
                            return { value: globalThis.__secretIterPrec, done: false };
                        }
                        if (i === 1) {
                            i += 1;
                            return { value: 'pub', done: false };
                        }
                        return { value: undefined, done: true };
                    },
                };
                Iterator.from(it).toArray()[1];
            "#,
            "__secret_iter_prec__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "error_constructor_secret_cause_keeps_public_message_public",
            r#"
                const secretCause = '__secret_prec_cause__';
                const opts = Object.defineProperty({}, 'cause', {
                    get value() { return secretCause; },
                    enumerable: true,
                });
                const e = new Error('pub', opts);
                e.message;
            "#,
            "__secret_prec_cause__",
            Value::str("secret"),
            Value::str("pub"),
        ),
        (
            "plain_object_with_secret_prop_string_concat_stays_public",
            r#"
                const secretObjCat = '__secret_prec_obj_cat__';
                const o = Object.defineProperty({}, 'secret', {
                    get value() { return secretObjCat; },
                    enumerable: true,
                });
                '' + o;
            "#,
            "__secret_prec_obj_cat__",
            Value::str("secret"),
            Value::str("[object Object]"),
        ),
    ] {
        assert_eq!(
            run_seeded(name, source, marker, seed, Label::Secret),
            (expected, Label::Public),
            "{name}: independent Public sibling was over-tainted by Secret peer"
        );
    }
}

#[test]
fn array_from_async_and_promise_combinators_preserve_secret_ifc_labels() {
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterCore, InterpreterError, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let run_async_seeded =
        |name: &str, source: &str, marker: &str, seed_value: Value, label: Label| {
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
                RuntimeCapability::Console,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, name);
            core.seed_register(255, seed_value).unwrap();
            core.set_register_label(255, label).unwrap();
            let outcome = core.execute(&module);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "{name} memory accounting drift"
            );
            let lines: Vec<String> = match &outcome {
                Ok(result) => result
                    .console_output
                    .iter()
                    .map(|entry| entry.message.clone())
                    .collect(),
                Err(_) => core
                    .console_output()
                    .iter()
                    .map(|entry| entry.message.clone())
                    .collect(),
            };
            (outcome, lines)
        };

    for (name, source, marker, seed, expected_line) in [
        (
            "array_from_async_sync_array_secret_element",
            r#"
                Array.fromAsync(['__secret_fa_arr__']).then((a) => console.log(a[0]));
            "#,
            "__secret_fa_arr__",
            Value::str("sec"),
            "sec",
        ),
        (
            "array_from_async_sync_array_secret_mapper",
            r#"
                Array.fromAsync(['__secret_fa_map__'], (x) => x + '!').then((a) => console.log(a[0]));
            "#,
            "__secret_fa_map__",
            Value::str("sec"),
            "sec!",
        ),
        (
            "array_from_async_array_like_secret_data_property",
            r#"
                Array.fromAsync({ length: 1, 0: '__secret_fa_al__' }).then((a) => console.log(a[0]));
            "#,
            "__secret_fa_al__",
            Value::str("sec"),
            "sec",
        ),
        (
            "array_from_async_array_like_secret_getter",
            r#"
                globalThis.__secretFaAlGet = '__secret_fa_al_get__';
                Array.fromAsync({
                    length: 1,
                    get 0() { return globalThis.__secretFaAlGet; },
                }).then((a) => console.log(a[0]));
            "#,
            "__secret_fa_al_get__",
            Value::str("sec"),
            "sec",
        ),
        (
            "array_from_async_array_like_secret_mapper",
            r#"
                Array.fromAsync(
                    { length: 1, 0: '__secret_fa_al_map__' },
                    (x) => x + '!',
                ).then((a) => console.log(a[0]));
            "#,
            "__secret_fa_al_map__",
            Value::str("sec"),
            "sec!",
        ),
        (
            "array_from_async_async_iterator_secret_value",
            r#"
                globalThis.__secretFaAsyncVal = '__secret_fa_async_val__';
                const src = {
                    [Symbol.asyncIterator]() {
                        let i = 0;
                        return {
                            next() {
                                if (i === 0) {
                                    i += 1;
                                    return Promise.resolve({
                                        value: globalThis.__secretFaAsyncVal,
                                        done: false,
                                    });
                                }
                                return Promise.resolve({ value: undefined, done: true });
                            },
                        };
                    },
                };
                Array.fromAsync(src).then((a) => console.log(a[0]));
            "#,
            "__secret_fa_async_val__",
            Value::str("sec"),
            "sec",
        ),
        (
            "array_from_async_async_iterator_secret_done_taints_length",
            r#"
                globalThis.__secretFaAsyncDone = '__secret_fa_async_done__';
                const src = {
                    [Symbol.asyncIterator]() {
                        let i = 0;
                        return {
                            next() {
                                if (i === 0) {
                                    i += 1;
                                    return Promise.resolve({
                                        value: 'pub',
                                        done: globalThis.__secretFaAsyncDone === 'stop',
                                    });
                                }
                                return Promise.resolve({ value: undefined, done: true });
                            },
                        };
                    },
                };
                Array.fromAsync(src).then((a) => console.log(String(a.length)));
            "#,
            "__secret_fa_async_done__",
            Value::str("go"),
            "1",
        ),
        (
            "array_from_async_array_like_secret_length_getter_taints_length",
            r#"
                const secretFaLen = '__secret_fa_al_len__';
                Array.fromAsync({
                    get length() { return secretFaLen === 'two' ? 2 : 1; },
                    0: 'pub0',
                    1: 'pub1',
                }).then((a) => console.log(String(a.length)));
            "#,
            "__secret_fa_al_len__",
            Value::str("two"),
            "2",
        ),
        (
            "array_from_async_set_source_secret_element",
            r#"
                Array.fromAsync(new Set(['__secret_fa_set__'])).then((a) => console.log(a[0]));
            "#,
            "__secret_fa_set__",
            Value::str("sec"),
            "sec",
        ),
        (
            "promise_all_settled_secret_value_egress_denied",
            r#"
                Promise.allSettled([Promise.resolve('__secret_pas__')])
                    .then((r) => console.log(r[0].value));
            "#,
            "__secret_pas__",
            Value::str("sec"),
            "sec",
        ),
        (
            "promise_all_secret_value_egress_denied",
            r#"
                Promise.all([Promise.resolve('__secret_pall__')])
                    .then((r) => console.log(r[0]));
            "#,
            "__secret_pall__",
            Value::str("sec"),
            "sec",
        ),
        (
            "async_generator_yield_star_secret_done_getter_not_clobbered_by_value_getter",
            r#"
                globalThis.__secretAgDone = '__secret_ag_done__';
                const inner = {
                    [Symbol.asyncIterator]() {
                        let i = 0;
                        return {
                            next() {
                                i += 1;
                                return Promise.resolve({
                                    get done() { return i > 1 || globalThis.__secretAgDone === 'stop'; },
                                    get value() { return 'pub'; },
                                });
                            },
                        };
                    },
                };
                async function* outer() {
                    return yield* inner;
                }
                outer().next().then((r) => console.log(r.value));
            "#,
            "__secret_ag_done__",
            Value::str("go"),
            "pub",
        ),
    ] {
        let (pub_outcome, pub_lines) =
            run_async_seeded(name, source, marker, seed.clone(), Label::Public);
        pub_outcome.unwrap_or_else(|err| panic!("{name} public failed: {err}"));
        assert_eq!(
            pub_lines,
            vec![expected_line.to_string()],
            "{name}: public output mismatch"
        );

        let (sec_outcome, sec_lines) = run_async_seeded(name, source, marker, seed, Label::Secret);
        assert!(
            matches!(
                sec_outcome,
                Err(InterpreterError::CapabilityDenied { ref capability })
                    if capability == "console:log:confidentiality"
            ),
            "{name}: expected Secret console egress denial, got {sec_outcome:?}"
        );
        assert!(
            sec_lines.is_empty(),
            "{name}: secret output leaked to console: {sec_lines:?}"
        );
    }

    // Precision: Array.fromAsync over an array-like with a Secret index 0
    // getter and independent Public index 1 getter must keep index 1 Public
    // (capturing a local lexical binding in the getter avoids tainting either
    // `globalThis` or the array-like's `object_mutation_labels`).
    let (prec_outcome, prec_lines) = run_async_seeded(
        "array_from_async_array_like_public_sibling_stays_public",
        r#"
            const secretFaPrec = '__secret_fa_prec__';
            Array.fromAsync({
                length: 2,
                get 0() { return secretFaPrec; },
                get 1() { return 'pub'; },
            }).then((a) => console.log(a[1]));
        "#,
        "__secret_fa_prec__",
        Value::str("secret"),
        Label::Secret,
    );
    prec_outcome.expect("public sibling in Array.fromAsync must remain printable");
    assert_eq!(prec_lines, vec!["pub".to_string()]);

    // Paired non-vacuity check: index 0 of the exact same Array.fromAsync
    // result MUST still be denied at console.log.
    let (prec_sec_outcome, prec_sec_lines) = run_async_seeded(
        "array_from_async_array_like_secret_sibling_still_denied",
        r#"
            const secretFaPrec2 = '__secret_fa_prec_2__';
            Array.fromAsync({
                length: 2,
                get 0() { return secretFaPrec2; },
                get 1() { return 'pub'; },
            }).then((a) => console.log(a[0]));
        "#,
        "__secret_fa_prec_2__",
        Value::str("secret"),
        Label::Secret,
    );
    assert!(
        matches!(
            prec_sec_outcome,
            Err(InterpreterError::CapabilityDenied { ref capability })
                if capability == "console:log:confidentiality"
        ),
        "secret index 0 in Array.fromAsync must be denied, got {prec_sec_outcome:?}"
    );
    assert!(prec_sec_lines.is_empty());
}

#[test]
fn console_sink_and_util_inspect_format_observe_property_labels_and_hooks() {
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterCore, InterpreterError, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let run_console_seeded = |name: &str,
                              source: &str,
                              marker: &str,
                              seed: Value,
                              label: Label|
     -> (Result<Vec<String>, InterpreterError>, Vec<String>) {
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
        config.instruction_budget = 2_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
            RuntimeCapability::Timer,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, format!("wave4-sink-ifc-{name}"));
        core.seed_register(255, seed).expect("seed register");
        core.set_register_label(255, label).expect("seed label");
        let outcome = core.execute(&module).map(|res| {
            res.console_output
                .into_iter()
                .map(|entry| entry.message)
                .collect::<Vec<_>>()
        });
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "{name} memory accounting drift"
        );
        let emitted = core
            .console_output()
            .iter()
            .map(|entry| entry.message.clone())
            .collect();
        (outcome, emitted)
    };

    for (name, source, marker, seed) in [
        (
            "console_log_array_literal_with_secret_element",
            "const arr = [1, '__w4_arr__']; console.log(arr);",
            "__w4_arr__",
            Value::str("classified"),
        ),
        (
            "console_log_define_property_secret_value",
            "const o = Object.defineProperty({ pub: 1 }, 'sec', { value: '__w4_defp__', enumerable: true }); console.log(o);",
            "__w4_defp__",
            Value::str("classified"),
        ),
        (
            "console_log_error_with_secret_cause",
            "const e = new Error('pub', { cause: '__w4_cause__' }); console.log(e);",
            "__w4_cause__",
            Value::str("classified"),
        ),
        (
            "console_log_structured_clone_with_secret_sibling",
            "const c = structuredClone({ pub: 1, sec: '__w4_clone__' }); console.log(c);",
            "__w4_clone__",
            Value::str("classified"),
        ),
        (
            "console_log_array_of_with_secret_element",
            "console.log(Array.of(1, '__w4_aof__'));",
            "__w4_aof__",
            Value::str("classified"),
        ),
        (
            "console_log_set_with_secret_primitive",
            "console.log(new Set(['pub', '__w4_set__']));",
            "__w4_set__",
            Value::str("classified"),
        ),
        (
            "console_log_map_with_secret_primitive",
            "console.log(new Map([['k', '__w4_map__']]));",
            "__w4_map__",
            Value::str("classified"),
        ),
        (
            "console_log_symbol_keyed_secret_primitive",
            "const s = Symbol('k'); const o = {}; Object.defineProperty(o, s, { value: '__w4_sym__', enumerable: true }); console.log(o);",
            "__w4_sym__",
            Value::str("classified"),
        ),
        (
            "console_log_url_with_secret_href",
            "const u = new URL('https://example.com/?k=' + '__w4_url__'); console.log(u);",
            "__w4_url__",
            Value::str("classified"),
        ),
        (
            "console_log_function_with_secret_own_property",
            "function fn() {} fn.sec = '__w4_fn__'; console.log(fn);",
            "__w4_fn__",
            Value::str("classified"),
        ),
        (
            "util_format_secret_primitive_egress_denied",
            "const util = require('util'); console.log(util.format('%s', '__w4_ufmt__'));",
            "__w4_ufmt__",
            Value::str("classified"),
        ),
        (
            "util_inspect_array_literal_secret_element_egress_denied",
            "const util = require('util'); console.log(util.inspect([1, '__w4_uinspect_arr__']));",
            "__w4_uinspect_arr__",
            Value::str("classified"),
        ),
        (
            "util_inspect_define_property_secret_egress_denied",
            "const util = require('util'); const o = Object.defineProperty({ pub: 1 }, 'sec', { value: '__w4_uinspect_dp__', enumerable: true }); console.log(util.inspect(o));",
            "__w4_uinspect_dp__",
            Value::str("classified"),
        ),
        (
            "util_inspect_colors_open_code_not_clobbered_by_close",
            r#"
                const util = require('util');
                const openCode = '__w4_ucolor__' === 'classified' ? 31 : 33;
                const pair = [33, 39];
                Object.defineProperty(pair, '0', { value: openCode, enumerable: true });
                util.inspect.colors.yellow = pair;
                console.log(util.inspect(1, { colors: true }));
            "#,
            "__w4_ucolor__",
            Value::str("classified"),
        ),
        (
            "util_inspect_sorted_comparator_valueof_secret_egress_denied",
            r#"
                const util = require('util');
                const dir = '__w4_usort__' === 'classified' ? 1 : -1;
                console.log(util.inspect({ b: 1, a: 2 }, {
                    sorted() { return { valueOf() { return dir; } }; }
                }));
            "#,
            "__w4_usort__",
            Value::str("classified"),
        ),
        (
            "util_inspect_function_show_hidden_prototype_secret_denied",
            r#"
                const util = require('util');
                function fn() {}
                fn.prototype.sec = '__w4_ufn_proto__';
                console.log(util.inspect(fn, { showHidden: true }));
            "#,
            "__w4_ufn_proto__",
            Value::str("classified"),
        ),
    ] {
        let (pub_outcome, _) =
            run_console_seeded(name, source, marker, seed.clone(), Label::Public);
        let pub_lines = pub_outcome.unwrap_or_else(|err| panic!("{name} public failed: {err}"));
        assert_eq!(pub_lines.len(), 1, "{name}: expected 1 public console line");

        let (sec_outcome, sec_emitted) =
            run_console_seeded(name, source, marker, seed, Label::Secret);
        assert!(
            matches!(
                sec_outcome,
                Err(InterpreterError::CapabilityDenied { ref capability })
                    if capability == "console:log:confidentiality"
            ),
            "{name}: expected Secret console egress denial, got {sec_outcome:?}"
        );
        assert!(
            sec_emitted.is_empty(),
            "{name}: secret output leaked to console: {sec_emitted:?}"
        );
    }

    // Precision checks:
    // 1. Default console.log(fn) hides `fn.prototype`, so a Secret on
    // `fn.prototype` must not over-taint `console.log(fn)`.
    let (fn_proto_outcome, _) = run_console_seeded(
        "console_log_function_prototype_secret_not_overtainted",
        "function fn() {} fn.pub = 1; fn.prototype.sec = '__w4_prec_proto__'; console.log(fn);",
        "__w4_prec_proto__",
        Value::str("classified"),
        Label::Secret,
    );
    fn_proto_outcome.expect("fn.prototype Secret must not over-taint default console.log(fn)");

    // 2. JSON.stringify omits Symbol-keyed properties, so a Secret Symbol
    // data property (installed via a descriptor value getter capturing a local
    // lexical binding so neither `globalThis` nor the descriptor literal
    // taints `object_mutation_labels`) must not over-taint JSON.stringify of
    // an otherwise Public object, while console.log(o) on that exact same
    // object MUST still be denied.
    let (json_sym_outcome, _) = run_console_seeded(
        "json_stringify_symbol_secret_not_overtainted",
        r#"
            const secSymVal = '__w4_prec_sym__';
            const s = Symbol('k');
            const o = { pub: 1 };
            Object.defineProperty(o, s, {
                get value() { return secSymVal; },
                enumerable: true,
            });
            console.log(JSON.stringify(o));
        "#,
        "__w4_prec_sym__",
        Value::str("classified"),
        Label::Secret,
    );
    let json_sym_lines =
        json_sym_outcome.expect("omitted Symbol property must not over-taint JSON.stringify");
    assert_eq!(json_sym_lines, vec!["{\"pub\":1}".to_string()]);

    let (json_sym_inspect_outcome, json_sym_inspect_emitted) = run_console_seeded(
        "json_stringify_symbol_secret_still_denied_by_console_log",
        r#"
            const secSymVal2 = '__w4_prec_sym_2__';
            const s = Symbol('k');
            const o = { pub: 1 };
            Object.defineProperty(o, s, {
                get value() { return secSymVal2; },
                enumerable: true,
            });
            console.log(o);
        "#,
        "__w4_prec_sym_2__",
        Value::str("classified"),
        Label::Secret,
    );
    assert!(
        matches!(
            json_sym_inspect_outcome,
            Err(InterpreterError::CapabilityDenied { ref capability })
                if capability == "console:log:confidentiality"
        ),
        "console.log(o) must still deny the Secret Symbol property on the exact same object, got {json_sym_inspect_outcome:?}"
    );
    assert!(json_sym_inspect_emitted.is_empty());

    // 3. Public util.format stays Public.
    let (ufmt_pub_outcome, _) = run_console_seeded(
        "util_format_public_stays_public",
        "const util = require('util'); const unused = '__w4_prec_ufmt__'; console.log(util.format('%s', 'hello'));",
        "__w4_prec_ufmt__",
        Value::str("classified"),
        Label::Secret,
    );
    let ufmt_pub_lines = ufmt_pub_outcome.expect("public util.format must remain printable");
    assert_eq!(ufmt_pub_lines, vec!["hello".to_string()]);
}
