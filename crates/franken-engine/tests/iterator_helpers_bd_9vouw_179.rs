#![forbid(unsafe_code)]

//! bd-9vouw.179: ES2025 Iterator helpers as Node v22.2.0 ships them: the
//! abstract `Iterator` constructor, `Iterator.from`, and the lazy (`map`,
//! `filter`, `take`, `drop`, `flatMap`) and eager (`reduce`, `toArray`,
//! `forEach`, `some`, `every`, `find`) methods of %IteratorPrototype%.
//! Original smoke-test lines are Node v22.2.0's output for the same programs,
//! captured programmatically (Bun 1.4.2 prints the same lines except for the
//! two constructor error messages). Later protocol cases name their oracle.

use frankenengine_engine::HybridRouter;

fn console_output(source: &str) -> Vec<String> {
    HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}\nsource: {source}"))
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

/// Node 26.15.0. A missing key defines a data property, an existing key
/// uses [[Set]]. Both first consult the receiver's own descriptor.
#[test]
fn iterator_constructor_and_tag_have_receiver_sensitive_setters() {
    let source = r#"
const root = Iterator.prototype;
const keys = ["constructor", Symbol.toStringTag];
const descriptors = keys.map(k => Object.getOwnPropertyDescriptor(root, k));
Object.freeze(root);
for (let i = 0; i < keys.length; ++i) {
    const key = keys[i];
    const original = key === "constructor" ? Iterator : "Iterator";
    const d = descriptors[i];
    console.log(d.get.name, d.set.name, d.get.length, d.set.length,
                d.enumerable, d.configurable, "value" in d, "writable" in d);
    console.log(d.get.call(null) === original, d.get.call({}) === original);
    const child = Object.create(root);
    child[key] = 17;
    const own = Object.getOwnPropertyDescriptor(child, key);
    console.log(own.value, own.writable, own.enumerable, own.configurable, root[key] === original);
    for (const bad of [root, false, undefined, Object.preventExtensions({})]) {
        try { d.set.call(bad, 1); } catch (e) { console.log(e.name); }
    }
    const target = {};
    let trace = "";
    const proxy = new Proxy(target, {
        getOwnPropertyDescriptor(t, k) { trace += "g"; return Reflect.getOwnPropertyDescriptor(t, k); },
        defineProperty(t, k, obj) { trace += "d"; return Reflect.defineProperty(t, k, obj); },
        set(t, k, x, receiver) { trace += receiver === proxy ? "s" : "x"; t[k] = x; return true; }
    });
    d.set.call(proxy, 3);
    d.set.call(proxy, 5);
    console.log(trace, target[key]);
}
"#;
    assert_eq!(
        console_output(source),
        [
            "get constructor set constructor 0 1 false true false false",
            "true true",
            "17 true true true true",
            "TypeError",
            "TypeError",
            "TypeError",
            "TypeError",
            "gdgs 5",
            "get [Symbol.toStringTag] set [Symbol.toStringTag] 0 1 false true false false",
            "true true",
            "17 true true true true",
            "TypeError",
            "TypeError",
            "TypeError",
            "TypeError",
            "gdgs 5",
        ]
    );
}

#[test]
fn iterator_concat_is_absent_from_the_node_22_target_including_reflection() {
    let source = r#"
        console.log(typeof Iterator.concat, Object.hasOwn(Iterator, 'concat'),
            Object.getOwnPropertyNames(Iterator).includes('concat'), typeof Iterator.from);
    "#;
    assert_eq!(console_output(source), ["undefined false false function"]);
}

/// map, filter, take, drop and flatMap over array iterators and an infinite generator.
#[test]
fn lazy_helpers_over_arrays_and_generators() {
    let source = "function* nat() { let i = 0; while (true) yield i++; }\nconsole.log([1, 2, 3].values().map((x) => x * 2).toArray().join());\nconsole.log(nat().filter((x) => x % 2).map((x) => x * x).take(4).toArray().join());\nconsole.log(nat().drop(3).take(3).toArray().join());\nconsole.log([[1, 2], [3]].values().flatMap((a) => a).toArray().join());\nconsole.log([...new Set(['a', 'b']).values().map((s, i) => s + i)].join());\n";
    assert_eq!(
        console_output(source),
        ["2,4,6", "1,9,25,49", "3,4,5", "1,2,3", "a0,b1"]
    );
}

/// reduce, toArray, forEach, some, every and find, with counters.
#[test]
fn eager_helpers() {
    let source = "function* nat() { let i = 0; while (true) yield i++; }\nconsole.log(nat().take(5).reduce((a, b) => a + b), nat().take(5).reduce((a, b) => a + b, 10));\nconsole.log(nat().some((x) => x > 3), nat().take(3).every((x) => x < 3), nat().find((x) => x > 5));\nconst seen = [];\n[7, 8].values().forEach((v, i) => seen.push(v + ':' + i));\nconsole.log(seen.join());\ntry { [].values().reduce((a, b) => a + b); } catch (e) { console.log(e.constructor.name); }\n";
    assert_eq!(
        console_output(source),
        ["10 20", "true true 6", "7:0,8:1", "TypeError"]
    );
}

/// Iterator.from wraps a plain iterator; a helper's next/return and closing.
#[test]
fn iterator_from_and_helper_protocol() {
    let source = "let closed = 0;\nconst it = { i: 0, next() { return this.i < 3 ? { value: this.i++, done: false } : { value: undefined, done: true }; }, return() { closed++; return {}; } };\nconst w = Iterator.from(it);\nconsole.log(Object.getPrototypeOf(w) === Iterator.prototype, w instanceof Iterator, w.take(2).toArray().join(), closed);\nconst h = [1, 2, 3].values().map((x) => x);\nconsole.log(h.next().value, h.return().done, h.next().done);\nconsole.log(Object.prototype.toString.call(h), h instanceof Iterator, typeof h[Symbol.iterator], h[Symbol.iterator]() === h);\nconst g = (function* () { yield 1; })();\nconsole.log(Iterator.from(g) === g, Iterator.from('ab').toArray().join());\n";
    assert_eq!(
        console_output(source),
        [
            "false true 0,1 1",
            "1 true true",
            "[object Iterator Helper] true function true",
            "true a,b"
        ]
    );
}

/// The abstract constructor, its prototype and a subclass.
#[test]
fn iterator_constructor() {
    let source = "console.log(typeof Iterator, Iterator.name, Iterator.length, Iterator.prototype === Object.getPrototypeOf(Object.getPrototypeOf([].values())));\nconsole.log(Iterator.prototype.constructor === Iterator, Iterator.prototype[Symbol.toStringTag]);\ntry { new Iterator(); } catch (e) { console.log(e.constructor.name, e.message); }\ntry { Iterator(); } catch (e) { console.log(e.constructor.name, e.message); }\nclass Counter extends Iterator {\n  constructor() { super(); this.n = 0; }\n  next() { return this.n < 2 ? { value: this.n++, done: false } : { value: undefined, done: true }; }\n}\nconsole.log(new Counter().map((x) => x + 10).toArray().join(), new Counter() instanceof Iterator);\n";
    assert_eq!(
        console_output(source),
        [
            "function Iterator 0 true",
            "true Iterator",
            "TypeError Abstract class Iterator not directly constructable",
            "TypeError Constructor Iterator requires 'new'",
            "10,11 true"
        ]
    );
}

/// Bad arguments throw; a callback that throws closes the underlying iterator.
#[test]
fn argument_errors() {
    let source = "try { [1].values().map(1); } catch (e) { console.log(e.constructor.name); }\ntry { [1].values().take(-1); } catch (e) { console.log(e.constructor.name); }\ntry { [1].values().drop(NaN); } catch (e) { console.log(e.constructor.name); }\nlet closed = 0;\nconst source = { __proto__: Iterator.prototype, next() { return { value: 1, done: false }; }, return() { closed++; return {}; } };\ntry { source.map(() => { throw new Error('boom'); }).next(); } catch (e) { console.log(e.message, closed); }\ntry { source.forEach(() => { throw new Error('bang'); }); } catch (e) { console.log(e.message, closed); }\nconsole.log(source.take(1).toArray().length, closed);\n";
    assert_eq!(
        console_output(source),
        [
            "TypeError",
            "RangeError",
            "RangeError",
            "boom 1",
            "bang 2",
            "1 3"
        ]
    );
}

#[test]
// Expected string-hook lines checked against the session's native V8 runtime.
fn iterator_from_observes_string_iterator_hooks() {
    let source = r#"
const descriptor = Object.getOwnPropertyDescriptor(String.prototype, Symbol.iterator);
const events = [];
try {
  Object.defineProperty(String.prototype, Symbol.iterator, {
    configurable: true,
    get: function() {
      'use strict';
      events.push('get:' + typeof this + ':' + this);
      return function() {
        'use strict';
        events.push('call:' + typeof this + ':' + this);
        let done = false;
        return {
          get next() {
            events.push('next');
            return function() {
              if (done) return { done: true };
              done = true;
              return { value: 'custom', done: false };
            };
          }
        };
      };
    }
  });
  console.log(Iterator.from('ab').toArray().join('|'), events.join('/'));
  const failures = [];
  for (const hook of [undefined, null, 1, {}]) {
    Object.defineProperty(String.prototype, Symbol.iterator, {
      configurable: true, writable: true, value: hook
    });
    try { Iterator.from('ab'); failures.push('missed'); }
    catch (error) { failures.push(error.constructor.name); }
  }
  delete String.prototype[Symbol.iterator];
  try { Iterator.from('ab'); failures.push('missed'); }
  catch (error) { failures.push(error.constructor.name); }
  console.log(failures.join('/'));
  const marker = {};
  Object.defineProperty(String.prototype, Symbol.iterator, {
    configurable: true, get() { throw marker; }
  });
  try { Iterator.from('ab'); }
  catch (error) { console.log(error === marker); }
  Object.defineProperty(String.prototype, Symbol.iterator, {
    configurable: true, value() { return 1; }
  });
  try { Iterator.from('ab'); }
  catch (error) { console.log(error.constructor.name); }
} finally {
  Object.defineProperty(String.prototype, Symbol.iterator, descriptor);
}
console.log(Iterator.from('a😀').toArray().join('|'));
"#;
    assert_eq!(
        console_output(source),
        [
            "custom get:string:ab/call:string:ab/next",
            "TypeError/TypeError/TypeError/TypeError/TypeError",
            "true",
            "TypeError",
            "a|😀",
        ]
    );
}

#[test]
// Expected prototype-trap lines checked against the session's native V8 runtime.
fn iterator_from_observes_object_and_callable_proxy_prototypes() {
    let source = r#"
const events = [];
let proxy;
const target = {
  [Symbol.iterator]() { events.push('iterator:' + (this === proxy)); return this; },
  get next() { events.push('next'); return function() { return { done: true }; }; }
};
proxy = new Proxy(target, {
  get(object, key, receiver) {
    events.push(key === Symbol.iterator ? 'get:iterator' : 'get:' + key);
    return Reflect.get(object, key, receiver);
  },
  getPrototypeOf() { events.push('prototype'); return Iterator.prototype; }
});
console.log(Iterator.from(proxy) === proxy, events.join('/'));
let calls = 0;
function callableTarget() {}
callableTarget.next = function() { return { done: true }; };
const callable = new Proxy(callableTarget, {
  getPrototypeOf() { calls++; return Iterator.prototype; }
});
console.log(Iterator.from(callable) === callable, calls);
console.log(Iterator.prototype.isPrototypeOf(callable), callable instanceof Iterator, calls);
Object.setPrototypeOf(callableTarget, Iterator.prototype);
console.log(Iterator.from(callableTarget) === callableTarget);
"#;
    assert_eq!(
        console_output(source),
        [
            "true get:iterator/iterator:true/get:next/next/prototype",
            "true 1",
            "true true 3",
            "true",
        ]
    );
}

#[test]
// Expected abrupt-completion lines checked against the session's native V8 runtime.
fn iterator_from_propagates_prototype_trap_failures_after_next() {
    let source = r#"
const marker = {};
const events = [];
const target = {
  get next() { events.push('next'); return function() { return { done: true }; }; },
  get return() { events.push('return'); return function() { return {}; }; }
};
const proxy = new Proxy(target, {
  getPrototypeOf() { events.push('prototype'); throw marker; }
});
try { Iterator.from(proxy); }
catch (error) { console.log(error === marker, events.join('/')); }
const invalid = new Proxy({next() { return { done: true }; }}, {
  getPrototypeOf() { return 1; }
});
try { Iterator.from(invalid); }
catch (error) { console.log(error.constructor.name); }
const fixed = Object.preventExtensions({next() { return { done: true }; }});
const inconsistent = new Proxy(fixed, {getPrototypeOf() { return Iterator.prototype; }});
try { Iterator.from(inconsistent); }
catch (error) { console.log(error.constructor.name); }
let revocable;
revocable = Proxy.revocable({
  get next() { revocable.revoke(); return function() { return { done: true }; }; }
}, {});
try { Iterator.from(revocable.proxy); }
catch (error) { console.log(error.constructor.name); }
let prototypeCalls = 0;
const nextThrows = new Proxy({get next() { throw marker; }}, {
  getPrototypeOf() { prototypeCalls++; return Iterator.prototype; }
});
try { Iterator.from(nextThrows); }
catch (error) { console.log(error === marker, prototypeCalls); }
function callableTarget() {}
callableTarget.next = function() { return { done: true }; };
const callable = new Proxy(callableTarget, {getPrototypeOf() { throw marker; }});
try { Iterator.from(callable); }
catch (error) { console.log(error === marker); }
"#;
    assert_eq!(
        console_output(source),
        [
            "true next/prototype",
            "TypeError",
            "TypeError",
            "TypeError",
            "true 0",
            "true",
        ]
    );
}

#[test]
// Expected prototype-mutation lines checked against the session's native V8 runtime.
fn iterator_from_respects_changed_exotic_prototypes_and_excludes_self() {
    let source = r#"
const arrayIterator = [7].values();
Object.defineProperty(arrayIterator, 'next', {value: arrayIterator.next});
Object.setPrototypeOf(arrayIterator, null);
const arrayWrapper = Iterator.from(arrayIterator);
console.log(arrayWrapper !== arrayIterator, arrayWrapper.next().value, arrayWrapper.next().done);
const generator = (function*() { yield 9; })();
Object.defineProperty(generator, 'next', {value: generator.next});
Object.setPrototypeOf(generator, null);
const generatorWrapper = Iterator.from(generator);
console.log(generatorWrapper !== generator, generatorWrapper.next().value, generatorWrapper.next().done);
Object.defineProperty(Iterator.prototype, 'next', {
  configurable: true, value() { return { value: 11, done: false }; }
});
try {
  const wrapper = Iterator.from(Iterator.prototype);
  console.log(wrapper !== Iterator.prototype, wrapper.next().value);
} finally {
  delete Iterator.prototype.next;
}
const iterator = [13].values();
Object.defineProperty(Iterator, Symbol.hasInstance, {
  configurable: true, value() { throw 'not OrdinaryHasInstance'; }
});
try { console.log(Iterator.from(iterator) === iterator); }
finally { delete Iterator[Symbol.hasInstance]; }
"#;
    assert_eq!(
        console_output(source),
        ["true 7 true", "true 9 true", "true 11", "true",]
    );
}

#[test]
// Values checked against session V8; this native engine test also asserts labels and GC accounting.
fn iterator_from_retains_hook_and_prototype_labels_on_success_and_failure() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    // The public iterators, destinations and callbacks exist before the
    // labelled write. The later observation must retain its provenance.
    let cases = [
        (
            r#"
const child = Object.create(Iterator.prototype);
child.constructor = '__iterator_from_payload__';
child.constructor;
"#,
            Value::Int(17),
            Value::Int(17),
        ),
        (
            r#"
const target = {};
const proxy = new Proxy(target, {
  defineProperty(t,k,d) {Object.defineProperty(t,k,d); return false;}
});
const setter = Object.getOwnPropertyDescriptor(Iterator.prototype, Symbol.toStringTag).set;
try {setter.call(proxy, '__iterator_from_payload__');} catch (_) {}
target[Symbol.toStringTag];
"#,
            Value::str("classified-tag"),
            Value::str("classified-tag"),
        ),
        (
            r#"
const state = {value: 1};
const iterator = {next() {return {value: 17, done: false};}};
const method = function() {return iterator;};
const descriptor = Object.getOwnPropertyDescriptor(String.prototype, Symbol.iterator);
Object.defineProperty(String.prototype, Symbol.iterator, {
  configurable: true, get() {return state.value ? method : null;}
});
state.value = '__iterator_from_payload__';
let result;
try {result = Iterator.from('public').next().value;}
finally {Object.defineProperty(String.prototype, Symbol.iterator, descriptor);}
result;
"#,
            Value::Int(1),
            Value::Int(17),
        ),
        (
            r#"
const state = {value: 1};
const method = function() {return {next() {return {done: true};}};};
const descriptor = Object.getOwnPropertyDescriptor(String.prototype, Symbol.iterator);
Object.defineProperty(String.prototype, Symbol.iterator, {
  configurable: true, get() {return state.value ? method : null;}
});
state.value = '__iterator_from_payload__';
let result = 'missed';
try {Iterator.from('public');}
catch (error) {result = error.constructor.name;}
finally {Object.defineProperty(String.prototype, Symbol.iterator, descriptor);}
result;
"#,
            Value::Int(0),
            Value::str("TypeError"),
        ),
        (
            r#"
const state = {value: 1};
const iterator = {get next() {throw 'public';}};
const method = function() {return iterator;};
const descriptor = Object.getOwnPropertyDescriptor(String.prototype, Symbol.iterator);
Object.defineProperty(String.prototype, Symbol.iterator, {
  configurable: true, get() {return state.value ? method : null;}
});
state.value = '__iterator_from_payload__';
let result = 'missed';
try {Iterator.from('public');}
catch (error) {result = error;}
finally {Object.defineProperty(String.prototype, Symbol.iterator, descriptor);}
result;
"#,
            Value::Int(1),
            Value::str("public"),
        ),
        (
            r#"
const state = {value: 1};
const target = {next() {return {value: 19, done: false};}};
const proxy = new Proxy(target, {
  getPrototypeOf() {return state.value ? Iterator.prototype : null;}
});
state.value = '__iterator_from_payload__';
Iterator.from(proxy) === proxy;
"#,
            Value::Int(1),
            Value::Bool(true),
        ),
        (
            r#"
const state = {value: 1};
const target = {next() {return {value: 19, done: false};}};
const proxy = new Proxy(target, {
  getPrototypeOf() {return state.value ? Iterator.prototype : null;}
});
state.value = '__iterator_from_payload__';
Iterator.from(proxy).next().value;
"#,
            Value::Int(0),
            Value::Int(19),
        ),
        (
            r#"
const state = {value: 1};
function target() {}
target.next = function() {return {done: true};};
const proxy = new Proxy(target, {
  getPrototypeOf() {return state.value ? Iterator.prototype : null;}
});
state.value = '__iterator_from_payload__';
Iterator.from(proxy) === proxy;
"#,
            Value::Int(1),
            Value::Bool(true),
        ),
        (
            r#"
const state = {value: 1};
const target = {next() {return {done: true};}};
const proxy = new Proxy(target, {
  getPrototypeOf() {if (state.value) throw 'public'; return null;}
});
state.value = '__iterator_from_payload__';
let result = 'missed';
try {Iterator.from(proxy);}
catch (error) {result = error;}
result;
"#,
            Value::Int(1),
            Value::str("public"),
        ),
    ];
    const INPUT_REGISTER: u32 = 255;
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
        for (source, input, expected) in &cases {
            let tree = CanonicalEs2020Parser
                .parse_with_options(
                    ParserSource {
                        label: "iterator-from-provenance.js".into(),
                        text: (*source).into(),
                    },
                    ParseGoal::Script,
                    &ParserOptions::default(),
                )
                .expect("iterator provenance program parses");
            let mut module = lower_ir0_to_ir3(
                &Ir0Module::from_syntax_tree(tree, "iterator-from-provenance.js"),
                &LoweringContext::new("iterator-from", "iterator-decision", "iterator-policy"),
            )
            .expect("iterator provenance program lowers")
            .ir3;
            if let Some(main) = module.function_table.first_mut() {
                main.frame_size = main.frame_size.max(INPUT_REGISTER + 1);
            }
            let mut replacements = 0;
            for instruction in &mut module.instructions {
                if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
                    && module.constant_pool[pool_index as usize].as_str()
                        == Some("__iterator_from_payload__")
                {
                    *instruction = Ir3Instruction::Move {
                        dst,
                        src: INPUT_REGISTER,
                    };
                    replacements += 1;
                }
            }
            assert_eq!(replacements, 1, "only the later state write is labelled");
            for label in [Label::Public, Label::Secret] {
                for interval in [None, Some(1), Some(7)] {
                    let mut core = InterpreterCore::new(config.clone(), "iterator-from-provenance");
                    core.seed_register(INPUT_REGISTER, input.clone()).unwrap();
                    core.set_register_label(INPUT_REGISTER, label.clone())
                        .unwrap();
                    core.set_gc_stress_interval(interval);
                    let result = core.execute(&module).unwrap_or_else(|error| {
                        panic!("iterator provenance execution failed: {error}\n{source}")
                    });
                    assert_eq!(&result.value, expected, "{source}");
                    assert_eq!(result.completion_label, label, "{source}");
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes(),
                        "observation scopes must release their accounting: {source}"
                    );
                }
            }
        }
    }
}
