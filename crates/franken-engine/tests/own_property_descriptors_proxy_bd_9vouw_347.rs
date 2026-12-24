//! bd-9vouw.347: Object.getOwnPropertyDescriptors applies ToObject and
//! reads [[OwnPropertyKeys]] and each key's [[GetOwnProperty]] (ES2020
//! 19.1.2.9), so a Proxy's ownKeys and getOwnPropertyDescriptor traps run
//! in key order and the `Object.create(proto,
//! Object.getOwnPropertyDescriptors(p))` clone keeps a proxied object's
//! properties; it gave {} for a Proxy and refused primitives. Object.entries
//! and Object.values of a Proxy read each key's descriptor and then its
//! value before the next key (7.3.22); they read every descriptor first.
//! Node v22.2.0 gives this line.

#![forbid(unsafe_code)]

use frankenengine_engine::{
    HybridRouter, JsEngine, QuickJsInspiredNativeEngine, V8InspiredNativeEngine,
};

// Each consumer must use the same checked [[GetOwnProperty]] operation.
const ENUMERATION_CONSUMERS: [(&str, &str, &str); 7] = [
    ("JSON.stringify(Object.keys(proxy))", r#"["x"]"#, "[]"),
    ("JSON.stringify(Object.values(proxy))", "[7]", "[]"),
    (
        "JSON.stringify(Object.entries(proxy))",
        r#"[["x",7]]"#,
        "[]",
    ),
    ("JSON.stringify(proxy)", r#"{"x":7}"#, "{}"),
    (
        "JSON.stringify(Object.assign({}, proxy))",
        r#"{"x":7}"#,
        "{}",
    ),
    ("JSON.stringify({...proxy})", r#"{"x":7}"#, "{}"),
    (
        "(function () { var keys = []; for (var key in proxy) keys.push(key); return keys.join(','); })()",
        "x",
        "",
    ),
];

fn assert_native_enumeration(source: &str, expected: &str) {
    // These public engines are both Rust-native execution profiles. Retain
    // their ordinary containment budgets, including the smaller baseline one.
    for (profile, outcome) in [
        ("baseline", QuickJsInspiredNativeEngine.eval(source)),
        ("adaptive", V8InspiredNativeEngine.eval(source)),
    ] {
        let outcome =
            outcome.unwrap_or_else(|error| panic!("{profile} failed: {error}\nsource: {source}"));
        assert_eq!(outcome.value, expected, "{profile}\nsource: {source}");
    }
}

#[test]
fn enumeration_rejects_invalid_proxy_descriptors() {
    let cases = [
        r#"var target = Object.freeze({x: 1});
var proxy = new Proxy(target, {getOwnPropertyDescriptor() {return undefined;}});"#,
        r#"var target = Object.freeze({x: 1});
var proxy = new Proxy(target, {getOwnPropertyDescriptor() {
  return {value: 1, writable: false, enumerable: false, configurable: false};
}});"#,
        r#"var target = Object.preventExtensions({x: 1});
var proxy = new Proxy(target, {getOwnPropertyDescriptor() {return undefined;}});"#,
        r#"var proxy = new Proxy({}, {
  ownKeys() {return ['x'];},
  getOwnPropertyDescriptor() {return {enumerable: true, configurable: false};}
});"#,
        r#"var proxy = new Proxy({x: 1}, {getOwnPropertyDescriptor() {
  return {value: 1, get() {return 1;}, enumerable: true, configurable: true};
}});"#,
        r#"var proxy = new Proxy({x: 1}, {getOwnPropertyDescriptor() {
  return {get: 1, enumerable: true, configurable: true};
}});"#,
        r#"var target = Object.freeze({x: 1});
var inner = new Proxy(target, {getOwnPropertyDescriptor() {return undefined;}});
var proxy = new Proxy(inner, {});"#,
        r#"var target = {};
Object.defineProperty(target, 'x', {value: 1, writable: true, enumerable: true});
var proxy = new Proxy(target, {getOwnPropertyDescriptor() {
  return {value: 1, enumerable: true};
}});"#,
        r#"var target = Object.freeze({x: 1});
var proxy = new Proxy(target, {getOwnPropertyDescriptor() {
  return {writable: false, enumerable: true, configurable: false};
}});"#,
        r#"var target = {};
Object.defineProperty(target, 'x', {get() {return 1;}, enumerable: true});
var proxy = new Proxy(target, {getOwnPropertyDescriptor() {
  return {enumerable: true, configurable: false};
}});"#,
        r#"function descriptor() {}
descriptor.get = 1; descriptor.enumerable = true; descriptor.configurable = true;
var proxy = new Proxy({x: 7}, {getOwnPropertyDescriptor() {return descriptor;}});"#,
    ];
    for setup in cases {
        for operation in ENUMERATION_CONSUMERS
            .into_iter()
            .map(|(operation, _, _)| operation)
            .chain([
                "Object.getOwnPropertyDescriptor(proxy, 'x')",
                "Reflect.getOwnPropertyDescriptor(proxy, 'x')",
            ])
        {
            let source = format!(
                "{setup}\nvar result;\ntry {{ {operation}; result = 'accepted'; }} \
                 catch (error) {{ result = error.name; }}\nresult;"
            );
            assert_native_enumeration(&source, "TypeError");
        }
    }
}

#[test]
fn enumeration_preserves_legal_virtual_forwarded_and_missing_properties() {
    for (operation, present, missing) in ENUMERATION_CONSUMERS {
        for setup in [
            r#"var proxy = new Proxy({}, {
  ownKeys() {return ['x'];},
  getOwnPropertyDescriptor() {return {value: 99, enumerable: true, configurable: true};},
  get() {return 7;}
});"#,
            r#"var target = Object.freeze({x: 7});
var proxy = new Proxy(new Proxy(target, {}), {});"#,
            r#"function descriptor() {}
descriptor.value = 99; descriptor.enumerable = true; descriptor.configurable = true;
var proxy = new Proxy({x: 7}, {getOwnPropertyDescriptor() {return descriptor;}});"#,
        ] {
            assert_native_enumeration(&format!("{setup}\n{operation};"), present);
        }
        let callable = "function target() {} target.x = 7; \
                        var proxy = new Proxy(target, {});";
        let callable_result = if operation == "JSON.stringify(proxy)" {
            "undefined" // A callable itself is omitted by JSON serialization.
        } else {
            present
        };
        assert_native_enumeration(&format!("{callable}\n{operation};"), callable_result);
        for setup in [
            r#"var proxy = new Proxy({x: 7}, {getOwnPropertyDescriptor() {return undefined;}});"#,
            r#"var proxy = new Proxy({x: 7}, {getOwnPropertyDescriptor() {
  return {value: 99, enumerable: false, configurable: true};
}});"#,
        ] {
            assert_native_enumeration(&format!("{setup}\n{operation};"), missing);
        }
    }
}

#[test]
fn enumeration_reads_the_whole_descriptor_before_the_property_value() {
    let setup = r#"var log = [];
var fields = {enumerable: true, configurable: true, value: 9};
var proxy = new Proxy({x: 7}, {
  ownKeys() {log.push('ownKeys'); return ['x'];},
  getOwnPropertyDescriptor() {
    log.push('descriptor');
    return new Proxy(fields, {
      has(t, k) {log.push('has:' + k); return k in t;},
      get(t, k) {log.push('read:' + k); return t[k];}
    });
  },
  get(t, k) {log.push('value:' + k); return t[k];}
});"#;
    let descriptor_reads = "ownKeys|descriptor|has:enumerable|read:enumerable|\
                            has:configurable|read:configurable|has:value|read:value|\
                            has:writable|has:get|has:set";
    for (operation, result, value_read) in [
        ("Object.keys(proxy)", r#"["x"]"#, ""),
        ("Object.values(proxy)", "[7]", "|value:x"),
    ] {
        let source = format!(
            "{setup}\nvar result = {operation};\n\
             [JSON.stringify(result), log.join('|')].join(' ');"
        );
        assert_native_enumeration(&source, &format!("{result} {descriptor_reads}{value_read}"));
    }
}

#[test]
fn enumeration_propagates_descriptor_getter_failure_before_reading_a_value() {
    let setup = r#"var failure = {};
var reads = 0;
var proxy = new Proxy({x: 7}, {
  getOwnPropertyDescriptor() {
    return {enumerable: true, configurable: true, get value() {throw failure;}};
  },
  get(t, k) {if (k === 'x') reads++; return t[k];}
});"#;
    for (operation, _, _) in ENUMERATION_CONSUMERS {
        let source = format!(
            "{setup}\nvar result = 'missed';\ntry {{ {operation}; }} \
             catch (error) {{ result = error === failure ? 'same' : 'wrong'; }}\n\
             [result, reads].join(':');"
        );
        assert_native_enumeration(&source, "same:0");
    }
}

#[test]
fn enumeration_observes_descriptor_getter_effects_before_value_reads() {
    let setup = r#"var target = {x: 1};
var log = [];
var proxy = new Proxy(target, {
  getOwnPropertyDescriptor() {
    return {
      get enumerable() {log.push('enumerable'); return true;},
      get configurable() {log.push('configurable'); return true;},
      get value() {log.push('value'); target.x = 7; return 99;},
      get writable() {log.push('writable'); return true;}
    };
  },
  get(t, k) {if (k === 'x') log.push('read:x'); return t[k];}
});"#;
    for (index, (operation, present, _)) in ENUMERATION_CONSUMERS.into_iter().enumerate() {
        let source = format!(
            "{setup}\nvar result = {operation};\n\
             [result, target.x, log.join('|')].join('::');"
        );
        let value_read = if (1..=5).contains(&index) {
            "|read:x"
        } else {
            ""
        };
        assert_native_enumeration(
            &source,
            &format!("{present}::7::enumerable|configurable|value|writable{value_read}"),
        );
    }
}

#[test]
fn callable_proxy_enumeration_preserves_target_and_receiver() {
    let source = r#"var out = [];
var log = [];
function target() {} target.x = 7;
var handler = {
  ownKeys(t) {
    if (this !== handler || t !== target) throw new Error('wrong ownKeys target');
    log.push('keys'); return Reflect.ownKeys(t);
  },
  getOwnPropertyDescriptor(t, k) {
    if (this !== handler || t !== target) throw new Error('wrong descriptor target');
    log.push('descriptor:' + String(k)); return Reflect.getOwnPropertyDescriptor(t, k);
  },
  get(t, k, r) {
    if (this !== handler || t !== target || r !== proxy) throw new Error('wrong get receiver');
    log.push('get:' + String(k)); return Reflect.get(t, k, r);
  }
};
var proxy = new Proxy(target, handler);
function record(run) {
  log = [];
  out.push(JSON.stringify(run()), log.indexOf('keys') >= 0,
    log.indexOf('descriptor:x') >= 0, log.indexOf('get:x') >= 0);
}
record(function () {return Object.keys(proxy);});
record(function () {return Object.values(proxy);});
record(function () {return Object.entries(proxy);});
record(function () {return Object.assign({}, proxy);});
out.join(' ');"#;
    assert_native_enumeration(
        source,
        r#"["x"] true true false [7] true true true [["x",7]] true true true {"x":7} true true true"#,
    );
}

#[test]
fn callable_proxy_intrinsic_prototype_descriptors_are_checked() {
    for (source, expected) in [
        (
            r#"var out = []; var keys = 0;
function target() {}
var original = target.prototype;
var proxy = new Proxy(target, {
  ownKeys(t) {keys++; return Reflect.ownKeys(t);},
  getOwnPropertyDescriptor(t, k) {return Reflect.getOwnPropertyDescriptor(t, k);}
});
function record() {
  var d = Object.getOwnPropertyDescriptor(proxy, 'prototype');
  out.push([d.value === original, d.writable, d.enumerable, d.configurable].join(':'));
  out.push(JSON.stringify(Object.keys(proxy)));
}
record(); Object.freeze(target); record(); out.push(keys); out.join('|');"#,
            "true:true:false:false|[]|true:false:false:false|[]|2",
        ),
        (
            r#"var out = [];
function target() {} target.prototype = 7; Object.freeze(target);
for (var guess of [7, 8]) {
  var proxy = new Proxy(target, {
    ownKeys(t) {return Reflect.ownKeys(t);},
    getOwnPropertyDescriptor(t, k) {
      if (k === 'prototype') {
        return {value: guess, writable: false, enumerable: false, configurable: false};
      }
      return Reflect.getOwnPropertyDescriptor(t, k);
    }
  });
  try {Object.keys(proxy); out.push(Object.getOwnPropertyDescriptor(proxy, 'prototype').value);}
  catch (error) {out.push(error.name);}
}
out.join('|');"#,
            "7|TypeError",
        ),
    ] {
        assert_native_enumeration(source, expected);
    }
}

#[test]
fn class_proxy_prototype_descriptors_are_checked() {
    for (source, expected) in [
        (
            r#"class C{} var p=new Proxy(C,{getOwnPropertyDescriptor:function(t,k){return Reflect.getOwnPropertyDescriptor(t,k);}});var out=[];try{var d=Object.getOwnPropertyDescriptor(p,'prototype');out.push('ok:'+d.writable+':'+(d.value===C.prototype));}catch(e){out.push(e.name);}out.push(Object.getOwnPropertyDescriptor(C,'prototype').writable);out.join('|');"#,
            "ok:false:true|false",
        ),
        (
            r#"class C{} var p=new Proxy(C,{getOwnPropertyDescriptor:function(t,k){if(k==='prototype')return {value:17,writable:true,enumerable:false,configurable:false};return Reflect.getOwnPropertyDescriptor(t,k);}});var result='accepted';try{Object.keys(p);}catch(e){result=e.name;}result;"#,
            "TypeError",
        ),
    ] {
        assert_native_enumeration(source, expected);
    }
}

#[test]
fn class_prototypes_are_readonly_before_static_initialization() {
    assert_native_enumeration(
        r#"class Base {}
var Expression = class {};
class Derived extends Base {}
class Explicit { constructor() {} }
class Static { static writable = Object.getOwnPropertyDescriptor(this, 'prototype').writable; }
var out = [Static.writable];
for (var C of [Base, Expression, Derived, Explicit, Static]) {
  var original = C.prototype;
  var d = Object.getOwnPropertyDescriptor(C, 'prototype');
  out.push([d.writable, d.enumerable, d.configurable, new C() instanceof C].join(':'));
  C.prototype = {};
  out.push(C.prototype === original);
  try {(function () {'use strict'; C.prototype = {};})();}
  catch (error) {out.push(error.name);}
  out.push(Reflect.set(C, 'prototype', {}));
}
out.join('|');"#,
        "false|false:false:false:true|true|TypeError|false|false:false:false:true|true|TypeError|false|false:false:false:true|true|TypeError|false|false:false:false:true|true|TypeError|false|false:false:false:true|true|TypeError|false",
    );
}

#[test]
fn function_prototype_definitions_retain_attributes_and_instance_links() {
    assert_native_enumeration(
        r#"function F() {this.created = true;}
var first = new F(); var initial = F.prototype; var replacement = {tag: 9};
var out = [Object.getOwnPropertyDescriptor(F, 'prototype').writable];
out.push(Reflect.defineProperty(F, 'prototype', {value: replacement}));
out.push(F.prototype === replacement, new F().tag);
out.push(Object.getPrototypeOf(first) === initial);
out.push(Object.getPrototypeOf(new F()) === replacement);
Object.defineProperty(F, 'prototype', {writable: false});
out.push(Object.getOwnPropertyDescriptor(F, 'prototype').writable);
out.push(Object.getOwnPropertyDescriptor(new Proxy(F, {}), 'prototype').writable);
out.push(Reflect.set(F, 'prototype', {}));
F.prototype = {}; out.push(F.prototype === replacement);
try {(function () {'use strict'; F.prototype = {};})();}
catch (error) {out.push(error.name);}
out.push(Reflect.defineProperty(F, 'prototype', {value: replacement}));
out.push(Reflect.defineProperty(F, 'prototype', {value: {}}));
out.push(Reflect.defineProperty(F, 'prototype', {writable: true}));
out.push(Reflect.defineProperty(F, 'prototype', {enumerable: true}));
try {Object.defineProperty(F, 'prototype', {get() {return replacement;}});}
catch (error) {out.push(error.name);}
out.join('|');"#,
        "true|true|true|9|true|true|false|false|false|true|TypeError|true|false|false|false|TypeError",
    );
}

#[test]
fn class_prototype_proxy_writes_obey_the_target_descriptor() {
    assert_native_enumeration(
        r#"class C {} var original = C.prototype; var out = [];
var forwarded = new Proxy(C, {defineProperty(t, k, d) {return Reflect.defineProperty(t, k, d);}});
out.push(Reflect.defineProperty(forwarded, 'prototype', {value: original}));
out.push(Reflect.defineProperty(forwarded, 'prototype', {value: {}}));
try {Reflect.get(new Proxy(C, {get() {return {};}}), 'prototype');}
catch (error) {out.push(error.name);}
try {Reflect.set(new Proxy(C, {set() {return true;}}), 'prototype', {});}
catch (error) {out.push(error.name);}
try {Reflect.defineProperty(new Proxy(C, {defineProperty() {return true;}}), 'prototype', {value: {}});}
catch (error) {out.push(error.name);}
out.push(Reflect.set(new Proxy(C, {set() {return true;}}), 'prototype', original));
out.join('|');"#,
        "true|false|TypeError|TypeError|TypeError|true",
    );
}

#[test]
fn function_prototype_storage_preserves_ordinary_function_kinds() {
    for (source, expected) in [
        (
            r#"var out = [];
for (var F of [function ordinary() {}, function* generator() {}, Function('return 1;')]) {
  out.push(Object.getOwnPropertyDescriptor(F, 'prototype').writable);
  var replacement = {};
  out.push(Reflect.defineProperty(F, 'prototype', {value: replacement}));
  out.push(F.prototype === replacement);
}
var arrow = () => 0; arrow.prototype = 17;
var d = Object.getOwnPropertyDescriptor(arrow, 'prototype');
out.push([d.value, d.writable, d.enumerable, d.configurable].join(':'));
out.join('|');"#,
            "true|true|true|true|true|true|true|true|true|17:true:true:true",
        ),
        (
            r#"function F() {} var replacement = {tag: 3};
var proxy = new Proxy(F, {}); var out = [Reflect.set(proxy, 'prototype', replacement)];
out.push(F.prototype === replacement, new F().tag);
Object.defineProperties(F, {prototype: {value: {tag: 7}}}); out.push(new F().tag);
function G() {} var original = G.prototype;
Object.setPrototypeOf(G, F);
out.push(G.prototype === original, Reflect.get(G, 'prototype') === original);
out.join('|');"#,
            "true|true|3|7|true|true",
        ),
        (
            r#"'use strict'; function F() {} F.extra = 1;
var out = [Object.getOwnPropertyNames(F).join(',')];
Object.getOwnPropertyDescriptor(F, 'prototype');
out.push(Object.getOwnPropertyNames(F).join(','));
out.push(Reflect.ownKeys(new Proxy(F, {})).join(','));
out.join('|');"#,
            "length,name,prototype,extra|length,name,prototype,extra|length,name,prototype,extra",
        ),
    ] {
        assert_native_enumeration(source, expected);
    }
}

#[test]
fn builtin_proxy_prototype_descriptors_use_canonical_values() {
    for (source, expected) in [
        (
            r#"var out=[];
[Array,Object,Number,Boolean,String,RegExp,Function,Date].forEach(function(F) {
  var p=new Proxy(F,{});
  var d=Object.getOwnPropertyDescriptor(p,'prototype');
  out.push(typeof d+':'+(!!d&&d.value===F.prototype)+':'+(d&&d.writable)+':'+(d&&d.enumerable)+':'+(d&&d.configurable));
});
out.join('|');"#,
            "object:true:false:false:false|object:true:false:false:false|object:true:false:false:false|object:true:false:false:false|object:true:false:false:false|object:true:false:false:false|object:true:false:false:false|object:true:false:false:false",
        ),
        (
            r#"var out=[];
[Array,Object,Number,Boolean,String,RegExp,Function,Date].forEach(function(F) {
  var p=new Proxy(F,{getOwnPropertyDescriptor:function(t,k) {
    return Reflect.getOwnPropertyDescriptor(t,k);
  }});
  var d=Object.getOwnPropertyDescriptor(p,'prototype');
  out.push(typeof d+':'+(!!d&&d.value===F.prototype)+':'+(d&&d.writable)+':'+JSON.stringify(Object.keys(p)));
});
out.join('|');"#,
            "object:true:false:[]|object:true:false:[]|object:true:false:[]|object:true:false:[]|object:true:false:[]|object:true:false:[]|object:true:false:[]|object:true:false:[]",
        ),
    ] {
        assert_native_enumeration(source, expected);
    }
}

#[test]
fn frozen_builtin_constructor_proxies_keep_intrinsic_values_and_key_order() {
    assert_native_enumeration(
        r#"var out = []; Object.freeze(Function); Object.freeze(Date);
for (var C of [Function, Date]) {
  var proxy = new Proxy(C, {});
  var d = Object.getOwnPropertyDescriptor(proxy, 'prototype');
  out.push([C.name, typeof d.value, d.value === C.prototype, d.writable, d.enumerable, d.configurable].join(':'));
  out.push(Object.getOwnPropertyNames(proxy).join(','));
  var hidden = new Proxy(C, {getOwnPropertyDescriptor(t, k) {
    if (k === 'prototype') return undefined;
    return Reflect.getOwnPropertyDescriptor(t, k);
  }});
  try {Object.keys(hidden); out.push('accepted');} catch (error) {out.push(error.name);}
}
out.join('|');"#,
        "Function:function:true:false:false:false|length,name,prototype|TypeError|Date:object:true:false:false:false|length,name,prototype,now,parse,UTC|TypeError",
    );
}

/// A public descriptor guess against a frozen Secret value must retain that
/// provenance both when enumeration succeeds and when its TypeError is caught.
#[test]
fn enumeration_invariant_checks_preserve_labels_and_memory_accounting() {
    assert_descriptor_invariant_labels(false);
}

#[test]
fn callable_prototype_invariants_preserve_labels_and_memory_accounting() {
    assert_descriptor_invariant_labels(true);
}

fn assert_descriptor_invariant_labels(callable_target: bool) {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{
        CapabilityTag, Ir0Module, Ir3FunctionDesc, Ir3Instruction, RegRange,
    };
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "enumeration-labels.js".into(),
                text: "0;".into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap();
    let template = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "enumeration-labels.js"),
        &LoweringContext::new(
            "enumeration-trace",
            "enumeration-decision",
            "enumeration-policy",
        ),
    )
    .unwrap()
    .ir3;
    for property_label in [Label::Public, Label::Secret] {
        for guess in [7, 8] {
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
                let mut core = InterpreterCore::new(config, "enumeration-labels");
                let target = if callable_target {
                    Value::Function(1)
                } else {
                    Value::Object(core.alloc_object_with_prototype(None).unwrap())
                };
                let handler = core.alloc_object_with_prototype(None).unwrap();
                let descriptor = core.alloc_object_with_prototype(None).unwrap();
                for (name, value) in [
                    ("value", Value::Int(guess)),
                    ("writable", Value::Bool(false)),
                    ("enumerable", Value::Bool(!callable_target)),
                    ("configurable", Value::Bool(false)),
                ] {
                    core.set_object_property(descriptor, name.into(), value)
                        .unwrap();
                }
                core.set_object_property(handler, "0".into(), Value::Object(descriptor))
                    .unwrap();
                core.set_object_property(
                    handler,
                    "getOwnPropertyDescriptor".into(),
                    Value::Function(0),
                )
                .unwrap();
                for (register, value) in [
                    (0, target),
                    (1, Value::Object(handler)),
                    (2, Value::Int(7)),
                    (
                        3,
                        Value::str(if callable_target { "prototype" } else { "x" }),
                    ),
                    (9, Value::str("name")),
                ] {
                    core.seed_register(register, value).unwrap();
                }
                core.set_register_label(2, property_label.clone()).unwrap();
                if callable_target {
                    core.seed_register(6, Value::str("prototype")).unwrap();
                    core.seed_register(7, Value::str("value")).unwrap();
                }
                let mut module = template.clone();
                module.instructions = vec![
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:Proxy".into()),
                        args: RegRange { start: 0, count: 2 },
                        dst: 5,
                    },
                    Ir3Instruction::SetProperty {
                        obj: 0,
                        key: 3,
                        val: 2,
                    },
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:ObjectFreeze".into()),
                        args: RegRange { start: 0, count: 1 },
                        dst: 4,
                    },
                    Ir3Instruction::BeginTry {
                        catch_target: 9,
                        finally_target: None,
                    },
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:ObjectKeys".into()),
                        args: RegRange { start: 5, count: 1 },
                        dst: 8,
                    },
                    Ir3Instruction::EndTry,
                    Ir3Instruction::LoadInt { dst: 6, value: 0 },
                    Ir3Instruction::GetProperty {
                        obj: 8,
                        key: 6,
                        dst: 10,
                    },
                    Ir3Instruction::Return { value: 10 },
                    Ir3Instruction::EnterCatch { dst: 8 },
                    Ir3Instruction::GetProperty {
                        obj: 8,
                        key: 9,
                        dst: 10,
                    },
                    Ir3Instruction::Return { value: 10 },
                    // The trap's public descriptor is stored on its receiver.
                    Ir3Instruction::LoadThis { dst: 0 },
                    Ir3Instruction::LoadInt { dst: 1, value: 0 },
                    Ir3Instruction::GetProperty {
                        obj: 0,
                        key: 1,
                        dst: 2,
                    },
                    Ir3Instruction::Return { value: 2 },
                ];
                module.function_table = vec![Ir3FunctionDesc {
                    entry: 12,
                    arity: 2,
                    frame_size: 3,
                    name: Some("public_descriptor".into()),
                    is_generator: false,
                    rest_param_index: None,
                }];
                if callable_target {
                    module.instructions[4] = Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:ObjectGetOwnPropertyDescriptor".into()),
                        args: RegRange { start: 5, count: 2 },
                        dst: 8,
                    };
                    module.instructions[6] = Ir3Instruction::LoadInt { dst: 11, value: 0 };
                    module.instructions[7] = Ir3Instruction::GetProperty {
                        obj: 8,
                        key: 7,
                        dst: 10,
                    };
                    module.function_table.push(Ir3FunctionDesc {
                        entry: 16,
                        arity: 0,
                        frame_size: 1,
                        name: Some("target".into()),
                        is_generator: false,
                        rest_param_index: None,
                    });
                    module.instructions.extend([
                        Ir3Instruction::LoadInt { dst: 0, value: 0 },
                        Ir3Instruction::Return { value: 0 },
                    ]);
                }
                let result = core.execute(&module).unwrap();
                let expected = if guess != 7 {
                    Value::str("TypeError")
                } else if callable_target {
                    Value::Int(7)
                } else {
                    Value::str("x")
                };
                assert_eq!(result.value, expected, "guess={guess}");
                assert_eq!(result.completion_label, property_label, "guess={guess}");
                assert_eq!(core.get_register_label(5).unwrap(), &Label::Public);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes(),
                    "guess={guess}"
                );
            }
        }
    }
}

#[test]
fn own_property_descriptors_and_entries_follow_proxy_traps() {
    let source = r#"
var out = [];
var log = [];
var target = { a: 1, b: 2 };
Object.defineProperty(target, 'h', { value: 3, enumerable: false });
var proxy = new Proxy(target, {
  ownKeys: function (t) { log.push('ownKeys'); return Reflect.ownKeys(t); },
  getOwnPropertyDescriptor: function (t, k) { log.push('gopd:' + String(k)); return Reflect.getOwnPropertyDescriptor(t, k); },
  get: function (t, k, r) { log.push('get:' + String(k)); return Reflect.get(t, k, r); }
});
var descs = Object.getOwnPropertyDescriptors(proxy);
out.push(log.join('|'), Object.keys(descs).join(','), descs.h.enumerable);
log.length = 0;
out.push(JSON.stringify(Object.entries(proxy)), log.join('|'));
log.length = 0;
out.push(JSON.stringify(Object.values(proxy)), log.join('|'));
out.push(JSON.stringify(Object.getOwnPropertyDescriptors(true)), JSON.stringify(Object.getOwnPropertyDescriptors(3)));
var sd = Object.getOwnPropertyDescriptors('ab');
out.push(Object.keys(sd).join(','), sd[0].value, sd[0].writable, sd.length.value, sd.length.enumerable);
out.push(Object.getOwnPropertySymbols(Object.getOwnPropertyDescriptors(Symbol('s'))).length);
try { Object.getOwnPropertyDescriptors(null); out.push('no'); } catch (e) { out.push(e.constructor.name); }
var clone = Object.create(Object.getPrototypeOf(proxy), Object.getOwnPropertyDescriptors(proxy));
out.push(clone.a + clone.b + clone.h);
console.log(out.join(' '));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"));
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "ownKeys|gopd:a|gopd:b|gopd:h a,b,h false [[\"a\",1],[\"b\",2]] \
             ownKeys|gopd:a|get:a|gopd:b|get:b|gopd:h [1,2] \
             ownKeys|gopd:a|get:a|gopd:b|get:b|gopd:h {} {} 0,1,length a false 2 false 0 TypeError 6"
        ]
    );
}

#[test]
fn define_property_invariant_checks_preserve_labels_and_memory_accounting() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{
        CapabilityTag, Ir0Module, Ir3FunctionDesc, Ir3Instruction, RegRange,
    };
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "define-property-labels.js".into(),
                text: "0;".into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap();
    let template = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "define-property-labels.js"),
        &LoweringContext::new(
            "define-property-trace",
            "define-property-decision",
            "define-property-policy",
        ),
    )
    .unwrap()
    .ir3;

    for reflect in [false, true] {
        for property_label in [Label::Public, Label::Secret] {
            for guess in [7, 8] {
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
                    let mut core = InterpreterCore::new(config, "define-property-labels");
                    let target = core.alloc_object_with_prototype(None).unwrap();
                    let handler = core.alloc_object_with_prototype(None).unwrap();
                    let descriptor = core.alloc_object_with_prototype(None).unwrap();
                    for (name, value) in [
                        ("value", Value::Int(guess)),
                        ("writable", Value::Bool(false)),
                        ("enumerable", Value::Bool(true)),
                        ("configurable", Value::Bool(false)),
                    ] {
                        core.set_object_property(descriptor, name.into(), value)
                            .unwrap();
                    }
                    core.set_object_property(handler, "defineProperty".into(), Value::Function(0))
                        .unwrap();
                    for (register, value) in [
                        (0, Value::Object(target)),
                        (1, Value::Object(handler)),
                        (2, Value::Int(7)),
                        (3, Value::str("x")),
                        (6, Value::str("x")),
                        (7, Value::Object(descriptor)),
                        (9, Value::str("name")),
                    ] {
                        core.seed_register(register, value).unwrap();
                    }
                    core.set_register_label(2, property_label.clone()).unwrap();
                    let mut module = template.clone();
                    module.instructions = vec![
                        Ir3Instruction::HostCall {
                            capability: CapabilityTag("builtin:Proxy".into()),
                            args: RegRange { start: 0, count: 2 },
                            dst: 5,
                        },
                        Ir3Instruction::SetProperty {
                            obj: 0,
                            key: 3,
                            val: 2,
                        },
                        Ir3Instruction::HostCall {
                            capability: CapabilityTag("builtin:ObjectFreeze".into()),
                            args: RegRange { start: 0, count: 1 },
                            dst: 4,
                        },
                        Ir3Instruction::BeginTry {
                            catch_target: 7,
                            finally_target: None,
                        },
                        Ir3Instruction::HostCall {
                            capability: CapabilityTag(if reflect {
                                "builtin:ReflectDefineProperty".into()
                            } else {
                                "builtin:ObjectDefineProperty".into()
                            }),
                            args: RegRange { start: 5, count: 3 },
                            dst: 8,
                        },
                        Ir3Instruction::EndTry,
                        Ir3Instruction::Return { value: 8 },
                        Ir3Instruction::EnterCatch { dst: 8 },
                        Ir3Instruction::GetProperty {
                            obj: 8,
                            key: 9,
                            dst: 10,
                        },
                        Ir3Instruction::Return { value: 10 },
                        // defineProperty trap always returns true; invariant check
                        // compares guess against frozen Secret target value 7.
                        Ir3Instruction::LoadBool {
                            dst: 0,
                            value: true,
                        },
                        Ir3Instruction::Return { value: 0 },
                    ];
                    module.function_table = vec![Ir3FunctionDesc {
                        entry: 10,
                        arity: 3,
                        frame_size: 3,
                        name: Some("always_true".into()),
                        is_generator: false,
                        rest_param_index: None,
                    }];

                    let result = core.execute(&module).unwrap();
                    if guess != 7 {
                        assert_eq!(
                            result.value,
                            Value::str("TypeError"),
                            "reflect={reflect}, guess={guess}"
                        );
                    } else if reflect {
                        assert_eq!(
                            result.value,
                            Value::Bool(true),
                            "reflect={reflect}, guess={guess}"
                        );
                    } else {
                        assert!(
                            matches!(result.value, Value::Object(_)),
                            "reflect={reflect}, guess={guess}, got={:?}",
                            result.value
                        );
                    }
                    // `Object.defineProperty` returns its public argument whenever
                    // it returns at all. A refusal is what depends on the value.
                    let expected_label = if reflect || guess != 7 {
                        property_label.clone()
                    } else {
                        Label::Public
                    };
                    assert_eq!(
                        result.completion_label, expected_label,
                        "reflect={reflect}, guess={guess}"
                    );
                    assert_eq!(core.get_register_label(5).unwrap(), &Label::Public);
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes(),
                        "reflect={reflect}, guess={guess}"
                    );
                }
            }
        }
    }
}

#[test]
fn is_frozen_proxy_invariant_checks_preserve_labels_and_memory_accounting() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{
        CapabilityTag, Ir0Module, Ir3FunctionDesc, Ir3Instruction, RegRange,
    };
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "is-frozen-proxy-labels.js".into(),
                text: "0;".into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap();
    let template = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "is-frozen-proxy-labels.js"),
        &LoweringContext::new(
            "is-frozen-proxy-trace",
            "is-frozen-proxy-decision",
            "is-frozen-proxy-policy",
        ),
    )
    .unwrap()
    .ir3;

    // Property "a" is frozen with `property_label` (observed first by
    // proxy_test_integrity_level); property "b" is Public and fails its
    // descriptor invariant when guess != 9. The earlier Secret observation on
    // "a" must still propagate onto the caught TypeError from "b".
    for property_label in [Label::Public, Label::Secret] {
        for guess in [9, 10] {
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
                let mut core = InterpreterCore::new(config, "is-frozen-proxy-labels");
                let target = core.alloc_object_with_prototype(None).unwrap();
                let handler = core.alloc_object_with_prototype(None).unwrap();
                let desc_a = core.alloc_object_with_prototype(None).unwrap();
                let desc_b = core.alloc_object_with_prototype(None).unwrap();
                for (desc, value) in [(desc_a, 7), (desc_b, guess)] {
                    for (name, field) in [
                        ("value", Value::Int(value)),
                        ("writable", Value::Bool(false)),
                        ("enumerable", Value::Bool(true)),
                        ("configurable", Value::Bool(false)),
                    ] {
                        core.set_object_property(desc, name.into(), field).unwrap();
                    }
                }
                core.set_object_property(handler, "a".into(), Value::Object(desc_a))
                    .unwrap();
                core.set_object_property(handler, "b".into(), Value::Object(desc_b))
                    .unwrap();
                core.set_object_property(
                    handler,
                    "getOwnPropertyDescriptor".into(),
                    Value::Function(0),
                )
                .unwrap();
                for (register, value) in [
                    (0, Value::Object(target)),
                    (1, Value::Object(handler)),
                    (2, Value::Int(7)),
                    (3, Value::str("a")),
                    (6, Value::Int(9)),
                    (7, Value::str("b")),
                    (9, Value::str("name")),
                ] {
                    core.seed_register(register, value).unwrap();
                }
                core.set_register_label(2, property_label.clone()).unwrap();
                let mut module = template.clone();
                module.instructions = vec![
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:Proxy".into()),
                        args: RegRange { start: 0, count: 2 },
                        dst: 5,
                    },
                    Ir3Instruction::SetProperty {
                        obj: 0,
                        key: 3,
                        val: 2,
                    },
                    Ir3Instruction::SetProperty {
                        obj: 0,
                        key: 7,
                        val: 6,
                    },
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:ObjectFreeze".into()),
                        args: RegRange { start: 0, count: 1 },
                        dst: 4,
                    },
                    Ir3Instruction::BeginTry {
                        catch_target: 8,
                        finally_target: None,
                    },
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag("builtin:ObjectIsFrozen".into()),
                        args: RegRange { start: 5, count: 1 },
                        dst: 8,
                    },
                    Ir3Instruction::EndTry,
                    Ir3Instruction::Return { value: 8 },
                    Ir3Instruction::EnterCatch { dst: 8 },
                    Ir3Instruction::GetProperty {
                        obj: 8,
                        key: 9,
                        dst: 10,
                    },
                    Ir3Instruction::Return { value: 10 },
                    // getOwnPropertyDescriptor(target, key) -> this[key]
                    Ir3Instruction::LoadThis { dst: 2 },
                    Ir3Instruction::GetProperty {
                        obj: 2,
                        key: 1,
                        dst: 3,
                    },
                    Ir3Instruction::Return { value: 3 },
                ];
                module.function_table = vec![Ir3FunctionDesc {
                    entry: 11,
                    arity: 2,
                    frame_size: 4,
                    name: Some("descriptor_by_key".into()),
                    is_generator: false,
                    rest_param_index: None,
                }];

                let result = core.execute(&module).unwrap();
                let expected = if guess != 9 {
                    Value::str("TypeError")
                } else {
                    Value::Bool(true)
                };
                assert_eq!(result.value, expected, "guess={guess}");
                assert_eq!(result.completion_label, property_label, "guess={guess}");
                assert_eq!(core.get_register_label(5).unwrap(), &Label::Public);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes(),
                    "guess={guess}"
                );
            }
        }
    }
}

fn execute_js_with_labeled_marker(
    source: &str,
    marker_value: frankenengine_engine::baseline_interpreter::Value,
    marker_label: frankenengine_engine::ifc_artifacts::Label,
) -> Vec<(
    frankenengine_engine::baseline_interpreter::Value,
    frankenengine_engine::ifc_artifacts::Label,
)> {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "ifc-error-path.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap();
    let template = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "ifc-error-path.js"),
        &LoweringContext::new(
            "ifc-error-path-trace",
            "ifc-error-path-decision",
            "ifc-error-path-policy",
        ),
    )
    .unwrap()
    .ir3;
    let pool_index = template
        .constant_pool
        .iter()
        .position(|text| text == "label-marker")
        .expect("source must contain unique label-marker literal") as u32;

    let mut outcomes = Vec::new();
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
        let input_register = config.max_registers - 1;
        let mut module = template.clone();
        let mut replacements = 0usize;
        for instruction in &mut module.instructions {
            if let Ir3Instruction::LoadStr {
                dst,
                pool_index: idx,
            } = instruction
                && *idx == pool_index
            {
                *instruction = Ir3Instruction::Move {
                    dst: *dst,
                    src: input_register,
                };
                replacements += 1;
            }
        }
        assert_eq!(replacements, 1, "expected exactly one label-marker literal");
        let mut core = InterpreterCore::new(config, "ifc-error-path");
        core.seed_register(input_register, marker_value.clone())
            .unwrap();
        core.set_register_label(input_register, marker_label.clone())
            .unwrap();
        let result = core.execute(&module).unwrap();
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        outcomes.push((result.value, result.completion_label));
    }
    outcomes
}

#[test]
fn define_property_and_descriptor_parse_error_paths_preserve_labels() {
    use frankenengine_engine::baseline_interpreter::Value;
    use frankenengine_engine::ifc_artifacts::Label;

    let cases = [
        (
            "defineProperty_rejected_on_frozen",
            "var o = Object.freeze({ x: 7 }); var out = 'ok'; \
             try { Object.defineProperty(o, 'x', { value: 'label-marker' }); } \
             catch (e) { out = e.name; } out;",
            Value::Int(8),
            Value::str("TypeError"),
        ),
        (
            "descriptor_parse_invalid_getter_after_secret_enumerable",
            "var out = 'ok'; \
             try { Object.defineProperty({}, 'x', { enumerable: 'label-marker', get: 123 }); } \
             catch (e) { out = e.name; } out;",
            Value::Bool(true),
            Value::str("TypeError"),
        ),
        (
            "defineProperties_rejected_on_frozen",
            "var o = Object.freeze({ x: 7 }); var out = 'ok'; \
             try { Object.defineProperties(o, { x: { value: 'label-marker', enumerable: true } }); } \
             catch (e) { out = e.name; } out;",
            Value::Int(8),
            Value::str("TypeError"),
        ),
    ];

    for (name, source, marker_value, expected_value) in cases {
        for label in [Label::Public, Label::Secret] {
            for (value, completion_label) in
                execute_js_with_labeled_marker(source, marker_value.clone(), label.clone())
            {
                assert_eq!(value, expected_value, "case={name}, label={label:?}");
                assert_eq!(
                    completion_label, label,
                    "case={name} dropped label on error path"
                );
            }
        }
    }
}

#[test]
fn get_own_property_descriptors_and_proxy_entries_error_paths_preserve_labels() {
    use frankenengine_engine::baseline_interpreter::Value;
    use frankenengine_engine::ifc_artifacts::Label;

    let cases = [
        (
            "getOwnPropertyDescriptors_proxy_throw_after_secret_key",
            "var target = { a: 'label-marker', b: 1 }; \
             var proxy = new Proxy(target, { \
               getOwnPropertyDescriptor: function(t, k) { \
                 if (k === 'b') throw new TypeError('probe'); \
                 return Reflect.getOwnPropertyDescriptor(t, k); \
               } \
             }); \
             var out = 'ok'; \
             try { Object.getOwnPropertyDescriptors(proxy); } catch (e) { out = e.name; } out;",
        ),
        (
            "object_entries_proxy_throw_after_secret_key",
            "var target = { a: 'label-marker', b: 1 }; \
             var proxy = new Proxy(target, { \
               get: function(t, k, r) { \
                 if (k === 'b') throw new TypeError('probe'); \
                 return Reflect.get(t, k, r); \
               } \
             }); \
             var out = 'ok'; \
             try { Object.entries(proxy); } catch (e) { out = e.name; } out;",
        ),
    ];

    for (name, source) in cases {
        for label in [Label::Public, Label::Secret] {
            for (value, completion_label) in
                execute_js_with_labeled_marker(source, Value::Int(42), label.clone())
            {
                assert_eq!(value, Value::str("TypeError"), "case={name}");
                assert_eq!(
                    completion_label, label,
                    "case={name} dropped label on error path"
                );
            }
        }
    }
}

#[test]
fn regexp_flags_and_resizable_array_buffer_error_paths_preserve_labels() {
    use frankenengine_engine::baseline_interpreter::Value;
    use frankenengine_engine::ifc_artifacts::Label;

    let cases = [
        (
            "regexp_flags_getter_throw_after_secret_flag",
            "var flagsGetter = Object.getOwnPropertyDescriptor(RegExp.prototype, 'flags').get; \
             var obj = { global: 'label-marker' }; \
             Object.defineProperty(obj, 'ignoreCase', { get: function() { throw new TypeError('probe'); } }); \
             var out = 'ok'; \
             try { flagsGetter.call(obj); } catch (e) { out = e.name; } out;",
            Value::Bool(true),
            Value::str("TypeError"),
        ),
        (
            "array_buffer_ctor_range_error_on_secret_length",
            "var out = 'ok'; \
             try { new ArrayBuffer('label-marker', { maxByteLength: 4 }); } \
             catch (e) { out = e.name; } out;",
            Value::Int(8),
            Value::str("RangeError"),
        ),
        (
            "array_buffer_resize_range_error_on_secret_length",
            "var ab = new ArrayBuffer(2, { maxByteLength: 4 }); var out = 'ok'; \
             try { ab.resize('label-marker'); } catch (e) { out = e.name; } out;",
            Value::Int(8),
            Value::str("RangeError"),
        ),
        (
            "array_buffer_transfer_range_error_on_secret_length",
            "var ab = new ArrayBuffer(2, { maxByteLength: 4 }); var out = 'ok'; \
             try { ab.transfer('label-marker'); } catch (e) { out = e.name; } out;",
            Value::Int(8),
            Value::str("RangeError"),
        ),
        (
            "shared_array_buffer_grow_fixed_length_type_error_preserves_label",
            "var sab = new SharedArrayBuffer('label-marker'); var out = 'ok'; \
             try { sab.grow(8); } catch (e) { out = e.name; } out;",
            Value::Int(4),
            Value::str("TypeError"),
        ),
        (
            "shared_array_buffer_grow_range_error_on_secret_length",
            "var sab = new SharedArrayBuffer(2, { maxByteLength: 4 }); var out = 'ok'; \
             try { sab.grow('label-marker'); } catch (e) { out = e.name; } out;",
            Value::Int(8),
            Value::str("RangeError"),
        ),
    ];

    for (name, source, marker_value, expected_value) in cases {
        for label in [Label::Public, Label::Secret] {
            for (value, completion_label) in
                execute_js_with_labeled_marker(source, marker_value.clone(), label.clone())
            {
                assert_eq!(value, expected_value, "case={name}, label={label:?}");
                assert_eq!(
                    completion_label, label,
                    "case={name} dropped label on error path"
                );
            }
        }
    }
}

#[test]
fn error_constructor_conversion_and_array_generic_error_paths_preserve_labels() {
    use frankenengine_engine::baseline_interpreter::Value;
    use frankenengine_engine::ifc_artifacts::Label;

    let cases = [(
        "error_ctor_symbol_conversion_throw",
        "var s = Symbol('label-marker'); var out = 'ok'; \
             try { new Error(s); } catch (e) { out = e.name; } out;",
        Value::str("secret-desc"),
    )];

    for (name, source, marker_value) in cases {
        for label in [Label::Public, Label::Secret] {
            for (value, completion_label) in
                execute_js_with_labeled_marker(source, marker_value.clone(), label.clone())
            {
                assert_eq!(value, Value::str("TypeError"), "case={name}");
                assert_eq!(
                    completion_label, label,
                    "case={name} dropped label on error path"
                );
            }
        }
    }

    // This getter throws whatever the element before it holds, so its error
    // tells nothing about that element.
    let unrelated = [
        (
            "array_reduce_getter_throw_after_secret_element",
            "var a = ['label-marker']; \
             Object.defineProperty(a, 1, { enumerable: true, get: function() { throw new TypeError('probe'); } }); \
             var out = 'ok'; \
             try { a.reduce(function(acc, v) { return acc + v; }, 0); } catch (e) { out = e.name; } out;",
            Value::Int(7),
        ),
        (
            "array_map_getter_throw_after_secret_element",
            "var a = ['label-marker']; \
             Object.defineProperty(a, 1, { enumerable: true, get: function() { throw new TypeError('probe'); } }); \
             var out = 'ok'; \
             try { a.map(function(v) { return v; }); } catch (e) { out = e.name; } out;",
            Value::Int(7),
        ),
        (
            "array_flat_getter_throw_after_secret_element",
            "var a = ['label-marker']; \
             Object.defineProperty(a, 1, { enumerable: true, get: function() { throw new TypeError('probe'); } }); \
             var out = 'ok'; \
             try { a.flat(); } catch (e) { out = e.name; } out;",
            Value::Int(7),
        ),
    ];
    for (name, source, marker_value) in unrelated {
        for label in [Label::Public, Label::Secret] {
            for (value, completion_label) in
                execute_js_with_labeled_marker(source, marker_value.clone(), label.clone())
            {
                assert_eq!(value, Value::str("TypeError"), "case={name}");
                assert_eq!(completion_label, Label::Public, "case={name}");
            }
        }
    }
}
