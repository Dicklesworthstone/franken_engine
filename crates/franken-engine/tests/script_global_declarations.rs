//! Classic Script declarations use the realm's global object record. Lexical
//! declarations, modules, and function locals keep their own environments.

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::InterpreterError;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::runtime_config::RuntimeConfig;

/// Generated code is allowed: one case is about the names it declares.
fn run(source: &str, goal: ParseGoal) -> Result<Vec<String>, OrchestratorError> {
    let package = ExtensionPackage {
        extension_id: "script-global-declarations".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    let mut runtime_config = RuntimeConfig::default();
    runtime_config.guardplane.allow_generated_code = true;
    ExecutionOrchestrator::new_with_runtime_config(
        OrchestratorConfig {
            parse_goal: goal,
            ..OrchestratorConfig::default()
        },
        runtime_config,
    )
    .execute(&package)
    .map(|result| {
        result
            .console_output
            .into_iter()
            .map(|line| line.message)
            .collect()
    })
}

fn is_native_type_error(error: &OrchestratorError) -> bool {
    matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::TypeError { .. })
    )
}

#[track_caller]
fn assert_script_output(source: &str, expected: &[&str]) {
    let actual = run(source, ParseGoal::Script).expect("Script failed");
    assert_eq!(actual, expected);
}

#[test]
fn script_var_and_function_declarations_create_ordinary_global_properties() {
    assert_script_output(
        r#"
console.log(typeof declaredFunction, globalThis.declaredFunction === declaredFunction, globalThis.declaredVar);
var declaredVar = 12;
function declaredFunction() { return declaredVar; }
let lexicalLet = 1;
const lexicalConst = 2;
class LexicalClass {}
const vd = Object.getOwnPropertyDescriptor(globalThis, 'declaredVar');
const fd = Object.getOwnPropertyDescriptor(globalThis, 'declaredFunction');
console.log(globalThis.declaredVar, declaredFunction(), vd.value, vd.writable, vd.enumerable, vd.configurable, 'get' in vd);
console.log(fd.value === declaredFunction, fd.writable, fd.enumerable, fd.configurable, 'get' in fd);
console.log(Object.hasOwn(globalThis, 'lexicalLet'), Object.hasOwn(globalThis, 'lexicalConst'), Object.hasOwn(globalThis, 'LexicalClass'));
console.log(delete globalThis.declaredVar, delete globalThis.declaredFunction);
"#,
        &[
            "function true undefined",
            "12 12 12 true true false false",
            "true true true false false",
            "false false false",
            "false false",
        ],
    );
}

#[test]
fn global_object_and_identifier_writes_are_shared_through_nested_closures() {
    assert_script_output(
        r#"
var counter = 1;
function readCounter() { return counter; }
function makeIncrementer() { return function() { return counter++; }; }
const increment = makeIncrementer();
globalThis.counter = 4;
console.log(counter, readCounter(), increment(), counter, globalThis.counter);
counter += 3;
console.log(globalThis.counter, readCounter());
globalThis.readCounter = function() { return 'replacement'; };
console.log(readCounter());
"#,
        &["4 4 4 5 5", "8 8", "replacement"],
    );
}

#[test]
fn same_named_block_functions_share_one_global_declaration() {
    assert_script_output(
        r#"
console.log(typeof repeated);
try {
    missingDeclaration;
    function repeated() { return 1; }
} catch (error) { console.log(error.name); }
try {
    function repeated() { return 2; }
    console.log(repeated(), globalThis.repeated === repeated);
} catch (error) { console.log(error.name); }
console.log('after');
"#,
        &["undefined", "ReferenceError", "2 true", "after"],
    );
}

#[test]
fn block_vars_hoist_and_shadowed_locals_do_not_alias_global_properties() {
    assert_script_output(
        r#"
console.log(Object.hasOwn(globalThis, 'blockVar'), globalThis.blockVar);
if (true) { var blockVar = 7; }
var shadow = 1;
function localCapture() { let shadow = 20; return () => ++shadow; }
const local = localCapture();
{ let shadow = 30; console.log(shadow); }
console.log(local(), local(), shadow, globalThis.shadow, blockVar);
var shadow;
console.log(shadow, globalThis.shadow);
"#,
        &["true undefined", "30", "21 22 1 1 7", "1 1"],
    );
}

#[test]
fn global_assignments_observe_property_descriptors_and_strict_functions() {
    assert_script_output(
        r#"
var protectedGlobal = 3;
Object.defineProperty(globalThis, 'protectedGlobal', { writable: false });
protectedGlobal = 8;
console.log(protectedGlobal, globalThis.protectedGlobal);
function strictWriter() { 'use strict'; protectedGlobal = 9; }
try { strictWriter(); } catch (error) { console.log(error.name); }
console.log(protectedGlobal, globalThis.protectedGlobal);
var undefined = 7;
console.log(undefined, globalThis.undefined);
"#,
        &["3 3", "TypeError", "3 3", "undefined undefined"],
    );
}

#[test]
fn module_var_and_function_bindings_remain_private() {
    let source = r#"
var moduleVar = 3;
function moduleFunction() { return moduleVar; }
console.log(moduleFunction(), Object.hasOwn(globalThis, 'moduleVar'), Object.hasOwn(globalThis, 'moduleFunction'));
"#;
    assert_eq!(run(source, ParseGoal::Module).unwrap(), ["3 false false"]);
}

#[test]
fn a_function_cannot_replace_a_restricted_global_property() {
    // ES GlobalDeclarationInstantiation throws TypeError when
    // CanDeclareGlobalFunction is false (Node's vm adapter differs here).
    let error = run("function Infinity() {}", ParseGoal::Script)
        .expect_err("a nonconfigurable, nonwritable global rejects a function declaration");
    assert!(error.to_string().contains("TypeError"), "{error}");
}

#[test]
fn top_level_script_lexical_declarations_reject_restricted_globals_bd_9vouw_296() {
    // ES2020 §15.1.11 GlobalDeclarationInstantiation Step 5
    // (HasRestrictedGlobalProperty): script top-level `let`/`const`/`class`
    // colliding with non-configurable `undefined`/`NaN`/`Infinity` must throw
    // SyntaxError before any statement executes.
    for source in [
        "let NaN = 1;",
        "const Infinity = 2;",
        "class undefined {}",
        "const [NaN] = [1];",
        "let { a: Infinity } = { a: 2 };",
        "'use strict'; let NaN = 1;",
        "console.log('should-not-run'); let NaN = 1;",
        "function Infinity() {} let NaN = 1;",
    ] {
        let error = run(source, ParseGoal::Script)
            .expect_err(&format!("restricted global lexical must fail: {source}"));
        assert!(
            error.to_string().contains("SyntaxError"),
            "expected SyntaxError for {source:?}, got: {error}"
        );
    }

    // Configurable global properties, block/loop/switch/try/catch/finally/function
    // scopes, and ESM modules remain allowed.
    assert_script_output(
        r#"
let Math = 1;
{ let NaN = 2; console.log(Math, NaN); }
for (let NaN = 0; NaN < 1; NaN++) { console.log(NaN); }
for (let Infinity of [3]) { console.log(Infinity); }
for (const [Infinity] of [[5]]) { console.log(Infinity); }
for (let NaN in { k: 1 }) { console.log(NaN); }
switch (1) { case 1: const Infinity = 6; console.log(Infinity); break; }
try { let NaN = 7; console.log(NaN); throw { a: 8 }; } catch ({ a: Infinity }) { console.log(Infinity); } finally { const undefined = 9; console.log(undefined); }
try { throw 10; } catch (undefined) { console.log(undefined); }
function local() { let undefined = 4; return undefined; }
console.log(local(), NaN !== NaN, Infinity === 1 / 0, typeof undefined);
"#,
        &[
            "1 2",
            "0",
            "3",
            "5",
            "k",
            "6",
            "7",
            "8",
            "9",
            "10",
            "4 true true undefined",
        ],
    );
    assert_eq!(
        run(
            "let NaN = 1; const Infinity = 2; class undefined {}; console.log(NaN, Infinity, typeof undefined);",
            ParseGoal::Module,
        )
        .expect("ESM module lexical bindings may shadow immutable global names"),
        ["1 2 function"]
    );
}

#[test]
fn script_declarations_of_materialized_globals_use_the_object_record() {
    assert_script_output(
        r#"
var Date;
var Math;
var Promise;
console.log(Date === globalThis.Date, Math === globalThis.Math, Promise === globalThis.Promise);
console.log(new Date(0).constructor === Date, Date.prototype.constructor === Date);
function readMaterializedGlobals() { return [Date, Math, Promise]; }
globalThis.Date = 10;
globalThis.Math = 20;
globalThis.Promise = 30;
console.log(Date, Math, Promise, readMaterializedGlobals().join(','));
Date = 40;
console.log(globalThis.Date, readMaterializedGlobals().join(','));
"#,
        &[
            "true true true",
            "true true",
            "10 20 30 10,20,30",
            "40 40,20,30",
        ],
    );
}

#[test]
fn live_globals_sloppy_calls_use_the_realm_even_when_global_this_is_shadowed() {
    assert_script_output(
        r#"
const original = globalThis;
function make(globalThis) {
    return function () { return [this === original, globalThis.tag].join(':') };
}
const f = make({tag:12});
console.log(f(), f.call(null), f.apply(undefined, []), f.call({}));
function plain(){return this === original}
const bound = plain.bind(null);
globalThis = {tag:88};
console.log(plain(), bound(), Reflect.apply(plain, undefined, []));
function* gen(){yield this === original}
async function asyncRead(){console.log(this === original)}
console.log(gen().next().value);
asyncRead();
function strict(){'use strict'; return this}
console.log(strict() === undefined, strict.call(null) === null, strict.call(7) === 7);
function boxed(){return typeof this + ':' + this.valueOf()}
console.log(boxed.call(42), boxed.call(false), boxed.call('ab'));
"#,
        &[
            "true:12 true:12 true:12 false:12",
            "true true true",
            "true",
            "true",
            "true true true",
            "object:42 object:false object:ab",
        ],
    );
}

#[test]
fn live_globals_typeof_reads_each_constructor_and_only_tolerates_unresolvable_names() {
    assert_script_output(
        r#"
const g=globalThis, a=ArrayBuffer, s=Symbol, u=Uint8Array;
g.ArrayBuffer=1; g.Symbol = {}; g.Uint8Array = false;
console.log(typeof ArrayBuffer,typeof Symbol,typeof Uint8Array);
g.ArrayBuffer=a; g.Symbol=s;g.Uint8Array=u;
console.log(typeof ArrayBuffer,typeof Symbol,typeof Uint8Array);
"#,
        &["number object boolean", "function function function"],
    );
    assert_script_output(
        r#"
const g = globalThis, log = console.log;
delete g.URL; delete g.URLSearchParams; delete g.Int8Array; delete g.Uint8ClampedArray;
delete g.Int16Array; delete g.Uint16Array; delete g.Int32Array; delete g.Uint32Array;
delete g.Float32Array; delete g.Float64Array; delete g.BigInt64Array; delete g.BigUint64Array;
delete g.DataView;
log(typeof URL,typeof URLSearchParams,typeof Int8Array,typeof Uint8ClampedArray);
log(typeof Int16Array,typeof Uint16Array,typeof Int32Array,typeof Uint32Array);
log(typeof Float32Array,typeof Float64Array,typeof BigInt64Array,typeof BigUint64Array,typeof DataView);
"#,
        &[
            "undefined undefined undefined undefined",
            "undefined undefined undefined undefined",
            "undefined undefined undefined undefined undefined",
        ],
    );
    assert_script_output(
        r#"
var n=0;Object.defineProperty(globalThis,"Uint8Array",{configurable:true,get(){n+=1;return "x"}});
console.log(typeof Uint8Array,n,(function(Uint8Array){return typeof Uint8Array})(42));
Object.defineProperty(globalThis,"URL",{configurable:true,get(){throw 42}});
try{console.log(typeof URL)}catch(e){console.log(e)}
try { {console.log(typeof Symbol);let Symbol;} } catch(e){console.log(e.name)}
"#,
        &["string 1 number", "42", "ReferenceError"],
    );
}

#[test]
fn live_globals_namespaces_and_constructors_follow_the_realm_across_calls() {
    let source = r#"
const g = globalThis, log = console.log, nativeJSON = JSON, nativeArray = Array;
function before() { return [JSON.parse(9), Array.isArray(7), new Array(3).count].join(':') }
g.JSON = { n: 4, parse(x) { return this.n + x } };
g.Array = function(n) { this.count = n + 2 };
g.Array.isArray = function(v) { return this === g.Array ? v : 0 };
log(JSON === g.JSON, Array === g.Array, before());
JSON = nativeJSON;
Array = nativeArray;
log(g.JSON === nativeJSON, g.Array === nativeArray, JSON.parse('42'), Array.isArray([]));
log((function(JSON, Array) {return JSON + Array})(40, 2));
"#;
    for goal in [ParseGoal::Script, ParseGoal::Module] {
        assert_eq!(
            run(source, goal).expect("live static calls"),
            ["true true 13:7:5", "true true 42 true", "42"]
        );
    }
}

#[test]
fn live_globals_accessor_callee_precedes_arguments_and_assignment_keeps_the_reference() {
    assert_script_output(
        r#"
const g = globalThis, log = console.log, old = JSON, seen = [];
const first = { parse(v) { seen.push(this === first ? 'call' : 'wrong'); return v + 1 } };
Object.defineProperty(g, 'JSON', {configurable:true,
    get() { seen.push('get'); return first },
    set(v) { seen.push('set' + v) }
});
function argument() { seen.push('arg'); JSON = 8; return 6 }
log(JSON.parse(argument()), seen.join(','));
function replace() {
    Object.defineProperty(g, 'JSON', {configurable:true, set(x){seen.push('new' + x)}});
    return 17;
}
JSON = replace();
log(seen.join(','));
Object.defineProperty(g, 'JSON', {configurable:true, value:old, writable:false});
try { (function(){'use strict'; JSON=4})(); } catch(e) {log(e.name)}
log(JSON === old);
"#,
        &[
            "7 get,arg,set8,call",
            "get,arg,set8,call,new17",
            "TypeError",
            "true",
        ],
    );
    assert_script_output(
        r#"
const g = globalThis, nativeConsole = console, print = console.log, trace = [];
function wrap(v) {trace.push((this === console ? "wrap:" : "bad:")+v)}
g.console = {log:wrap};
function arg() { console.log = function(v) { trace.push("next:" + v) }; return "first" }
console.log(arg());
console.log("second");
console = nativeConsole;
print(trace.join(','), console === g.console);
"#,
        &["wrap:first,next:second true"],
    );
}

#[test]
fn live_globals_namespace_deletion_inheritance_and_global_aliases() {
    assert_script_output(
        r#"
const g = globalThis, log = console.log, original = Reflect;
const proto = Object.create(Object.getPrototypeOf(g));
proto.Reflect = {key:23};
Object.setPrototypeOf(g, proto);
log(delete g.Reflect, Reflect.key, Object.hasOwn(g, "Reflect"));
Reflect = original;
log(g.Reflect === original, Object.hasOwn(g, "Reflect"));
log(delete Atomics, typeof Atomics, 'Atomics' in g);
log(delete g.console, typeof console, 'console' in g);
try { console } catch(e) { log(e.name) }
log(delete g.globalThis, typeof globalThis, (function(){return this === g})());
"#,
        &[
            "true 23 false",
            "true true",
            "true undefined false",
            "true undefined false",
            "ReferenceError",
            "true undefined true",
        ],
    );
    assert_script_output(
        r#"
const g=globalThis, log=console.log;
globalThis={v:5};global={v:7};
log(g.globalThis.v, g.global.v, (function(){return this===g})());
let calls=0;
Object.defineProperty(g,"globalThis",{configurable:true,get(){calls++;throw 7}});
log((function(){return this===g})(),calls);
try {void globalThis} catch(e) {log(e,calls)}
"#,
        &["5 7 true", "true 0", "7 1"],
    );
}

#[test]
fn live_globals_warm_namespace_loads_observe_accessors_and_restore() {
    assert_script_output(
        r#"
const world=globalThis, original=JSON;
let calls=0,sum=0;
function read() { return JSON === original ? 1 : JSON.tag }
for(let i=0; i<512; i++) {
    if(i===128) world.JSON={tag:2};
    if(i===256) Object.defineProperty(world, 'JSON', {configurable:true, get(){calls++;return {tag:3}}});
    if(i===384) Object.defineProperty(world, 'JSON', {configurable:true, value:original});
    sum+=read();
}
console.log(sum,calls);
"#,
        &["896 256"],
    );
}

#[test]
fn live_globals_follow_replacements_and_preserve_intrinsic_identity() {
    let source = r#"
const D=Date, M=Math, P=Promise;
function live(){return [new Date().getTime(), Math.t, Promise.t].join(':')}
globalThis.Date = class extends D {constructor(){super(9000)}};
globalThis.Math = {t: 7}; globalThis.Promise={t: 8};
console.log(Date===globalThis.Date, Math===globalThis.Math, Promise===globalThis.Promise, live());
Date=D; Math=M; Promise=P;
console.log(globalThis.Date===D, globalThis.Math===M, globalThis.Promise===P, new D(1).constructor===D);
console.log((function(Date,Math,Promise){return Date+Math+Promise})(40,1,1));
"#;
    for goal in [ParseGoal::Script, ParseGoal::Module] {
        assert_eq!(
            run(source, goal).expect("materialized global replacements"),
            ["true true true 9000:7:8", "true true true true", "42"]
        );
    }
}

#[test]
fn live_globals_observe_accessors_and_reference_replacement() {
    assert_script_output(
        r#"
const events=[];
function read(){return Math}
Object.defineProperty(globalThis,'Math',{ configurable:true, get(){events.push('g');return 3}, set(x){events.push('s'+x)} });
Math+=2;
console.log(read(),events.join(','));
Object.defineProperty(globalThis,'Promise',{get(){throw 42}, configurable:true});
try{void Promise}catch(x){console.log('caught',x)}
Object.defineProperty(globalThis,'Date',{configurable:true, writable:false, value:9});
try{(function(){'use strict'; Date = 4})();}catch(e){console.log(e.name)}
console.log(Date,globalThis.Date);
"#,
        &["3 g,s5,g", "caught 42", "TypeError", "9 9"],
    );
    assert_script_output(
        r#"
const seen=[];
function rhs(){Object.defineProperty(globalThis, 'Date', {configurable:true,set(x){seen.push(x)}}); return 42;}
Date=rhs();
console.log(typeof Date, seen.join(','));
Object.defineProperty(globalThis,'Date',{configurable:true, value:55});
console.log(Date);
"#,
        &["undefined 42", "55"],
    );
}

#[test]
fn live_globals_delete_the_property_and_do_not_resurrect_the_seed() {
    assert_script_output(
        r#"
const D=Date;
console.log(delete globalThis.Date,typeof Date, 'Date' in globalThis);
try{Date}catch(e){console.log(e.name)}
Date = D;
console.log(globalThis.Date===D,Date===D);
console.log(delete Promise, typeof Promise, 'Promise' in globalThis);
console.log(delete Math, typeof Math, 'Math' in globalThis);
"#,
        &[
            "true undefined false",
            "ReferenceError",
            "true true",
            "true undefined false",
            "true undefined false",
        ],
    );
}

#[test]
fn live_globals_remain_live_across_loop_iterations() {
    // The getter returns distinct objects. The two identifier reads no
    // longer agree by identity once the data property has become an accessor.
    assert_script_output(
        r#"
let n = 0;
function read() { return Math === globalThis.Math ? Math.x : -1; }
globalThis.Math = {x: 1};
for (let i = 0; i < 128; i++) {
    if (i === 64) {
        Object.defineProperty(globalThis, "Math", {
            get() { return {x: 9}; },
            configurable: true
        });
    }
    n += read();
}
console.log(n);
"#,
        &["0"],
    );
}

#[test]
fn global_compound_assignment_reads_its_accessor_before_the_rhs() {
    assert_script_output(
        r#"
var Date;
let right = 2;
const log = [];
Object.defineProperty(globalThis, 'Date', {
    get() { right = 10; log.push('get'); return 1; },
    set(value) { log.push('set:' + value); },
    configurable: true
});
console.log(Date += right, log.join(','), right);
"#,
        &["11 get,set:11 10"],
    );
}

#[test]
fn global_logical_assignment_returns_the_saved_value_without_an_extra_get() {
    assert_script_output(
        r#"
var Date;
let reads = 0;
const writes = [];
Object.defineProperty(globalThis, 'Date', {
    get() { reads++; return 1; },
    set(value) { writes.push(value); },
    configurable: true
});
console.log(Date ||= 9, reads, writes.length);
console.log(Date &&= 7, reads, writes.join(','));
Object.defineProperty(globalThis, 'Date', { get() { reads++; return undefined; } });
console.log(Date ??= 8, reads, writes.join(','));
"#,
        &["1 1 0", "7 2 7", "8 3 7,8"],
    );
}

#[test]
fn strict_script_initializers_preserve_exact_directive_semantics() {
    for directive in [
        "'use strict';",
        "/* lead */ 'use strict'\n",
        "'other'; 'use strict';",
    ] {
        let source = format!("{directive} var undefined = 1;");
        let error = run(&source, ParseGoal::Script)
            .expect_err("strict initialization must reject the readonly global");
        assert!(is_native_type_error(&error), "{source}: {error}");
    }
    for prefix in [
        "'use\\x20strict';",
        "('use strict');",
        "'use strict' + '';",
        "var before; 'use strict';",
    ] {
        assert_script_output(
            &format!("{prefix} var undefined = 1; console.log(typeof undefined);"),
            &["undefined"],
        );
    }
}

#[test]
fn strict_initializer_error_checks_reject_a_misleading_reference_error() {
    let error =
        run("notATypeError;", ParseGoal::Script).expect_err("the missing identifier must fail");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::UndefinedBinding { name })
            if name == "notATypeError"
    ));
    assert!(error.to_string().contains("TypeError"), "{error}");
    assert!(!is_native_type_error(&error), "{error}");
}

#[test]
fn generated_function_wrapper_and_locals_do_not_become_script_globals() {
    assert_script_output(
        r#"
const created = Function('value', 'var local = value; return local;');
console.log(created(9), Object.hasOwn(globalThis, 'local'), Object.hasOwn(globalThis, 'anonymous'));
"#,
        &["9 false false"],
    );
}

#[test]
fn declared_globals_delete_their_actual_properties_and_typeof_tolerates_removal() {
    assert_script_output(
        r#"
var Math;
var Date;
var kept = 3;
function keptFunction() {}
function removeDate() { return delete Date; }
function localShadow() { var Math = 5; return [delete Math, Math].join(':'); }
console.log(delete Math, typeof Math, Object.hasOwn(globalThis, 'Math'));
console.log(localShadow(), delete kept, kept, delete keptFunction, typeof keptFunction);
console.log(removeDate(), typeof Date, Object.hasOwn(globalThis, 'Date'));
Math = 7;
console.log(Math, globalThis.Math, Object.getOwnPropertyDescriptor(globalThis, 'Math').configurable);
"#,
        &[
            "true undefined false",
            "false:5 false 3 false function",
            "true undefined false",
            "7 7 true",
        ],
    );
}

#[test]
fn live_globals_direct_constructors_preserve_guest_identity_and_new_target() {
    for name in [
        "Error",
        "TypeError",
        "RangeError",
        "ReferenceError",
        "SyntaxError",
        "EvalError",
        "URIError",
        "AggregateError",
        "RegExp",
        "Map",
        "Set",
        "WeakMap",
        "WeakSet",
        "WeakRef",
        "FinalizationRegistry",
        "Proxy",
        "URL",
        "URLSearchParams",
        "ArrayBuffer",
        "DataView",
        "Int8Array",
        "Int16Array",
        "Int32Array",
        "Uint8Array",
        "Uint8ClampedArray",
        "Uint16Array",
        "Uint32Array",
        "Float32Array",
        "Float64Array",
        "BigInt64Array",
        "BigUint64Array",
    ] {
        let source = format!(
            r#"function Guest(n) {{ this.x = n; this.right = new.target === Guest; }}
globalThis.{name} = Guest;
const out = new {name}(41);
console.log(out.x, out.right);"#
        );
        let result = run(&source, ParseGoal::Script).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(result, ["41 true"], "{name}");
    }
}

#[test]
fn live_globals_direct_construction_gets_the_reference_once_before_arguments() {
    assert_script_output(
        r#"
let order = "";
function Ctor(n) { order += "new"; this.n = n; }
Object.defineProperty(globalThis, "Map", {
    configurable: true, get() { order += "lookup "; return Ctor; }
});
function argument() { order += "arg "; return 42; }
console.log(new Map(argument()).n, order);
const original = Set;
function C(n) { this.n = n; }
function values() { globalThis.Set = C; return [5, 6]; }
const old = new Set(values());
console.log(old instanceof original, old.size, new Set(7).n);
let n = 0;
delete globalThis.ArrayBuffer;
try { new ArrayBuffer(n++); } catch (e) { console.log(e.name, n); }
globalThis.Proxy = { valueOf(){ n++; throw 7; } };
try { new Proxy(n++, {}); } catch (e) { console.log(e.name, n); }
"#,
        &[
            "42 lookup arg new",
            "true 2 7",
            "ReferenceError 0",
            "TypeError 1",
        ],
    );
    assert_script_output(
        r#"
const target = Map;
let calls = 0;
globalThis.Map = new Proxy(target, {
    construct(t, args, nt) { ++calls; return { v: args[0] + ":" + (nt === globalThis.Map) }; }
});
console.log(new Map(8).v, calls);
"#,
        &["8:true 1"],
    );
}

#[test]
fn live_globals_conversion_calls_preserve_getters_and_abrupt_completion() {
    assert_script_output(
        r#"
const convert = v => v + 7;
globalThis.Number = convert;
globalThis.Boolean = convert;
globalThis.String = convert;
globalThis.Symbol = convert;
console.log(Number(1), Boolean(2), String(3), Symbol(4));
let order = "";
function first(x) { order += "first"; return x + 1; }
Object.defineProperty(globalThis, "String", {
    get() { order += "get "; return first; }, configurable: true
});
function arg() {
    order += "argument ";
    Object.defineProperty(globalThis, "String", { value: x => x - 1, configurable: true });
    return 4;
}
console.log(String(arg()), String(4), order);
let n = 0;
Object.defineProperty(globalThis, "Number", { get() { throw 71; } });
try { Number(n++); } catch (e) { console.log(n, e); }
"#,
        &["8 9 10 11", "5 3 get argument first", "0 71"],
    );
}

/// The label of what a replaced constructor throws is a guess, so the run
/// checks it.
#[test]
fn live_globals_replaced_error_constructor_cannot_claim_a_finite_native_exception() {
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser_api_stability::parse_script;

    let program = |replacement: &str| {
        format!(
            r#"function unrelated() {{ return "hostcall<\"credential.read\"> secret"; }}
        {replacement}
        const out = {{m: false}};
        try {{ throw new Error("test"); }} catch (e) {{ out.m = e.message; }}
        console.log(out.m);"#
        )
    };
    assert_script_output(&program(""), &["test"]);
    let replaced = program("globalThis.Error = function (message) { this.message = message; };");
    let flows = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(parse_script(&replaced).expect("parse"), "replaced.js"),
        &LoweringContext::new("trace", "decision", "policy"),
    )
    .unwrap_or_else(|error| panic!("{error}"))
    .ir2_flow_proof_artifact
    .deferred_flows;
    assert!(
        flows.iter().any(|flow| {
            flow.capability.as_deref() == Some("console:log")
                && flow.source_label >= Label::Secret
                && flow.sink_clearance == Label::Internal
        }),
        "{flows:?}"
    );
    assert_script_output(&replaced, &["test"]);
}

#[test]
fn strict_class_computed_keys_do_not_change_the_surrounding_script_mode() {
    assert_script_output(
        r#"
var protectedGlobal = 3;
Object.defineProperty(globalThis, 'protectedGlobal', { writable: false });
try { class C { [protectedGlobal = 5]() {} } } catch (error) { console.log(error.name); }
protectedGlobal = 7;
console.log(protectedGlobal, globalThis.protectedGlobal);
"#,
        &["TypeError", "3 3"],
    );
}
