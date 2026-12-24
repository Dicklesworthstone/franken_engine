//! bd-9vouw.157: `URL` and `URLSearchParams` are global constructor values.
//!
//! Both existed only as lowering's rewrite of `new URL(...)` (bd-8y0gs kept
//! them lowering-only on purpose), so a bare reference threw "URL is not
//! defined": superjson's `value instanceof URL`, aliases and subclasses
//! failed. They are now standard constructors that build the same
//! engine-owned objects, instances inherit from URL.prototype /
//! URLSearchParams.prototype, and both prototypes carry Node's
//! @@toStringTag. Expected strings are Node v22.2.0's output for the same
//! programs.
//!
//! URL.prototype.toString and toJSON (the href) are added, so `String(url)`
//! and `JSON.stringify` no longer give "[object Object]" and `{}`.
//!
//! No-claim: `URL(...)` without `new` constructs instead of throwing a
//! TypeError; URL.prototype has no accessors of its own (instances answer
//! href, host, ...). `URL.createObjectURL`, `URL.revokeObjectURL`, and
//! `buffer.resolveObjectURL` share a deterministic per-interpreter Blob
//! registry (bd-cskfd).
//! bd-9vouw.168: URL arguments and setters now perform observable USVString
//! conversion, including user hooks, exact order and abrupt completions.

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

fn eval(source: &str) -> String {
    HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}\nsource: {source}"))
        .value
}

fn lower_source(source: &str) -> Ir3Module {
    lower_source_with_commonjs(source, false)
}

fn lower_source_with_commonjs(source: &str, commonjs: bool) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "url-conversion.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("URL conversion source parses");
    let mut context = LoweringContext::new("url-trace", "url-decision", "url-policy");
    if commonjs {
        context = context.with_authenticated_commonjs_runtime_bindings();
    }
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "url-conversion.js"),
        &context,
    )
    .expect("URL conversion source lowers")
    .ir3
}

fn configure_native(mut config: InterpreterConfig) -> InterpreterConfig {
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
    ]
    .into_iter()
    .collect();
    config
}

fn native_result(
    source: &str,
    config: InterpreterConfig,
    stress: Option<u64>,
) -> Result<Value, String> {
    native_result_with_commonjs(source, config, stress, false)
}

fn native_result_with_commonjs(
    source: &str,
    config: InterpreterConfig,
    stress: Option<u64>,
    commonjs: bool,
) -> Result<Value, String> {
    let module = lower_source_with_commonjs(source, commonjs);
    let mut config = configure_native(config);
    if commonjs {
        config.commonjs_entry = true;
        config
            .granted_capabilities
            .insert(RuntimeCapability::ModuleLoad);
        config
            .granted_capabilities
            .insert(RuntimeCapability::Console);
    }
    let mut core = InterpreterCore::new(config, "url-conversion");
    core.set_gc_stress_interval(stress);
    let outcome = core.execute(&module);
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "URL accounting drift with GC={stress:?}: {source}"
    );
    outcome
        .map(|execution| {
            if commonjs {
                Value::str(
                    execution
                        .console_output
                        .into_iter()
                        .map(|entry| entry.message)
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            } else {
                execution.value
            }
        })
        .map_err(|error| format!("{error:?}"))
}

fn assert_native_output(source: &str, expected: &str) {
    assert_native_output_with_commonjs(source, expected, false);
}

fn assert_native_output_with_commonjs(source: &str, expected: &str, commonjs: bool) {
    for config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        for stress in [None, Some(1), Some(7)] {
            assert_eq!(
                native_result_with_commonjs(source, config.clone(), stress, commonjs),
                Ok(Value::str(expected)),
                "GC={stress:?}: {source}"
            );
        }
    }
}

/// `URL` and `URLSearchParams` are values: typeof, name, length, the global object's properties.
#[test]
fn url_global_values() {
    let source = "[typeof URL, typeof URLSearchParams, URL.name, URL.length, URLSearchParams.name, URLSearchParams.length,\n\
          globalThis.URL === URL, globalThis.URLSearchParams === URLSearchParams].join(' ');";
    assert_eq!(
        eval(source),
        "function function URL 1 URLSearchParams 0 true true"
    );
}

/// An alias constructs the same objects, which inherit from URL.prototype and carry its tag.
#[test]
fn url_instances_and_aliases() {
    let source = "const U = URL, P = URLSearchParams;\n\
         const u = new U('http://a.example:8080/p/q?x=1&y=2#h');\n\
         const p = new P({ a: '1', b: 'two words' });\n\
         [u.host, u.pathname, u.searchParams.get('y'), u.hash, u instanceof URL, u.searchParams instanceof URLSearchParams,\n\
          Object.getPrototypeOf(u) === URL.prototype, u.constructor === URL, Object.prototype.toString.call(u),\n\
          Object.prototype.toString.call(p), p.toString(), URLSearchParams.prototype.toString.call(p),\n\
          URLSearchParams.prototype.append.length, p instanceof URLSearchParams, new URL('http://x') instanceof URL].join(' ');";
    assert_eq!(
        eval(source),
        "a.example:8080 /p/q 2 #h true true true true [object URL] [object URLSearchParams] a=1&b=two+words a=1&b=two+words 2 true true"
    );
}

/// superjson-style `instanceof URL` checks and destructuring from globalThis.
#[test]
fn url_type_checks() {
    let source = "const { URL: GlobalURL } = globalThis;\n\
         function isURL(value) { return value instanceof URL; }\n\
         [isURL(new GlobalURL('https://b.example/')), isURL({ href: 'https://b.example/' }), isURL('https://b.example/'),\n\
          new URL('../c', 'https://b.example/a/b').href, String(new URL('https://b.example/?q=1')),\n\
          JSON.stringify({ u: new URL('https://b.example/x') })].join(' ');";
    assert_eq!(
        eval(source),
        "true false false https://b.example/c https://b.example/?q=1 {\"u\":\"https://b.example/x\"}"
    );
}

/// URL.canParse and URL.parse: whether the constructor would succeed, and the URL or null.
#[test]
fn url_statics() {
    let source = "[URL.canParse('https://a.example/'), URL.canParse('/x'), URL.canParse('/x', 'https://a.example/c'), URL.parse('nope'),\n\
          URL.parse('/p?q=1', 'https://a.example').href, URL.parse('https://a.example/') instanceof URL, URL.canParse.length,\n\
          URL.parse.name, typeof URL.canParse, URL.canParse(new URL('https://x.example'))].join(' ');";
    assert_eq!(
        eval(source),
        "true false true  https://a.example/p?q=1 true 1 parse function true"
    );
}

/// A URL object as the input or base converts to its href (it was "[object URL]", an Invalid URL).
#[test]
fn url_object_arguments() {
    let source = "[new URL(new URL('https://y.example/a')).href, new URL('b', new URL('https://y.example/a/')).href,\n\
          URL.canParse('/q', new URL('https://z.example')), URL.parse(new URL('https://x.example/q')).pathname,\n\
          new URLSearchParams(new URL('https://w.example/?k=v').search).get('k')].join(' ');";
    assert_eq!(
        eval(source),
        "https://y.example/a https://y.example/a/b true /q v"
    );
}

/// A subclass keeps the URL state and adds its own members.
#[test]
fn url_subclass() {
    let source = "class Tagged extends URL { get tag() { return 'tagged:' + this.hostname; } }\n\
         const t = new Tagged('https://sub.example/path');\n\
         [t.tag, t.pathname, t instanceof Tagged, t instanceof URL, Object.getPrototypeOf(Tagged.prototype) === URL.prototype].join(' ');";
    assert_eq!(eval(source), "tagged:sub.example /path true true true");
}

/// Where the language converts an object to text by itself, a URL gives its
/// address and a URLSearchParams its query, as their `toString` does. The
/// engine's shortcut for objects without a guest hook gave "[object URL]", so
/// `fetch(base + '?' + params)` asked for the wrong address. Observed on Node
/// v26.15.1, like the next test.
#[test]
fn urls_and_queries_convert_to_their_text() {
    assert_eq!(
        eval(
            r#"const u = new URL('http://a/?k=1'), p = new URLSearchParams({ q: 'a b' });
const out = [];
for (const x of [u, p]) {
  let text = 'x'; text += x;
  out.push(x + '', `${x}`, text, x == String(x), x < '~', [x, x].join('|'), Object.keys({ [x]: 1 })[0], encodeURIComponent(x), 'x'.concat(x));
}
class Tagged extends URLSearchParams { toString() { return 'tagged:' + super.toString(); } }
out.push(`${new Tagged('a=1')}`, `${new (class extends URL {})('http://b/')}`);
const own = new URLSearchParams('a=1'); own.toString = () => 'mine';
const hinted = new URL('http://c/'); hinted[Symbol.toPrimitive] = (hint) => hint;
out.push(own + '', `${hinted}`, hinted + '', +hinted);
out.join(' ');"#
        ),
        "http://a/?k=1 http://a/?k=1 xhttp://a/?k=1 true true http://a/?k=1|http://a/?k=1 http://a/?k=1 http%3A%2F%2Fa%2F%3Fk%3D1 xhttp://a/?k=1 q=a+b q=a+b xq=a+b true true q=a+b|q=a+b q=a+b q%3Da%2Bb xq=a+b tagged:a=1 http://b/ mine string default NaN"
    );
}

/// `URLSearchParams.prototype.size` is an accessor over the live pairs.
#[test]
fn url_search_params_have_a_size() {
    assert_eq!(
        eval(
            r#"const p = new URLSearchParams('a=1&a=2&b=3');
const u = new URL('http://a/?k=1');
const out = [p.size, 'size' in p, u.searchParams.size, new URLSearchParams().size];
p.append('c', '4'); p.delete('a'); u.search = '?x&y&z';
out.push(p.size, u.searchParams.size);
p.size = 9; out.push(p.size, Object.keys(p).length);
const { get, set, enumerable, configurable } = Object.getOwnPropertyDescriptor(URLSearchParams.prototype, 'size');
out.push(get.call(p), typeof set, enumerable, configurable);
for (const other of [{}, new Map(), URLSearchParams.prototype, u]) {
  try { get.call(other); out.push('answered'); } catch (error) { out.push(error.name); }
}
class Sized extends URLSearchParams { get size() { return 'own ' + super.size; } }
out.push(new Sized('a=1').size, Object.create(p, { size: { value: 7 } }).size);
Object.setPrototypeOf(p, null); out.push(p.size);
out.join(' ');"#
        ),
        "3 true 1 0 2 3 2 0 2 undefined true true TypeError TypeError TypeError TypeError own 1 7 "
    );
}

/// With a value, `has` and `delete` mean the pairs that have it too
/// (bd-m3nzf). Expected lines are Node v26.15.1's.
#[test]
fn a_value_selects_the_pairs_that_has_and_delete_mean() {
    assert_eq!(
        eval(
            r#"const out = [];
const t = (name, f) => {
  try { out.push(name + ' = ' + f()); } catch (e) { out.push(name + ' ! ' + e.name + ' ' + (e.code || '') + ' ' + e.message); }
};
const pairs = () => new URLSearchParams('a=1&a=2&b=3&n=null');
t('has', () => [pairs().has('a', '2'), pairs().has('a', '3'), pairs().has('a', undefined), pairs().has('a', 2), pairs().has('n', null), pairs().has('b', '1')].join());
t('delete', () => [['a', '1'], ['a', undefined], ['a', '7'], ['a', 2], ['a']].map((row) => { const p = pairs(); p.delete(...row); return p; }).join());
t('of a URL', () => { const u = new URL('http://x/?a=1&a=2'); u.searchParams.delete('a', '2'); return u.href; });
t('converted', () => { const x = { toString() { return 'x'; } }; const p = new URLSearchParams('x=1'); p.append('a', x); return [p.has(x), p.get(x), p.has(x, { toString() { return '1'; } }), p].join(); });
t('err has', () => pairs().has());
t('err append', () => pairs().append('a'));
out.join('\n');"#
        )
        .split('\n')
        .collect::<Vec<_>>(),
        [
            "has = true,false,true,true,true,false",
            "delete = a=2&b=3&n=null,b=3&n=null,a=1&a=2&b=3&n=null,a=1&b=3&n=null,b=3&n=null",
            "of a URL = http://x/?a=1",
            "converted = true,1,true,x=1&a=x",
            "err has ! TypeError ERR_MISSING_ARGS The \"name\" argument must be specified",
            "err append ! TypeError ERR_MISSING_ARGS The \"name\" and \"value\" arguments must be specified",
        ]
    );
}

/// Expected outputs in the conversion tests were observed on Node 24.22.3.
/// Both global URL and the node:url export must reach the same native path.
#[test]
fn url_conversion_runs_input_then_base_once_for_constructor_and_statics() {
    let source = r#"
const out = [];
for (const U of [URL, require('node:url').URL]) {
    for (const method of ['new', 'parse', 'canParse']) {
        const log = [];
        const input = {
            get [Symbol.toPrimitive]() {
                log.push('input:get');
                return function(hint) {
                    log.push('input:' + hint + ':' + (this === input));
                    return '../p?x=1';
                };
            }
        };
        const base = {
            toString() { log.push('base:string'); return {}; },
            valueOf() { log.push('base:value'); return 'https://host/a/b/'; }
        };
        const result = method === 'new' ? new U(input, base) : U[method](input, base);
        out.push(method + ':' + (typeof result === 'boolean' ? result : result.href)
            + ':' + log.join(','));
    }
}
console.log(out.join('\n'));
"#;
    let once = "new:https://host/a/p?x=1:input:get,input:string:true,base:string,base:value\n\
parse:https://host/a/p?x=1:input:get,input:string:true,base:string,base:value\n\
canParse:true:input:get,input:string:true,base:string,base:value";
    assert_native_output_with_commonjs(source, &format!("{once}\n{once}"), true);
}

#[test]
fn url_conversion_observes_url_overrides_callable_values_and_proxy_receivers() {
    let source = r#"
const original = new URL('https://original/');
original.toString = function() { return 'https://override/'; };
const out = [new URL(original).href, URL.parse(original).href];
original[Symbol.toPrimitive] = function(hint) {
    return hint === 'string' ? 'https://symbol/' : 'bad';
};
out.push(new URL(original).href);
function callable() {}
callable.toString = function() { return 'https://callable/'; };
out.push(new URL(callable).href);
const log = [];
const target = { toString() { log.push(this === proxy); return 'https://proxy/'; } };
const proxy = new Proxy(target, {
    get(t, k, r) {
        log.push(typeof k === 'symbol' ? 'symbol' : k);
        return Reflect.get(t, k, r);
    }
});
out.push(new URL(proxy).href, log.join(','));
const base = { toString() { return 'https://old/'; } };
out.push(new URL({ toString() {
    base.toString = () => 'https://new/';
    return 'x';
} }, base).href);
out.join('\n');
"#;
    assert_native_output(
        source,
        "https://override/\nhttps://override/\nhttps://symbol/\nhttps://callable/\n\
https://proxy/\nsymbol,toString,true\nhttps://new/x",
    );
}

#[test]
fn url_conversion_preserves_thrown_identity_and_rejects_symbols_and_invalid_hooks() {
    let source = r#"
const out = [];
for (const method of ['new', 'parse', 'canParse']) {
    const invoke = (...args) => method === 'new' ? new URL(...args) : URL[method](...args);
    const token = {};
    let baseReads = 0;
    try {
        invoke({ toString() { throw token; } }, {
            toString() { baseReads++; return 'https://base/'; }
        });
    } catch(error) { out.push(method + ':' + (error === token) + ':' + baseReads); }
    for (const args of [
        [], [Symbol('input')], ['https://x/', Symbol('base')],
        [{ [Symbol.toPrimitive]() { return Symbol('result'); } }],
        [{ [Symbol.toPrimitive]: 1 }],
        [{ toString() { return {}; }, valueOf() { return {}; } }]
    ]) {
        try { invoke(...args); out.push('unexpected'); }
        catch(error) { out.push(error.name); }
    }
    try { out.push(String(invoke(undefined))); }
    catch(error) { out.push(error.name); }
}
out.join('|');
"#;
    assert_native_output(
        source,
        "new:true:0|TypeError|TypeError|TypeError|TypeError|TypeError|TypeError|TypeError|\
parse:true:0|TypeError|TypeError|TypeError|TypeError|TypeError|TypeError|null|\
canParse:true:0|TypeError|TypeError|TypeError|TypeError|TypeError|TypeError|false",
    );
}

#[test]
fn every_url_setter_uses_string_hint_and_keeps_linked_query_state() {
    let source = r#"
const out = [];
const u = new URL('https://initial/');
for (const [key, text] of [
    ['href', 'http://start/a?x=1'], ['protocol', 'https:'],
    ['username', 'user name'], ['password', 'p@ss'], ['host', 'other:8443'],
    ['hostname', 'final'], ['port', '8080'], ['pathname', '/a b'],
    ['search', '?q=two words'], ['hash', '#frag ment']
]) {
    const log = [];
    u[key] = { [Symbol.toPrimitive](hint) { log.push(hint); return text; } };
    out.push(key + ':' + log.join(',') + ':' + u.href);
}
out.push(u.searchParams.get('q'));
const token = {};
try { u.href = { toString() { u.hash = 'changed'; throw token; } }; }
catch(error) { out.push(String(error === token)); }
out.push(u.hash);
const unchanged = u.href;
for (const key of [
    'href', 'protocol', 'username', 'password', 'host', 'hostname',
    'port', 'pathname', 'search', 'hash'
]) {
    try { u[key] = Symbol(); out.push('bad'); }
    catch(error) { out.push(error.name + ':' + (u.href === unchanged)); }
}
out.join('\n');
"#;
    let expected = "href:string:http://start/a?x=1\n\
protocol:string:https://start/a?x=1\n\
username:string:https://user%20name@start/a?x=1\n\
password:string:https://user%20name:p%40ss@start/a?x=1\n\
host:string:https://user%20name:p%40ss@other:8443/a?x=1\n\
hostname:string:https://user%20name:p%40ss@final:8443/a?x=1\n\
port:string:https://user%20name:p%40ss@final:8080/a?x=1\n\
pathname:string:https://user%20name:p%40ss@final:8080/a%20b?x=1\n\
search:string:https://user%20name:p%40ss@final:8080/a%20b?q=two%20words\n\
hash:string:https://user%20name:p%40ss@final:8080/a%20b?q=two%20words#frag%20ment\n\
two words\ntrue\n#changed";
    assert_native_output(
        source,
        &format!("{expected}{}", "\nTypeError:true".repeat(10)),
    );
}

#[test]
fn url_usvstring_conversion_replaces_lone_surrogates_after_guest_hooks() {
    let source = r#"
const out = [];
out.push(new URL({ toString() { return 'https://x/\ud800'; } }).href);
out.push(URL.parse({ [Symbol.toPrimitive]() { return '\udc00'; } }, 'https://x/').href);
out.push(URL.canParse({ toString() { return 'https://x/\ud800'; } }));
const u = new URL('https://x/');
u.pathname = { toString() { return '/\ud800'; } };
u.search = { toString() { return '?q=\udc00'; } };
out.push(u.href, u.searchParams.get('q').charCodeAt(0));
out.join('\n');
"#;
    assert_native_output(
        source,
        "https://x/%EF%BF%BD\nhttps://x/%EF%BF%BD\ntrue\n\
https://x/%EF%BF%BD?q=%EF%BF%BD\n65533",
    );
}

#[test]
fn url_setters_read_live_state_after_reentrant_conversion() {
    // Web IDL converts an attribute's USVString before running its setter
    // algorithm (https://webidl.spec.whatwg.org/#es-attributes). Node 24.22.3
    // snapshots URL state earlier for some setters; this regression follows
    // the specification and deliberately does not use that Node result.
    let source = r#"
const u = new URL('https://old/a?x=1');
const params = u.searchParams;
u.pathname = { toString() {
    u.hostname = 'new';
    params.set('x', '2');
    u.hash = '#inner';
    return '/outer';
} };
const first = [u.href, params === u.searchParams, params.get('x')].join('|');
u.search = { toString() {
    u.pathname = '/retained';
    params.append('temporary', 'yes');
    return '?final=1';
} };
[first, u.href, params.toString()].join('\n');
"#;
    assert_native_output(
        source,
        "https://new/outer?x=2#inner|true|2\nhttps://new/retained?final=1#inner\nfinal=1",
    );
}

#[test]
fn url_conversions_charge_native_work_and_encoded_output_to_runtime_budgets() {
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.instruction_budget = 128;
        assert_eq!(
            native_result("URL.canParse('https://x/');", config.clone(), None),
            Ok(Value::Bool(true)),
            "the instruction budget must admit the same short operation"
        );
        let source = format!(
            "try {{ URL.canParse('https://x/{}'); }} catch(error) {{ 'caught'; }}",
            "a".repeat(65_536)
        );
        let error = native_result(&source, config.clone(), None).expect_err("native work bound");
        assert!(error.contains("BudgetExhausted"), "{error}");

        config.instruction_budget = 1_000_000;
        config.max_string_size = 1024;
        for source in [
            "new URL({toString() {return 'https://x/' + '\\ud800'.repeat(200);}});",
            "URL.parse({toString() {return 'https://x/' + '\\ud800'.repeat(200);}});",
            "const u = new URL('https://x/'); u.pathname = {toString() {return '/'+ '\\ud800'.repeat(200);}};",
        ] {
            let error = native_result(source, config.clone(), None).expect_err("URL string bound");
            assert!(error.contains("StringLimitExceeded"), "{source}: {error}");
        }
    }
}

#[test]
fn url_conversions_retain_secret_observations_across_hooks_setters_and_catch() {
    let cases = [
        (
            "const secret = 'label-marker'; new URL({toString() {return secret;}}, {toString() {return 'https://x/';}}).href;",
            "https://x/secret",
            Value::str("https://x/secret"),
        ),
        (
            "const secret = 'label-marker'; URL.canParse({toString() {return secret;}}, {toString() {return 'bad-base';}});",
            "https://x/secret",
            Value::Bool(false),
        ),
        (
            "const secret = 'label-marker'; URL.parse({toString() {return secret;}}, {toString() {return 'bad-base';}});",
            "https://x/secret",
            Value::Null,
        ),
        (
            "const secret = 'label-marker'; const u = new URL('https://x/'); u.search = {toString() {return secret;}}; u.searchParams.get('q');",
            "?q=secret",
            Value::str("secret"),
        ),
        (
            "const secret = 'label-marker'; let caught = ''; try {URL.parse({toString() {return secret;}}, {toString() {throw 'public';}});} catch(error) {caught = error;} caught;",
            "https://x/secret",
            Value::str("public"),
        ),
    ];
    for config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        let config = configure_native(config);
        for (source, input, expected) in &cases {
            let input_register = config.max_registers - 1;
            let mut module = lower_source(source);
            let pool_index = module
                .constant_pool
                .iter()
                .position(|text| text == "label-marker")
                .expect("one labelled input") as u32;
            let mut replacements = 0;
            for instruction in &mut module.instructions {
                if let Ir3Instruction::LoadStr {
                    dst,
                    pool_index: index,
                } = instruction
                    && *index == pool_index
                {
                    *instruction = Ir3Instruction::Move {
                        dst: *dst,
                        src: input_register,
                    };
                    replacements += 1;
                }
            }
            assert_eq!(replacements, 1);
            for stress in [None, Some(1), Some(7)] {
                let mut core = InterpreterCore::new(config.clone(), "url-conversion-label");
                core.seed_register(input_register, Value::str(*input))
                    .unwrap();
                core.set_register_label(input_register, Label::Secret)
                    .unwrap();
                core.set_gc_stress_interval(stress);
                let execution = core.execute(&module).expect("URL label execution");
                assert_eq!(&execution.value, expected, "{source}");
                assert_eq!(execution.completion_label, Label::Secret, "{source}");
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }
}

/// bd-cskfd: URL.createObjectURL / URL.revokeObjectURL / buffer.resolveObjectURL
/// parity with Node (surface descriptors, deterministic RFC 4122 v4 UUID shape,
/// cloned Blob resolution, Blob subclassing, URL & toString() coercion, and
/// exact Node error classes/codes across QuickJS/V8 lanes and GC stress).
#[test]
fn url_object_urls_match_node_across_script_and_commonjs_bd_cskfd() {
    let source = r#"
const { Blob, resolveObjectURL } = require('buffer');
const dCreate = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
const dRevoke = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');
const own = Object.getOwnPropertyNames(URL).sort().join(',');
const b = new Blob(['hello'], { type: 'TEXT/Plain' });
b.tag = 'orig';
const u1 = URL.createObjectURL(b);
const u2 = URL.createObjectURL(b);
const uuidOk = /^blob:nodedata:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(u1);
const r1 = resolveObjectURL(u1);
const r2 = resolveObjectURL(new URL(u1));
URL.revokeObjectURL(u1);
const afterRevoke1 = resolveObjectURL(u1);
const stillLive2 = resolveObjectURL({ toString() { return u2; } });
URL.revokeObjectURL({ toString() { return u2; } });
const afterRevoke2 = resolveObjectURL(u2);
URL.revokeObjectURL(u1);
URL.revokeObjectURL('not-a-url');
URL.revokeObjectURL(123);
URL.revokeObjectURL(undefined);
URL.revokeObjectURL(null);
const badResolve = [
  resolveObjectURL(),
  resolveObjectURL(undefined),
  resolveObjectURL(null),
  resolveObjectURL(123),
  resolveObjectURL('blob:nodedata:missing'),
].map(String).join(',');
class SubBlob extends Blob {
  constructor(parts, name, opts) { super(parts, opts); this.name = name; }
}
const sb = new SubBlob(['sub'], 'a.txt', { type: 'text/x' });
const usb = URL.createObjectURL(sb);
const rsb = resolveObjectURL(usb);
URL.revokeObjectURL(usb);
const errs = [];
for (const bad of [undefined, null, {}, 'hi', 42, new Uint8Array([1])]) {
  try { URL.createObjectURL(bad); errs.push('no-throw'); }
  catch (e) { errs.push((e instanceof TypeError) + ':' + e.code + ':' + e.message.startsWith('The "obj" argument must be an instance of Blob. Received ')); }
}
try { URL.revokeObjectURL(); errs.push('no-throw'); }
catch (e) { errs.push((e instanceof TypeError) + ':' + e.code); }
try { URL.revokeObjectURL(Symbol('x')); errs.push('no-throw'); }
catch (e) { errs.push((e instanceof TypeError) + ':' + String(e.code)); }
try { resolveObjectURL(Symbol('x')); errs.push('no-throw'); }
catch (e) { errs.push((e instanceof TypeError) + ':' + String(e.code)); }
Promise.all([r1.text(), r2.text(), stillLive2.text(), rsb.text()]).then((texts) => {
  console.log([
    typeof URL.createObjectURL,
    typeof URL.revokeObjectURL,
    typeof resolveObjectURL,
    URL.createObjectURL.name,
    URL.revokeObjectURL.name,
    resolveObjectURL.name,
    URL.createObjectURL.length,
    URL.revokeObjectURL.length,
    resolveObjectURL.length,
    dCreate.writable && dCreate.enumerable && dCreate.configurable,
    dRevoke.writable && dRevoke.enumerable && dRevoke.configurable,
    own,
    u1.length,
    u1 !== u2,
    uuidOk,
    r1 instanceof Blob,
    r1 !== b,
    r1 !== r2,
    r1.size,
    r1.type,
    String(r1.tag),
    String(afterRevoke1),
    String(afterRevoke2),
    badResolve,
    rsb instanceof Blob,
    rsb instanceof SubBlob,
    rsb.size,
    rsb.type,
    String(rsb.name),
    texts.join('/'),
    errs.join('|'),
  ].join(' '));
});
"#;
    let expected = "function function function createObjectURL revokeObjectURL resolveObjectURL 1 1 1 true true canParse,createObjectURL,length,name,parse,prototype,revokeObjectURL 50 true true true true true 5 text/plain undefined undefined undefined undefined,undefined,undefined,undefined,undefined true false 3 text/x undefined hello/hello/hello/sub true:ERR_INVALID_ARG_TYPE:true|true:ERR_INVALID_ARG_TYPE:true|true:ERR_INVALID_ARG_TYPE:true|true:ERR_INVALID_ARG_TYPE:true|true:ERR_INVALID_ARG_TYPE:true|true:ERR_INVALID_ARG_TYPE:true|true:ERR_MISSING_ARGS|true:undefined|true:undefined";
    for config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        for stress in [None, Some(257)] {
            assert_eq!(
                native_result_with_commonjs(source, config.clone(), stress, true),
                Ok(Value::str(expected)),
                "GC={stress:?}"
            );
        }
    }
    let outcome = HybridRouter::default()
        .eval(source)
        .expect("script goal eval succeeds");
    assert_eq!(
        outcome
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        expected
    );

    // CommonJS `require('url').URL` shares the exact same constructor and
    // object-URL registry as global `URL` and `require('buffer').resolveObjectURL`.
    let cjs_source = r#"
const { URL: ModURL } = require('url');
const { Blob, resolveObjectURL } = require('buffer');
const blob = new Blob(['shared-cjs'], { type: 'text/plain' });
const handle = ModURL.createObjectURL(blob);
const resolved = resolveObjectURL(handle);
URL.revokeObjectURL(handle);
resolved.text().then((text) => {
  console.log([ModURL === URL, text, String(resolveObjectURL(handle))].join('|'));
});
"#;
    for config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        assert_eq!(
            native_result_with_commonjs(cjs_source, config, Some(257), true),
            Ok(Value::str("true|shared-cjs|undefined"))
        );
    }
}

/// bd-cskfd adversarial IFC: registering a Secret Blob must taint both the
/// returned object URL AND any later `buffer.resolveObjectURL(...)` result
/// even if the caller passes a public literal guessing the deterministic URL.
/// Unrelated public object URLs in the same isolate stay Public.
#[test]
fn url_object_urls_preserve_ifc_labels_against_guessed_url_laundering_bd_cskfd() {
    let cases: [(&str, Label, &[Option<u64>]); 5] = [
        (
            "const secret = 'label-marker'; const b = new Blob([secret]); URL.createObjectURL(b);",
            Label::Secret,
            &[None, Some(1)],
        ),
        (
            "const { resolveObjectURL } = require('buffer'); const secret = 'label-marker'; \
             const b = new Blob([secret]); URL.createObjectURL(b); \
             const guessed = 'blob:nodedata:00000000-0000-4000-8000-000000000001'; \
             resolveObjectURL(guessed).size;",
            Label::Secret,
            &[None, Some(257)],
        ),
        (
            "const secret = 'label-marker'; let caught = ''; \
             try { URL.createObjectURL(secret); } catch (e) { caught = e.code; } caught;",
            Label::Secret,
            &[None, Some(1)],
        ),
        // b999106e3: once a classified Blob is registered into the shared
        // object URL registry, the registry's monotone mutation label protects
        // subsequent lookups against revocation/counter side channels.
        (
            "const { resolveObjectURL } = require('buffer'); const secret = 'label-marker'; \
             const pub = new Blob(['open']); const uPub = URL.createObjectURL(pub); \
             const sec = new Blob([secret]); URL.createObjectURL(sec); \
             resolveObjectURL(uPub).size;",
            Label::Secret,
            &[None, Some(257)],
        ),
        // Public control: an unrelated classified Blob that never enters the
        // object URL registry must not taint lookups of a public object URL.
        (
            "const { resolveObjectURL } = require('buffer'); const secret = 'label-marker'; \
             const pub = new Blob(['open']); const uPub = URL.createObjectURL(pub); \
             const sec = new Blob([secret]); void sec; \
             resolveObjectURL(uPub).size;",
            Label::Public,
            &[None, Some(257)],
        ),
    ];
    for config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        let config = configure_native(config);
        for (source, expected_label, stresses) in &cases {
            let input_register = config.max_registers - 1;
            let mut module = lower_source(source);
            let pool_index = module
                .constant_pool
                .iter()
                .position(|text| text == "label-marker")
                .expect("one labelled input") as u32;
            let mut replacements = 0;
            for instruction in &mut module.instructions {
                if let Ir3Instruction::LoadStr {
                    dst,
                    pool_index: index,
                } = instruction
                    && *index == pool_index
                {
                    *instruction = Ir3Instruction::Move {
                        dst: *dst,
                        src: input_register,
                    };
                    replacements += 1;
                }
            }
            assert_eq!(replacements, 1);
            for &stress in *stresses {
                let mut core = InterpreterCore::new(config.clone(), "object-url-ifc");
                core.seed_register(input_register, Value::str("top-secret-payload"))
                    .unwrap();
                core.set_register_label(input_register, Label::Secret)
                    .unwrap();
                core.set_gc_stress_interval(stress);
                let execution = core.execute(&module).expect("object URL IFC execution");
                assert_eq!(execution.completion_label, *expected_label, "{source}");
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }
}

#[path = "url_values_bd_9vouw_157/node_url_conversions.rs"]
mod node_url_conversions;
