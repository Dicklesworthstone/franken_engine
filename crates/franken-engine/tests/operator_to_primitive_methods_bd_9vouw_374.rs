//! bd-9vouw.374: an operator converts an object through OrdinaryToPrimitive
//! (ES2020 7.1.1.1) whenever the program defines a `toString` or `valueOf`
//! on its chain, callable or not, and when the chain has no
//! Object.prototype: a non-callable method is skipped, none callable is a
//! TypeError, and a getter-defined method runs its getter. The engine's
//! string form answered "[object Object]" for +, ==, relational operators
//! and template substitutions unless a guest function was found. The line is
//! Node v22.2.0's output for the same program.

use frankenengine_engine::{
    HybridRouter, JsEngine, QuickJsInspiredNativeEngine, V8InspiredNativeEngine,
};

fn assert_public_profile_value(source: &str, expected: &str) {
    for (profile, result) in [
        ("routed", HybridRouter::default().eval(source)),
        ("baseline", QuickJsInspiredNativeEngine.eval(source)),
        ("throughput", V8InspiredNativeEngine.eval(source)),
    ] {
        let outcome = result.unwrap_or_else(|error| panic!("{profile}: {error}\n{source}"));
        assert_eq!(outcome.value, expected, "{profile}\n{source}");
    }
}

#[test]
fn loose_equality_preserves_identity_for_every_guest_object_kind() {
    assert_public_profile_value(
        r#"
const asyncFunction = async function () {};
const asyncGeneratorFunction = async function* () {};
const generatorFunction = function* () {};
const callable = function () {};
const values = [
    {}, callable, () => {}, generatorFunction, asyncFunction, async () => {},
    asyncGeneratorFunction, generatorFunction(), asyncGeneratorFunction(),
    Promise.resolve(1), [1].values(), Math.abs, callable.bind(null),
    new Proxy(callable, {}), async function () {}, async function* () {},
    asyncGeneratorFunction()
];
let comparisons = 0;
for (let i = 0; i < values.length; i++) {
    for (let j = 0; j < values.length; j++) {
        const left = values[i], right = values[j], same = i === j;
        if ((left == right) !== same || (left != right) === same
            || (left === right) !== same || (left !== right) === same
            || Object.is(left, right) !== same) {
            throw 'identity mismatch at ' + i + ',' + j;
        }
        comparisons++;
    }
}
comparisons;
"#,
        "289",
    );
}

#[test]
fn object_identity_never_observes_conversion_hooks_or_revoked_proxy_traps() {
    assert_public_profile_value(
        r#"
let reads = 0;
const values = [
    {}, function () {}, async function () {}, async function* () {},
    (function* () {})(), (async function* () {})(),
    Promise.resolve(1), [1].values()
];
for (const value of values) {
    for (const key of [Symbol.toPrimitive, 'valueOf', 'toString']) {
        Object.defineProperty(value, key, { get() { reads++; throw 'unexpected conversion'; } });
    }
    if (!(value == value) || value != value || value == {} || value == null
        || value == undefined || null == value || undefined == value) {
        throw 'identity or nullish comparison mismatch';
    }
}
const target = {};
const first = Proxy.revocable(target, {});
const second = Proxy.revocable(target, {});
first.revoke(); second.revoke();
if (!(first.proxy == first.proxy) || first.proxy != first.proxy
    || first.proxy == second.proxy || first.proxy == target
    || first.proxy == null || undefined == first.proxy) {
    throw 'revoked proxy identity mismatch';
}
reads;
"#,
        "0",
    );
}

#[test]
fn async_object_equality_still_converts_against_non_nullish_primitives() {
    assert_public_profile_value(
        r#"
let calls = 0;
const values = [async function () {}, async function* () {}, (async function* () {})()];
for (const value of values) {
    value[Symbol.toPrimitive] = function (hint) {
        if (hint !== 'default' || this !== value) throw 'wrong conversion context';
        calls++;
        return 7;
    };
    if (!(value == 7) || !(7 == value) || !(value == '7') || !(value == 7n)
        || value == false || value === 7 || value == null) {
        throw 'primitive comparison mismatch';
    }
}
calls;
"#,
        "15",
    );
}

#[test]
fn operators_convert_objects_through_ordinary_to_primitive() {
    let source = r#"
var out = [];
function t(name, f) { try { out.push(name + "=" + f()); } catch (e) { out.push(name + "!" + e.constructor.name); } }
var none = { valueOf: null, toString: null };
t("add", function () { return none + ""; });
t("tostring-null", function () { return ({ toString: null }) + ""; });
t("template", function () { return `${{ toString: null }}`; });
t("bigint", function () { return none + 0n; });
t("lt", function () { return none < 1; });
t("eq", function () { return none == 1; });
t("null-proto-add", function () { return Object.create(null) + ""; });
t("null-proto-eq", function () { return Object.create(null) == "x"; });
t("valueof-num", function () { return ({ toString: null, valueOf: function () { return 4; } }) + 1; });
t("getter", function () { var log = []; var o = { get valueOf() { log.push("get"); return function () { return 2; }; } }; return (o * 3) + ":" + log.join(); });
t("plain", function () { return ({}) + "|" + [1, 2] + "|" + new Error("e"); });
t("class-method", function () { class P { toString() { return "p"; } } return new P() + "!"; });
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
            "add!TypeError tostring-null!TypeError template!TypeError bigint!TypeError lt!TypeError eq!TypeError null-proto-add!TypeError null-proto-eq!TypeError valueof-num=5 getter=6:get plain=[object Object]|1,2|Error: e class-method=p!",
        ]
    );
}
