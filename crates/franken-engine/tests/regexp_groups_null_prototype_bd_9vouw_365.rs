//! bd-9vouw.365: a RegExp match's `groups` object, and `indices.groups`
//! under the d flag, has a null [[Prototype]] (ES2020 21.2.5.2.2 step 25,
//! OrdinaryObjectCreate(null)): nothing from Object.prototype is inherited
//! or enumerated, and a group named `__proto__` is an ordinary own
//! property. They inherited Object.prototype. The line is Node v22.2.0's
//! (Bun 1.4.2 agrees).

use frankenengine_engine::HybridRouter;

#[test]
fn disjoint_names_project_the_participating_capture_and_preserve_key_order() {
    let source = r#"
const choice = /(?:(?<x>a)|(?<y>c)(?<x>b)|d)/dg;
for (const m of 'a-cb-d'.matchAll(choice)) {
  const i = m.indices;
  const n = m[1] !== undefined ? 1 : 3;
  console.log(Object.keys(m.groups).join(), m.groups.x, m.groups.y,
    Object.keys(i.groups).join(), i.groups.x === i[n], String(i.groups.x),
    Object.getPrototypeOf(i.groups) === null, Object.getPrototypeOf(m.groups) === null);
}
console.log('acbd'.replace(choice, '[$<x>,$<y>,$<unknown>,$1,$3,$<x>]'));
console.log('acbd'.replace(choice, (m, a, b, c, i, s, g) =>
  [g.x, g.y, i, s, Object.keys(g).join(), Object.getPrototypeOf(g) === null].join('/')));
const proto = /(?<__proto__>x)|(?<__proto__>y)/d.exec('y');
console.log(Object.getPrototypeOf(proto.groups) === null, proto.groups.__proto__,
  proto.indices.groups.__proto__ === proto.indices[2]);
const repeated = /^(?:(?<r>a)|(?<r>b)|c)+\k<r>$/;
for (const s of ['abb','baa','abc','bba']) {
  const r = repeated.exec(s);
  console.log(s, r && r[1], r && r[2], r && r.groups.r);
}
const empty = /^(?:(?<g>)|(?<g>z))\k<g>$/d.exec('');
console.log(empty.groups.g === '', empty.indices.groups.g === empty.indices[1]);
const unicode = new RegExp('(?<\\u{1D49C}>🚲)|(?<𝒜>🚃)', 'du');
const car = unicode.exec('x🚃');
console.log(car.groups.𝒜, car.indices.groups.𝒜.join('-'), car.indices.groups.𝒜 === car.indices[2]);
for (const bad of ['(?<x>a)(?<x>b)', '(?<x>a|(?<x>b))', '(?:(?<x>a)|b)(?:c|(?<x>d))', '(?<x>a)|(?<x>b)(?<\\u0078>c)']) {
  try { new RegExp(bad, 'u'); console.log('accepted'); } catch (e) { console.log(e.name); }
}
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .expect("execute disjoint names");
    let lines: Vec<_> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    // Both Node 26 and Bun agree on the selected values, property order,
    // numeric slots and the identity of the arrays produced under /d.
    assert_eq!(
        lines,
        [
            "x,y a undefined x,y true 0,1 true true",
            "x,y b c x,y true 3,4 true true",
            "x,y undefined undefined x,y true undefined true true",
            "[a,,,a,,a][b,c,,,b,b][,,,,,]",
            "a//0/acbd/x,y/trueb/c/1/acbd/x,y/true//3/acbd/x,y/true",
            "true y true",
            "abb undefined b b",
            "baa a undefined a",
            "abc undefined undefined undefined",
            "bba null null null",
            "true true",
            "🚃 1-3 true",
            "SyntaxError",
            "SyntaxError",
            "SyntaxError",
            "SyntaxError",
        ]
    );
}

#[test]
fn match_groups_objects_have_a_null_prototype() {
    let source = r#"
var out = [];
function t(name, f) { try { out.push(name + '=' + f()); } catch (e) { out.push(name + '!' + e.constructor.name); } }
t('proto', function () { return Object.getPrototypeOf(/(?<x>.)/.exec('a').groups); });
t('proto-named-group', function () { var g = /(?<__proto__>.)/.exec('a').groups; return [g.__proto__, Object.getPrototypeOf(g), Object.keys(g).join()].join(); });
t('no-inherited', function () { Object.prototype.polluted = 1; var g = /(?<k>.)/.exec('z').groups; var keys = []; for (var k in g) keys.push(k); delete Object.prototype.polluted; return [keys.join(), 'toString' in g].join(); });
t('indices', function () { var ig = /(?<x>.)/d.exec('a').indices.groups; return [Object.getPrototypeOf(ig), ig.x.join('-')].join(); });
t('indices-proto-name', function () { var ig = /(?<__proto__>.)/d.exec('a').indices.groups; return [ig.__proto__.join('-'), Object.getPrototypeOf(ig)].join(); });
t('replace-named', function () { return 'ab'.replace(/(?<f>a)/, '[$<f>]'); });
t('replace-fn-groups', function () { return 'ab'.replace(/(?<f>a)/, function () { var g = arguments[arguments.length - 1]; return Object.getPrototypeOf(g) + ':' + g.f; }); });
t('matchall', function () { return [...'a1b2'.matchAll(/(?<d>\d)/g)].map(function (m) { return m.groups.d; }).join(); });
t('none', function () { return String(/(x)/.exec('x').groups); });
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
            "proto=null proto-named-group=a,,__proto__ no-inherited=k,false indices=,0-1 indices-proto-name=0-1, replace-named=[a]b replace-fn-groups=null:ab matchall=1,2 none=undefined",
        ]
    );
}
