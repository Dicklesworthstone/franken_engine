//! Each `Math.*` function applies ES2020 ToNumber in order, only to the
//! arguments it consumes (bd-9vouw.63, bd-9vouw.533).
//!
//! Before the change most Math arms matched `Int`/`Float` and returned NaN
//! for everything else: `Math.floor('5')`, `Math.sqrt('16')`, `Math.ceil(null)`
//! and `Math.pow('2', 3)` were NaN on `frankenctl run` (Node: 5 4 0 8), some
//! arms hand-rolled a partial conversion (`'  7 '` parsed as NaN), objects
//! with `valueOf` were NaN, and Symbol/BigInt arguments returned NaN instead
//! of throwing TypeError. Each program runs through the real `frankenctl`
//! binary. Expected lines were produced by Node v22.2.0 or v22.11.0 on
//! the identical text.
//! Transcendental results are compared at 12 significant digits so the test
//! checks argument conversion, not last-ulp libm agreement with V8.
//! No-claim: string-to-number edge cases beyond these (hex, exponent forms)
//! belong to StringToNumber itself, and Date-to-number to ToPrimitive(Date).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// (name, source, Node 22 output)
const CASES: &[(&str, &str, &str)] = &[
    (
        "spread_extrema",
        r#"const large=Array.from({length:350},(_,i)=>(i*31)%257-180);
const out=[Math.max(...large),Math.min(...large),Math.max(),Math.min()];
for(const x of [[0,-0],[-0,0],[-0,-0],[NaN,1,7],["",false,2.1],[" -0",null],[Infinity,-Infinity],[2**31+2,2**40+1,-1.2]]){
 const min=Math.min(...x),max=Math.max(...x); out.push(Object.is(min,-0)?"-0":min,Object.is(max,-0)?"-0":max);
}
console.log(out.join(" "));"#,
        "76 -180 -Infinity Infinity -0 0 -0 0 -0 -0 NaN NaN 0 2.1 -0 0 -Infinity Infinity -1.2 1099511627777",
    ),
    (
        "reentrant_extrema",
        r#"let calls=0;
const values=[{valueOf(){calls++; values[1]=-9; return 3;}},27];
const a=Math.max(...values);
const b=Math.min.apply(null,values);
let trace="";
for (const f of [Math.min,Math.max]) {
 for (const z of [NaN,Infinity,-Infinity,0]) {
  const x={valueOf(){trace+="X";return 1;}}, y={valueOf(){trace+="Y";return 2;}};
  try{f(z,x,Symbol(),y);}catch(e){trace+=e.name;}
 }
}
console.log(a,b,calls,trace);"#,
        "27 -9 2 XTypeErrorXTypeErrorXTypeErrorXTypeErrorXTypeErrorXTypeErrorXTypeErrorXTypeError",
    ),
    (
        "surplus_arguments",
        r#"console.log(Math.sqrt(4,9n),Math.floor(3.9,1n),Math.pow(2,3,7n),Math.imul(3,5,8n),Math.fround(2,3n),Math.atan2(0,1,7n));"#,
        "2 3 8 15 2 0",
    ),
    (
        "prior_coercions_and_guest_exceptions",
        r#"let trace="";
const a={valueOf(){trace+="a";return 3;}}, b={valueOf(){trace+="b";throw 41;}};
try{Math.max(a,2n,b);}catch(e){trace+=e.name;}
try{Math.min(NaN,b,2n);}catch(e){trace+=e;}
try{Math.hypot(Infinity,a,2n);}catch(e){trace+=e.name;}
try{Math.imul(b,2n);}catch(e){trace+=e;}
console.log(trace);"#,
        "aTypeErrorb41aTypeErrorb41",
    ),
    (
        "aliased_and_spread_arguments",
        r#"let log="";
const a={valueOf(){log+="a";return NaN;}}, b={valueOf(){log+="b";return 1;}}, c={valueOf(){log+="c";throw "guest";}};
for(const name of ["max","min","hypot","pow","atan2","imul","sqrt","fround"]){
  const f=Math[name];
  for(const args of [[a,2n,b],[a,b,c],[c,2n]]){
    try{f(...args);log+="ok";}catch(e){log+=e==="guest"?"g":e.name;}
  }
  log+="|";
}
console.log(log);"#,
        "aTypeErrorabcgcg|aTypeErrorabcgcg|aTypeErrorabcgcg|aTypeErrorabokcg|aTypeErrorabokcg|aTypeErrorabokcg|aokaokcg|aokaokcg|",
    ),
    (
        "unary_strings",
        "const f=['abs','ceil','floor','round','sqrt','trunc','sign','cbrt','fround','log2','log10','clz32','atan','asinh','acosh','exp','log','sin','cos','tan']; console.log(f.map(n => n + '=' + Math[n]('4').toPrecision(12)).join(' '));",
        "abs=4.00000000000 ceil=4.00000000000 floor=4.00000000000 round=4.00000000000 sqrt=2.00000000000 trunc=4.00000000000 sign=1.00000000000 cbrt=1.58740105197 fround=4.00000000000 log2=2.00000000000 log10=0.602059991328 clz32=29.0000000000 atan=1.32581766367 asinh=2.09471254726 acosh=2.06343706890 exp=54.5981500331 log=1.38629436112 sin=-0.756802495308 cos=-0.653643620864 tan=1.15782128235",
    ),
    (
        "primitives",
        "console.log(Math.floor('5'), Math.abs('-3'), Math.sqrt('16'), Math.round(true), Math.ceil(null), Math.trunc('4.7'), Math.pow('2',3), Math.sign('-2'), Math.floor(undefined), Math.floor(''), Math.floor(' 7 '), Math.floor('abc'));",
        "5 3 4 1 0 4 8 -1 NaN 0 7 NaN",
    ),
    (
        "binary",
        "console.log(Math.pow('3','2'), Math.atan2('1','1').toFixed(4), Math.imul('3','4'), Math.hypot('3','4'), Math.hypot('3', 'x'));",
        "9 0.7854 12 5 NaN",
    ),
    (
        "missing_second_operand",
        "let calls = 0; const x = {valueOf() { calls++; return 2 }}; console.log(Math.pow(x), Math.atan2(x), Math.imul(x), calls);",
        "NaN NaN 0 3",
    ),
    (
        "abrupt_conversion",
        "const log = []; for (const f of [Math.pow, Math.atan2, Math.imul]) { try { f(Symbol()); log.push('returned') } catch (e) { log.push(e.name) } } try { Math.hypot(Infinity, {valueOf(){ throw 42 }}) } catch (e) { log.push(e) } console.log(log.join(' '));",
        "TypeError TypeError TypeError 42",
    ),
    (
        "hypot_scales",
        "console.log(Math.hypot(3e200, 4e200).toPrecision(4), Math.hypot(4e-200, 3e-200).toPrecision(4), Math.hypot(4e-324, 4e-324, 4e-324, 4e-324) / Number.MIN_VALUE, Math.hypot(NaN, -Infinity), Object.is(Math.hypot(-0, 0), 0));",
        "5.000e+200 5.000e-200 2 Infinity true",
    ),
    (
        "rounding_past_safe_integers",
        "const x = 2 ** 63; console.log(String(Math.floor(x)) === String(x), String(Math.ceil(x)) === String(x), String(Math.round(x)) === String(x));",
        "true true true",
    ),
    (
        "objects",
        "const o = { valueOf(){ return 9 } }; console.log(Math.sqrt(o), Math.floor({ valueOf(){ return 2.5 } }), Math.floor([7]), Math.floor([]), Math.floor({}));",
        "3 2 7 0 NaN",
    ),
    (
        "order",
        "const log = []; const a = { valueOf(){ log.push('a'); return 2 } }; const b = { valueOf(){ log.push('b'); return 5 } }; console.log(Math.pow(a, b), Math.hypot(a, b).toFixed(3), log.join(''));",
        "32 5.385 abab",
    ),
    (
        "symbol_throws",
        "try { Math.floor(Symbol('s')); console.log('no throw') } catch (e) { console.log(e.constructor.name) }",
        "TypeError",
    ),
    (
        "bigint_throws",
        "try { Math.floor(1n); console.log('no throw') } catch (e) { console.log(e.constructor.name) }",
        "TypeError",
    ),
    // Math.sinh, cosh, tanh, expm1 and log1p were absent (calling them was a
    // TypeError); toPrecision(12) keeps the comparison off the last ulp,
    // which the specification leaves implementation-approximated.
    (
        "hyperbolic_and_near_zero",
        "console.log([Math.sinh(1), Math.cosh(1), Math.tanh(1), Math.expm1(1e-10), Math.log1p(1e-10), Math.cosh('2')].map(x => x.toPrecision(12)).join(' '), 1 / Math.sinh(-0), Math.tanh(Infinity), Math.log1p(-1), Math.expm1(), Math.sinh.length, Math.log1p.name, Object.getOwnPropertyDescriptor(Math, 'tanh').enumerable, Math.tanh({ valueOf(){ return 0.5 } }).toPrecision(12));",
        "1.17520119364 1.54308063482 0.761594155956 1.00000000005e-10 9.99999999950e-11 3.76219569108 -Infinity 1 -Infinity NaN 1 log1p false 0.462117157260",
    ),
];

fn scratch_dir() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fe_math63_{}_{nonce}", std::process::id()));
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[test]
fn math_functions_apply_to_number_like_node() {
    let dir = scratch_dir();
    let mut mismatches = Vec::new();
    for (name, source, node_output) in CASES {
        let input = dir.join(format!("{name}.js"));
        let report = dir.join(format!("{name}.run.json"));
        fs::write(&input, source).expect("program");
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args([
                "run",
                "--input",
                input.to_str().expect("utf8"),
                "--extension-id",
                "math63",
                "--instruction-budget",
                "10000000",
                "--out",
                report.to_str().expect("utf8"),
            ])
            .output()
            .expect("frankenctl should execute");
        if !output.status.success() {
            mismatches.push(format!(
                "{name}: run failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
            continue;
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report).expect("report")).expect("json");
        let printed: Vec<&str> = parsed["console_output"]
            .as_array()
            .expect("console")
            .iter()
            .map(|entry| entry["message"].as_str().expect("message"))
            .collect();
        if printed != [*node_output] {
            mismatches.push(format!("{name}: got {printed:?}, node {node_output:?}"));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
