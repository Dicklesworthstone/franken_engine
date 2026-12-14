#![forbid(unsafe_code)]

//! Array.prototype argument handling that differed from Node: fill with an
//! explicit undefined end fills to the length (it filled nothing; a pass-through
//! optional parameter hits this), toSpliced() with no arguments is a copy (it
//! was []), and a string index argument uses StringToNumber, so "0x0003" is 3
//! (indexOf / lastIndexOf / includes / slice / at and every caller of
//! value_as_integer read it through Rust's float parser as 0). Test262
//! fill/coerced-indexes, toSpliced/start-and-deleteCount-missing,
//! indexOf/15.4.4.14-5-19, lastIndexOf/15.4.4.15-5-19.

use frankenengine_engine::HybridRouter;

#[test]
fn array_search_observes_coercions_and_only_visits_the_selected_range() {
    let source = r#"
let a = [99, 4, 8, 4, 16];
a.shift();
console.log(a.indexOf(4, 1), a.lastIndexOf(4, -3), a.includes(4, -1), a.indexOf(99));
const f = [NaN, -0, 3.25, 0, NaN, Infinity, -Infinity, 9007199254740991];
console.log(f.indexOf(NaN), f.lastIndexOf(NaN), f.includes(NaN, -4), f.includes(NaN, 5));
console.log(f.indexOf(+0), f.lastIndexOf(-0), f.indexOf(3.25), f.indexOf(-Infinity), f.lastIndexOf(Infinity), f.includes(9007199254740991));
console.log(a.indexOf(4.5), a.includes(4n), a.indexOf("4"), a.lastIndexOf(4, undefined));
const h = [1,,3];
console.log(h.indexOf(undefined), h.includes(undefined), h.lastIndexOf(undefined));
const calls = [];
const b = [1,2,3,4];
const from = { valueOf() {
    calls.push("from");
    Object.defineProperty(b, 1, {get() { calls.push("get"); return 19; }});
    return 0;
}};
console.log(b.indexOf(19, from), calls.join());
const c = [3,4,5];
console.log(c.includes(5,{valueOf(){ c.length = 1; return 0; }}));
const d = [3,4,5];
console.log(d.lastIndexOf(7,{valueOf(){d.unshift(7); d.push(7); return 99;}}));
const e = [2,3,4];
let reads = 0;
Object.defineProperty(e,2,{get(){reads++;throw new Error("late");}});
console.log(e.includes(2), e.indexOf(3), e.lastIndexOf(2,1), reads);
try {e.indexOf(4);} catch(err){ console.log(err.message, reads); }
let converted = false;
console.log([].includes(1,{valueOf(){converted=true;return 0;}}),converted);
"#;
    let output = HybridRouter::default().eval(source).expect("search arrays");
    let lines: Vec<_> = output
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    // Both Node and Bun evaluate this program in this order.
    assert_eq!(
        lines,
        [
            "2 0 false -1",
            "-1 -1 true false",
            "1 3 2 6 5 true",
            "-1 false -1 0",
            "-1 true -1",
            "1 from,get",
            "false",
            "0",
            "true 1 0 0",
            "late 1",
            "false false",
        ]
    );
}

/// Expected lines are Node v22.2.0's output, captured programmatically from the
/// same source.
#[test]
fn array_index_arguments_match_node() {
    let source = r#"var target = {};
console.log(JSON.stringify([0, 0].fill(1, 0, undefined)), JSON.stringify([0, 0, 0].fill(2, undefined, undefined)), JSON.stringify([0, 0, 0].fill(3, 1)));
console.log(JSON.stringify([1, 2, 3].toSpliced()), JSON.stringify([1, 2, 3].toSpliced(1)), JSON.stringify([1, 2, 3].toSpliced(undefined, undefined, 9)));
console.log([0, 1, target, 3, 4].indexOf(target, "0x0003"), [0, 1, target, 3].indexOf(target, "0b1"), [1, 2, 1].lastIndexOf(1, "0o1"), [5, 6].indexOf(6, " \n1 "), [5, 6].includes(5, "Infinity"), [1, 2, 3].slice("0x1").join(), [1, 2, 3].at("-0b1"));
"#;
    let lines: Vec<String> = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert_eq!(
        lines,
        [
            "[1,1] [2,2,2] [0,3,3]",
            "[1,2,3] [1] [9,1,2,3]",
            "-1 2 0 1 false 2,3 1",
        ]
    );
}
