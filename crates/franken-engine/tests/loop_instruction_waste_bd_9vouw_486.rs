//! bd-9vouw.486: loops and ifs run no dead, copy or redundant jump or try
//! instructions: no load of the `1` of `++`/`--` (IR1 pushes it, no lowering
//! of the update reads it), no copy of a register binding that is the right
//! operand of a compound assignment (`s += i` reads `i`'s register, as
//! bd-9vouw.330 does for operators, now also at top level), no top-level
//! completion Move for a loop test or a for update, loops that test at the
//! bottom so an iteration ends in one conditional jump back to the body,
//! `if (!x)` / `if (a === b)` branching on the exact negation in one jump,
//! and no iterator-closing try region around a for-of head that is a fresh
//! let/const identifier. The first test checks values where those matter:
//! updates of register, captured and top-level bindings as statements and as
//! values, BigInt, string and valueOf operands, compound operators of every
//! kind, a binding used on both sides (`x += x`, `u += u * 2`,
//! `h = h + h * 2`, `v = v * v`), and the read-then-write hazards
//! (`x -= (x = 5)`, `y += y++`, `z *= ++z`). Node v22.2.0 and Bun 1.4.2 print
//! the line, as did the release frankenctl of rc-next59 (fctl_abp_53ef3d835)
//! before this change. Others check loop control flow, negated if tests,
//! for-of iterator closing and binding, and the completion value of a loop
//! (Node's vm.runInNewContext: undefined and 30; that frankenctl reported 2
//! and 3, the last update's value). The rest check the instructions.

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
use frankenengine_engine::lowering_pipeline::{
    lower_ir0_to_ir1, lower_ir1_to_ir2, lower_ir2_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};

#[test]
fn updates_and_compound_operands_keep_values() {
    let source = r#"var out = [];
function sums(n) { let s = 0; for (let i = 0; i < n; i++) s += i; return s; }
function ops(n) { let a = 100, b = 1, c = 7; for (let i = 1; i <= n; i++) { a -= i; b *= i; c ^= i; c <<= 1; c >>= 1; c >>>= 0; c |= i; c &= 255; c %= 97; } let d = 2; d **= 3; d /= 4; return [a, b, c, d].join(); }
function self(n) { let x = 3; x += x; x *= x; let y = n; y -= y; return [x, y].join(); }
function updates() { let i = 0, j = 10, k = 5n, s = 'a', log = []; const o = { valueOf() { log.push('v'); return 4; } }; let p = o; i++; ++i; j--; --j; k++; s++; p++; const a = i++, b = ++i, c = j--, d = --j; return [i, j, a, b, c, d, k, s, p, log.join('')].join(); }
function captured() { let n = 0; const read = () => n; for (let i = 0; i < 3; i++) { n++; n += i; } return [n, read()].join(); }
function argsInPlace(f) { let i = 1; return [f(i++, i++), f(++i, ++i), i].join(); }
function hazard() { let x = 2; x -= (x = 5); let y = 3; y += y++; let z = 4; z *= ++z; return [x, y, z].join(); }
out.push(sums(10), ops(6), self(9), updates(), captured(), argsInPlace((a, b) => a * 10 + b), hazard());
let s = 0; for (let i = 0; i < 10; i++) s += i;
let t = 1; for (let i = 1; i < 6; i++) { t *= i; t -= 1; }
let u = 3; u += u * 2; let h = 3; h = h + h * 2; let v = 4; v = v * v; let w = 5; w += w;
let m = 0, q = 0; for (let i = 0, j = 10; i < j; i++, j--) { m += i; q += j; }
var g = 0; function bump() { return g; } for (var r = 0; r < 4; r++) g += r;
let e = 0; let cnt = 0; while (e < 5) { e++; } do { cnt += 2; } while (cnt < 7);
let big = 1n; for (let i = 0; i < 3; i++) big *= 3n; let str = 'x'; for (let i = 0; i < 2; i++) str += i;
let hits = 0; const peek = () => hits; for (let i = 0; i < 3; i++) hits++; hits--; ++hits; const old = hits++;
out.push(s, t, u, h, v, w, m, q, g, bump(), r, e, cnt, big, str, hits, peek(), old);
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
            "45 79,720,7,2 36,0 4,6,2,4,8,6,6,NaN,5,v 6,6 12,45,5 -3,6,20 45 -86 9 9 16 10 10 40 6 6 4 5 8 27 x01 4 4 3"
        ]
    );
}

/// Loops whose test now runs at the bottom: break, continue (labeled too),
/// zero-iteration loops, how often each test runs, closures over the
/// per-iteration binding made in the head, test, update and body, loops in a
/// switch case and in a generator. Node v22.2.0, Bun 1.4.2 and the release
/// frankenctl of rc-next59 print the line.
#[test]
fn loop_control_flow_keeps_values() {
    let source = r#"var out = [];
function tests() { let calls = 0; const t = (v) => { calls++; return v; }; let a = 0; while (t(a < 3)) a++; let b = 0; do { b++; } while (t(b < 2)); for (let i = 0; t(i < 2); i++) {} let z = 0; while (t(false)) z++; for (let i = 0; t(false); i++) z++; return [a, b, z, calls].join(); }
function control() { let log = []; for (let i = 0; i < 6; i++) { if (i === 1) continue; if (i === 4) break; log.push(i); } let j = 0; while (true) { j++; if (j < 3) continue; if (j > 4) break; log.push('w' + j); } let k = 0; do { k++; if (k === 2) continue; log.push('d' + k); } while (k < 3); outer: for (let x = 0; x < 3; x++) { for (let y = 0; y < 3; y++) { if (y === 1) continue outer; if (x === 2) break outer; log.push(x + '' + y); } } for (;;) { log.push('f'); break; } return log.join(); }
function closures() { const fs = []; for (let i = 0, g = () => i; i < 3; i++, fs.push(() => i)) fs.push(() => i * 10); const fromTest = []; for (let i = 0; fromTest.push(() => i) && i < 2; i++) {} return [fs.map(f => f()).join('|'), fromTest.map(f => f()).join('|')].join(' '); }
function nested(n) { let total = 0; switch (n) { case 1: for (let i = 0; i < 3; i++) { let j = 0; while (j < i) { total += j; j++; } } break; default: total = -1; } return total; }
function gen() { function* g() { let i = 0; while (i < 3) { yield i; i++; } do { yield 'd'; } while (false); } return [...g()].join(); }
out.push(tests(), control(), closures(), nested(1), nested(2), gen());
let c = 0; for (let i = 10; i > 0; i -= 3) c++; let w = 0, n = 5; while (n--) w += n; let dw = 0; do dw += 2; while (dw < 5);
out.push(c, w, n, dw);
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
        ["3,2,0,11 0,2,3,w3,w4,d1,d3,00,10,f 0|1|10|2|20|3 0|1|2 1 -1 0,1,2,d 4 10 -1 6"]
    );
}

/// `if (!x)` and the (in)equality tests branch on their exact negation:
/// every falsy and truthy kind of value, `==` coercion that runs valueOf
/// (once per test), NaN and -0, operand order, else branches, ifs in a loop
/// body and at top level. Node v22.2.0, Bun 1.4.2 and the release frankenctl
/// of rc-next59 print the line.
#[test]
fn negated_if_conditions_keep_values() {
    let source = r#"var out = [];
function nots() { const vals = [0, -0, '', null, undefined, NaN, false, 0n, 1, 'a', [], {}, -1, 1n, Symbol('s')]; const r = []; for (const v of vals) { if (!v) r.push('f'); else r.push('t'); } let x = 3; if (!!x) r.push('dd'); if (!(x > 2)) r.push('no'); else r.push('gt'); return r.join(''); }
function eqs() { const log = []; const o = { valueOf() { log.push('v'); return 1; } }; const r = []; if (null == undefined) r.push(1); if (null === undefined) r.push(2); else r.push(3); if ('1' == 1) r.push(4); if ('1' != 1) r.push(5); else r.push(6); if (o == 1) r.push(7); if (o != 1) r.push(8); if (NaN == NaN) r.push(9); if (NaN != NaN) r.push(10); if (NaN !== NaN) r.push(11); if (0 === -0) r.push(12); if (!(0 !== -0)) r.push(13); return [r.join(','), log.join('')].join(' '); }
function order() { const log = []; const a = () => (log.push('a'), 1), b = () => (log.push('b'), 2); if (a() === b()) log.push('eq'); else log.push('ne'); if (a() !== b()) log.push('NE'); if (!a()) log.push('x'); return log.join(''); }
function inLoop(n) { let hits = 0, misses = 0; for (let i = 0; i < n; i++) { if (i % 4 === 0) hits++; else misses++; if (!(i & 1)) hits += 10; } return [hits, misses].join(); }
out.push(nots(), eqs(), order(), inLoop(20));
let k = 0, m = 'x'; if (k === 0) m += 'z'; if (!k) m += 'n'; if (k != 0) m += 'bad'; else m += 'e';
out.push(m);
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
        ["fffffffftttttttddgt 1,3,4,6,7,10,11,12,13 vv abneabNEa 105,15 xzne"]
    );
}

/// A for-of whose head is a fresh let/const identifier runs no head region
/// that would close the iterator: the iterator is still closed (return())
/// on break, on a body throw and on a throwing destructuring head, not when
/// next() throws; assigning a const as the head throws a TypeError and
/// closes it; each iteration's binding is captured fresh; strings and Maps.
/// Node v22.2.0 and the release frankenctl of rc-next59 print the line (Bun
/// 1.4.3 rejects `for (k of ...)` on a const k at parse time).
#[test]
fn for_of_heads_close_and_bind_as_before() {
    let source = r#"var out = [];
function iter(n, log, failNextAt) { let i = 0; return { [Symbol.iterator]() { return this; }, next() { if (i === failNextAt) throw new Error('next'); return i < n ? { value: i++, done: false } : { value: undefined, done: true }; }, return() { log.push('R'); return {}; } }; }
function closes() { const log = []; let s = 0; for (const x of iter(5, log)) { if (x === 2) break; s += x; } log.push(s); try { for (let x of iter(5, log)) { if (x === 1) throw new Error('body'); } } catch (e) { log.push(e.message); } try { for (const [a, b] of iter(3, log)) {} } catch (e) { log.push(e.constructor.name); } try { for (const x of iter(5, log, 2)) {} } catch (e) { log.push(e.message); } return log.join(','); }
function constHead() { const log = []; const k = 7; try { for (k of iter(3, log)) {} } catch (e) { log.push(e.constructor.name); } return log.join(',') + ':' + k; }
function captures() { const fs = []; for (const x of [1, 2, 3]) fs.push(() => x); let total = 0; for (let y of [10, 20]) { y += 1; total += y; } return fs.map(f => f()).join('') + ':' + total; }
function strings() { let s = ''; for (const ch of 'hé😀') s += '[' + ch + ']'; let m = 0; for (const [k, v] of new Map([['a', 1], ['b', 2]])) m += v; return s + m; }
out.push(closes(), constHead(), captures(), strings());
let top = 0; for (const v of [5, 6, 7]) top += v; out.push(top);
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
        ["R,1,R,body,R,TypeError,next R,TypeError:7 123:32 [h][é][😀]3 18"]
    );
}

#[test]
fn a_loop_completes_with_its_body_value() {
    for (source, value, completion_type) in [
        (
            "let x = 1; for (let i = 0; i < 2; i++) {}",
            "undefined",
            "undefined",
        ),
        (
            "let n = 0; for (let i = 0; i < 3; i++) { n += 10; }",
            "30",
            "number",
        ),
    ] {
        let outcome = HybridRouter::default()
            .eval(source)
            .unwrap_or_else(|error| panic!("evaluation of {source} failed: {error}"));
        assert_eq!(
            (outcome.value.as_str(), outcome.completion_type.as_deref()),
            (value, Some(completion_type)),
            "completion value of {source}"
        );
    }
}

fn lowered(source: &str) -> Vec<Ir3Instruction> {
    let tree = CanonicalEs2020Parser
        .parse(source, ParseGoal::Script)
        .expect("fixture should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "loop_instruction_waste_bd_9vouw_486.js");
    let ir1 = lower_ir0_to_ir1(&ir0).expect("IR0->IR1").module;
    let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1->IR2").module;
    lower_ir2_to_ir3(&ir2)
        .expect("IR2->IR3")
        .module
        .instructions
}

/// The function bodies: the instructions after the script's own `Halt`.
fn function_bodies(source: &str) -> Vec<Ir3Instruction> {
    lowered(source)
        .into_iter()
        .skip_while(|instruction| !matches!(instruction, Ir3Instruction::Halt))
        .skip(1)
        .collect()
}

/// The script's own code: the instructions before its `Halt`.
fn script_code(source: &str) -> Vec<Ir3Instruction> {
    lowered(source)
        .into_iter()
        .take_while(|instruction| !matches!(instruction, Ir3Instruction::Halt))
        .collect()
}

#[test]
fn a_function_counting_loop_runs_four_instructions_per_iteration() {
    // n is register 0, s register 1, i register 2.
    let body = function_bodies(
        "function g(n) { let s = 0; for (let i = 0; i < n; i++) s += i; return s; }",
    );
    assert!(
        body.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::Add {
                dst: 1,
                lhs: 1,
                rhs: 2
            }
        )),
        "`s += i` reads i's register: {body:?}"
    );
    assert!(
        body.iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Inc { dst: 2, src: 2 })),
        "`i++` steps i in place: {body:?}"
    );
    assert!(
        !body
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::LoadInt { value: 1, .. })),
        "no load of the update's 1: {body:?}"
    );
    assert!(
        !body
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Move { src: 2, .. })),
        "no copy of i: {body:?}"
    );
    // One iteration: Add, Inc, Lt and the JumpIf back to the body.
    assert_eq!(
        iteration(&lowered(
            "function g(n) { let s = 0; for (let i = 0; i < n; i++) s += i; return s; }"
        )),
        4
    );
}

/// The instructions of a program's one loop iteration: from the back edge's
/// target through the back edge, a conditional jump to an earlier
/// instruction (the test runs at the bottom).
fn iteration(instructions: &[Ir3Instruction]) -> usize {
    let (back_edge, target) = instructions
        .iter()
        .enumerate()
        .find_map(|(index, instruction)| match instruction {
            Ir3Instruction::JumpIf { target, .. } if (*target as usize) < index => {
                Some((index, *target as usize))
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no conditional back edge: {instructions:?}"));
    assert!(
        !instructions[target..back_edge]
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Jump { .. })),
        "an iteration runs no unconditional jump: {:?}",
        &instructions[target..=back_edge]
    );
    back_edge - target + 1
}

#[test]
fn a_top_level_loop_records_only_its_body_as_the_completion() {
    // s is register 1, i register 2; register 0 is the completion value.
    let code = script_code("let s = 0; for (let i = 0; i < 5; i++) s += i;");
    let completion_moves = code
        .iter()
        .filter(|instruction| matches!(instruction, Ir3Instruction::Move { dst: 0, .. }))
        .count();
    assert_eq!(
        completion_moves, 1,
        "only the body's `s += i` is a completion value: {code:?}"
    );
    assert!(
        code.iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Lt { lhs: 2, .. })),
        "`i < 5` reads i's register: {code:?}"
    );
    assert!(
        code.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::Add {
                dst: 1,
                lhs: 1,
                rhs: 2
            }
        )),
        "`s += i` reads i's register: {code:?}"
    );
    assert!(
        !code
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::LoadInt { value: 1, .. })),
        "no load of the update's 1: {code:?}"
    );
    // One iteration: Add, its completion Move, Inc, Lt and the JumpIf back
    // to the body; the literal 5 is loaded once before the loop
    // (bd-9vouw.496).
    assert_eq!(iteration(&code), 5);

    // A binding read again while an in-place compound read holds its
    // register stays a copy: in `s = s + s * 2` the sum is written to s's
    // register, so reading s in place for the product would write 6 there
    // before the sum reads it (12, not 9; the value test checks `h`).
    let twice = script_code("let s = 3; s = s + s * 2;");
    assert!(
        twice
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Move { src: 1, .. })),
        "the second read of s is a copy: {twice:?}"
    );
}

#[test]
fn equality_and_not_tests_branch_in_one_jump() {
    // a is register 0, b register 1, n register 2.
    let eq = function_bodies("function f(a, b) { let n = 0; if (a === b) n++; return n; }");
    let test = eq
        .iter()
        .position(|instruction| matches!(instruction, Ir3Instruction::StrictNotEq { .. }))
        .unwrap_or_else(|| panic!("`a === b` branches on `a !== b`: {eq:?}"));
    assert!(
        matches!(eq.get(test + 1), Some(Ir3Instruction::JumpIf { .. }))
            && matches!(
                eq.get(test + 2),
                Some(Ir3Instruction::Inc { dst: 2, src: 2 })
            ),
        "the negated test jumps over `n++` in one JumpIf: {eq:?}"
    );
    assert!(
        !eq.iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::StrictEq { .. })),
        "{eq:?}"
    );

    let not = function_bodies("function g(a) { let n = 0; if (!a) n++; return n; }");
    assert!(
        !not.iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::LogicalNot { .. })),
        "`!a` branches on a itself: {not:?}"
    );
    assert!(
        !not.iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Jump { .. })),
        "{not:?}"
    );

    // A relational test keeps `Lt` (since `a < b` and `a >= b` are both false
    // when either operand is NaN), and lowers `JumpIfFalsy` directly to a
    // single `JumpIfNot` without a trailing `Jump`.
    let lt = function_bodies("function h(a, b) { let n = 0; if (a < b) n++; return n; }");
    assert!(
        lt.iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Lt { .. }))
            && lt
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::JumpIfNot { .. }))
            && !lt
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::Jump { .. })),
        "{lt:?}"
    );
}

/// The try regions inside one for-of iteration: from its ForOfNext through
/// the Jump back to it.
fn for_of_iteration_try_regions(instructions: &[Ir3Instruction]) -> usize {
    let next = instructions
        .iter()
        .position(|instruction| matches!(instruction, Ir3Instruction::ForOfNext { .. }))
        .unwrap_or_else(|| panic!("no ForOfNext: {instructions:?}"));
    let back = instructions
        .iter()
        .position(|instruction| {
            matches!(instruction, Ir3Instruction::Jump { target } if *target as usize == next)
        })
        .unwrap_or_else(|| panic!("no back jump: {instructions:?}"));
    instructions[next..back]
        .iter()
        .filter(|instruction| matches!(instruction, Ir3Instruction::BeginTry { .. }))
        .count()
}

#[test]
fn a_fresh_for_of_head_runs_no_try_region() {
    for (source, regions) in [
        // The body's region only.
        (
            "function g(a) { let s = 0; for (const x of a) s += x; return s; }",
            1,
        ),
        (
            "function g(a) { let s = 0; for (let x of a) s += x; return s; }",
            1,
        ),
        // A destructuring head can throw (`null` has no x): it keeps its
        // region.
        (
            "function g(a) { let s = 0; for (const { x } of a) s += x; return s; }",
            2,
        ),
        // So does an assignment to an existing binding.
        (
            "function g(a) { let s = 0, x; for (x of a) s += x; return s; }",
            2,
        ),
    ] {
        assert_eq!(
            for_of_iteration_try_regions(&lowered(source)),
            regions,
            "{source}"
        );
    }
}

#[test]
fn short_circuit_control_flow_avoids_temp_moves_and_preserves_order() {
    let and_body = function_bodies(
        "function f(a, b, c) { if (a === 1 && !b && c !== 2) return 1; return 0; }",
    );
    assert!(
        !and_body
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::LogicalNot { .. })),
        "short-circuit `!b` must branch without LogicalNot: {and_body:?}"
    );
    assert!(
        !and_body
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Move { .. })),
        "short-circuit `if (&&)` must not emit temp Moves: {and_body:?}"
    );
    assert!(
        !and_body
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Jump { .. })),
        "short-circuit `if (a === 1 && !b && c !== 2)` must use single JumpIfs: {and_body:?}"
    );

    let while_or = function_bodies(
        "function g(a, b) { let n = 0; while (a !== 0 || b !== 0) { n++; break; } return n; }",
    );
    let loop_entry_jump = while_or
        .iter()
        .position(|instruction| matches!(instruction, Ir3Instruction::Jump { .. }))
        .expect("while loop entry jump");
    let loop_region = &while_or[loop_entry_jump..];
    assert!(
        !loop_region
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Move { .. })),
        "short-circuit `while (||)` loop must not emit temp Moves: {while_or:?}"
    );
    assert_eq!(
        loop_region
            .iter()
            .filter(|instruction| matches!(instruction, Ir3Instruction::JumpIf { .. }))
            .count(),
        2,
        "short-circuit `while (a !== 0 || b !== 0)` must emit two direct JumpIf back-edges: {while_or:?}"
    );
    assert!(
        !loop_region
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::LoadInt { .. })),
        "multi-backedge `while (a !== 0 || b !== 0)` must hoist constant 0 out of the loop: {while_or:?}"
    );

    let source = r#"
const log = [];
const hit = (name, val) => { log.push(name); return val; };
const out = [];
if (hit('a1', 1) === 1 && !hit('a2', false) && hit('a3', 3) !== 2) out.push('and-t');
if (hit('b1', 0) === 1 && hit('b2', true)) out.push('bad'); else out.push('and-sc');
if (hit('c1', true) || hit('c2', true)) out.push('or-sc');
if (hit('d1', false) || hit('d2', true)) out.push('or-2');
if (hit('e1', false) || hit('e2', false)) out.push('bad'); else out.push('or-f');
if (!(hit('f1', true) && hit('f2', false))) out.push('nand');
if (!(hit('g1', false) || hit('g2', false))) out.push('nor');
let w = 0, a = 2, b = 1;
while (a !== 0 || b !== 0) { w++; if (a > 0) a--; else b--; }
out.push('w' + w);
let fc = 0;
for (let i = 0; i < 4 && i !== 2; i++) fc++;
out.push('f' + fc);
let d = 0;
do { d++; } while (d < 2 || d === 2);
out.push('d' + d);
out.push((hit('t1', 1) === 1 && hit('t2', 2) !== 3) ? 'qt' : 'qf');
out.push((hit('t3', false) || hit('t4', false)) ? 'bad' : 'qf2');
out.push((!(hit('t5', 1) === 2)) ? 'neq' : 'bad');
console.log(out.join(',') + '|' + log.join(','));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("short-circuit evaluation failed: {error}"));
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "and-t,and-sc,or-sc,or-2,or-f,nand,nor,w3,f2,d3,qt,qf2,neq|a1,a2,a3,b1,c1,d1,d2,e1,e2,f1,f2,g1,g2,t1,t2,t3,t4,t5"
        ]
    );

    // 200-clause `&&` chain must stay within O(1) registers via JumpIfTruthy
    // register rewinding and produce the exact result.
    let clauses = vec!["x === 0"; 200].join(" && ");
    let long_chain = format!(
        "function check(x) {{ if ({clauses}) return 42; return 0; }} console.log(check(0), check(1));"
    );
    let tree = CanonicalEs2020Parser
        .parse(long_chain.as_str(), ParseGoal::Script)
        .expect("long chain parses");
    let ir1 = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(tree, "long-chain.js"))
        .expect("ir1")
        .module;
    let ir2 = lower_ir1_to_ir2(&ir1).expect("ir2").module;
    let ir3 = lower_ir2_to_ir3(&ir2).expect("ir3").module;
    let check_fn = ir3
        .function_table
        .iter()
        .find(|desc| desc.name.as_deref() == Some("check"))
        .expect("check function descriptor");
    assert!(
        check_fn.frame_size < 32,
        "200-clause && chain must reuse registers, got {}",
        check_fn.frame_size
    );
    let long_outcome = HybridRouter::default()
        .eval(&long_chain)
        .unwrap_or_else(|error| panic!("long chain eval failed: {error}"));
    let long_lines: Vec<&str> = long_outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(long_lines, ["42 0"]);
}

#[test]
fn short_circuit_control_flow_and_bound_builtin_unwrap_preserve_ifc_labels() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;

    let cases: &[(&str, &str, Value, Value)] = &[
        (
            "if_short_circuit_and_taints_branch_assignment",
            "var s = 'label-marker'; var out = 0; if (s === 1 && true) { out = 7; } out;",
            Value::Int(1),
            Value::Int(7),
        ),
        (
            "if_short_circuit_or_taints_branch_assignment",
            "var s = 'label-marker'; var out = 0; if (s === 1 || false) { out = 9; } out;",
            Value::Int(1),
            Value::Int(9),
        ),
        (
            "conditional_short_circuit_taints_result",
            "var s = 'label-marker'; (s === 1 && true) ? 11 : 12;",
            Value::Int(1),
            Value::Int(11),
        ),
        (
            "call_bind_builtin_preserves_secret_receiver_label",
            "var sl = Function.prototype.call.bind(String.prototype.slice); \
             var s = 'label-marker'; sl(s, 1, 4);",
            Value::str("abcdef"),
            Value::str("bcd"),
        ),
        (
            "call_bind_call_builtin_preserves_secret_receiver_label",
            "var callFn = Function.prototype.call.bind(Function.prototype.call); \
             var s = 'label-marker'; callFn(String.prototype.slice, s, 1, 4);",
            Value::str("abcdef"),
            Value::str("bcd"),
        ),
        (
            "builtin_call_preserves_secret_receiver_label",
            "var s = 'label-marker'; Object.prototype.hasOwnProperty.call({ k: s }, 'k') ? \
             String.prototype.slice.call(s, 1, 4) : '';",
            Value::str("abcdef"),
            Value::str("bcd"),
        ),
        (
            "secret_selected_bound_builtin_preserves_callee_label",
            "var sl = Function.prototype.call.bind(String.prototype.slice); \
             var sub = Function.prototype.call.bind(String.prototype.substring); \
             var fn = ('label-marker' === 1) ? sl : sub; fn('abcdef', 1, 4);",
            Value::Int(1),
            Value::str("bcd"),
        ),
    ];

    for (name, source, marker_value, expected_value) in cases {
        let tree = CanonicalEs2020Parser
            .parse(*source, ParseGoal::Script)
            .unwrap_or_else(|error| panic!("{name} parse: {error}"));
        let ir1 = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(tree, *name))
            .unwrap_or_else(|error| panic!("{name} ir1: {error}"))
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1)
            .unwrap_or_else(|error| panic!("{name} ir2: {error}"))
            .module;
        let template = lower_ir2_to_ir3(&ir2)
            .unwrap_or_else(|error| panic!("{name} ir3: {error}"))
            .module;
        let marker_pool = template
            .constant_pool
            .iter()
            .position(|entry| entry == "label-marker")
            .unwrap_or_else(|| panic!("{name} missing label-marker pool entry"))
            as u32;

        for label in [Label::Public, Label::Secret] {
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
                    if let Ir3Instruction::LoadStr { dst, pool_index } = instruction
                        && *pool_index == marker_pool
                    {
                        *instruction = Ir3Instruction::Move {
                            dst: *dst,
                            src: input_register,
                        };
                        replacements += 1;
                    }
                }
                assert_eq!(replacements, 1, "{name}: expected 1 marker literal");
                let mut core = InterpreterCore::new(config, *name);
                core.seed_register(input_register, marker_value.clone())
                    .unwrap();
                core.set_register_label(input_register, label.clone())
                    .unwrap();
                let result = core
                    .execute(&module)
                    .unwrap_or_else(|error| panic!("{name} label={label:?} failed: {error}"));
                assert_eq!(result.value, *expected_value, "{name}");
                assert_eq!(
                    result.completion_label, label,
                    "{name}: label must survive short-circuit / bound unwrap"
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes(),
                    "{name}: exact memory accounting"
                );
            }
        }
    }
}

#[test]
fn dead_top_level_completion_moves_are_elided_without_changing_es2020_values() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, QuickJsLane, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};

    // A loop followed by a final expression overwrites r0 unconditionally at
    // script exit, so the loop body must not emit dead `Move { dst: 0, .. }`
    // instructions on every iteration (keeps `numeric_loop` well under the
    // default 100,000 QuickJS instruction budget).
    let numeric_loop_src = "\
var i = 0;
var sum = 0;
while (i < 5000) {
  sum = sum + i;
  i = i + 1;
}
sum;";
    let code = script_code(numeric_loop_src);
    let completion_moves = code
        .iter()
        .filter(|instruction| matches!(instruction, Ir3Instruction::Move { dst: 0, .. }))
        .count();
    assert_eq!(
        completion_moves, 1,
        "only the final `sum;` should write completion register r0: {code:?}"
    );
    let mut quickjs_cfg = InterpreterConfig::quickjs_defaults();
    quickjs_cfg.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
    ]
    .into_iter()
    .collect();
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse(numeric_loop_src, ParseGoal::Script)
        .expect("parse numeric_loop");
    let ir0 = Ir0Module::from_syntax_tree(tree, "numeric_loop_completion_test.js");
    let ctx = LoweringContext::new("trace-nl", "dec-nl", "pol-nl");
    let ir3 = lower_ir0_to_ir3(&ir0, &ctx)
        .expect("lower numeric_loop")
        .ir3;
    let res = QuickJsLane::with_config(quickjs_cfg)
        .execute(&ir3, "numeric-loop-default-budget")
        .expect("numeric_loop must complete within unchanged default 100k QuickJS budget");
    assert_eq!(res.value, Value::Int(12_497_500));
    assert!(
        res.instructions_executed <= 92_000,
        "expected dead r0 Move elision to drop numeric_loop under 92k instructions, got {}",
        res.instructions_executed
    );

    // ES2020 completion-value controls: every case where an earlier Pop can
    // reach script exit MUST preserve its completion value and label.
    for (name, source, expected) in [
        (
            "discard_preserves_prior_pop",
            "41; var x = 99;",
            Value::Int(41),
        ),
        (
            "if_false_preserves_prior_pop",
            "7; if (false) { 8; }",
            Value::Int(7),
        ),
        (
            "if_true_updates_completion",
            "7; if (true) { 8; }",
            Value::Int(8),
        ),
        (
            "while_zero_iters_preserves_prior_pop",
            "11; while (false) { 22; }",
            Value::Int(11),
        ),
        (
            "while_without_trailing_expr_keeps_last_body_value",
            "let k = 0; while (k < 3) { k = k + 1; }",
            Value::Int(3),
        ),
        (
            "try_throw_empty_catch_preserves_behavior",
            "let r = 0; try { r = 5; throw 1; } catch (e) { r; }",
            Value::Int(5),
        ),
    ] {
        let tree = parser
            .parse(source, ParseGoal::Script)
            .expect("parse control");
        let ir0 = Ir0Module::from_syntax_tree(tree, name);
        let ir3 = lower_ir0_to_ir3(&ir0, &ctx).expect("lower control").ir3;
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let outcome = QuickJsLane::with_config(cfg)
            .execute(&ir3, name)
            .unwrap_or_else(|err| panic!("control `{name}` failed: {err:?}"));
        assert_eq!(
            outcome.value, expected,
            "control `{name}` completion value mismatch"
        );
    }
}

#[test]
fn static_property_jump_if_not_return_undefined_and_pure_call_args_ir_shape() {
    // 1. Static property reads/writes emit GetPropertyStatic / SetPropertyStatic /
    //    SetPropertySloppyStatic with zero LoadStr instructions.
    let strict_body =
        function_bodies("'use strict'; function upd(o, v) { const x = o.a; o.b = v; return x; }");
    assert!(
        strict_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::GetPropertyStatic { .. })),
        "expected GetPropertyStatic: {strict_body:?}"
    );
    assert!(
        strict_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::SetPropertyStatic { .. })),
        "expected SetPropertyStatic: {strict_body:?}"
    );
    assert!(
        !strict_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::LoadStr { .. })),
        "static property ops must not emit LoadStr: {strict_body:?}"
    );

    let sloppy_body = function_bodies("function slop(o, v) { o.b = v; }");
    assert!(
        sloppy_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::SetPropertySloppyStatic { .. })),
        "expected SetPropertySloppyStatic: {sloppy_body:?}"
    );
    assert!(
        sloppy_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::ReturnUndefined)),
        "implicit void function end must emit ReturnUndefined: {sloppy_body:?}"
    );
    assert!(
        !sloppy_body.iter().any(|i| matches!(
            i,
            Ir3Instruction::LoadStr { .. } | Ir3Instruction::LoadUndefined { .. }
        )),
        "sloppy static set + implicit return must not emit LoadStr/LoadUndefined: {sloppy_body:?}"
    );

    // 2. Explicit `return;` and `o = o.next` inside a function body emit
    //    ReturnUndefined and in-place GetPropertyStatic with zero Move/LoadUndefined.
    let walk_body =
        function_bodies("function walk(o) { if (o < 1) return; o = o.next; return o; }");
    assert!(
        walk_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::JumpIfNot { .. })),
        "relational if must emit JumpIfNot: {walk_body:?}"
    );
    assert!(
        walk_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::ReturnUndefined)),
        "explicit `return;` must emit ReturnUndefined: {walk_body:?}"
    );
    assert!(
        walk_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::GetPropertyStatic { obj: 0, dst: 0, .. })),
        "`o = o.next` should retarget GetPropertyStatic directly into o: {walk_body:?}"
    );
    assert!(
        !walk_body.iter().any(|i| matches!(
            i,
            Ir3Instruction::Move { .. } | Ir3Instruction::LoadUndefined { .. }
        )),
        "walk must emit zero Move/LoadUndefined: {walk_body:?}"
    );

    // 3. Contiguous pure register arguments pass straight to Call with zero Moves.
    let call_body =
        function_bodies("function cut(sl, text, start, end) { return sl(text, start, end); }");
    assert!(
        !call_body
            .iter()
            .any(|i| matches!(i, Ir3Instruction::Move { .. })),
        "contiguous pure call args must emit zero Moves: {call_body:?}"
    );
}

#[test]
fn new_opcodes_preserve_exact_ifc_labels_and_tainted_branches() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir3FunctionDesc, Ir3Module};

    let make_cfg = || {
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        cfg
    };

    // (a) SetPropertyStatic + GetPropertyStatic preserve Secret labels across
    //     both strict and sloppy static writes/reads.
    for strict in [true, false] {
        let mut module = Ir3Module::new(
            frankenengine_engine::hash_tiers::ContentHash::compute(b"static-prop-ifc"),
            "static_prop_ifc.js",
        );
        module.constant_pool.push("secretField".into());
        let set_op = if strict {
            Ir3Instruction::SetPropertyStatic {
                obj: 1,
                key_pool_index: 0,
                val: 2,
            }
        } else {
            Ir3Instruction::SetPropertySloppyStatic {
                obj: 1,
                key_pool_index: 0,
                val: 2,
            }
        };
        module.instructions = vec![
            Ir3Instruction::NewObject { dst: 1 },
            set_op,
            Ir3Instruction::GetPropertyStatic {
                obj: 1,
                key_pool_index: 0,
                dst: 0,
            },
            Ir3Instruction::Return { value: 0 },
            Ir3Instruction::Halt,
        ];
        module.function_table = vec![Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 4,
            name: None,
            is_generator: false,
            rest_param_index: None,
        }];
        let mut core = InterpreterCore::new(make_cfg(), "static-prop-ifc");
        core.seed_register(2, Value::Int(77)).unwrap();
        core.set_register_label(2, Label::Secret).unwrap();
        let res = core.execute(&module).expect("static prop IFC run");
        assert_eq!(res.value, Value::Int(77));
        assert_eq!(
            res.completion_label,
            Label::Secret,
            "strict={strict} static property write/read must preserve Secret label"
        );
    }

    // (b) JumpIfNot on a Secret condition taints the taken/fallthrough branch
    //     so ReturnUndefined inside the branch returns a Secret-labeled undefined.
    for cond_value in [false, true] {
        let mut module = Ir3Module::new(
            frankenengine_engine::hash_tiers::ContentHash::compute(b"jump-if-not-ret-undef-ifc"),
            "jump_if_not_ret_undef_ifc.js",
        );
        // main: calls fn1(r1) -> r0; Return r0; Halt
        // fn1(cond=r0): JumpIfNot r0 -> 4; ReturnUndefined; ReturnUndefined
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 2, value: 0 }, // placeholder overwritten below
            Ir3Instruction::Call {
                callee: 2,
                args: frankenengine_engine::ir_contract::RegRange { start: 1, count: 1 },
                dst: 0,
            },
            Ir3Instruction::Return { value: 0 },
            Ir3Instruction::Halt,
            // fn1 @ ip=4:
            Ir3Instruction::JumpIfNot { cond: 0, target: 6 },
            Ir3Instruction::ReturnUndefined,
            Ir3Instruction::ReturnUndefined,
        ];
        module.instructions[0] = Ir3Instruction::CreateClosure {
            dst: 2,
            function_index: 1,
            capture_count: 0,
        };
        module.function_table = vec![
            Ir3FunctionDesc {
                entry: 0,
                arity: 0,
                frame_size: 4,
                name: None,
                is_generator: false,
                rest_param_index: None,
            },
            Ir3FunctionDesc {
                entry: 4,
                arity: 1,
                frame_size: 2,
                name: Some("branchVoid".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
        ];
        let mut core = InterpreterCore::new(make_cfg(), "jump-if-not-ret-undef-ifc");
        core.seed_register(1, Value::Bool(cond_value)).unwrap();
        core.set_register_label(1, Label::Secret).unwrap();
        let res = core
            .execute(&module)
            .expect("JumpIfNot + ReturnUndefined IFC");
        assert_eq!(res.value, Value::Undefined);
        assert_eq!(
            res.completion_label,
            Label::Secret,
            "cond={cond_value}: JumpIfNot on Secret condition + ReturnUndefined must return Secret-labeled undefined"
        );
    }
}

#[test]
fn compact_call_retarget_logical_jumps_and_unobserved_param_scopes() {
    let source = r#"
const outer = 10;
function cmpJson(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}
function logicalShortCircuit(a, b, c) {
  const r1 = a || b;
  const r2 = a && b;
  let x = a;
  x ||= b;
  let y = b;
  y &&= c;
  return [r1, r2, x, y];
}
function emptyArr() {
  return [];
}
function nestedWithReadsParam(secretParam) {
  return function inner() {
    with ({ delta: 2 }) {
      return secretParam + delta + outer;
    }
  };
}
function noParams() {
  const f = () => outer + 1;
  return f();
}
function selfCallAndThrow(s) {
  let acc = s;
  acc = acc.slice(1);
  const boom = () => { throw new Error('stop'); };
  try { acc = boom(); } catch (_) {}
  return acc;
}
function forOfSum(xs) {
  let total = 0;
  for (const x of xs) total += x;
  return total;
}
console.log([
  cmpJson([1, 2], [1, 2]),
  cmpJson([1], [2]),
  logicalShortCircuit(0, 7, 9).join('/'),
  logicalShortCircuit(3, 0, 9).join('/'),
  emptyArr().length,
  nestedWithReadsParam(30)(),
  noParams(),
  selfCallAndThrow('abcd'),
  forOfSum([2, 3, 5])
].join('|'));
"#;

    let tree = CanonicalEs2020Parser
        .parse(source, ParseGoal::Script)
        .expect("track 7bc regression fixture parses");
    let ir1 = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(tree, "track_7bc.js"))
        .expect("ir1")
        .module;
    let ir2 = lower_ir1_to_ir2(&ir1).expect("ir2").module;
    let ir3 = lower_ir2_to_ir3(&ir2).expect("ir3").module;

    let fn_slice = |name: &str| -> &[Ir3Instruction] {
        let idx = ir3
            .function_table
            .iter()
            .position(|f| f.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing function {name}"));
        let start = ir3.function_table[idx].entry as usize;
        let end = ir3
            .function_table
            .get(idx + 1)
            .map_or(ir3.instructions.len(), |f| f.entry as usize);
        &ir3.instructions[start..end]
    };

    // 1. No self-Moves (`Move { dst == src }`) anywhere in the compiled module.
    assert!(
        !ir3.instructions
            .iter()
            .any(|ins| matches!(ins, Ir3Instruction::Move { dst, src } if dst == src)),
        "self-Moves must never be emitted"
    );

    // 2. `cmpJson`: global `JSON` LoadName must not force a named parameter scope,
    //    and `CallMethod` compaction must retarget dst without trailing Move.
    let cmp_ops = fn_slice("cmpJson");
    assert!(
        !cmp_ops.iter().any(|ins| matches!(
            ins,
            Ir3Instruction::PushScope
                | Ir3Instruction::DeclareBinding { .. }
                | Ir3Instruction::InitBinding { .. }
                | Ir3Instruction::Move { .. }
        )),
        "cmpJson should emit no PushScope/DeclareBinding/InitBinding/Move: {cmp_ops:?}"
    );

    // 3. `logicalShortCircuit`: `&&`, `||`, `&&=`, `||=` short-circuit directly
    //    without unconditional `Jump` trampolines.
    let logic_ops = fn_slice("logicalShortCircuit");
    assert!(
        !logic_ops
            .iter()
            .any(|ins| matches!(ins, Ir3Instruction::Jump { .. })),
        "logicalShortCircuit should emit no unconditional Jump: {logic_ops:?}"
    );

    // 4. `emptyArr`: uses SetPropertyStatic for `length = 0`, no LoadStr "length".
    let empty_ops = fn_slice("emptyArr");
    assert!(
        empty_ops
            .iter()
            .any(|ins| matches!(ins, Ir3Instruction::SetPropertyStatic { .. })),
        "emptyArr should use SetPropertyStatic for length = 0: {empty_ops:?}"
    );
    assert!(
        !empty_ops
            .iter()
            .any(|ins| matches!(ins, Ir3Instruction::LoadStr { .. })),
        "emptyArr should emit no LoadStr: {empty_ops:?}"
    );

    // 5. `noParams`: zero-parameter function must not emit an empty PushScope.
    let no_params_ops = fn_slice("noParams");
    assert!(
        !no_params_ops
            .iter()
            .any(|ins| matches!(ins, Ir3Instruction::PushScope)),
        "noParams must not emit an empty PushScope: {no_params_ops:?}"
    );

    // 6. `nestedWithReadsParam`: child closure with `with` must preserve named
    //    parameter scope so dynamic lookup inside `with` observes `secretParam`.
    let with_ops = fn_slice("nestedWithReadsParam");
    assert!(
        with_ops
            .iter()
            .any(|ins| matches!(ins, Ir3Instruction::PushScope))
            && with_ops
                .iter()
                .any(|ins| matches!(ins, Ir3Instruction::DeclareBinding { .. })),
        "nestedWithReadsParam must preserve named parameter scope: {with_ops:?}"
    );

    // 7. Live execution matches Node semantics across the HybridRouter lane.
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("track 7bc eval failed: {error}"));
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(lines, ["true|false|7/0/7/9|3/0/3/0|0|42|11|bcd|10"]);
}
