#![forbid(unsafe_code)]
//! Regression: ES2023 immutable Array methods (bd-ib0ue).
//!
//! `toReversed`, `toSorted`, `with`, and `toSpliced` each return a NEW array and
//! must leave the receiver unchanged. Before this fix the eval surface had no
//! `array_prototype_method` entries for them, so the calls faulted. These tests
//! exercise the public `HybridRouter::eval` surface and assert both the result
//! AND receiver-immutability.

use frankenengine_engine::HybridRouter;

fn eval_value(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERR:{err}"),
    }
}

#[test]
fn to_reversed_returns_reversed_copy_without_mutating() {
    assert_eq!(
        eval_value(
            "let a = [1, 2, 3]; let r = a.toReversed(); r.join(\",\") + \"|\" + a.join(\",\")"
        ),
        "3,2,1|1,2,3"
    );
}

#[test]
fn to_sorted_default_orders_copy_without_mutating() {
    assert_eq!(
        eval_value(
            "let a = [3, 1, 2]; let r = a.toSorted(); r.join(\",\") + \"|\" + a.join(\",\")"
        ),
        "1,2,3|3,1,2"
    );
}

#[test]
fn to_sorted_honors_comparator() {
    assert_eq!(
        eval_value("[3, 1, 2].toSorted(function (x, y) { return y - x; }).join(\",\")"),
        "3,2,1"
    );
}

#[test]
fn to_sorted_materializes_holes_without_comparing_undefined() {
    let program = r#"
        const source = [undefined, 1, 3, , 2];
        const sorted = source.toSorted((x, y) => {
            if (x === undefined || y === undefined) throw 'unexpected comparator input';
            return x - y;
        });
        [sorted.join('-'), Object.keys(sorted).join(), source.join('-'),
         3 in source, sorted === source].join('|')
    "#;
    assert_eq!(eval_value(program), "1-2-3--|0,1,2,3,4|-1-3--2|false|false");
}

#[test]
fn to_sorted_default_observes_object_keys_and_abrupt_conversion() {
    let program = r#"
        const seen = [];
        const values = [3, 1, 2].map(n => ({
            n, toString() { seen.push(n); return String(n); }
        }));
        const result = values.toSorted().map(x => x.n).join();
        const sentinel = {};
        let caught = false, symbol = false;
        try { [0, { toString() { throw sentinel; } }].toSorted(); }
        catch (e) { caught = e === sentinel; }
        try { [Symbol('x'), 0].toSorted(); }
        catch (e) { symbol = e instanceof TypeError; }
        [result, values[0].n, seen.length > 0, caught, symbol,
         [undefined, 'zzz', , 'a', null].toSorted().join('-')].join('|')
    "#;
    assert_eq!(eval_value(program), "1,2,3|3|true|true|true|a--zzz--");
}

#[test]
fn to_sorted_collects_before_comparison_and_keeps_equal_elements_stable() {
    let program = r#"
        const a = [{k:1,id:'a'}, {k:0,id:'b'}, , {k:0,id:'d'}];
        let reads = 0;
        Object.defineProperty(a, 2, { get() { ++reads; return {k:1,id:'c'}; } });
        const copy = a.toSorted((x, y) => {
            if (reads !== 1) throw 'read order';
            a[0] = null;
            return x.k - y.k;
        });
        [copy.map(x => x.id).join(''), a[0] === null, reads].join('|')
    "#;
    assert_eq!(eval_value(program), "bdac|true|1");
}

#[test]
fn to_sorted_reverse_input_stays_within_merge_comparison_bound() {
    // Each of the nine merge levels can compare at most 512 pairs.
    // A descending insertion pass would make 130,816 guest calls.
    let program = r#"
        const values = [];
        for (let n = 512; n > 0; --n) values.push(n);
        let count = 0;
        const sorted = values.toSorted((a, b) => {
            if (++count > 512 * 9) throw 'comparison budget exceeded';
            return a - b;
        });
        [values[0], sorted.length, sorted.every((n,i) => n === i + 1), count > 0].join('|')
    "#;
    assert_eq!(eval_value(program), "512|512|true|true");
}

#[test]
fn with_replaces_index_in_copy_without_mutating() {
    assert_eq!(
        eval_value(
            "let a = [1, 2, 3]; let r = a.with(1, 9); r.join(\",\") + \"|\" + a.join(\",\")"
        ),
        "1,9,3|1,2,3"
    );
}

#[test]
fn with_supports_negative_index() {
    assert_eq!(eval_value("[1, 2, 3].with(-1, 9).join(\",\")"), "1,2,9");
}

#[test]
fn with_out_of_range_throws_range_error() {
    // Out-of-range index must throw (RangeError), not silently return a value.
    assert!(
        eval_value("[1, 2, 3].with(5, 9)").starts_with("ERR"),
        "out-of-range with() must throw"
    );
}

#[test]
fn to_spliced_returns_modified_copy_without_mutating() {
    assert_eq!(
        eval_value(
            "let a = [1, 2, 3, 4]; let r = a.toSpliced(1, 2, 9); r.join(\",\") + \"|\" + a.join(\",\")"
        ),
        "1,9,4|1,2,3,4"
    );
}

#[test]
fn to_spliced_insert_only_when_delete_count_zero() {
    assert_eq!(
        eval_value("[1, 2, 3].toSpliced(1, 0, 8, 9).join(\",\")"),
        "1,8,9,2,3"
    );
}
