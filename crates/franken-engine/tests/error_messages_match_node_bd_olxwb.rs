//! What a program reads in `error.message` is what Node says (bd-olxwb).
//!
//! Programs print these texts, compare them and match on them, and people
//! search for them. The engine used to answer in its own words: "type error:
//! expected callable Array.prototype callback, got number".
//!
//! `fixtures/error_messages/*.js` provoke errors, one row each, and
//! `*.node.txt` is what Node v26.15.1 prints for the same files. A row that
//! still differs is listed below with the reason. A listed row that has
//! become equal fails too, so the list cannot go stale.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

/// Rows that differ from Node, by file.
const DIFFERENT: &[(&str, &[&str])] = &[
    // Another spelling of the value or expression that failed.
    (
        "operands",
        &[
            "Array.from iterator 5",
            "destructure for of",
            "destructure nested",
            "destructure object call",
            "for of iterator 5",
            "yield* 5",
            "yield* o",
        ],
    ),
    ("objects", &["Object.fromEntries null", "null sym"]),
    ("protocols", &["fromAsync null", "iter map 5"]),
    ("limits", &["trap apply", "union next none"]),
    (
        "proxies",
        &["apply trap 5", "construct arrow", "construct trap 5"],
    ),
    (
        "receivers",
        &["Iterator.drop value {}", "Iterator.take value {}"],
    ),
    // Node describes a private method on a wrong receiver differently from a
    // private field. The engine says for both what it says for a field.
    ("operands", &["private method missing"]),
    (
        "limits",
        &["priv call", "priv get accessor", "priv set accessor"],
    ),
    // Texts of the engine's own.
    ("operands", &["extends null call"]),
    (
        "objects",
        &[
            "Intl",
            "atomics",
            "extends string",
            "proto of closed function",
        ],
    ),
    ("limits", &["extends str"]),
    (
        "protocols",
        &["captureStackTrace", "push long", "ta species object"],
    ),
    ("receivers", &["Date.toTemporalInstant value {}"]),
    // Node repeats itself: 'The "The value argument must be specified" ...'.
    ("objects", &["structuredClone none"]),
    ("protocols", &["structuredClone"]),
    // An Error, where Node throws a DOMException.
    (
        "operands",
        &["structuredClone fn", "structuredClone symbol"],
    ),
    // The path of the circle is missing.
    ("objects", &["JSON cycle", "JSON cycle arr"]),
    // Accepted, where Node throws.
    ("objects", &["localeCompare"]),
    ("protocols", &["URL call"]),
    // sort() refuses its receiver before its comparator.
    (
        "receivers",
        &["TypedArray.sort value {}", "TypedArray.toSorted value {}"],
    ),
    // `Reflect.ownKeys` of these prototypes leaves out their Symbol keys.
    (
        "receivers",
        &[
            "Map.Symbol(Symbol.iterator) value {}",
            "RegExp.Symbol(Symbol.match) value {}",
            "RegExp.Symbol(Symbol.matchAll) value {}",
            "RegExp.Symbol(Symbol.replace) value {}",
            "RegExp.Symbol(Symbol.search) value {}",
            "RegExp.Symbol(Symbol.split) value {}",
            "Set.Symbol(Symbol.iterator) value {}",
            "String.Symbol(Symbol.iterator) value {}",
            "TypedArray.Symbol(Symbol.iterator) value {}",
        ],
    ),
];

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/error_messages")
        .join(name)
}

/// `name | text` rows. Any other line, or an indented one, continues the text
/// before it.
fn rows(output: &str) -> BTreeMap<String, String> {
    let mut rows = BTreeMap::new();
    let mut last = String::new();
    for line in output.lines() {
        let row = line.split_once(" | ").filter(|_| !line.starts_with(' '));
        if let Some((name, text)) = row {
            last = name.to_string();
            let earlier = rows.insert(last.clone(), text.to_string());
            assert!(earlier.is_none(), "two rows named {name}");
        } else if let Some(text) = rows.get_mut(&last) {
            text.push('\n');
            text.push_str(line);
        }
    }
    rows
}

fn printed_by_the_engine(program: &str) -> String {
    let run = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("run")
        .arg("--input")
        .arg(fixture(program))
        .args(["--extension-id", "error-messages"])
        .args(["--node-builtins", "node26"])
        .args(["--instruction-budget", "200000000"])
        .output()
        .expect("frankenctl starts");
    assert!(
        run.status.success(),
        "{program} must run to its end: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&run.stdout).expect("the report is JSON");
    report["console_output"]
        .as_array()
        .expect("console output")
        .iter()
        .map(|entry| entry["message"].as_str().expect("a message"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn check(name: &str) {
    let node = std::fs::read_to_string(fixture(&format!("{name}.node.txt"))).expect("Node's rows");
    let node = rows(&node);
    assert!(!node.is_empty(), "no rows in {name}");
    let engine = rows(&printed_by_the_engine(&format!("{name}.js")));
    let listed: Vec<&str> = DIFFERENT
        .iter()
        .filter(|(file, _)| *file == name)
        .flat_map(|(_, rows)| rows.iter().copied())
        .collect();
    for row in &listed {
        assert!(node.contains_key(*row), "{name}: no row named {row}");
    }
    let mut wrong = Vec::new();
    for (row, expected) in &node {
        let text = engine.get(row);
        let same = text == Some(expected);
        if same == listed.contains(&row.as_str()) {
            wrong.push(format!(
                "{row}\n  Node:   {expected}\n  engine: {}",
                text.map_or("(no such row)", String::as_str)
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} rows in {name}.js are not as listed:\n{}",
        wrong.len(),
        node.len(),
        wrong.join("\n")
    );
}

#[test]
fn operands_of_the_wrong_kind() {
    check("operands");
}

#[test]
fn objects_that_refuse_a_change() {
    check("objects");
}

#[test]
fn values_out_of_range() {
    check("limits");
}

#[test]
fn proxies_that_break_a_rule() {
    check("proxies");
}

#[test]
fn protocols_that_are_not_kept() {
    check("protocols");
}

#[test]
fn methods_on_a_receiver_of_another_kind() {
    check("receivers");
}

/// A class is in its dead zone until its declaration has run, like a `let`.
#[test]
fn bindings_read_before_their_declaration() {
    check("declarations");
}

#[test]
fn arguments_of_the_wrong_kind() {
    check("arguments");
}

/// `depd`, which express uses, and other packages find their caller this way.
#[test]
fn stacks_and_the_hook_that_makes_them() {
    check("stacks");
}
