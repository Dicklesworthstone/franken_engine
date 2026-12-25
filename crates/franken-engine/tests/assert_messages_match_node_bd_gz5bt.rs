//! Failed assertions say what Node says (bd-gz5bt): the message, the diff, the
//! quoted call of `assert(x)`, the fields of the error and the line its stack
//! starts at. Before, the engine had wording of its own.
//!
//! `fixtures/assert/<name>.cjs` run for three releases and in both execution
//! modes, against what those releases print live.

#[path = "support/as_node.rs"]
mod as_node;
use as_node::Different;

/// Rows where the engine differs, by the start of Node's line.
const DIFFERENT: &[Different] = &[
    Different {
        program: "quoted_calls",
        releases: &[],
        rows: &["template over lines |", "comment over lines |"],
        why: "Node reads the file again from the line of the call and stops at \
              its end, so a call that goes on over a template or a comment is a \
              SyntaxError there. The engine has the program's text and quotes \
              the whole call.",
    },
    Different {
        program: "quoted",
        releases: &["node22", "node24"],
        rows: &["\"0 == true\""],
        why: "Node takes the `;` in `assert((() => { return 0; })())` for the end \
              of the call and then finds nothing to quote.",
    },
    Different {
        program: "quoted",
        releases: &["node26"],
        rows: &[
            "\"The \\\"message\\\" argument must be one of type string or function. Received undefined",
        ],
        why: "The same, after which Node 26 refuses its own missing message.",
    },
    Different {
        program: "errors",
        releases: &["node22", "node24"],
        rows: &["call tracker =>"],
        why: "`assert.CallTracker` is deprecated and gone in Node 26.",
    },
    Different {
        program: "errors",
        releases: &[],
        rows: &["subclass =>"],
        why: "The engine's stack says `at Sub`, V8's `at new Sub` (bd-s71sk).",
    },
    Different {
        program: "errors",
        releases: &[],
        rows: &["class =>"],
        why: "The engine does not show the source of its own modules, so their \
              classes print as functions.",
    },
    Different {
        program: "partial",
        releases: &["node22"],
        rows: &["dates invalid =>", "promises =>"],
        why: "The first version of the partial comparison, in Node 22, tells two \
              invalid dates apart and takes any two promises for equal.",
    },
];

fn matches_node(program: &str) {
    as_node::matches_node("assert", program, DIFFERENT);
}

/// 1,488 failed comparisons: every method with pairs of numbers, texts, long
/// lists, objects, collections, errors and values that have no `diff`.
#[test]
fn messages_and_diffs() {
    matches_node("messages");
}

/// 1,016 fixed and generated pairs.
#[test]
fn partial_equality() {
    matches_node("partial");
}

/// The error printed, its stack, its fields, and the module's exports.
#[test]
fn errors_and_exports() {
    matches_node("errors");
}

/// `assert(x)` quotes the call as the program spells it.
#[test]
fn quoted_calls() {
    matches_node("quoted");
    matches_node("quoted_calls");
}

/// The options of `util.inspect` that the diff is made with.
#[test]
fn sorted_inspection() {
    matches_node("inspect");
    matches_node("inspect_order");
}
