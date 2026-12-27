//! Request, Response and Headers compared with live Node (bd-mqlwt, bd-edbff):
//! the options a request keeps, what the objects answer and what they refuse.
//! What `fetch` itself sends is in `fetch_buffered.rs` and `fetch_local_urls.rs`.

#![forbid(unsafe_code)]

#[path = "support/as_node.rs"]
mod as_node;

use as_node::Different;

const DIFFERENT: &[Different] = &[Different {
    program: "request",
    releases: &["node24"],
    rows: &[
        "copied =>",
        "copied, {} =>",
        "copied, undefined member =>",
        "copied, unknown member =>",
    ],
    why: "Node 24.24 forgets the referrer and its policy when a request is \
          copied. Node 22 and 26 keep them, and so does the engine.",
}];

#[test]
fn a_request_keeps_and_refuses_the_options_node_does() {
    as_node::matches_node("web_fetch", "request", DIFFERENT);
}

#[test]
fn responses_and_headers_answer_and_refuse_as_in_node() {
    as_node::matches_node("web_fetch", "answers", DIFFERENT);
}
