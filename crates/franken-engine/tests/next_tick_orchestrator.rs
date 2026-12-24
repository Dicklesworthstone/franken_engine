//! Regression tests for the Node-compatible `process.nextTick` job queue on
//! the orchestrated `frankenctl run` path (bd-8nrud).
//!
//! The queue must give true next-tick-before-Promise ordering without
//! exposing raw `process` authority: only the statically recognized,
//! unshadowed `process.nextTick(cb, ...args)` call shape is granted; bare
//! `process` loads and every other member stay denied at lowering.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after unix epoch")
        .as_nanos();
    path.push(format!("{name}_{}_{}", std::process::id(), nonce));
    fs::create_dir_all(&path).expect("temp dir should be creatable");
    path
}

/// Run `frankenctl run` on `source`; return (exit success, stderr, console
/// messages from the run report when one was written).
fn run_frankenctl(
    test_name: &str,
    extension_id: &str,
    source: &str,
) -> (bool, String, Vec<String>) {
    let dir = temp_dir(test_name);
    let input = dir.join("input.js");
    let out = dir.join("run.json");
    fs::write(&input, source).expect("source should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            input.to_str().expect("utf8 path"),
            "--extension-id",
            extension_id,
            "--out",
            out.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("frankenctl run should execute");

    let messages = fs::read(&out)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|report| {
            report["console_output"].as_array().map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry["message"].as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
        })
        .unwrap_or_default();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        messages,
    )
}

#[test]
fn next_tick_queues_register_values_but_nested_closures_observe_later_writes() {
    let (success, stderr, messages) = run_frankenctl(
        "fe_register_ticks",
        "register-ticks",
        r#"
let total = 0;
function receive(value, index) {
  total += value + index;
  console.log('tick', value, index, total);
}
function enqueue(value, index) {
  value += index;
  if (index >= 0) process.nextTick(receive, value, index);
  return value;
}
function retained(value) {
  process.nextTick(() => receive(value, -1));
  value += 1;
}
function direct(value) {
  process.nextTick(receive, arguments[0], -2);
}
console.log('sync', enqueue(10, -1), enqueue(11, 0), enqueue(13, 2), total);
retained(6);
direct(3);
Promise.resolve().then(() => console.log('promise', total));
"#,
    );
    assert!(success, "{stderr}");
    assert_eq!(
        messages,
        [
            "sync 9 11 15 0",
            "tick 11 0 11",
            "tick 15 2 28",
            "tick 7 -1 34",
            "tick 3 -2 35",
            "promise 35",
        ]
    );
}

/// Node's canonical interleaving: sync body first, then the tick queue, then
/// Promise microtasks, and a tick enqueued by a microtask runs once the
/// microtask queue has drained (here it holds no other job; the rounds are
/// pinned by next_tick_rounds_bd_9vouw_319).
#[test]
fn next_tick_runs_before_promise_microtasks_bd_8nrud() {
    let (success, stderr, messages) = run_frankenctl(
        "fe_8nrud_ordering",
        "bd-8nrud-ordering",
        "process.nextTick(() => console.log('t1'));\n\
         Promise.resolve().then(() => { console.log('p1'); process.nextTick(() => console.log('t2')); });\n\
         console.log('sync');\n",
    );
    assert!(success, "frankenctl run should exit 0; stderr: {stderr}");
    assert_eq!(
        messages,
        vec!["sync", "t1", "p1", "t2"],
        "Node ordering: sync body, tick queue, promise job, tick from promise"
    );
}

/// The tick queue drains to exhaustion — ticks enqueued by tick callbacks run
/// before the first Promise microtask.
#[test]
fn tick_enqueued_by_tick_precedes_promises_bd_8nrud() {
    let (success, stderr, messages) = run_frankenctl(
        "fe_8nrud_reentrant",
        "bd-8nrud-reentrant",
        "Promise.resolve().then(() => console.log('p1'));\n\
         process.nextTick(() => { console.log('t1'); process.nextTick(() => console.log('t2')); });\n",
    );
    assert!(success, "frankenctl run should exit 0; stderr: {stderr}");
    assert_eq!(
        messages,
        vec!["t1", "t2", "p1"],
        "tick queue drains fully (including reentrant ticks) before promises"
    );
}

/// `process.nextTick(cb, ...args)` forwards the extra arguments to the
/// callback, and ticks run before timer macrotasks.
#[test]
fn next_tick_forwards_args_and_precedes_timers_bd_8nrud() {
    let (success, stderr, messages) = run_frankenctl(
        "fe_8nrud_args_timer",
        "bd-8nrud-args",
        "setTimeout(() => console.log('timer'), 0);\n\
         process.nextTick((a, b) => console.log(a + b), 40, 2);\n",
    );
    assert!(success, "frankenctl run should exit 0; stderr: {stderr}");
    assert_eq!(
        messages,
        vec!["42", "timer"],
        "forwarded args reach the callback; ticks run before timer macrotasks"
    );
}

/// A lexical `process` binding shadows the recognizer: the member call is
/// ordinary user data, not the builtin queue.
#[test]
fn shadowed_process_binding_is_user_data_bd_8nrud() {
    let (success, stderr, messages) = run_frankenctl(
        "fe_8nrud_shadow",
        "bd-8nrud-shadow",
        "const process = { nextTick: (cb) => { console.log('shadow'); cb(); } };\n\
         process.nextTick(() => console.log('cb'));\n",
    );
    assert!(success, "frankenctl run should exit 0; stderr: {stderr}");
    assert_eq!(
        messages,
        vec!["shadow", "cb"],
        "a shadowed `process` must resolve to the user object, not the builtin queue"
    );
}

/// The engine's `process` object has no member that acts on the host process
/// (bd-8z81b): what would is not there, and `env` is not the host's. So a
/// program may keep the object under another name. Until then the name itself
/// was refused, except in `process.nextTick` and `process.exit` (bd-my9hk).
#[test]
fn raw_process_authority_stays_denied_bd_8nrud() {
    for (name, source) in [
        ("kill", "process.kill(1, 'SIGKILL');\n"),
        ("chdir", "process.chdir('/');\n"),
        ("abort", "process.abort();\n"),
        (
            "aliased kill",
            "const p = process; p['ki' + 'll'](1, 'SIGKILL');\n",
        ),
    ] {
        let (success, stderr, _) = run_frankenctl(
            &format!("fe_8nrud_{}_denied", name.replace(' ', "_")),
            "bd-8nrud-denied",
            source,
        );
        assert!(
            !success && stderr.contains("is not a function"),
            "process.{name} must stay denied; stderr: {stderr}"
        );
    }

    let (success, stderr, printed) = run_frankenctl(
        "fe_8nrud_alias",
        "bd-8nrud-alias",
        "const p = process;\n\
         p.nextTick(() => console.log('tick', p.env.HOME, process.env.PATH));\n\
         console.log(typeof p.kill, typeof p.chdir, typeof p.abort, typeof p.dlopen, p.pid);\n",
    );
    assert!(success, "{stderr}");
    assert_eq!(
        printed,
        [
            "undefined undefined undefined undefined 1",
            "tick undefined undefined"
        ]
    );
}

/// A non-callable callback is a typed error, not a silent drop.
#[test]
fn non_function_callback_is_typed_error_bd_8nrud() {
    let (success, stderr, _) = run_frankenctl(
        "fe_8nrud_bad_callback",
        "bd-8nrud-badcb",
        "process.nextTick(42);\n",
    );
    assert!(
        !success,
        "a non-function nextTick callback must fail typed; stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "The \"callback\" argument must be of type function. Received type number (42)"
        ),
        "the error must be Node's; stderr: {stderr}"
    );
}
