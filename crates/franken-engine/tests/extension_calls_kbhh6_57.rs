//! A host loads an extension once and calls its exports many times (kbhh6.57).
//!
//! Every test runs the public orchestrator. The host is a list of calls and a
//! list of what came back.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig, OrchestratorResult,
};
use frankenengine_engine::extension_calls::{
    CallHost, CallLog, CallRecord, CallSession, ExportCall, ExportOutcome, ExportReply,
    HostRequest, ReplayedCalls,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::runtime_config::RuntimeConfig;

const BUDGET: u64 = 20_000;

fn call(export: &str, arguments: &str) -> ExportCall {
    ExportCall {
        export: export.to_string(),
        arguments: arguments.to_string(),
        label: Label::Public,
        instruction_budget: BUDGET,
    }
}

type Answers = Arc<Mutex<Vec<(CallRecord, ExportReply)>>>;

struct Host {
    calls: Mutex<std::vec::IntoIter<ExportCall>>,
    /// Asked for after the last call.
    end: HostRequest,
    answers: Answers,
}

impl CallHost for Host {
    fn next_request(&self) -> HostRequest {
        match self.calls.lock().unwrap().next() {
            Some(call) => HostRequest::Call(call),
            None => self.end.clone(),
        }
    }

    fn answer(&self, record: &CallRecord, reply: &ExportReply) {
        self.answers
            .lock()
            .unwrap()
            .push((record.clone(), reply.clone()));
    }
}

struct Session {
    result: Result<OrchestratorResult, String>,
    answers: Vec<(CallRecord, ExportReply)>,
    calls: Arc<CallSession>,
}

impl Session {
    fn outcomes(&self) -> Vec<String> {
        self.answers
            .iter()
            .map(|(_, reply)| match &reply.outcome {
                ExportOutcome::Returned { json, .. } => {
                    json.clone().unwrap_or_else(|| "undefined".to_string())
                }
                ExportOutcome::Threw { error, .. } => format!("threw {error}"),
                ExportOutcome::NotCallable => "not callable".to_string(),
                ExportOutcome::NeverSettled => "never settled".to_string(),
                ExportOutcome::Ended { error, .. } => format!("ended {error}"),
            })
            .collect()
    }
}

fn package(source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "kbhh6-57".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: [
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "timer",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn config() -> OrchestratorConfig {
    OrchestratorConfig {
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    }
}

fn run_session(
    orchestrator: &mut ExecutionOrchestrator,
    source: &str,
    host: Box<dyn CallHost>,
) -> (Result<OrchestratorResult, String>, Arc<CallSession>) {
    let session = Arc::new(CallSession::new(host));
    orchestrator.set_call_session(Arc::clone(&session));
    let result = orchestrator
        .execute(&package(source))
        .map_err(|error| error.to_string());
    (result, session)
}

fn serve_with(
    orchestrator: &mut ExecutionOrchestrator,
    source: &str,
    calls: Vec<ExportCall>,
) -> Session {
    serve_until(orchestrator, source, calls, HostRequest::Close)
}

fn serve_until(
    orchestrator: &mut ExecutionOrchestrator,
    source: &str,
    calls: Vec<ExportCall>,
    end: HostRequest,
) -> Session {
    let answers = Answers::default();
    let host = Host {
        calls: Mutex::new(calls.into_iter()),
        end,
        answers: Arc::clone(&answers),
    };
    let (result, calls) = run_session(orchestrator, source, Box::new(host));
    let answers = answers.lock().unwrap().clone();
    Session {
        result,
        answers,
        calls,
    }
}

fn serve(source: &str, calls: Vec<ExportCall>) -> Session {
    serve_with(&mut ExecutionOrchestrator::new(config()), source, calls)
}

const COUNTER: &str = "
let total = 0;
export function add(n) { total += n; return { total, seen: [n] }; }
export const twice = (n) => n * 2;
export default function () { return 'default'; }
export function nothing() {}
export const version = 3;
";

#[test]
fn state_stays_between_calls_and_every_export_form_is_callable() {
    let session = serve(
        COUNTER,
        vec![
            call("add", "[1]"),
            call("add", "[41]"),
            call("twice", "[2.5]"),
            call("default", "[]"),
            call("nothing", "[]"),
            call("version", "[]"),
            call("absent", "[]"),
        ],
    );
    assert_eq!(
        session.outcomes(),
        [
            r#"{"total":1,"seen":[1]}"#,
            r#"{"total":42,"seen":[41]}"#,
            "5",
            r#""default""#,
            "undefined",
            "not callable",
            "not callable",
        ]
    );
    assert!(session.result.is_ok(), "{:?}", session.result);
    for (_, reply) in &session.answers[..5] {
        assert!(reply.instructions > 0);
    }
}

#[test]
fn two_instances_do_not_share_state() {
    let mut orchestrator = ExecutionOrchestrator::new(config());
    for _ in 0..2 {
        let session = serve_with(&mut orchestrator, COUNTER, vec![call("add", "[5]")]);
        assert_eq!(session.outcomes(), [r#"{"total":5,"seen":[5]}"#]);
    }
}

#[test]
fn a_commonjs_entry_serves_what_it_exports() {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    });
    let session = serve_with(
        &mut orchestrator,
        "let n = 0; exports.next = () => ++n;",
        vec![call("next", "[]"), call("next", "[]")],
    );
    assert_eq!(session.outcomes(), ["1", "2"]);
}

#[test]
fn a_thrown_error_belongs_to_its_call() {
    let session = serve(
        "
export function boom(x) { throw new RangeError('no ' + x); }
export function broken() { return null.field; }
export async function late(x) { await null; throw new Error('late ' + x); }
export function circular() { const a = {}; a.a = a; return a; }
export function fine() { return 1; }
",
        vec![
            call("boom", "[7]"),
            call("broken", "[]"),
            call("late", "[8]"),
            call("circular", "[]"),
            call("fine", "[]"),
        ],
    );
    let outcomes = session.outcomes();
    assert_eq!(outcomes[0], "threw RangeError: no 7");
    assert!(outcomes[1].starts_with("threw "), "{outcomes:?}");
    assert_eq!(outcomes[2], "threw Error: late 8");
    assert!(outcomes[3].starts_with("threw "), "{outcomes:?}");
    assert_eq!(outcomes[4], "1");
    assert!(session.result.is_ok(), "{:?}", session.result);
}

#[test]
fn every_call_has_its_own_budget_and_an_exhausted_one_ends_the_instance() {
    let source = "
export function spin(n) { let s = 0; for (let i = 0; i < n; i++) s += i; return s; }
";
    // Together these need far more than one budget.
    let mut calls = vec![call("spin", "[3000]"); 20];
    let session = serve(source, calls.clone());
    assert_eq!(session.outcomes(), vec!["4498500"; 20]);
    let costs: Vec<u64> = session
        .answers
        .iter()
        .map(|(_, reply)| reply.instructions)
        .collect();
    assert!(costs.iter().sum::<u64>() > 5 * BUDGET, "{costs:?}");
    assert!(costs.iter().all(|cost| *cost <= BUDGET), "{costs:?}");
    let result = session.result.expect("the calls are within their budgets");
    assert_eq!(session.calls.instructions(), costs.iter().sum::<u64>());
    assert!(result.instructions_executed > session.calls.instructions());

    calls.truncate(1);
    calls.push(call("spin", "[1000000]"));
    calls.push(call("spin", "[1]"));
    let session = serve(source, calls);
    let outcomes = session.outcomes();
    assert_eq!(outcomes.len(), 2, "a call was answered after the end");
    assert_eq!(outcomes[0], "4498500");
    assert!(outcomes[1].starts_with("ended "), "{outcomes:?}");
    assert!(session.result.is_err());
}

#[test]
fn a_denied_capability_ends_the_instance() {
    let session = serve(
        "
export function ok() { return 1; }
export function reach() { return fetch('http://127.0.0.1:9/'); }
",
        vec![call("ok", "[]"), call("reach", "[]"), call("ok", "[]")],
    );
    let outcomes = session.outcomes();
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    assert!(
        outcomes[1].contains("capability denied"),
        "the denial must be named: {outcomes:?}"
    );
    assert!(session.result.is_err());
}

#[test]
fn timers_and_promises_carry_over() {
    let session = serve(
        "
let ticks = 0;
let release;
const gate = new Promise((resolve) => { release = resolve; });
export function start() { setTimeout(() => { ticks += 1; }, 5); return ticks; }
export function count() { return ticks; }
export function sleep(ms) { return new Promise((r) => setTimeout(() => r(ticks), ms)); }
export function waiting() { return gate.then((v) => 'got ' + v); }
export function open(v) { release(v); return 'opened'; }
",
        vec![
            call("start", "[]"),
            // Nobody waits, so the timer has not run.
            call("count", "[]"),
            // This call waits longer than the first timer.
            call("sleep", "[50]"),
            call("count", "[]"),
            // Nothing is left that could open the gate during this call.
            call("waiting", "[]"),
            call("open", r#"["x"]"#),
            call("waiting", "[]"),
        ],
    );
    assert_eq!(
        session.outcomes(),
        [
            "0",
            "0",
            "1",
            "1",
            "never settled",
            r#""opened""#,
            r#""got x""#,
        ]
    );
}

#[test]
fn console_output_goes_to_the_call_that_printed_it() {
    let session = serve(
        "
export function say(x) { console.log('said ' + x); return x; }
",
        vec![call("say", "[1]"), call("say", "[2]")],
    );
    let printed: Vec<Vec<String>> = session
        .answers
        .iter()
        .map(|(_, reply)| {
            reply
                .console
                .iter()
                .map(|entry| entry.message.clone())
                .collect()
        })
        .collect();
    assert_eq!(printed, [vec!["said 1"], vec!["said 2"]]);
}

#[test]
fn what_a_secret_steered_stays_labelled_in_later_calls() {
    let secret = ExportCall {
        label: Label::Secret,
        ..call("remember", "[true]")
    };
    let source = "
let bit = 0;
export function remember(x) { if (x) bit = 1; }
export function recall() { return bit; }
export function say() { console.log('hi'); return 1; }
";
    let session = serve(
        source,
        vec![call("recall", "[]"), secret.clone(), call("recall", "[]")],
    );
    let labels: Vec<Label> = session
        .answers
        .iter()
        .map(|(_, reply)| reply.outcome.label().clone())
        .collect();
    assert_eq!(labels, [Label::Public, Label::Secret, Label::Secret]);

    let session = serve(source, vec![call("say", "[]"), secret, call("say", "[]")]);
    let outcomes = session.outcomes();
    assert_eq!(outcomes[0], "1");
    assert!(outcomes[2].starts_with("ended "), "{outcomes:?}");
}

#[test]
fn a_labelled_argument_labels_what_comes_back() {
    let protected = ExportCall {
        label: Label::Confidential,
        ..call("wrap", r#"[{"key":"value"}]"#)
    };
    let session = serve(
        "export function wrap(x) { return { inner: x.key }; }",
        vec![protected],
    );
    assert_eq!(session.outcomes(), [r#"{"inner":"value"}"#]);
    assert_eq!(
        *session.answers[0].1.outcome.label(),
        Label::Confidential,
        "the argument's label was lost on the way through the program"
    );
}

/// Ignoring the argument, passing it on or waiting for it decides nothing.
#[test]
fn a_protected_argument_that_steers_nothing_leaves_later_calls_alone() {
    let protected = ExportCall {
        label: Label::Secret,
        ..call("wrap", r#"[{"key":"value"}]"#)
    };
    let session = serve(
        "
export function wrap(x) { return { inner: x.key }; }
export function say() { console.log('hi'); return 1; }
",
        vec![protected, call("say", "[]")],
    );
    assert_eq!(session.outcomes(), [r#"{"inner":"value"}"#, "1"]);
    assert_eq!(*session.answers[1].1.outcome.label(), Label::Public);

    let bodies = [
        "return 1;",
        "return x + 1;",
        "return JSON.stringify([x]);",
        "return Promise.resolve(x);",
        "return [x].map((v) => v + 1)[0];",
        "return Promise.resolve(JSON.stringify([x])).then((text) => text + '.');",
        "return (async () => { const text = JSON.stringify([x]); await null; return text; })();",
        "return new Promise((done) => setTimeout(() => done(x), 1));",
    ];
    for body in bodies {
        let protected = ExportCall {
            label: Label::Secret,
            ..call("use", "[4711]")
        };
        let session = serve(
            &format!(
                "export function use(x) {{ {body} }}
                 export function say() {{ console.log('hi'); return 1; }}"
            ),
            vec![protected, call("say", "[]")],
        );
        let labels: Vec<&Label> = session
            .answers
            .iter()
            .map(|(_, reply)| reply.outcome.label())
            .collect();
        assert_eq!(labels, [&Label::Secret, &Label::Public], "{body}");
        assert_eq!(session.outcomes()[1], "1", "{body}");
    }
}

#[test]
fn a_stopped_extension_runs_nothing_more_and_the_reason_is_signed() {
    let source = "
export function later() { setTimeout(() => console.log('late'), 5); return 1; }
";
    let run = |end: HostRequest| {
        let mut orchestrator = ExecutionOrchestrator::new(config());
        let session = serve_until(&mut orchestrator, source, vec![call("later", "[]")], end);
        assert_eq!(session.outcomes(), ["1"]);
        (orchestrator, session)
    };
    let (_, closed) = run(HostRequest::Close);
    let printed = closed.result.expect("a closed session ends normally");
    assert_eq!(printed.console_output.len(), 1, "the timer ran");

    let (stopped, session) = run(HostRequest::Stop("quarantined".to_string()));
    let error = session
        .result
        .expect_err("a stopped session is a failed run");
    assert!(error.contains("quarantined"), "{error}");
    assert_eq!(stopped.last_failed_console_output().len(), 0);
    assert_eq!(
        session.calls.log().stopped.as_deref(),
        Some("quarantined"),
        "replay needs to stop at the same place"
    );
}

#[test]
fn a_heap_that_only_grows_ends_the_instance_and_one_that_does_not_goes_on() {
    let run = |source: &str| {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.max_total_memory_bytes = Some(24 << 20);
        let mut orchestrator = ExecutionOrchestrator::new_with_runtime_config(config(), runtime);
        serve_with(&mut orchestrator, source, vec![call("fill", "[]"); 400])
    };
    let kept = run("
const all = [];
export function fill() {
  const a = [];
  for (let i = 0; i < 1000; i++) a.push({ i });
  all.push(a);
  return all.length;
}
");
    let last = kept.outcomes().pop().unwrap();
    assert!(kept.answers.len() < 400, "nothing limited the heap");
    assert!(last.starts_with("ended "), "{last}");

    let dropped = run("
let calls = 0;
export function fill() {
  const a = [];
  for (let i = 0; i < 1000; i++) a.push({ i });
  return ++calls;
}
");
    assert_eq!(dropped.outcomes().pop().unwrap(), "400");
}

#[test]
fn the_signed_evidence_names_the_whole_chain() {
    let session = serve(COUNTER, vec![call("add", "[1]"), call("add", "[2]")]);
    let chain = session.calls.chain();
    assert_eq!(chain.calls, 2);
    let result = session.result.expect("the session ends normally");
    let signed: Vec<_> = result
        .evidence_entries
        .iter()
        .filter(|entry| entry.metadata.contains_key("terminal_record"))
        .collect();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].metadata["export_calls"], "2");
    assert_eq!(signed[0].metadata["export_call_head"], chain.head);
}

const HISTORY: &str = "
const seen = new Map();
export function put(k, v) { seen.set(k, (seen.get(k) ?? 0) + v); return [...seen.entries()]; }
export async function sum() { await null; let s = 0; for (const [, v] of seen) s += v; return s; }
";

fn hundred_calls() -> Vec<ExportCall> {
    (0..100)
        .map(|i| {
            if i % 10 == 9 {
                call("sum", "[]")
            } else {
                call("put", &format!(r#"["k{}",{i}]"#, i % 7))
            }
        })
        .collect()
}

fn replay(records: Vec<CallRecord>) -> (Option<u64>, String) {
    let (host, verdict) = ReplayedCalls::new(CallLog {
        records,
        stopped: None,
    });
    let mut orchestrator = ExecutionOrchestrator::new(config());
    let (result, session) = run_session(&mut orchestrator, HISTORY, Box::new(host));
    result.expect("the replayed session ends normally");
    (verdict.first_difference(), session.chain().head)
}

#[test]
fn a_hundred_calls_replay_and_a_changed_one_is_found() {
    let session = serve(HISTORY, hundred_calls());
    assert_eq!(session.answers.len(), 100);
    assert!(session.result.is_ok(), "{:?}", session.result);
    let records = session.calls.log().records;
    let head = session.calls.chain().head;
    assert_eq!(replay(records.clone()), (None, head.clone()));

    let mut changed = records.clone();
    changed[41].call.arguments = r#"["k0",1000]"#.to_string();
    assert_eq!(replay(changed).0, Some(41));

    let mut reordered = records.clone();
    reordered.swap(20, 21);
    assert_eq!(replay(reordered).0, Some(20));

    let mut shortened = records;
    shortened.pop();
    let (difference, shorter) = replay(shortened);
    assert_eq!(difference, None, "a prefix is a valid shorter session");
    assert_ne!(
        shorter, head,
        "only the signed head shows that calls are missing"
    );
}
