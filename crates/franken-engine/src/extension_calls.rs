//! Repeated calls to the exports of one loaded extension (kbhh6.57).
//!
//! A run normally ends when the program has nothing left to do. With a
//! [`CallSession`] installed, the interpreter keeps the loaded program and asks
//! the session for calls until the host has no more.
//!
//! What crosses a call, and what does not:
//!
//! - The heap, module state, pending timers and pending promises stay.
//! - Every call has its own instruction budget. Work a timer does counts
//!   against the call during which it runs.
//! - The label of what steered the program stays. A call that branched on a
//!   secret may have left its answer in the heap, so later calls are held to
//!   the same sinks. A host that needs independence loads a second instance.
//! - An error the program throws belongs to the call. An exhausted budget, a
//!   denied capability or a containment ends the instance, because the program
//!   was stopped halfway through a change to its own state.
//!
//! Every call is a [`CallRecord`] in a hash chain. The run's signed evidence
//! holds the length and head of the chain, so one signature covers all calls.
//! A process that is killed leaves records that nothing signed.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::baseline_interpreter::ConsoleEntry;
use crate::ifc_artifacts::Label;

const CHAIN_START: &str = "franken-engine.extension-calls.v1";

/// One call as the host asks for it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportCall {
    pub export: String,
    /// The arguments as the text of one JSON array.
    pub arguments: String,
    /// The label of the arguments.
    pub label: Label,
    pub instruction_budget: u64,
}

/// Arguments can be protected, so debug output shows only their size.
impl fmt::Debug for ExportCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExportCall({}, {} argument bytes, {})",
            self.export,
            self.arguments.len(),
            self.label
        )
    }
}

/// What a call came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ExportOutcome {
    /// The returned or resolved value as JSON; `None` if JSON has no form for
    /// it, as for `undefined`.
    Returned { json: Option<String>, label: Label },
    /// The program threw, or its promise was rejected.
    Threw { error: String, label: Label },
    /// The entry module exports no function of this name.
    NotCallable,
    /// The promise is still pending and nothing is left that could settle it.
    NeverSettled,
    /// The instance ended during this call.
    Ended { error: String, label: Label },
}

impl ExportOutcome {
    /// The label of the value or error text.
    pub fn label(&self) -> &Label {
        match self {
            Self::Returned { label, .. }
            | Self::Threw { label, .. }
            | Self::Ended { label, .. } => label,
            Self::NotCallable | Self::NeverSettled => &Label::Public,
        }
    }
}

/// The interpreter's answer to one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReply {
    pub outcome: ExportOutcome,
    /// Instructions the call executed, its share of timers included.
    pub instructions: u64,
    pub console: Vec<ConsoleEntry>,
}

/// One link of the call chain. It holds the call itself, which replay needs,
/// and only a digest of the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecord {
    pub index: u64,
    pub call: ExportCall,
    pub instructions: u64,
    pub reply_digest: String,
    /// Digest of this record and the one before it.
    pub head: String,
}

/// Length and head of the chain, as signed in the run's evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallChain {
    pub calls: u64,
    pub head: String,
}

/// What the host wants next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRequest {
    Call(ExportCall),
    /// No more calls. Pending timers finish and the run ends normally.
    Close,
    /// The extension may no longer run. It ends at once, pending timers
    /// included, and the reason is signed as the run's end.
    Stop(String),
}

/// The host's side: where calls come from and answers go.
pub trait CallHost: Send + Sync {
    /// Wait for the next request. The host checks here that the extension may
    /// still run.
    fn next_request(&self) -> HostRequest;

    fn answer(&self, record: &CallRecord, reply: &ExportReply);
}

/// The calls of one loaded extension.
pub struct CallSession {
    host: Box<dyn CallHost>,
    state: Mutex<SessionState>,
}

#[derive(Default)]
struct SessionState {
    log: CallLog,
    current: Option<ExportCall>,
}

/// Everything the host asked for, in order. With the program, this is what
/// replay needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallLog {
    pub records: Vec<CallRecord>,
    /// Why the host stopped the extension, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

impl fmt::Debug for CallSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CallSession({:?})", self.chain())
    }
}

impl CallSession {
    pub fn new(host: Box<dyn CallHost>) -> Self {
        Self {
            host,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, SessionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn next_request(&self) -> HostRequest {
        let request = self.host.next_request();
        let mut state = self.state();
        match &request {
            HostRequest::Call(call) => state.current = Some(call.clone()),
            HostRequest::Close => {}
            HostRequest::Stop(reason) => state.log.stopped = Some(reason.clone()),
        }
        request
    }

    /// Record the answer to the call `next_request` returned last.
    pub(crate) fn finish_call(&self, reply: &ExportReply) {
        let record = {
            let mut state = self.state();
            let Some(call) = state.current.take() else {
                return;
            };
            let record = CallRecord::after(state.log.records.last(), call, reply);
            state.log.records.push(record.clone());
            record
        };
        self.host.answer(&record, reply);
    }

    pub fn chain(&self) -> CallChain {
        let state = self.state();
        CallChain {
            calls: state.log.records.len() as u64,
            head: state
                .log
                .records
                .last()
                .map_or_else(|| chain_digest(&[]), |record| record.head.clone()),
        }
    }

    pub fn log(&self) -> CallLog {
        self.state().log.clone()
    }

    /// Instructions of all answered calls. Each call had its own budget, so
    /// they do not count against the one of the run.
    pub fn instructions(&self) -> u64 {
        self.state()
            .log
            .records
            .iter()
            .fold(0, |sum, record| sum.saturating_add(record.instructions))
    }
}

impl CallRecord {
    fn after(previous: Option<&Self>, call: ExportCall, reply: &ExportReply) -> Self {
        let index = previous.map_or(0, |record| record.index + 1);
        let reply_digest = reply_digest(reply);
        let head = chain_digest(&[
            previous.map_or("", |record| record.head.as_str()),
            &index.to_string(),
            &call.export,
            &call.arguments,
            &call.label.to_string(),
            &call.instruction_budget.to_string(),
            &reply.instructions.to_string(),
            &reply_digest,
        ]);
        Self {
            index,
            call,
            instructions: reply.instructions,
            reply_digest,
            head,
        }
    }
}

/// A digest over fields, each preceded by its length.
fn chain_digest(fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_START);
    for field in fields {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    hex::encode(hasher.finalize())
}

fn reply_digest(reply: &ExportReply) -> String {
    let (kind, text) = match &reply.outcome {
        ExportOutcome::Returned { json: None, .. } => ("undefined", ""),
        ExportOutcome::Returned {
            json: Some(json), ..
        } => ("returned", json.as_str()),
        ExportOutcome::Threw { error, .. } => ("threw", error.as_str()),
        ExportOutcome::NotCallable => ("not_callable", ""),
        ExportOutcome::NeverSettled => ("never_settled", ""),
        ExportOutcome::Ended { error, .. } => ("ended", error.as_str()),
    };
    let label = reply.outcome.label().to_string();
    let mut fields = vec![kind, text, label.as_str()];
    let levels: Vec<String> = reply
        .console
        .iter()
        .map(|entry| format!("{:?}", entry.level))
        .collect();
    for (entry, level) in reply.console.iter().zip(&levels) {
        fields.extend([level.as_str(), entry.message.as_str()]);
    }
    chain_digest(&fields)
}

/// Repeats a recorded session. Calls come from the log, and every answer must
/// give the record that is in it.
#[derive(Debug)]
pub struct ReplayedCalls {
    log: CallLog,
    progress: std::sync::Arc<Mutex<ReplayProgress>>,
}

#[derive(Debug, Default)]
struct ReplayProgress {
    asked: usize,
    answered: usize,
    diverged: Option<u64>,
    /// The program was ready for a call after the last recorded one.
    asked_for_more: bool,
}

/// How far a replay got, readable after the run has consumed the host.
#[derive(Debug, Clone)]
pub struct ReplayVerdict {
    expected: usize,
    progress: std::sync::Arc<Mutex<ReplayProgress>>,
}

impl ReplayedCalls {
    pub fn new(log: CallLog) -> (Self, ReplayVerdict) {
        let progress = std::sync::Arc::default();
        let verdict = ReplayVerdict {
            expected: log.records.len(),
            progress: std::sync::Arc::clone(&progress),
        };
        (Self { log, progress }, verdict)
    }
}

impl ReplayVerdict {
    /// The first call whose answer differs or never came; `None` if all agree.
    pub fn first_difference(&self) -> Option<u64> {
        let progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        progress
            .diverged
            .or_else(|| (progress.answered < self.expected).then_some(progress.answered as u64))
    }

    /// Whether the run got past the last recorded call. If the recorded run
    /// did not, nobody knows what would have been called next.
    pub fn asked_for_more(&self) -> bool {
        self.progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .asked_for_more
    }
}

impl CallHost for ReplayedCalls {
    fn next_request(&self) -> HostRequest {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        match self.log.records.get(progress.asked) {
            Some(record) => {
                progress.asked += 1;
                HostRequest::Call(record.call.clone())
            }
            None => {
                progress.asked_for_more = true;
                match &self.log.stopped {
                    Some(reason) => HostRequest::Stop(reason.clone()),
                    None => HostRequest::Close,
                }
            }
        }
    }

    fn answer(&self, record: &CallRecord, _reply: &ExportReply) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if progress.diverged.is_none() && self.log.records.get(progress.answered) != Some(record) {
            progress.diverged = Some(record.index);
        }
        progress.answered += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(export: &str, arguments: &str) -> ExportCall {
        ExportCall {
            export: export.to_string(),
            arguments: arguments.to_string(),
            label: Label::Public,
            instruction_budget: 1_000,
        }
    }

    fn reply(json: &str) -> ExportReply {
        ExportReply {
            outcome: ExportOutcome::Returned {
                json: Some(json.to_string()),
                label: Label::Public,
            },
            instructions: 7,
            console: Vec::new(),
        }
    }

    fn chain(calls: &[(ExportCall, ExportReply)]) -> Vec<CallRecord> {
        let mut records: Vec<CallRecord> = Vec::new();
        for (call, reply) in calls {
            records.push(CallRecord::after(records.last(), call.clone(), reply));
        }
        records
    }

    #[test]
    fn the_head_depends_on_every_field_and_on_the_order() {
        let first = (call("add", "[1,2]"), reply("3"));
        let second = (call("add", "[3,4]"), reply("7"));
        let head = |calls: &[(ExportCall, ExportReply)]| chain(calls).last().unwrap().head.clone();
        let original = head(&[first.clone(), second.clone()]);
        assert_eq!(original, head(&[first.clone(), second.clone()]));
        assert_ne!(original, head(&[second.clone(), first.clone()]));
        assert_ne!(original, head(std::slice::from_ref(&first)));

        let mut variants = Vec::new();
        for change in 0..7 {
            let (mut call, mut reply) = first.clone();
            match change {
                0 => call.export = "sub".to_string(),
                1 => call.arguments = "[1,3]".to_string(),
                2 => call.label = Label::Secret,
                3 => call.instruction_budget += 1,
                4 => reply.instructions += 1,
                5 => {
                    reply.outcome = ExportOutcome::Threw {
                        error: "3".to_string(),
                        label: Label::Public,
                    }
                }
                _ => {
                    reply.outcome = ExportOutcome::Returned {
                        json: Some("3".to_string()),
                        label: Label::Secret,
                    }
                }
            }
            variants.push(head(&[(call, reply), second.clone()]));
        }
        variants.push(original);
        variants.sort();
        variants.dedup();
        assert_eq!(variants.len(), 8, "two different sessions share a head");
    }

    #[test]
    fn a_replay_names_the_first_call_that_differs() {
        let calls = [
            (call("add", "[1,2]"), reply("3")),
            (call("add", "[3,4]"), reply("7")),
        ];
        let answer_with = |second: &str| {
            let (host, verdict) = ReplayedCalls::new(CallLog {
                records: chain(&calls),
                stopped: Some("quarantined".to_string()),
            });
            let session = CallSession::new(Box::new(host));
            assert_eq!(verdict.first_difference(), Some(0), "nothing has run yet");
            for json in ["3", second] {
                assert!(matches!(session.next_request(), HostRequest::Call(_)));
                session.finish_call(&reply(json));
            }
            assert_eq!(
                session.next_request(),
                HostRequest::Stop("quarantined".to_string())
            );
            assert_eq!(session.log().stopped.as_deref(), Some("quarantined"));
            verdict.first_difference()
        };
        assert_eq!(answer_with("7"), None);
        assert_eq!(answer_with("8"), Some(1));
    }
}
