//! `frankenctl run --calls`: keep the program loaded and answer calls to its
//! exports (kbhh6.57). Calls come in as JSON lines, and every answer is one
//! JSON line.

use super::*;

use std::io::BufRead;
use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use frankenengine_engine::extension_calls::{
    CallHost, CallRecord, ExportCall, ExportOutcome, ExportReply, HostRequest, ReplayVerdict,
    ReplayedCalls,
};
use serde_json::value::RawValue;

const STANDARD_STREAM: &str = "-";
/// A longer line is refused instead of buffered.
const MAX_CALL_LINE_BYTES: usize = 16 * 1024 * 1024;
/// A file written this recently may be written again without a new time.
const CLOCK_GRANULARITY: Duration = Duration::from_secs(1);
/// Signatures expire without any file changing.
const DECISION_LASTS: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CallArgs {
    calls: PathBuf,
}

/// One line of the call stream.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallRequest {
    /// Comes back in the answer, unread.
    #[serde(default)]
    id: Option<Box<RawValue>>,
    export: String,
    #[serde(default)]
    args: Option<Box<RawValue>>,
    #[serde(default = "public")]
    label: Label,
    #[serde(default)]
    instruction_budget: Option<u64>,
}

fn public() -> Label {
    Label::Public
}

/// One line of the answer stream. The host asked for the value, so it gets it
/// with its label; keeping it from others is the host's part.
#[derive(Debug, Serialize)]
struct Answer<'a> {
    id: Option<&'a RawValue>,
    index: u64,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    label: &'a Label,
    /// Whether the instance takes more calls.
    open: bool,
    instructions: u64,
    #[serde(skip_serializing_if = "<[ConsoleEntry]>::is_empty")]
    console: &'a [ConsoleEntry],
    head: &'a str,
}

/// A line that did not become a call.
#[derive(Debug, Serialize)]
struct Refusal<'a> {
    id: Option<&'a RawValue>,
    outcome: &'static str,
    error: String,
    open: bool,
}

impl CallArgs {
    pub(super) fn new(calls: PathBuf, out: Option<&Path>) -> Result<Self, String> {
        if out.is_none() {
            return Err(
                "--calls writes the answers to standard output, so the run report needs --out \
                 <report.json>"
                    .to_string(),
            );
        }
        Ok(Self { calls })
    }

    /// Open the stream of calls to the program about to be loaded.
    pub(super) fn open(
        &self,
        args: &RunArgs,
        package: &ExtensionPackage,
    ) -> Result<Arc<CallSession>, String> {
        let input: Box<dyn BufRead + Send> = if self.calls == Path::new(STANDARD_STREAM) {
            Box::new(std::io::BufReader::new(std::io::stdin()))
        } else {
            let file = fs::File::open(&self.calls)
                .map_err(|error| format!("cannot open `{}`: {error}", self.calls.display()))?;
            Box::new(std::io::BufReader::new(file))
        };
        Ok(Arc::new(CallSession::new(Box::new(JsonLines {
            stream: Mutex::new(Stream {
                input,
                output: Box::new(std::io::stdout()),
                admission: AdmissionWatch::of_run(args, package),
                id: None,
            }),
            default_budget: run_runtime_config(args.instruction_budget, &args.overrides)
                .execution
                .deterministic_budget,
        }))))
    }
}

struct Stream {
    input: Box<dyn BufRead + Send>,
    output: Box<dyn Write + Send>,
    admission: AdmissionWatch,
    /// The id of the call being served.
    id: Option<Box<RawValue>>,
}

struct JsonLines {
    stream: Mutex<Stream>,
    default_budget: u64,
}

impl Stream {
    /// A host that is gone cannot be told anything, and the next read ends.
    fn send(&mut self, line: &impl Serialize) {
        let sent = serde_json::to_vec(line)
            .map_err(std::io::Error::from)
            .and_then(|mut bytes| {
                bytes.push(b'\n');
                self.output.write_all(&bytes)?;
                self.output.flush()
            });
        if let Err(error) = sent {
            eprintln!("cannot write an answer: {error}");
        }
    }

    fn refuse(&mut self, id: Option<&RawValue>, outcome: &'static str, error: String, open: bool) {
        self.send(&Refusal {
            id,
            outcome,
            error,
            open,
        });
    }

    /// The next line without its end, or `None` at the end of the stream.
    fn read_line(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut line = Vec::new();
        let limit = MAX_CALL_LINE_BYTES as u64 + 1;
        let read = std::io::Read::take(&mut self.input, limit)
            .read_until(b'\n', &mut line)
            .map_err(|error| format!("cannot read the next call: {error}"))?;
        if read == 0 {
            return Ok(None);
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        } else if line.len() > MAX_CALL_LINE_BYTES {
            return Err(format!("a call is longer than {MAX_CALL_LINE_BYTES} bytes"));
        }
        Ok(Some(line))
    }
}

fn parse_call(
    line: &[u8],
    default_budget: u64,
) -> Result<(Option<Box<RawValue>>, ExportCall), String> {
    let request: CallRequest =
        serde_json::from_slice(line).map_err(|error| format!("not a call: {error}"))?;
    let arguments = request
        .args
        .map_or_else(|| "[]".to_string(), |args| args.get().to_string());
    if !arguments.starts_with('[') {
        return Err("`args` must be an array".to_string());
    }
    let instruction_budget = request.instruction_budget.unwrap_or(default_budget);
    if !(1..=MAX_RUN_INSTRUCTION_BUDGET).contains(&instruction_budget) {
        return Err(format!(
            "`instruction_budget` must be 1 to {MAX_RUN_INSTRUCTION_BUDGET}"
        ));
    }
    Ok((
        request.id,
        ExportCall {
            export: request.export,
            arguments,
            label: request.label,
            instruction_budget,
        },
    ))
}

impl CallHost for JsonLines {
    fn next_request(&self) -> HostRequest {
        let mut stream = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let line = match stream.read_line() {
                Ok(Some(line)) => line,
                Ok(None) => return HostRequest::Close,
                Err(error) => {
                    stream.refuse(None, "stopped", error.clone(), false);
                    return HostRequest::Stop(error);
                }
            };
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let (id, call) = match parse_call(&line, self.default_budget) {
                Ok(parsed) => parsed,
                Err(error) => {
                    stream.refuse(None, "invalid_call", error, true);
                    continue;
                }
            };
            if let Err(reason) = stream.admission.still_admitted() {
                stream.refuse(id.as_deref(), "refused", reason.clone(), false);
                return HostRequest::Stop(format!("the extension may no longer run: {reason}"));
            }
            stream.id = id;
            return HostRequest::Call(call);
        }
    }

    fn answer(&self, record: &CallRecord, reply: &ExportReply) {
        let mut stream = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        let id = stream.id.take();
        let (outcome, value, error) = match &reply.outcome {
            ExportOutcome::Returned { json, .. } => (
                "returned",
                json.clone()
                    .and_then(|json| RawValue::from_string(json).ok()),
                None,
            ),
            ExportOutcome::Threw { error, .. } => ("threw", None, Some(error.as_str())),
            ExportOutcome::NotCallable => (
                "not_callable",
                None,
                Some("the entry module exports no function of this name"),
            ),
            ExportOutcome::NeverSettled => (
                "never_settled",
                None,
                Some("the promise is pending and nothing is left that could settle it"),
            ),
            ExportOutcome::Ended { error, .. } => ("ended", None, Some(error.as_str())),
        };
        stream.send(&Answer {
            id: id.as_deref(),
            index: record.index,
            outcome,
            value,
            error,
            label: reply.outcome.label(),
            open: !matches!(reply.outcome, ExportOutcome::Ended { .. }),
            instructions: reply.instructions,
            console: &reply.console,
            head: &record.head,
        });
    }
}

/// Answers whether the extension may still run. The check repeats what a new
/// run would decide, on a thread of its own, because the interpreter's thread
/// must not hold an orchestrator.
///
/// Its connection to the state database stays open until the session ends:
/// closing one would drop the locks this process holds on the same file
/// through the running orchestrator.
pub(super) struct AdmissionWatch {
    files: Vec<PathBuf>,
    seen: Vec<Option<(SystemTime, u64)>>,
    checked_at: SystemTime,
    decision_lasts: Duration,
    ask: mpsc::Sender<mpsc::Sender<Result<(), String>>>,
}

impl AdmissionWatch {
    fn of_run(args: &RunArgs, package: &ExtensionPackage) -> Self {
        let state = args.state_db.clone().or_else(package::default_state_db);
        let mut files = args.package.files();
        if let Some(state) = &state {
            let mut log = state.clone().into_os_string();
            log.push("-wal");
            files.extend([state.clone(), log.into()]);
        }
        let (signed, input, package) = (args.package.clone(), args.input.clone(), package.clone());
        Self::start(files, DECISION_LASTS, move || {
            // The recheck signs nothing, but an orchestrator needs an evidence
            // authority. Without one nothing is admitted.
            let mut orchestrator = new_cli_orchestrator(
                OrchestratorConfig::default(),
                RuntimeConfig::default(),
                None,
                "admission-recheck",
                &ContentHash::compute(package.source.as_bytes()),
                AmbientAuthorityGrant::DenyAll,
            )
            .map(|(mut orchestrator, _)| {
                if let Some(state) = state {
                    orchestrator.set_default_state_db(state);
                }
                orchestrator
            });
            move || {
                let orchestrator = orchestrator.as_mut().map_err(|error| error.clone())?;
                if let Some(decision) = signed.decide(&input, &package.source)? {
                    orchestrator.set_package_admission(decision.admission, true);
                }
                orchestrator
                    .recheck_admission(&package)
                    .map_err(|error| error.to_string())
            }
        })
    }

    /// `check` runs whenever one of `files` may have changed, and whenever the
    /// last decision is older than `decision_lasts`.
    fn start<C, F>(files: Vec<PathBuf>, decision_lasts: Duration, make_check: F) -> Self
    where
        F: FnOnce() -> C + Send + 'static,
        C: FnMut() -> Result<(), String>,
    {
        let (ask, questions) = mpsc::channel::<mpsc::Sender<Result<(), String>>>();
        std::thread::spawn(move || {
            let mut check = make_check();
            while let Ok(answer) = questions.recv() {
                let _ = answer.send(check());
            }
        });
        Self {
            seen: Vec::new(),
            files,
            checked_at: UNIX_EPOCH,
            decision_lasts,
            ask,
        }
    }

    fn still_admitted(&mut self) -> Result<(), String> {
        let now = SystemTime::now();
        let current: Vec<_> = self.files.iter().map(|path| file_state(path)).collect();
        let settled = current
            .iter()
            .flatten()
            .all(|(modified, _)| *modified + CLOCK_GRANULARITY < self.checked_at);
        let recent = now
            .duration_since(self.checked_at)
            .is_ok_and(|age| age < self.decision_lasts);
        if settled && recent && current == self.seen {
            return Ok(());
        }
        let (answer, wait) = mpsc::channel();
        self.ask
            .send(answer)
            .map_err(|_| "the admission check has stopped".to_string())?;
        wait.recv()
            .map_err(|_| "the admission check has stopped".to_string())??;
        self.seen = current;
        self.checked_at = now;
        Ok(())
    }
}

fn file_state(path: &Path) -> Option<(SystemTime, u64)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

/// Serve the recorded calls again during a replay.
pub(super) fn install_replay_calls(
    orchestrator: &mut ExecutionOrchestrator,
    log: Option<&CallLog>,
) -> Option<ReplayVerdict> {
    let (host, verdict) = ReplayedCalls::new(log?.clone());
    orchestrator.set_call_session(Arc::new(CallSession::new(Box::new(host))));
    Some(verdict)
}

/// How a replayed session differs from its recording.
pub(super) fn replayed_calls_divergence(verdict: Option<&ReplayVerdict>) -> Option<String> {
    let index = verdict?.first_difference()?;
    Some(format!(
        "the answer to call {index} differs from the recording"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_line_keeps_its_arguments_as_sent() {
        let line = br#"{"id":[1,"x"],"export":"f","args":[{"b":1,"a":1.50}],"label":"Secret"}"#;
        let (id, call) = parse_call(line, 500).unwrap();
        assert_eq!(id.unwrap().get(), r#"[1,"x"]"#);
        assert_eq!(call.arguments, r#"[{"b":1,"a":1.50}]"#);
        assert_eq!(call.label, Label::Secret);
        assert_eq!(call.instruction_budget, 500);
        assert_eq!(
            parse_call(br#"{"export":"f"}"#, 500).unwrap().1.arguments,
            "[]"
        );
    }

    #[test]
    fn a_line_that_is_not_a_call_is_refused() {
        for line in [
            "",
            "[]",
            r#"{"args":[]}"#,
            r#"{"export":"f","args":{}}"#,
            r#"{"export":"f","argz":[]}"#,
            r#"{"export":"f","label":"unheard"}"#,
            r#"{"export":"f","instruction_budget":0}"#,
            r#"{"export":"f"} trailing"#,
        ] {
            assert!(parse_call(line.as_bytes(), 500).is_err(), "{line}");
        }
    }

    #[test]
    fn the_watch_asks_again_only_after_a_file_changed() {
        let directory = std::env::temp_dir().join(format!(
            "frankenctl-watch-{}-{}",
            std::process::id(),
            current_unix_ns()
        ));
        fs::create_dir_all(&directory).unwrap();
        let file = directory.join("revocations.json");
        fs::write(&file, "one").unwrap();
        let old = SystemTime::now() - Duration::from_secs(60);
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let path = file.clone();
        let hour = Duration::from_secs(3600);
        let mut watch = AdmissionWatch::start(vec![file.clone()], hour, move || {
            move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                match fs::read_to_string(&path).unwrap().as_str() {
                    "revoked" => Err("revoked".to_string()),
                    _ => Ok(()),
                }
            }
        });
        let count = || asked.load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..3 {
            assert_eq!(watch.still_admitted(), Ok(()));
        }
        assert_eq!(count(), 1);
        watch.decision_lasts = Duration::ZERO;
        assert_eq!(watch.still_admitted(), Ok(()));
        assert_eq!(count(), 2, "an old decision was used again");
        watch.decision_lasts = hour;
        fs::write(&file, "two").unwrap();
        assert_eq!(watch.still_admitted(), Ok(()));
        // Written a moment ago, so a second write could look the same.
        assert_eq!(watch.still_admitted(), Ok(()));
        assert_eq!(count(), 4);
        fs::write(&file, "revoked").unwrap();
        assert_eq!(watch.still_admitted(), Err("revoked".to_string()));
    }
}
