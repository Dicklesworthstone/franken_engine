//! bd-x85a7: authenticated lowering contract for Node `child_process` effects.

use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Barrier, Mutex};
#[cfg(target_os = "linux")]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
#[cfg(target_os = "linux")]
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::baseline_interpreter::{InterpreterError, LaneChoice};
#[cfg(target_os = "linux")]
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::checkpoint::CancellationToken;
#[cfg(target_os = "linux")]
use frankenengine_engine::execution_cell::CellInterpreterOutcome;
use frankenengine_engine::execution_cell::{
    CellError, CellExecutionError, CellExecutionEvent, CellExecutionEventKind,
};
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
    ProcessSpawnAttemptAuthority, ProcessSpawnAttemptError,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, LoweringPipelineError, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
#[cfg(target_os = "linux")]
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_extension_host::host_effect_journal::{
    HostEffectJournalAttemptRecord, HostEffectJournalEntry, InMemoryHostEffectJournal,
};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoError, HostIoExceptionProvenance, HostIoOutcome, HostIoProvider,
    HostIoRequest, HostIoResponse,
};
use frankenengine_extension_host::process_spawn::{
    DenyAllProcessSpawn, ProcessExit, ProcessLaunch, ProcessSpawnCapability, ProcessSpawnError,
    ProcessSpawnOutcome, ProcessSpawnProvider, ProcessSpawnRequest, ProcessSpawnResponse,
    ProcessStdio,
};
#[cfg(target_os = "linux")]
use frankenengine_extension_host::process_spawn::{NativeProcessSpawn, ProcessSpawnPolicy};

#[derive(Debug)]
struct RandomOnlyHostIo;

impl HostIoProvider for RandomOnlyHostIo {
    fn name(&self) -> &str {
        "random-only-host-io"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        HostIoExceptionProvenance::ProviderInternal
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        if !granted.contains(&HostIoCapability::RandomRead) {
            return Err(HostIoError::Denied {
                reason: "random_read not granted".to_string(),
            });
        }
        match request {
            HostIoRequest::RandomRead { byte_len } => Ok(HostIoResponse::RandomRead {
                bytes: vec![0xA5; *byte_len as usize],
            }),
            other => Err(HostIoError::NotImplemented {
                what: format!("{other:?}"),
            }),
        }
    }
}

#[derive(Debug)]
struct RecordingProcessSpawn {
    seen: Mutex<Vec<ProcessSpawnRequest>>,
    outcome: ProcessSpawnOutcome,
}

impl RecordingProcessSpawn {
    fn successful(stdout: &[u8]) -> Self {
        Self {
            seen: Mutex::new(Vec::new()),
            outcome: Ok(ProcessSpawnResponse::Run {
                exit: ProcessExit {
                    success: true,
                    code: Some(0),
                    signal: None,
                },
                stdout: stdout.to_vec(),
                stderr: Vec::new(),
            }),
        }
    }

    fn denying() -> Self {
        Self {
            seen: Mutex::new(Vec::new()),
            outcome: Err(ProcessSpawnError::Denied {
                reason: "test policy denied process launch".to_string(),
            }),
        }
    }
}

impl ProcessSpawnProvider for RecordingProcessSpawn {
    fn name(&self) -> &str {
        "recording-process-spawn"
    }

    fn exception_provenance(&self) -> HostIoExceptionProvenance {
        HostIoExceptionProvenance::ProviderInternal
    }

    fn perform(
        &self,
        request: &ProcessSpawnRequest,
        granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        assert_eq!(granted, &[ProcessSpawnCapability::Spawn]);
        self.seen
            .lock()
            .expect("recording provider mutex")
            .push(request.clone());
        match (request, &self.outcome) {
            (ProcessSpawnRequest::Spawn { .. }, Ok(ProcessSpawnResponse::Run { .. })) => {
                Ok(ProcessSpawnResponse::Spawned {
                    handle: "recorded-process-handle".to_string(),
                })
            }
            (
                ProcessSpawnRequest::Wait { .. },
                Ok(ProcessSpawnResponse::Run {
                    exit,
                    stdout,
                    stderr,
                }),
            ) => Ok(ProcessSpawnResponse::Waited {
                exit: *exit,
                stdout: stdout.clone(),
                stderr: stderr.clone(),
            }),
            _ => self.outcome.clone(),
        }
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Ok(ProcessSpawnResponse::Cleaned { was_present: false })
    }
}

#[derive(Debug, Default)]
struct CleanupFailingProcessSpawn;

impl ProcessSpawnProvider for CleanupFailingProcessSpawn {
    fn name(&self) -> &str {
        "cleanup-failing-process-spawn"
    }

    fn perform(
        &self,
        request: &ProcessSpawnRequest,
        _granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        match request {
            ProcessSpawnRequest::Spawn { .. } => Ok(ProcessSpawnResponse::Spawned {
                handle: "opaque-cleanup-failure-handle".to_string(),
            }),
            ProcessSpawnRequest::Wait { .. } => Ok(ProcessSpawnResponse::StdinClosed),
            _ => Err(ProcessSpawnError::Denied {
                reason: "unexpected test process request".to_string(),
            }),
        }
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Err(ProcessSpawnError::Io {
            operation: "injected cleanup".to_string(),
            detail: "injected cleanup failure".to_string(),
        })
    }
}

#[derive(Debug)]
struct CommitBoundaryProcessSpawn {
    entered: SyncSender<()>,
    release: Mutex<Receiver<()>>,
    calls: AtomicUsize,
}

impl ProcessSpawnProvider for CommitBoundaryProcessSpawn {
    fn name(&self) -> &str {
        "commit-boundary-process-spawn"
    }

    fn perform(
        &self,
        _request: &ProcessSpawnRequest,
        granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        assert_eq!(granted, &[ProcessSpawnCapability::Spawn]);
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.entered
            .send(())
            .expect("cancellation test must observe provider dispatch");
        self.release
            .lock()
            .expect("release receiver mutex")
            .recv()
            .expect("cancellation test must release provider completion");
        Ok(ProcessSpawnResponse::Run {
            exit: ProcessExit {
                success: true,
                code: Some(0),
                signal: None,
            },
            stdout: b"committed-before-cancellation".to_vec(),
            stderr: Vec::new(),
        })
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Ok(ProcessSpawnResponse::Cleaned { was_present: false })
    }
}

#[derive(Debug)]
struct RevokingLifecycleProcessSpawn {
    authority: ProcessSpawnAttemptAuthority,
    calls: AtomicUsize,
}

#[derive(Debug)]
struct ExpiringLifecycleProcessSpawn {
    expires_at_unix_ms: u64,
    calls: AtomicUsize,
}

impl ProcessSpawnProvider for ExpiringLifecycleProcessSpawn {
    fn name(&self) -> &str {
        "expiring-lifecycle-process-spawn"
    }

    fn perform(
        &self,
        request: &ProcessSpawnRequest,
        _granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        self.calls.fetch_add(1, Ordering::AcqRel);
        match request {
            ProcessSpawnRequest::Spawn { .. } => {
                while unix_now_ms() < self.expires_at_unix_ms {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(ProcessSpawnResponse::Spawned {
                    handle: "expired-after-spawn".to_string(),
                })
            }
            _ => panic!("expired authority must refuse later effects before provider dispatch"),
        }
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Ok(ProcessSpawnResponse::Cleaned { was_present: true })
    }
}

impl ProcessSpawnProvider for RevokingLifecycleProcessSpawn {
    fn name(&self) -> &str {
        "revoking-lifecycle-process-spawn"
    }

    fn perform(
        &self,
        request: &ProcessSpawnRequest,
        _granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        self.calls.fetch_add(1, Ordering::AcqRel);
        match request {
            ProcessSpawnRequest::Spawn { .. } => {
                self.authority.revoke();
                Ok(ProcessSpawnResponse::Spawned {
                    handle: "revoked-after-spawn".to_string(),
                })
            }
            _ => panic!("revoked authority must refuse later effects before provider dispatch"),
        }
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Ok(ProcessSpawnResponse::Cleaned { was_present: true })
    }
}

#[derive(Debug, Default)]
struct PreflightRejectingProcessSpawn {
    prepares: AtomicUsize,
    performs: AtomicUsize,
}

impl ProcessSpawnProvider for PreflightRejectingProcessSpawn {
    fn name(&self) -> &str {
        "preflight-rejecting-process-spawn"
    }

    fn preflight_request(&self, _request: &ProcessSpawnRequest) -> Result<(), ProcessSpawnError> {
        Err(ProcessSpawnError::LimitExceeded {
            limit: "request_bytes".to_string(),
            actual: 2,
            maximum: 1,
        })
    }

    fn prepare_request(
        &self,
        request: &ProcessSpawnRequest,
    ) -> Result<ProcessSpawnRequest, ProcessSpawnError> {
        self.prepares.fetch_add(1, Ordering::AcqRel);
        Ok(request.clone())
    }

    fn perform(
        &self,
        _request: &ProcessSpawnRequest,
        _granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        self.performs.fetch_add(1, Ordering::AcqRel);
        panic!("preflight refusal must precede provider dispatch")
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Ok(ProcessSpawnResponse::Cleaned { was_present: false })
    }
}

fn process_package(source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "bd-x85a7-process-bridge".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["process_spawn".to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

/// A process package that may also read entropy: bd-9vouw.19 made entropy
/// (`crypto.randomUUID()`, a Secret-labelled result) the fixtures' non-public
/// source, and a package reaches `require('crypto')` only with the builtin and
/// random_read capabilities.
fn process_package_with_entropy(source: &str) -> ExtensionPackage {
    let mut package = process_package(source);
    package
        .capabilities
        .extend(["builtin".to_string(), "random_read".to_string()]);
    package
}

fn first_class_process_package(source: &str) -> ExtensionPackage {
    let mut package = process_package(source);
    package
        .capabilities
        .extend(["builtin".into(), "module_load".into()]);
    package
}

fn first_class_process_engine(lane: LaneChoice) -> ExecutionOrchestrator {
    ExecutionOrchestrator::new(OrchestratorConfig {
        commonjs_entry: true,
        force_lane: Some(lane),
        ..OrchestratorConfig::default()
    })
}

#[test]
fn first_class_process_calls_share_the_authenticated_request_and_replay_path() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for invocation in [
            "cp.execFileSync('tool', ['alpha'], { encoding: 'utf8' })",
            "(() => { const run = cp.execFileSync; return run('tool', ['alpha'], { encoding: 'utf8' }); })()",
            "(() => { const { execFileSync: run } = cp; return run('tool', ['alpha'], { encoding: 'utf8' }); })()",
            "(() => { const key = 'execFileSync'; return cp[key]('tool', ['alpha'], { encoding: 'utf8' }); })()",
            "cp.execFileSync(...['tool', ['alpha'], { encoding: 'utf8' }])",
            "cp.execFileSync.call(null, 'tool', ['alpha'], { encoding: 'utf8' })",
            "cp.execFileSync.apply(null, ['tool', ['alpha'], { encoding: 'utf8' }])",
            "cp.execFileSync.bind(null, 'tool')(['alpha'], { encoding: 'utf8' })",
            "Reflect.apply(cp.execFileSync, null, ['tool', ['alpha'], { encoding: 'utf8' }])",
        ] {
            let package = first_class_process_package(&format!(
                "const load = require; const cp = load('node:child_process'); console.log({invocation});"
            ));
            let provider = Arc::new(RecordingProcessSpawn::successful(b"first-class"));
            let mut engine = first_class_process_engine(lane);
            engine.set_process_spawn(
                provider.clone(),
                Arc::new(InMemoryHostEffectJournal::recording()),
                test_process_authority(),
            );
            let result = engine
                .execute(&package)
                .unwrap_or_else(|error| panic!("{lane:?}: {invocation}: {error}"));
            assert_eq!(result.console_output[0].message, "first-class");
            assert_eq!(
                *provider.seen.lock().expect("provider log"),
                [expected_run_request()]
            );
            assert!(
                matches!(result.host_effect_journal.as_slice(), [HostEffectJournalEntry::ProcessSpawn {
                request, outcome: Ok(ProcessSpawnResponse::Run { stdout, .. }),
            }] if request == &expected_run_request() && stdout == b"first-class")
            );

            let replay_provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
            let mut replay = first_class_process_engine(lane);
            replay.set_process_spawn(
                replay_provider.clone(),
                Arc::new(InMemoryHostEffectJournal::replaying(
                    result.host_effect_journal,
                )),
                ProcessSpawnAttemptAuthority::expiring_at_unix_ms(0),
            );
            let replayed = replay
                .execute(&package)
                .expect("module call replays without live spawn authority");
            assert_eq!(replayed.console_output[0].message, "first-class");
            assert!(
                replay_provider
                    .seen
                    .lock()
                    .expect("replay provider log")
                    .is_empty()
            );
        }
    }
}

#[test]
fn first_class_process_selection_and_arguments_retain_runtime_ifc_denials() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for (setup, invocation) in [
            ("const run = cp.execFileSync;", "run(secret, [])"),
            (
                "const opts = {}; const alias = opts; alias.cwd = secret; const run = cp.execFileSync;",
                "run('tool', [], opts)",
            ),
            (
                "cp.privateState = secret; const run = require('node:child_process').execFileSync;",
                "run('tool', [])",
            ),
            (
                "cp.privateState = secret; const run = require('node:child_process').execFileSync;",
                "run.call(null, 'tool', [])",
            ),
            (
                "cp.privateState = secret; const run = require('node:child_process').execFileSync;",
                "run.apply(null, ['tool', []])",
            ),
            (
                "cp.privateState = secret; const run = require('node:child_process').execFileSync;",
                "run.bind(null)('tool', [])",
            ),
            (
                "cp.privateState = secret; const run = require('node:child_process').execFileSync;",
                "new run('tool', [])",
            ),
            (
                "cp.privateState = secret; const run = require('node:child_process').execFileSync;",
                "Reflect.construct(run, ['tool', []])",
            ),
        ] {
            let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
            let mut engine = first_class_process_engine(lane);
            engine.set_host_io(Arc::new(RandomOnlyHostIo), None);
            engine.set_process_spawn(
                provider.clone(),
                Arc::new(InMemoryHostEffectJournal::recording()),
                test_process_authority(),
            );
            let mut package = first_class_process_package(&format!(
                "const cp = require('child_process'); const crypto = require('crypto'); const secret = crypto.randomUUID(); {setup} {invocation};"
            ));
            package.capabilities.push("random_read".into());
            let error = engine
                .execute(&package)
                .expect_err("classified selections and request data must not launch a process");
            assert!(
                error.to_string().contains("FLOW_POLICY_BLOCKED"),
                "{lane:?}: {setup} {invocation}: {error}"
            );
            assert!(provider.seen.lock().expect("provider log").is_empty());
            assert!(
                matches!(
                    engine.last_failed_host_effect_journal(),
                    [
                        HostEffectJournalEntry::HostIo {
                            request: HostIoRequest::RandomRead { byte_len: 16 },
                            outcome: Ok(_),
                        },
                        HostEffectJournalEntry::ProcessSpawn {
                            request: ProcessSpawnRequest::Run { .. },
                            outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
                        },
                    ]
                ),
                "runtime refusal must retain the exact denied request"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn first_class_process_values_execute_real_native_processes_and_async_callbacks() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (provider, _) =
            native_process_provider("native-printf", &["/usr/bin/printf", "/bin/printf"], 30_000);
        let mut engine = first_class_process_engine(lane);
        engine.set_process_spawn(
            provider,
            Arc::new(InMemoryHostEffectJournal::recording()),
            test_process_authority(),
        );
        let result = engine
            .execute(&first_class_process_package(
                r#"
const cp = require('child_process');
const { execFileSync: run } = cp;
console.log(run.apply(null, ['native-printf', ['sync:%s', 'ok'], { encoding: 'utf8' }]));
const sync = new cp.spawnSync('native-printf', ['constructor'], { encoding: 'utf8' });
console.log(sync.status, sync.stdout, Object.getPrototypeOf(sync) === Object.prototype);
const encoded = new cp.execFileSync('native-printf', ['ignored'], { encoding: 'utf8' });
console.log(encoded instanceof cp.execFileSync);
cp.execFileSync.prototype = 17;
const plain = new cp.execFileSync('native-printf', ['ignored'], { encoding: 'utf8' });
console.log(Object.getPrototypeOf(plain) === Object.prototype);
function Target() {}
Target.prototype = 17;
const reflected = Reflect.construct(cp.execFileSync,
    ['native-printf', ['ignored'], { encoding: 'utf8' }], Target);
console.log(Object.getPrototypeOf(reflected) === Object.prototype);
const invoke = cp.execFile;
const child = invoke.call(null, 'native-printf', ['async:%s', 'ok'], { encoding: 'utf8' },
    (error, stdout, stderr) => console.log(error === null, stdout, stderr.length));
child.on('close', code => console.log('closed', code));
"#,
            ))
            .expect("first-class calls execute the same signed native process lifecycle");
        assert_eq!(
            result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            [
                "sync:ok",
                "0 constructor true",
                "true",
                "true",
                "true",
                "true async:ok 0",
                "closed 0"
            ]
        );
        assert!(result.host_effect_journal.iter().all(|entry| matches!(
            entry,
            HostEffectJournalEntry::ProcessSpawn { outcome: Ok(_), .. }
        )));
        assert_eq!(result.host_effect_journal.len(), 7);
        result
            .cell_execution_transcript
            .as_ref()
            .expect("native process transcript")
            .verify()
            .expect("first-class process transcript verifies");
    }
}

#[test]
fn first_class_process_callbacks_keep_selection_labels_out_of_request_data() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let provider = Arc::new(RecordingProcessSpawn::successful(b"callback-output"));
        let mut engine = first_class_process_engine(lane);
        engine.set_host_io(Arc::new(RandomOnlyHostIo), None);
        engine.set_process_spawn(
            provider.clone(),
            Arc::new(InMemoryHostEffectJournal::recording()),
            test_process_authority(),
        );
        let mut package = first_class_process_package(
            r#"
const cp = require('node:child_process');
const crypto = require('crypto');
const launch = () => cp.execFileSync('tool', ['callback']);
const callback = [undefined, launch][crypto.randomUUID().length - 35];
const execFile = cp.execFile;
execFile('tool', ['alpha'], callback);
"#,
        );
        package.capabilities.push("random_read".into());
        let error = engine
            .execute(&package)
            .expect_err("classified callback selection must reach its callback context");
        assert!(
            error.to_string().contains("FLOW_POLICY_BLOCKED"),
            "{lane:?}: {error}"
        );
        assert_eq!(
            *provider.seen.lock().expect("provider log"),
            expected_async_requests(),
            "a callback label is not part of the public launch request"
        );
        assert!(
            matches!(
                engine.last_failed_host_effect_journal(),
                [
                    HostEffectJournalEntry::HostIo {
                        request: HostIoRequest::RandomRead { byte_len: 16 },
                        outcome: Ok(_)
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: ProcessSpawnRequest::Spawn { .. },
                        outcome: Ok(_)
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: ProcessSpawnRequest::Wait { .. },
                        outcome: Ok(_)
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: ProcessSpawnRequest::Run { .. },
                        outcome: Err(ProcessSpawnError::FlowPolicyBlocked)
                    },
                ]
            ),
            "the callback's attempted request must retain the classified context"
        );
    }
}

/// Runs `source` with `cp` and a `secret` and returns the programs it asked
/// the host to start, and how the run ended.
fn requested_launches(
    lane: LaneChoice,
    provider: RecordingProcessSpawn,
    source: &str,
) -> (Vec<String>, Result<(), String>) {
    let provider = Arc::new(provider);
    let mut engine = first_class_process_engine(lane);
    engine.set_host_io(Arc::new(RandomOnlyHostIo), None);
    engine.set_process_spawn(
        provider.clone(),
        Arc::new(InMemoryHostEffectJournal::recording()),
        test_process_authority(),
    );
    let mut package = first_class_process_package(&format!(
        "const cp = require('child_process'); const crypto = require('crypto'); \
         const {{ spawn, spawnSync, execFile, execFileSync }} = cp; {source}"
    ));
    package
        .capabilities
        .extend(["random_read".into(), "timer".into()]);
    let ended = engine
        .execute(&package)
        .map(drop)
        .map_err(|error| error.to_string());
    let launches = provider
        .seen
        .lock()
        .expect("provider log")
        .iter()
        .filter_map(|request| match request {
            ProcessSpawnRequest::Run { launch, .. } | ProcessSpawnRequest::Spawn { launch } => {
                Some(launch.executable.clone())
            }
            _ => None,
        })
        .collect();
    (launches, ended)
}

/// A started child ends whatever it says, so the end of one child alone does
/// not keep the program from starting the next (kbhh6.63).
#[test]
fn a_program_starts_another_child_after_one_has_ended() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for source in [
            "execFileSync('one', []); execFileSync('two', []);",
            "const out = execFileSync('one', [], { encoding: 'utf8' }); console.log(out); \
             spawnSync('two', []);",
            "spawn('one', []); spawn('two', []);",
            "spawn('one', []).on('spawn', () => { spawn('two', []); });",
            "spawn('one', []).on('exit', () => { spawn('two', []); });",
            "spawn('one', []).on('close', (code) => { console.log(code); spawn('two', []); });",
            "execFileSync.apply(null, ['one', []]); execFileSync.call(null, 'two', []);",
            "const child = spawn('one', []); child.stdin.end('input'); spawn('two', []);",
        ] {
            let (launches, ended) = requested_launches(
                lane,
                RecordingProcessSpawn::successful(b"said by one"),
                source,
            );
            assert_eq!(ended, Ok(()), "{lane:?}: {source}");
            assert_eq!(launches, ["one", "two"], "{lane:?}: {source}");
        }
    }
}

/// What a child or the host says is not public. A launch that it is part of,
/// or that depends on it, is refused.
#[test]
fn what_a_child_says_does_not_choose_the_next_launch() {
    type Provider = fn() -> RecordingProcessSpawn;
    let said = || RecordingProcessSpawn::successful(b"said by one");
    let failed = RecordingProcessSpawn::denying;
    let cases: [(Provider, &str); 14] = [
        (
            said,
            "execFileSync('two', [execFileSync('one', [], { encoding: 'utf8' })]);",
        ),
        (
            said,
            "if (execFileSync('one', []).length) {} execFileSync('two', []);",
        ),
        (
            said,
            "if (spawnSync('one', []).status === 0) {} \
             const refused = spawnSync('two', []).error; if (refused) throw refused;",
        ),
        (
            said,
            "spawn('one', []).on('exit', (code) => { if (code === 0) {} spawn('two', []); });",
        ),
        (
            said,
            "spawn('one', []).stdout.on('data', () => { spawn('two', []); });",
        ),
        (
            said,
            "let n = 0; const child = spawn('one', []); child.stdout.on('data', () => { n++; }); \
             child.on('close', () => { spawn(['two', 'two'][n && 1], []); });",
        ),
        (
            said,
            "const child = spawn('one', []); if (child.kill()) {} spawn('two', []);",
        ),
        (
            said,
            "const child = spawn('one', []); child.kill(); if (child.killed) {} spawn('two', []);",
        ),
        (
            said,
            "const done = [() => {}, undefined][crypto.randomUUID().length - 35]; \
             execFile('one', [], {}, done).on('close', () => { spawn('two', []); });",
        ),
        (
            failed,
            "try { execFileSync('one', []); } catch (error) {} execFileSync('two', []);",
        ),
        (
            failed,
            "try { execFileSync('one', []); } \
             catch (error) { execFileSync('two', [String(error.message)]); }",
        ),
        (
            failed,
            "spawn('one', []).on('error', () => { spawn('two', []); });",
        ),
        (
            failed,
            "execFile('one', [], (error) => { spawn('two', []); });",
        ),
        (
            failed,
            "spawn('one', []).on('error', () => {}); \
             setImmediate(() => { setImmediate(() => { spawn('two', []); }); });",
        ),
    ];
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for (provider, source) in cases {
            let (launches, ended) = requested_launches(lane, provider(), source);
            assert_eq!(launches, ["one"], "{lane:?}: {source}: {ended:?}");
            assert!(
                matches!(&ended, Err(error) if error.contains("FLOW_POLICY_BLOCKED")),
                "{lane:?}: {source}: {ended:?}"
            );
        }
    }
}

fn unix_now_ms() -> u64 {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock must be after the Unix epoch")
        .as_millis();
    u64::try_from(now_ms).expect("test clock must fit u64 milliseconds")
}

fn test_process_authority() -> ProcessSpawnAttemptAuthority {
    let expires_at_ms = unix_now_ms().saturating_add(5 * 60 * 1_000);
    ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at_ms)
}

#[cfg(target_os = "linux")]
fn unix_executable(candidates: &[&str]) -> PathBuf {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .and_then(|path| std::fs::canonicalize(path).ok())
        .expect("a required Unix test executable must exist")
}

#[cfg(target_os = "linux")]
fn native_process_provider(
    alias: &str,
    candidates: &[&str],
    max_runtime_millis: u64,
) -> (Arc<NativeProcessSpawn>, String) {
    let executable = unix_executable(candidates);
    let mut policy = ProcessSpawnPolicy::jailed("/").expect("rooted native process policy");
    let canonical = policy
        .authorize_trusted_system_alias(alias, executable)
        .expect("authorize exact native process alias");
    policy.limits.max_runtime_millis = max_runtime_millis;
    policy.limits.max_children = 1;
    let provider = NativeProcessSpawn::new(policy).expect("install native process provider");
    (Arc::new(provider), canonical)
}

fn expected_run_request() -> ProcessSpawnRequest {
    ProcessSpawnRequest::Run {
        launch: expected_launch(),
        stdin: Vec::new(),
        timeout_millis: None,
    }
}

fn expected_launch() -> ProcessLaunch {
    ProcessLaunch {
        executable: "tool".to_string(),
        argv: vec!["alpha".to_string()],
        env: BTreeMap::new(),
        cwd: None,
        shell: false,
        stdio: ProcessStdio::default(),
    }
}

fn expected_async_requests() -> Vec<ProcessSpawnRequest> {
    vec![
        ProcessSpawnRequest::Spawn {
            launch: expected_launch(),
        },
        ProcessSpawnRequest::Wait {
            handle: "recorded-process-handle".to_string(),
            timeout_millis: None,
        },
    ]
}

fn lower(source: &str) -> Ir3Module {
    lower_with_provenance(source, HostIoExceptionProvenance::Unknown)
}

fn lower_with_provenance(source: &str, provenance: HostIoExceptionProvenance) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
        .expect("child_process specimen should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "child-process-foundation.js");
    let context = LoweringContext::new("trace-bd-x85a7", "decision-bd-x85a7", "policy-bd-x85a7")
        .with_host_io_exception_provenance(provenance);
    lower_ir0_to_ir3(&ir0, &context)
        .expect("child_process specimen should lower")
        .ir3
}

fn eval_error(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => panic!("expected eval failure for {source:?}, got {outcome:?}"),
        Err(error) => error.to_string(),
    }
}

fn assert_process_spawn_denial(source: &str) {
    let error = eval_error(source);
    assert!(
        error.contains("process_spawn") || error.contains("ProcessSpawn"),
        "authenticated child_process call must reach the typed process_spawn gate: {source:?}: {error}"
    );
}

#[test]
fn supported_child_process_calls_reach_one_typed_capability_gate() {
    for source in [
        "const cp = require('child_process'); cp.spawnSync('/bin/true');",
        "const cp = require('node:child_process'); cp.execSync('true');",
        "const cp = require('child_process'); cp.execFileSync('/bin/true', []);",
        "const cp = require('child_process'); cp.spawn('/bin/true', []);",
        "const cp = require('child_process'); cp.exec('true', () => {});",
        "const cp = require('child_process'); cp.execFile('/bin/true', [], () => {});",
        "require('node:child_process').spawnSync('/bin/true', []);",
    ] {
        assert_process_spawn_denial(source);
    }
}

#[test]
fn lowering_commits_each_operation_to_slot_zero_and_one_capability_tag() {
    for (source, expected_discriminator, expected_arg_count) in [
        (
            "require('child_process').spawnSync('true', [], { encoding: 'utf8' });",
            "\0processop:spawn_sync",
            4,
        ),
        (
            "require('child_process').execSync('true', { encoding: 'utf8' });",
            "\0processop:exec_sync",
            3,
        ),
        (
            "require('child_process').execFileSync('true', []);",
            "\0processop:exec_file_sync",
            3,
        ),
        (
            "require('child_process').spawn('true', []);",
            "\0processop:spawn",
            3,
        ),
        (
            "require('child_process').exec('true', () => {});",
            "\0processop:exec",
            3,
        ),
        (
            "require('child_process').execFile('true', [], () => {});",
            "\0processop:exec_file",
            4,
        ),
    ] {
        let ir3 = lower(source);
        let hostcalls = ir3
            .instructions
            .iter()
            .filter_map(|instruction| match instruction {
                Ir3Instruction::HostCall {
                    capability, args, ..
                } => Some((capability, args)),
                _ => None,
            })
            .collect::<Vec<_>>();

        assert_eq!(hostcalls.len(), 1, "one process crossing for {source:?}");
        assert_eq!(hostcalls[0].0.0, "process_spawn");
        assert_eq!(hostcalls[0].1.count, expected_arg_count);
        assert_eq!(
            ir3.required_capabilities,
            vec![frankenengine_engine::ir_contract::CapabilityTag(
                "process_spawn".to_string()
            )]
        );
        assert!(
            ir3.constant_pool
                .iter()
                .any(|value| value.as_str() == Some(expected_discriminator)),
            "private operation discriminator missing for {source:?}"
        );
    }
}

#[test]
fn authenticated_alias_survives_closure_capture_but_not_parameter_shadowing() {
    assert_process_spawn_denial(
        "const cp = require('child_process'); function run() { return cp.spawnSync('/bin/true'); } run();",
    );

    let error = eval_error(
        "const cp = require('child_process'); function local(cp) { return cp.spawnSync('/bin/true'); } local({ spawnSync: () => 7 });",
    );
    assert!(
        error.contains("require") || error.contains("ambient") || error.contains("authority"),
        "a shadowed local must not authenticate the outer module alias: {error}"
    );
}

/// A builtin module's require runs no guest code, so it is no hazard before
/// the alias: `const path = require('path')` ahead of `require('child_process')`
/// used to leave `cp` unauthenticated and the program refused at the ambient
/// `require` gate. A user call before the alias still fails closed: a hoisted
/// function could observe `cp` before it is initialized.
#[test]
fn builtin_module_requires_before_the_alias_keep_it_authenticated() {
    for source in [
        "const path = require('path'); const cp = require('child_process'); \
         cp.execFileSync(path.join('/bin', 'true'), []);",
        "const url = require('url'); const cp = require('child_process'); \
         cp.execFileSync('/bin/true', [url.format('https://example.com')]);",
        "const qs = require('querystring'); const cp = require('child_process'); \
         qs.stringify({ a: 1 }); cp.execFileSync('/bin/true', []);",
    ] {
        assert_process_spawn_denial(source);
    }
    // bd-305gi: `querystring` materializes a mutable cached realm object whose
    // method return stays conservatively `Internal` in static flow proof; `cp`
    // remains authenticated (no ambient `require` denial), while passing that
    // dynamic method result into `process_spawn`'s `Public` sink is refused by
    // static IFC.
    let qs_sink_error = eval_error(
        "const qs = require('querystring'); const cp = require('child_process'); \
         cp.execFileSync('/bin/true', [qs.stringify({ a: 1 })]);",
    );
    assert!(
        qs_sink_error.contains("unauthorized flow") && qs_sink_error.contains("Internal -> Public"),
        "authenticated cp must reach static Public-sink IFC rather than ambient require denial: {qs_sink_error}"
    );
    let error = eval_error(
        "function peek() { return typeof cp; } peek(); const cp = require('child_process'); \
         cp.spawnSync('/bin/true');",
    );
    assert!(
        error.contains("require") || error.contains("ambient") || error.contains("authority"),
        "a user call before the alias must keep it unauthenticated: {error}"
    );
}

#[test]
fn unsupported_or_escaped_child_process_aliases_remain_ambient_refused() {
    for source in [
        "const cp = require('child_process');",
        "const cp = require('child_process'); cp;",
        "let cp = require('child_process'); cp.spawnSync('/bin/true');",
        "const cp = require('child_process'); cp = {}; cp.spawnSync('/bin/true');",
        "const cp = require('child_process'); cp.spawnSync = () => {}; cp.spawnSync('/bin/true');",
        "const cp = require('child_process'); cp['spawnSync']('/bin/true');",
        "const cp = require('child_process'); cp.fork('worker.js');",
        "const cp = require('child_process'); consume(cp);",
        "const name = 'child_process'; require(name).spawnSync('/bin/true');",
        "const cp = require('child_process'); const args = []; cp.spawnSync('/bin/true', ...args);",
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("require")
                || error.contains("ambient")
                || error.contains("Ambient")
                || error.contains("authority"),
            "unsupported module possession must preserve ambient denial: {source:?}: {error}"
        );
        assert!(
            !error.contains("process_spawn"),
            "rejected alias use must not be upgraded to a process effect: {source:?}: {error}"
        );
    }
}

#[test]
fn lexically_shadowed_require_remains_an_ordinary_user_call() {
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval(
            "const require = () => ({ spawnSync: () => 1 }); const cp = require('child_process'); cp.spawnSync('/bin/true');",
        )
        .expect("a user-defined require must not be intercepted as ambient module authority");
    assert_eq!(outcome.value, "1");
}

#[test]
fn extra_source_arguments_are_evaluated_before_the_process_gate() {
    assert_process_spawn_denial(
        "const cp = require('child_process'); cp.spawnSync('/bin/true', [], {}, 'extra');",
    );
}

#[test]
fn signed_process_authority_is_consumed_by_one_execution_attempt() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"first-only"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());
    let package =
        process_package("const cp = require('child_process'); cp.execFileSync('tool', ['alpha']);");

    orchestrator
        .execute(&package)
        .expect("the admitted execution should reach the provider");
    let error = orchestrator
        .execute(&package)
        .expect_err("a second execution needs a fresh signed process admission");

    assert!(matches!(
        error,
        OrchestratorError::ProcessSpawnAttempt(ProcessSpawnAttemptError::AlreadyAdmitted)
    ));
    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .len(),
        1,
        "reused orchestrators must not carry process authority across attempts"
    );
}

#[test]
fn expired_process_authority_fails_closed_and_remains_consumed() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(
        provider.clone(),
        journal,
        ProcessSpawnAttemptAuthority::expiring_at_unix_ms(0),
    );
    let package = process_package(
        "const cp = require('child_process'); cp.execFileSync('tool', ['expired']);",
    );

    orchestrator
        .execute(&package)
        .expect_err("expired authority must refuse the live process effect");
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [HostEffectJournalEntry::ProcessSpawn {
            outcome: Err(ProcessSpawnError::Denied { reason }),
            ..
        }] if reason == "PROCESS_SPAWN_AUTHORITY_EXPIRED"
    ));
    assert!(matches!(
        orchestrator.execute(&package),
        Err(OrchestratorError::ProcessSpawnAttempt(
            ProcessSpawnAttemptError::AlreadyAdmitted
        ))
    ));
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty()
    );
}

#[test]
fn process_deadline_beyond_the_bounded_horizon_fails_closed_and_is_journaled() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(
        provider.clone(),
        journal,
        ProcessSpawnAttemptAuthority::expiring_at_unix_ms(u64::MAX),
    );

    orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('tool', ['overflow']);",
        ))
        .expect_err("an expiry beyond the bounded attempt horizon must fail closed");
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [HostEffectJournalEntry::ProcessSpawn {
            outcome: Err(ProcessSpawnError::Denied { reason }),
            ..
        }] if reason == "PROCESS_SPAWN_DEADLINE_BEYOND_HORIZON"
    ));
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty()
    );
}

#[test]
fn malformed_attempt_consumes_process_authority_before_package_validation() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());
    let malformed = process_package("");

    assert!(matches!(
        orchestrator.execute(&malformed),
        Err(OrchestratorError::EmptySource)
    ));
    assert!(matches!(
        orchestrator.execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('tool');"
        )),
        Err(OrchestratorError::ProcessSpawnAttempt(
            ProcessSpawnAttemptError::AlreadyAdmitted
        ))
    ));
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty()
    );
}

#[test]
fn shared_process_authority_admits_exactly_one_concurrent_orchestrator() {
    let authority = test_process_authority();
    let provider = Arc::new(RecordingProcessSpawn::successful(b"atomic-winner"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let package = process_package(
        "const cp = require('child_process'); cp.execFileSync('tool', ['atomic']);",
    );
    let barrier = Arc::new(Barrier::new(3));
    let workers = (0..2)
        .map(|_| {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
            orchestrator.set_process_spawn(provider.clone(), journal.clone(), authority.clone());
            let package = package.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                orchestrator.execute(&package)
            })
        })
        .collect::<Vec<_>>();
    barrier.wait();
    let results = workers
        .into_iter()
        .map(|worker| worker.join().expect("orchestrator worker must not panic"))
        .collect::<Vec<_>>();

    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(
                result,
                Err(OrchestratorError::ProcessSpawnAttempt(
                    ProcessSpawnAttemptError::AlreadyAdmitted
                ))
            ))
            .count(),
        1
    );
    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .len(),
        1
    );
}

#[test]
fn oversized_request_preflight_precedes_journal_hash_and_cell_proposal() {
    let provider = Arc::new(PreflightRejectingProcessSpawn::default());
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal.clone(), test_process_authority());

    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('tool', ['oversized']);",
        ))
        .expect_err("preflight refusal must fail the guest effect");

    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(
            frankenengine_engine::baseline_interpreter::InterpreterError::HostProcess {
                code,
                ..
            }
        ) if code == "ENOBUFS"
    ));
    assert_eq!(provider.prepares.load(Ordering::Acquire), 0);
    assert_eq!(provider.performs.load(Ordering::Acquire), 0);
    assert!(journal.attempt_records().is_empty());
    let transcript = error
        .post_cell_failure()
        .expect("preflight occurs after cell creation")
        .cleanup
        .cell_execution_transcript
        .as_ref()
        .expect("failed cell must retain its transcript");
    assert!(
        transcript
            .events
            .iter()
            .all(|event| !matches!(event.kind, CellExecutionEventKind::EffectProposed { .. }))
    );
}

#[test]
fn revocation_between_spawn_and_wait_is_denied_journaled_and_cleanup_survives() {
    let authority = test_process_authority();
    let provider = Arc::new(RevokingLifecycleProcessSpawn {
        authority: authority.clone(),
        calls: AtomicUsize::new(0),
    });
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, authority);

    orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.spawn('tool', ['revoked']);",
        ))
        .expect_err("revocation after Spawn must refuse the automatic Wait");

    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Spawn { .. },
                outcome: Ok(ProcessSpawnResponse::Spawned { .. }),
            },
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Wait { .. },
                outcome: Err(ProcessSpawnError::Denied { reason }),
            },
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Cleanup { .. },
                outcome: Ok(ProcessSpawnResponse::Cleaned { was_present: true }),
            },
        ] if reason == "PROCESS_SPAWN_AUTHORITY_REVOKED"
    ));
}

#[test]
fn expiry_between_spawn_and_wait_is_denied_journaled_and_cleanup_survives() {
    let expires_at_unix_ms = unix_now_ms().saturating_add(2_000);
    let authority = ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at_unix_ms);
    let provider = Arc::new(ExpiringLifecycleProcessSpawn {
        expires_at_unix_ms,
        calls: AtomicUsize::new(0),
    });
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, authority);

    orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.spawn('tool', ['expired']);",
        ))
        .expect_err("expiry after Spawn must refuse the automatic Wait");

    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Spawn { .. },
                outcome: Ok(ProcessSpawnResponse::Spawned { .. }),
            },
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Wait { .. },
                outcome: Err(ProcessSpawnError::Denied { reason }),
            },
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Cleanup { .. },
                outcome: Ok(ProcessSpawnResponse::Cleaned { was_present: true }),
            }
        ] if reason == "PROCESS_SPAWN_AUTHORITY_EXPIRED"
    ));
}

#[test]
fn child_process_overloads_and_optional_async_callbacks_are_normalized() {
    for source in [
        "const cp = require('child_process'); cp.spawnSync('tool', { encoding: 'utf8' });",
        "const cp = require('child_process'); cp.execFileSync('tool', { encoding: 'utf8' });",
        "const cp = require('child_process'); const child = cp.execFile('tool'); console.log(child.pid);",
        "const cp = require('child_process'); const child = cp.execFile('tool', { encoding: 'utf8' }); console.log(child.pid);",
        "const cp = require('child_process'); const child = cp.execFile('tool', () => {}); console.log(child.pid);",
    ] {
        let provider = Arc::new(RecordingProcessSpawn::successful(b"normalized"));
        let journal = Arc::new(InMemoryHostEffectJournal::recording());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());
        orchestrator
            .execute(&process_package(source))
            .unwrap_or_else(|error| panic!("overload should execute: {source}: {error}"));
        let expected_requests = if source.contains("const child =") {
            2
        } else {
            1
        };
        assert_eq!(
            provider
                .seen
                .lock()
                .expect("recording provider mutex")
                .len(),
            expected_requests,
            "normalized process lifecycle for {source}"
        );
    }
}

#[test]
fn orchestrator_threads_typed_provider_and_exact_journal_into_sync_execution() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"typed-process-output"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let result = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); console.log(cp.execFileSync('tool', ['alpha'], { encoding: 'utf8' }));",
        ))
        .expect("authorized process provider should execute through the full pipeline");

    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .as_slice(),
        &[expected_run_request()]
    );
    assert_eq!(result.console_output.len(), 1);
    assert_eq!(result.console_output[0].message, "typed-process-output");
    assert_eq!(result.host_effect_journal.len(), 1);
    assert!(matches!(
        &result.host_effect_journal[0],
        HostEffectJournalEntry::ProcessSpawn {
            request,
            outcome: Ok(ProcessSpawnResponse::Run { stdout, .. }),
        } if request == &expected_run_request() && stdout == b"typed-process-output"
    ));
    let cell_transcript = result
        .cell_execution_transcript
        .as_ref()
        .expect("successful process execution must return its finalized cell transcript");
    cell_transcript
        .verify()
        .expect("process provider crossings must form an exact cell transcript");
    let budget_settlements: Vec<_> = cell_transcript
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            CellExecutionEventKind::InterpreterBudgetSettled {
                instructions_executed,
                instruction_budget,
                memory_limit_bytes,
            } => Some((
                *instructions_executed,
                *instruction_budget,
                *memory_limit_bytes,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        budget_settlements,
        vec![(
            result.instructions_executed,
            cell_transcript.authority.instruction_budget,
            cell_transcript.authority.memory_budget_bytes,
        )],
        "real process execution must settle observed instructions under its sealed cell limits"
    );
    assert!(result.instructions_executed <= cell_transcript.authority.instruction_budget);
    assert!(cell_transcript.authority.memory_budget_bytes > 0);
    let proposals: Vec<&str> = cell_transcript
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            CellExecutionEventKind::EffectProposed { request_kind, .. } => {
                Some(request_kind.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        proposals,
        vec!["run"],
        "only the real provider dispatch crosses the sealed cell permit"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn no_mock_native_os_process_executes_under_exact_cell_authority() {
    let (provider, canonical) =
        native_process_provider("native-printf", &["/usr/bin/printf", "/bin/printf"], 2_000);
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider, journal, test_process_authority());

    let result = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); console.log(cp.execFileSync('native-printf', ['cell-os-e2e'], { encoding: 'utf8' }));",
        ))
        .expect("the real native process provider must execute through the cell boundary");

    assert_eq!(result.console_output.len(), 1);
    assert_eq!(result.console_output[0].message, "cell-os-e2e");
    assert!(matches!(
        result.host_effect_journal.as_slice(),
        [HostEffectJournalEntry::ProcessSpawn {
            request: ProcessSpawnRequest::Run {
                launch: ProcessLaunch {
                    executable,
                    argv,
                    env,
                    cwd: None,
                    shell: false,
                    stdio: ProcessStdio { .. },
                },
                stdin,
                timeout_millis: None,
            },
            outcome: Ok(ProcessSpawnResponse::Run {
                exit: ProcessExit {
                    success: true,
                    code: Some(0),
                    signal: None,
                },
                stdout,
                stderr,
            }),
        }] if executable == &canonical
            && argv.len() == 1
            && argv[0] == "cell-os-e2e"
            && env.is_empty()
            && stdin.is_empty()
            && stdout == b"cell-os-e2e"
            && stderr.is_empty()
    ));

    let transcript = result
        .cell_execution_transcript
        .as_ref()
        .expect("a successful real process run must retain the cell transcript");
    transcript
        .verify()
        .expect("the real process transcript must replay-verify");
    assert_eq!(transcript.authority.initial_ifc_label, Label::Public);
    assert_eq!(transcript.authority.policy_epoch.as_u64(), 1);
    assert_eq!(transcript.authority.cell_id, result.trace_id);
    assert_eq!(transcript.authority.trace_id, result.trace_id);
    assert!(
        transcript
            .authority
            .capabilities
            .contains(&RuntimeCapability::VmDispatch)
    );
    assert!(
        transcript
            .authority
            .capabilities
            .contains(&RuntimeCapability::ProcessSpawn)
    );
    // bd-ifc-internal-label-cell-transcript-hplvg, aligned with the audited
    // bd-z1peg per-capability result contracts: OS stdout is engine-observed
    // external data, so the `process_spawn` contract floors the execFileSync
    // result at Internal (capability.rs `result_contract_for_authority`) and
    // the completion observation records exactly that floor. The transcript
    // must therefore prove monotonicity and a single sourced raise — Public
    // high-water until that one observation, Internal afterwards — instead of
    // an unconditional all-Public claim.
    let bound_to_run = |event: &CellExecutionEvent| {
        event.cell_id == result.trace_id
            && event.trace_id == result.trace_id
            && event.policy_epoch == result.epoch
    };
    assert!(
        transcript.events.iter().all(bound_to_run),
        "cell transcript events must stay bound to the run identity, got: {:?}",
        transcript
            .events
            .iter()
            .filter(|event| !bound_to_run(event))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        transcript
            .events
            .iter()
            .filter(|event| {
                matches!(&event.kind, CellExecutionEventKind::IfcLabelObserved { .. })
            })
            .count(),
        1,
        "exactly one IFC observation must be recorded, got: {:?}",
        transcript.events
    );
    let raise_index = transcript
        .events
        .iter()
        .position(|event| event.ifc_high_water_label != Label::Public)
        .expect("process_spawn contract must observe its Internal floor");
    assert!(
        matches!(
            &transcript.events[raise_index].kind,
            CellExecutionEventKind::IfcLabelObserved {
                label: Label::Internal
            }
        ),
        "the high-water raise must be the audited process-output observation, got: {:?}",
        transcript.events[raise_index]
    );
    assert!(
        transcript.events[..raise_index]
            .iter()
            .all(|event| event.ifc_high_water_label == Label::Public),
        "pre-observation events must carry Public high-water, got: {:?}",
        &transcript.events[..raise_index]
    );
    assert!(
        transcript.events[raise_index..]
            .iter()
            .all(|event| event.ifc_high_water_label == Label::Internal),
        "post-observation events must stay monotone at the observed floor, got: {:?}",
        &transcript.events[raise_index..]
    );
    let proposals = transcript
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            CellExecutionEventKind::EffectProposed {
                family,
                request_kind,
                required_capability,
                ..
            } => Some((family.as_str(), request_kind.as_str(), *required_capability)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        proposals,
        vec![("process_spawn", "run", RuntimeCapability::ProcessSpawn,)],
        "only the OS dispatch crosses the sealed permit"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn no_mock_native_hang_times_out_finalizes_and_provider_recovers() {
    let (provider, _) =
        native_process_provider("native-sleep", &["/usr/bin/sleep", "/bin/sleep"], 500);
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let started = Instant::now();
    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('native-sleep', ['5'], { timeout: 25 });",
        ))
        .expect_err("the real sleeping child must hit its requested timeout");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [HostEffectJournalEntry::ProcessSpawn {
            outcome: Err(ProcessSpawnError::PartialOutputFailed { failure, .. }),
            ..
        }] if matches!(failure.as_ref(), ProcessSpawnError::TimedOut { .. })
    ));
    let failure = error
        .post_cell_failure()
        .expect("the timeout occurred after cell creation");
    assert!(failure.cleanup.close_succeeded());
    let transcript = failure
        .cleanup
        .cell_execution_transcript
        .as_ref()
        .expect("the failed attempt must retain its finalized cell transcript");
    transcript
        .verify()
        .expect("the timeout prefix and cleanup must replay-verify");
    assert!(transcript.events.iter().any(|event| matches!(
        &event.kind,
        CellExecutionEventKind::EffectCompleted { outcome, .. }
            if outcome == "provider_failed"
    )));
    assert!(transcript.events.iter().any(|event| matches!(
        &event.kind,
        CellExecutionEventKind::InterpreterTerminal {
            outcome: CellInterpreterOutcome::Failed
        }
    )));

    let recovery_journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut recovery = ExecutionOrchestrator::new(OrchestratorConfig::default());
    recovery.set_process_spawn(provider, recovery_journal, test_process_authority());
    let recovered = recovery
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('native-sleep', ['0']);",
        ))
        .expect("the same native provider must admit a fresh child after timeout teardown");
    recovered
        .cell_execution_transcript
        .as_ref()
        .expect("recovery run transcript")
        .verify()
        .expect("recovery run must replay-verify");
}

#[cfg(target_os = "linux")]
#[test]
fn no_mock_native_child_signal_is_audited_and_parent_recovers() {
    let (provider, _) = native_process_provider("native-sh", &["/bin/sh", "/usr/bin/sh"], 30_000);
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('native-sh', ['-c', 'ulimit -c 0; kill -SEGV $$']);",
        ))
        .expect_err("a child fatal signal must fail only the guest execution");
    let failed_journal = orchestrator.last_failed_host_effect_journal();
    assert!(
        matches!(
            failed_journal,
            [HostEffectJournalEntry::ProcessSpawn {
                outcome: Ok(ProcessSpawnResponse::Run {
                    exit: ProcessExit {
                        success: false,
                        signal: Some(_),
                        ..
                    },
                    ..
                }),
                ..
            }]
        ),
        "expected signal exit in failed host-effect journal, got: {failed_journal:?} (error={error:?})"
    );
    let failure = error
        .post_cell_failure()
        .expect("the child crash occurred after cell creation");
    assert!(failure.cleanup.close_succeeded());
    failure
        .cleanup
        .cell_execution_transcript
        .as_ref()
        .expect("child crash transcript")
        .verify()
        .expect("child crash and parent cleanup must replay-verify");

    let recovery_journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut recovery = ExecutionOrchestrator::new(OrchestratorConfig::default());
    recovery.set_process_spawn(provider, recovery_journal, test_process_authority());
    let recovered = recovery
        .execute(&process_package(
            "const cp = require('child_process'); console.log(cp.execFileSync('native-sh', ['-c', 'printf recovered'], { encoding: 'utf8' }));",
        ))
        .expect("a fresh child must execute after the prior child crashed");
    assert_eq!(recovered.console_output[0].message, "recovered");
}

#[cfg(target_os = "linux")]
#[test]
fn no_mock_native_descendant_is_gone_before_cell_result_returns() {
    let (provider, _) = native_process_provider("native-sh", &["/bin/sh", "/usr/bin/sh"], 2_000);
    let sleep = unix_executable(&["/usr/bin/sleep", "/bin/sleep"]);
    let command = format!("{} 5 & echo $!", sleep.display());
    let command_literal = serde_json::to_string(&command).expect("encode shell command as JS text");
    let source = format!(
        "const cp = require('child_process'); cp.execFileSync('native-sh', ['-c', {command_literal}], {{ encoding: 'utf8' }});"
    );
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider, journal, test_process_authority());

    let started = Instant::now();
    let result = orchestrator
        .execute(&process_package(&source))
        .expect("the parent shell should exit while its ordinary descendant is contained");
    assert!(started.elapsed() < Duration::from_secs(2));
    let [
        HostEffectJournalEntry::ProcessSpawn {
            outcome: Ok(ProcessSpawnResponse::Run { stdout, .. }),
            ..
        },
    ] = result.host_effect_journal.as_slice()
    else {
        panic!("expected one successful real process journal entry")
    };
    let descendant = String::from_utf8(stdout.clone())
        .expect("shell descendant pid output")
        .trim()
        .parse::<u32>()
        .expect("shell descendant pid");
    let proc_entry = PathBuf::from(format!("/proc/{descendant}"));
    for _ in 0..100 {
        if !proc_entry.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !proc_entry.exists(),
        "an ordinary descendant must not outlive the returned cell result"
    );
    result
        .cell_execution_transcript
        .as_ref()
        .expect("descendant containment transcript")
        .verify()
        .expect("descendant containment run must replay-verify");
}

#[test]
fn cancellation_during_provider_dispatch_commits_prefix_then_finalizes_once() {
    let (entered_tx, entered_rx) = sync_channel(1);
    let (release_tx, release_rx) = sync_channel(1);
    let provider = Arc::new(CommitBoundaryProcessSpawn {
        entered: entered_tx,
        release: Mutex::new(release_rx),
        calls: AtomicUsize::new(0),
    });
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let cancellation = CancellationToken::new();
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_cancellation_token(cancellation.clone());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let worker = std::thread::spawn(move || {
        let error = orchestrator
            .execute(&process_package(
                "const cp = require('child_process'); cp.execFileSync('tool', ['commit-boundary']);",
            ))
            .expect_err("cancellation before provider return must fail the guest run");
        (orchestrator, error)
    });
    if let Err(error) = entered_rx.recv_timeout(Duration::from_secs(10)) {
        let _ = release_tx.send(());
        let _ = worker.join();
        panic!("provider dispatch was not observed: {error}");
    }
    cancellation.cancel();
    release_tx
        .send(())
        .expect("release the already-dispatched provider call");
    let (orchestrator, error) = worker.join().expect("orchestrator worker must not panic");

    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::Cancelled)
                | OrchestratorError::Cell(CellError::ExecutionBoundary {
                    error: CellExecutionError::Cancelled,
                    ..
                })
        ),
        "expected typed cancellation error, got: {error:?}"
    );
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [HostEffectJournalEntry::ProcessSpawn {
            outcome: Ok(ProcessSpawnResponse::Run { stdout, .. }),
            ..
        }] if stdout == b"committed-before-cancellation"
    ));
    let failure = error
        .post_cell_failure()
        .expect("the cancelled dispatch must return cell cleanup evidence");
    assert!(failure.cleanup.close_succeeded());
    assert!(failure.additional_errors.is_empty());
    let transcript = failure
        .cleanup
        .cell_execution_transcript
        .as_ref()
        .expect("the cancelled dispatch must retain its exact cell prefix");
    transcript
        .verify()
        .expect("the committed effect and cancellation cleanup must replay-verify");
    assert_eq!(
        transcript
            .events
            .iter()
            .filter(|event| matches!(&event.kind, CellExecutionEventKind::EffectProposed { .. }))
            .count(),
        1,
        "only the already-admitted dispatch may be proposed"
    );
    assert_eq!(
        transcript
            .events
            .iter()
            .filter(|event| matches!(&event.kind, CellExecutionEventKind::EffectCompleted { .. }))
            .count(),
        1,
        "the already-completed provider effect must not become commit-unknown"
    );
    assert!(!transcript.events.iter().any(|event| matches!(
        &event.kind,
        CellExecutionEventKind::InterpreterBudgetSettled { .. }
    )));
    assert_eq!(
        transcript
            .events
            .iter()
            .filter(|event| matches!(&event.kind, CellExecutionEventKind::Finalized))
            .count(),
        1,
        "cell cleanup must finalize exactly once"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cancellation_reaps_a_real_blocking_child_before_the_policy_timeout() {
    let (provider, _) = native_process_provider("native-sh", &["/bin/sh", "/usr/bin/sh"], 30_000);
    let temp_dir = tempfile::tempdir().expect("create cancellation marker directory");
    let marker = temp_dir.path().join("child-started");
    let sleep = unix_executable(&["/usr/bin/sleep", "/bin/sleep"]);
    let command = format!(": > '{}'; exec '{}' 30", marker.display(), sleep.display());
    let command_literal =
        serde_json::to_string(&command).expect("encode cancellation shell command");
    let source = format!(
        "const cp = require('child_process'); cp.execFileSync('native-sh', ['-c', {command_literal}]);"
    );
    let cancellation = CancellationToken::new();
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_cancellation_token(cancellation.clone());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let worker = std::thread::spawn(move || {
        let error = orchestrator
            .execute(&process_package(&source))
            .expect_err("cancelling a live native Run must fail the guest execution");
        (orchestrator, error)
    });
    let marker_deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() && Instant::now() < marker_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    if !marker.exists() {
        cancellation.cancel();
        let _ = worker.join();
        panic!("native child did not reach its start marker");
    }

    let cancelled_at = Instant::now();
    cancellation.cancel();
    let (orchestrator, error) = worker
        .join()
        .expect("native cancellation worker must not panic");
    assert!(
        cancelled_at.elapsed() < Duration::from_secs(2),
        "cooperative native cancellation must beat the 30 second process policy timeout"
    );
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [HostEffectJournalEntry::ProcessSpawn {
            outcome: Err(ProcessSpawnError::Denied { reason }),
            ..
        }] if reason == "PROCESS_SPAWN_EXECUTION_CANCELLED"
    ));
    error
        .post_cell_failure()
        .expect("native cancellation occurs after cell creation")
        .cleanup
        .cell_execution_transcript
        .as_ref()
        .expect("native cancellation must retain a cell transcript")
        .verify()
        .expect("native cancellation transcript must replay-verify");

    let recovery_journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut recovery = ExecutionOrchestrator::new(OrchestratorConfig::default());
    recovery.set_process_spawn(provider, recovery_journal, test_process_authority());
    recovery
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('native-sh', ['-c', 'exit 0']);",
        ))
        .expect("max_children=1 must be reusable immediately after cancellation teardown");
}

#[test]
fn async_spawn_facade_delivers_stream_and_exit_events_after_registration() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"async-output"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());
    let mut package = process_package(
        "const cp = require('child_process'); const child = cp.spawn('tool', ['alpha']); child.on('spawn', () => console.log('spawn')); child.stdout.on('data', chunk => console.log('data:' + chunk)); child.on('exit', code => console.log('exit:' + code)); setTimeout(() => console.log('timer'), 0);",
    );
    package.capabilities.push("timer".to_string());

    let result = orchestrator
        .execute(&package)
        .expect("completed child facade should drain registered events");

    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .as_slice(),
        expected_async_requests().as_slice()
    );
    assert_eq!(
        result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        vec!["spawn", "data:async-output", "exit:0", "timer"]
    );
    assert_eq!(result.host_effect_journal.len(), 2);
}

#[test]
fn async_spawn_with_empty_output_does_not_fabricate_stream_data() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b""));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let result = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); const child = cp.spawn('tool', ['alpha']); child.stdout.on('data', () => console.log('fabricated-data')); child.on('exit', code => console.log('exit:' + code)); child.on('close', code => console.log('close:' + code));",
        ))
        .expect("an empty capture must still complete the child lifecycle");

    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .as_slice(),
        expected_async_requests().as_slice()
    );
    assert_eq!(
        result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        vec!["exit:0", "close:0"],
        "an empty pipe must not emit a synthetic data event"
    );
}

#[test]
fn async_exec_callback_receives_output_in_the_requested_encoding() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"decoded-output"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());
    let mut package = process_package(
        "const cp = require('child_process'); cp.execFile('tool', ['alpha'], { encoding: 'utf8' }, (error, stdout, stderr) => console.log(String(error) + ':' + stdout + ':' + stderr));",
    );
    package.capabilities.push("builtin".to_string());

    let result = orchestrator
        .execute(&package)
        .expect("an async execFile callback should observe decoded output");

    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .as_slice(),
        expected_async_requests().as_slice()
    );
    assert_eq!(result.console_output.len(), 1);
    assert_eq!(
        result.console_output[0].message, "null:decoded-output:",
        "callback stdout/stderr must not be discarded"
    );
}

/// `exec` and `execFile` hear of a failed child themselves and tell the callback,
/// if there is one. The program needs no `error` listener. The lines are what
/// Node v26.15.1 prints for a program it may not start.
#[test]
fn a_failed_exec_reports_to_its_callback_and_the_program_goes_on() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for (source, printed) in [
            (
                "cp.execFile('tool', ['a'], (error, out, err) => { \
                     console.log('callback', error.code, JSON.stringify([out, err])); \
                 }).on('close', () => console.log('closed'));",
                &["callback EACCES [\"\",\"\"]", "closed"][..],
            ),
            (
                "cp.exec('tool a', (error) => console.log('callback', error.code));",
                &["callback EACCES"],
            ),
            (
                "cp.execFile('tool', []); setImmediate(() => { \
                     setImmediate(() => console.log('goes on')); \
                 });",
                &["goes on"],
            ),
            (
                "cp.execFile('tool', [], () => console.log('callback')) \
                     .on('error', (error) => console.log('listener', error.code));",
                &["callback", "listener EACCES"],
            ),
        ] {
            let mut engine = first_class_process_engine(lane);
            engine.set_process_spawn(
                Arc::new(RecordingProcessSpawn::denying()),
                Arc::new(InMemoryHostEffectJournal::recording()),
                test_process_authority(),
            );
            let mut package = first_class_process_package(&format!(
                "const cp = require('child_process'); {source}"
            ));
            package.capabilities.push("timer".into());
            let result = engine
                .execute(&package)
                .unwrap_or_else(|error| panic!("{lane:?}: {source}: {error}"));
            let lines: Vec<_> = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(lines, printed, "{lane:?}: {source}");
        }
    }
}

#[test]
fn unhandled_async_spawn_error_escapes_the_event_loop_boundary() {
    let provider = Arc::new(RecordingProcessSpawn::denying());
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.spawn('tool', ['alpha']);",
        ))
        .expect_err("an unhandled child error must fail the execution");

    assert!(
        error
            .to_string()
            .contains("process spawn denied: redacted reason")
    );
    assert!(!error.to_string().contains("test policy denied"));
    assert_eq!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .as_slice(),
        &[ProcessSpawnRequest::Spawn {
            launch: expected_launch(),
        }]
    );
    assert_eq!(orchestrator.last_failed_host_effect_journal().len(), 1);
}

#[test]
fn failed_execution_retains_the_denied_process_journal_prefix() {
    let provider = Arc::new(RecordingProcessSpawn::denying());
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider, journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('tool', ['alpha']);",
        ))
        .expect_err("provider denial should abort an uncaught synchronous call");
    assert!(
        error
            .to_string()
            .contains("process spawn denied: redacted reason")
    );
    assert!(!error.to_string().contains("test policy denied"));
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [HostEffectJournalEntry::ProcessSpawn {
            request,
            outcome: Err(ProcessSpawnError::Denied { reason }),
        }] if request == &expected_run_request() && reason == "test policy denied process launch"
    ));
}

#[test]
fn replay_finalization_failure_retains_the_consumed_effect_prefix() {
    let recorded = HostEffectJournalEntry::ProcessSpawn {
        request: expected_run_request(),
        outcome: Ok(ProcessSpawnResponse::Run {
            exit: ProcessExit {
                success: true,
                code: Some(0),
                signal: None,
            },
            stdout: b"replayed".to_vec(),
            stderr: Vec::new(),
        }),
    };
    let journal = Arc::new(InMemoryHostEffectJournal::replaying(vec![
        recorded.clone(),
        recorded.clone(),
    ]));
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.execFileSync('tool', ['alpha']);",
        ))
        .expect_err("unused replay suffix must fail finalization");
    assert!(error.to_string().contains("unused entries"));
    assert_eq!(
        orchestrator.last_failed_host_effect_journal(),
        std::slice::from_ref(&recorded)
    );
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal_records(),
        [HostEffectJournalAttemptRecord::Completed {
            sequence: 0,
            entry
        }] if entry == &recorded
    ));
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty(),
        "replay finalization must never invoke the live provider"
    );
}

#[test]
fn replay_is_independent_of_live_process_expiry_and_provider_dispatch() {
    let recorded = HostEffectJournalEntry::ProcessSpawn {
        request: expected_run_request(),
        outcome: Ok(ProcessSpawnResponse::Run {
            exit: ProcessExit {
                success: true,
                code: Some(0),
                signal: None,
            },
            stdout: b"replayed-after-expiry".to_vec(),
            stderr: Vec::new(),
        }),
    };
    let journal = Arc::new(InMemoryHostEffectJournal::replaying(vec![recorded]));
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(
        provider.clone(),
        journal,
        ProcessSpawnAttemptAuthority::expiring_at_unix_ms(0),
    );

    let result = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); console.log(cp.execFileSync('tool', ['alpha'], { encoding: 'utf8' }));",
        ))
        .expect("replay must not consult live process expiry");

    assert_eq!(result.console_output[0].message, "replayed-after-expiry");
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty(),
        "replay must never invoke the live provider"
    );
}

#[test]
fn cleanup_failure_is_typed_journaled_and_preserves_the_effect_prefix() {
    let provider = Arc::new(CleanupFailingProcessSpawn);
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider, journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); cp.spawn('tool', ['alpha']);",
        ))
        .expect_err("an injected cleanup failure must fail the execution");
    assert!(error.to_string().contains("cleanup"));
    assert!(matches!(
        orchestrator.last_failed_host_effect_journal(),
        [
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Spawn { .. },
                outcome: Ok(ProcessSpawnResponse::Spawned { .. }),
            },
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Wait { .. },
                outcome: Ok(ProcessSpawnResponse::StdinClosed),
            },
            HostEffectJournalEntry::ProcessSpawn {
                request: ProcessSpawnRequest::Cleanup { .. },
                outcome: Err(ProcessSpawnError::Io { operation, .. }),
            },
        ] if operation == "injected cleanup"
    ));
}

#[test]
fn non_public_request_data_is_blocked_before_the_provider() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package_with_entropy(
            // bd-9vouw.19: the non-public command is an entropy read. The
            // child_process alias comes first: a call before it (here
            // `crypto.randomUUID()`) would leave it unauthenticated.
            "const cp = require('child_process'); const crypto = require('crypto'); const secret = crypto.randomUUID(); cp.execFileSync(secret, []);",
        ))
        .expect_err("non-public command data must fail before provider dispatch");
    assert!(error.to_string().contains("declassification"));
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty(),
        "IFC denial must occur before the native provider"
    );
    assert!(
        orchestrator.last_failed_host_effect_journal().is_empty(),
        "static IFC denial must happen before a host-effect request exists"
    );
}

/// The compiler does not follow the store through the alias, so the check at
/// the launch stops the program before the provider hears of it.
#[test]
fn non_public_mutation_of_a_public_options_alias_is_blocked_before_the_provider() {
    let provider = Arc::new(RecordingProcessSpawn::successful(b"must-not-run"));
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(Arc::new(RandomOnlyHostIo), None);
    orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());

    let error = orchestrator
        .execute(&process_package_with_entropy(
            // bd-9vouw.19: the non-public cwd is an entropy read, after the
            // child_process alias (see above).
            "const cp = require('child_process'); const crypto = require('crypto'); const secret = crypto.randomUUID(); const opts = {}; const alias = opts; alias.cwd = secret; cp.execFileSync('tool', [], opts);",
        ))
        .expect_err("mutating an aliased public options object must not launder its label");

    assert!(error.to_string().contains("FLOW_POLICY_BLOCKED"), "{error}");
    assert!(
        provider
            .seen
            .lock()
            .expect("recording provider mutex")
            .is_empty(),
        "the denial must occur before the native provider"
    );
    assert!(
        matches!(
            orchestrator.last_failed_host_effect_journal(),
            [
                HostEffectJournalEntry::HostIo {
                    request: HostIoRequest::RandomRead { byte_len: 16 },
                    outcome: Ok(_)
                },
                HostEffectJournalEntry::ProcessSpawn {
                    outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
                    ..
                },
            ]
        ),
        "{:?}",
        orchestrator.last_failed_host_effect_journal()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn child_kill_flips_killed_flag_and_reports_exit_bd_m42c2() {
    // Mirror of franken_node compat fixture 0012.
    let (provider, _) = native_process_provider("native-sh", &["/bin/sh", "/usr/bin/sh"], 30_000);
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider, journal, test_process_authority());

    let result = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); \
             const c = cp.spawn('native-sh', ['-c', 'sleep 30'], { stdio: 'ignore' }); \
             c.on('spawn', () => { \
                 console.log('killed-before:' + c.killed); \
                 const ok = c.kill(); \
                 console.log('kill-returned:' + ok); \
                 console.log('killed-after:' + c.killed); \
             }); \
             c.on('exit', () => console.log('exited:true'));",
        ))
        .expect("kill during the spawn turn must complete the lifecycle");

    assert_eq!(
        result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        vec![
            "killed-before:false",
            "kill-returned:true",
            "killed-after:true",
            "exited:true",
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn child_kill_reports_sigterm_in_exit_event_bd_m42c2() {
    // Mirror of franken_node compat fixture 0022.
    let (provider, _) = native_process_provider("native-sh", &["/bin/sh", "/usr/bin/sh"], 30_000);
    let journal = Arc::new(InMemoryHostEffectJournal::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_process_spawn(provider, journal, test_process_authority());

    let result = orchestrator
        .execute(&process_package(
            "const cp = require('child_process'); \
             const c = cp.spawn('native-sh', ['-c', 'sleep 30'], { stdio: 'ignore' }); \
             c.on('spawn', () => c.kill()); \
             c.on('exit', (code, signal) => { \
                 console.log('code:' + code); \
                 console.log('signal:' + signal); \
             });",
        ))
        .expect("a terminated child must report code null and signal SIGTERM");

    assert_eq!(
        result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        vec!["code:null", "signal:SIGTERM"]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn child_stdin_write_and_end_round_trip_bd_m42c2() {
    // Mirror of franken_node compat fixture 0029.
    let (provider, _) =
        native_process_provider("native-cat", &["/bin/cat", "/usr/bin/cat"], 30_000);
    for input in [
        "c.stdin.write('through-stdin'); c.stdin.end();",
        "c.stdin.write('through-'); c.stdin.end('stdin');",
        "c.stdin.end(Buffer.from('through-stdin'));",
    ] {
        let journal = Arc::new(InMemoryHostEffectJournal::recording());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_process_spawn(provider.clone(), journal, test_process_authority());
        let mut package = process_package(&format!(
            "const cp = require('child_process'); \
             const c = cp.spawn('native-cat'); \
             let buf = ''; \
             c.stdout.on('data', (d) => {{ buf += d.toString(); }}); \
             c.on('close', () => console.log('roundtrip:' + buf.trim())); {input}"
        ));
        package.capabilities.push("builtin".to_string());
        let result = orchestrator
            .execute(&package)
            .unwrap_or_else(|error| panic!("stdin must reach cat: {input}: {error}"));
        assert_eq!(
            result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            vec!["roundtrip:through-stdin"],
            "{input}"
        );
    }
}

/// Real native process effects with a heap much smaller than the program's
/// allocation count. The same parser/lowering/interpreter path runs in both
/// profiles, and the incremental memory charge is checked against a full walk.
#[cfg(target_os = "linux")]
fn run_native_process_collection(source: &str, expected: &[&str]) {
    for throughput in [false, true] {
        let (provider, _) =
            native_process_provider("native-printf", &["/usr/bin/printf", "/bin/printf"], 30_000);
        let journal = Arc::new(InMemoryHostEffectJournal::recording());
        let provenance = provider
            .exception_provenance()
            .combine(journal.filesystem_exception_provenance());
        let module = lower_with_provenance(source, provenance);
        journal.begin_execution().expect("begin recording");
        let mut config = if throughput {
            InterpreterConfig::v8_defaults()
        } else {
            InterpreterConfig::quickjs_defaults()
        };
        config.max_heap_objects = 4096;
        config.instruction_budget = 100_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
            RuntimeCapability::ProcessSpawn,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "native-process-collection");
        core.set_process_spawn(provider, journal);
        let result = core
            .execute(&module)
            .unwrap_or_else(|error| panic!("throughput={throughput}: {error}\n{source}"));
        assert_eq!(
            result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            expected,
            "throughput={throughput}"
        );
        assert!(
            core.gc_stats().collections > 0,
            "native process state must permit collection"
        );
        assert!(core.gc_stats().reclaimed_objects > 0);
        assert_eq!(core.gc_stats().skipped_collections, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "memory accounting drift, throughput={throughput}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn native_process_collection_keeps_a_pending_exec_callback_and_its_capture() {
    run_native_process_collection(
        r#"
        const cp = require('child_process');
        let total = 0;
        cp.execFile('native-printf', ['payload'], (() => {
          const captured = { text: 'kept' };
          return (error, stdout, stderr) => {
            console.log(captured.text, error === null, stdout, stderr.length, total);
          };
        })());
        for (let i = 0; i < 12000; i++) { const item = { i }; total += item.i & 1; }
        "#,
        &["kept true payload 0 6000"],
    );
}

#[cfg(target_os = "linux")]
#[test]
fn native_process_collection_runs_inside_exec_callbacks() {
    run_native_process_collection(
        r#"
        const cp = require('child_process');
        cp.execFile('native-printf', ['payload'], (error, stdout, stderr) => {
          let total = 0;
          for (let i = 0; i < 12000; i++) { const item = { i }; total += item.i & 1; }
          console.log(error === null, stdout, stderr.length, total);
        });
        "#,
        &["true payload 0 6000"],
    );
}

#[cfg(target_os = "linux")]
#[test]
fn native_process_collection_preserves_buffers_and_removed_listener_snapshots() {
    run_native_process_collection(
        r#"
        const cp = require('child_process');
        let total = 0;
        function churn() {
          for (let i = 0; i < 6000; i++) { const item = { i }; total += item.i & 1; }
        }
        const child = cp.spawn('native-printf', ['payload']);
        child.stdout.on('data', chunk => {
          child.stdout.removeAllListeners('data');
          churn();
        });
        child.stdout.on('data', (() => {
          const captured = { text: 'kept' };
          return chunk => { churn(); console.log('data:' + chunk + ':' + captured.text); };
        })());
        child.once('close', code => console.log('close:' + code + ':' + total));
        churn();
        "#,
        &["data:payload:kept", "close:0:9000"],
    );
}

#[cfg(target_os = "linux")]
#[test]
fn orchestrator_native_process_collection_respects_the_configured_heap_in_both_profiles() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (provider, _) =
            native_process_provider("native-printf", &["/usr/bin/printf", "/bin/printf"], 30_000);
        let journal = Arc::new(InMemoryHostEffectJournal::recording());
        let mut runtime = RuntimeConfig::default();
        runtime.execution.max_heap_objects = Some(4096);
        runtime.execution.deterministic_budget = 100_000_000;
        runtime.execution.throughput_budget = 100_000_000;
        let mut orchestrator = ExecutionOrchestrator::new_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            },
            runtime,
        );
        orchestrator.set_process_spawn(provider, journal, test_process_authority());
        let mut package = process_package(
            r#"
            const cp = require('child_process');
            let total = 0;
            cp.execFile('native-printf', ['product'], (error, stdout) => {
              for (let i = 0; i < 6000; i++) { const item = { i }; total += item.i & 1; }
              console.log(error === null, stdout, total);
            });
            for (let i = 0; i < 6000; i++) { const item = { i }; total += item.i & 1; }
            "#,
        );
        package.capabilities.push("builtin".to_string());
        let result = orchestrator
            .execute(&package)
            .expect("collecting product execution");
        assert_eq!(result.console_output.len(), 1);
        assert_eq!(result.console_output[0].message, "true product 6000");
        assert_eq!(
            result.host_effect_journal.len(),
            2,
            "exactly Spawn and Wait"
        );
        result
            .cell_execution_transcript
            .as_ref()
            .expect("cell transcript")
            .verify()
            .expect("native effects retain their cell authority");
    }
}

#[derive(Debug)]
struct UnknownProvenanceProcessSpawn;

impl ProcessSpawnProvider for UnknownProvenanceProcessSpawn {
    fn name(&self) -> &str {
        "unknown-provenance-process-spawn"
    }

    fn perform(
        &self,
        _request: &ProcessSpawnRequest,
        _granted: &[ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        Err(ProcessSpawnError::Denied {
            reason: "custom provider with default Unknown provenance".to_string(),
        })
    }

    fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
        Ok(ProcessSpawnResponse::Cleaned { was_present: false })
    }
}

#[derive(Debug)]
struct BoundedHostIoStub;

impl HostIoProvider for BoundedHostIoStub {
    fn name(&self) -> &str {
        "bounded-host-io-stub"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        HostIoExceptionProvenance::ProviderInternal
    }

    fn perform(&self, _request: &HostIoRequest, _granted: &[HostIoCapability]) -> HostIoOutcome {
        Err(HostIoError::Denied {
            reason: "bounded stub".to_string(),
        })
    }
}

#[test]
fn process_spawn_exception_provenance_is_explicit_and_fail_closed_bd_9vouw_115() {
    assert_eq!(
        DenyAllProcessSpawn.exception_provenance(),
        HostIoExceptionProvenance::Unknown,
        "DenyAllProcessSpawn must stay fail-closed like DenyAllHostIo"
    );
    assert_eq!(
        UnknownProvenanceProcessSpawn.exception_provenance(),
        HostIoExceptionProvenance::Unknown,
        "custom ProcessSpawnProvider must default to Unknown provenance"
    );
    #[cfg(target_os = "linux")]
    {
        let (native, _) =
            native_process_provider("native-printf", &["/usr/bin/printf", "/bin/printf"], 30_000);
        assert_eq!(
            native.exception_provenance(),
            HostIoExceptionProvenance::ProviderInternal,
            "NativeProcessSpawn authenticates its bounded provider-internal exception contract"
        );
    }

    let callback_package = || {
        let mut package = process_package(
            "const cp = require('child_process'); cp.execFile('tool', ['alpha'], { encoding: 'utf8' }, (error, stdout) => console.log(String(error) + ':' + stdout));",
        );
        package.capabilities.push("builtin".to_string());
        package
    };

    // The label of the callback's arguments is only known when the provider
    // answers, so the console refuses them during the run (bd-pfen7).
    let assert_refused_at_the_console = |mut orchestrator: ExecutionOrchestrator, context: &str| {
        let error = orchestrator
            .execute(&callback_package())
            .expect_err(context);
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability == "console:log:confidentiality"
            ),
            "{context}: {error:?}"
        );
        assert!(
            orchestrator.last_failed_console_output().is_empty(),
            "{context}"
        );
    };

    // 1. Custom provider inheriting default Unknown provenance stays fail-high.
    let mut unknown_orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    unknown_orchestrator.set_process_spawn(
        Arc::new(UnknownProvenanceProcessSpawn),
        Arc::new(InMemoryHostEffectJournal::recording()),
        test_process_authority(),
    );
    assert_refused_at_the_console(
        unknown_orchestrator,
        "custom ProcessSpawnProvider with default Unknown provenance must fail high",
    );

    // 2. Installing a bounded HostIoProvider alongside an Unknown ProcessSpawnProvider
    // must STILL fail high (Unknown wins in provenance combination).
    let mut mixed_orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    mixed_orchestrator.set_host_io(Arc::new(BoundedHostIoStub), None);
    mixed_orchestrator.set_process_spawn(
        Arc::new(UnknownProvenanceProcessSpawn),
        Arc::new(InMemoryHostEffectJournal::recording()),
        test_process_authority(),
    );
    assert_refused_at_the_console(
        mixed_orchestrator,
        "bounded HostIoProvider must not mask an Unknown ProcessSpawnProvider",
    );

    // 3. Unauthenticated replay journal keeps Unknown provenance even with a
    // bounded provider. A failure that this provider reports itself is
    // printed; the same failure read from a journal is not.
    let mut recording_orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    recording_orchestrator.set_process_spawn(
        Arc::new(RecordingProcessSpawn::denying()),
        Arc::new(InMemoryHostEffectJournal::recording()),
        test_process_authority(),
    );
    let recorded = recording_orchestrator
        .execute(&callback_package())
        .expect("the failure of a bounded provider may be printed");
    assert_eq!(recorded.console_output.len(), 1);
    assert_eq!(recorded.host_effect_journal.len(), 1);
    let mut replay_orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    replay_orchestrator.set_process_spawn(
        Arc::new(RecordingProcessSpawn::denying()),
        Arc::new(InMemoryHostEffectJournal::replaying(
            recorded.host_effect_journal,
        )),
        test_process_authority(),
    );
    assert_refused_at_the_console(
        replay_orchestrator,
        "unauthenticated replay journal must stay fail-high",
    );
}

#[test]
fn exec_file_factory_callback_ifc_keeps_secret_sinks_and_non_callable_returns_blocked() {
    let run_with_crypto = |source: &str| {
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(Arc::new(RandomOnlyHostIo), None);
        orchestrator.set_process_spawn(
            Arc::new(RecordingProcessSpawn::successful(b"ok")),
            Arc::new(InMemoryHostEffectJournal::recording()),
            test_process_authority(),
        );
        let mut package = process_package(source);
        package.capabilities.push("builtin".to_string());
        package.capabilities.push("random_read".to_string());
        orchestrator.execute(&package)
    };

    // Positive control: a synchronous IIFE that always returns a fresh closure
    // is recognized as a callback by `process_spawn_request_label` even when
    // the callback logs via guarded `console.log` (`Label::Internal`).
    let ok = run_with_crypto(
        r#"
        const cp = require('child_process');
        cp.execFile('tool', ['payload'], (() => {
            const label = 'kept';
            return (error, stdout) => { console.log(label, error === null, stdout); };
        })());
        "#,
    )
    .expect("pure callback-returning IIFE must not taint public process_spawn request args");
    assert_eq!(ok.console_output.len(), 1);
    assert_eq!(ok.console_output[0].message, "kept true ok");

    let reassigned_ok = run_with_crypto(
        r#"
        const cp = require('child_process');
        let make = () => () => {};
        make = () => (error, stdout) => { console.log('reassigned', error === null, stdout); };
        cp.execFile('tool', ['payload'], make());
        "#,
    )
    .expect(
        "direct reassignment to another callback-returning factory must preserve callable shape",
    );
    assert_eq!(reassigned_ok.console_output.len(), 1);
    assert_eq!(
        reassigned_ok.console_output[0].message,
        "reassigned true ok"
    );

    // Positive control proving that installing an Internal global accessor and
    // reassigning `make` to a pure closure factory still lowers and runs when
    // no global read/write runs before `make()()`. The matching negative cases
    // below add only `trigger = 1;` or `void trap;`, isolating PutName/LoadName
    // invalidation as the exact reason lowering rejects them.
    let accessor_installed_untriggered = run_with_crypto(
        r#"
        const crypto = require('crypto');
        const secret = crypto.randomUUID();
        void secret;
        let make = () => () => 1;
        Object.defineProperty(globalThis, 'trigger', {
            set() { make = () => globalThis.hostFn; }
        });
        make = () => () => 1;
        const fnVal = make();
        console.log(fnVal());
        "#,
    )
    .expect("untriggered global accessor before pure factory reassignment must stay callable");
    assert_eq!(accessor_installed_untriggered.console_output.len(), 1);
    assert_eq!(
        accessor_installed_untriggered.console_output[0].message,
        "1"
    );

    // Negative controls: non-callable return paths, reassigned factory
    // bindings, async factories (returning a Promise, not a function), and
    // secret leaks inside the returned callback MUST remain rejected. Where the
    // secret itself takes that path, before the run. The rows with `None` never
    // use it: they call something the analysis cannot follow, which is not a
    // function when it runs (bd-pfen7).
    for (name, source, expected_clearance) in [
        (
            "conditional_secret_options_return",
            r#"
            const cp = require('child_process');
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            cp.execFile('tool', ['payload'], (() => {
                if (false) { return () => {}; }
                return { env: { SECRET: secret } };
            })());
            "#,
            Some(Label::Public),
        ),
        (
            "closure_reassigned_factory_binding",
            r#"
            const cp = require('child_process');
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            let make = () => () => {};
            const mutate = () => { make = () => ({ env: { SECRET: secret } }); };
            mutate();
            cp.execFile('tool', ['payload'], make());
            "#,
            Some(Label::Public),
        ),
        (
            "direct_reassigned_factory_binding",
            r#"
            const cp = require('child_process');
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            let make = () => () => {};
            make = () => ({ env: { SECRET: secret } });
            cp.execFile('tool', ['payload'], make());
            "#,
            Some(Label::Public),
        ),
        (
            "direct_reassigned_factory_blocks_opaque_callable_downgrade",
            r#"
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            void secret;
            let make = () => () => 1;
            make = () => globalThis.hostFn;
            const fnVal = make();
            console.log(fnVal());
            "#,
            None,
        ),
        (
            "global_setter_reassigned_factory_binding",
            r#"
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            void secret;
            let make = () => () => 1;
            Object.defineProperty(globalThis, 'trigger', {
                set() { make = () => globalThis.hostFn; }
            });
            make = () => () => 1;
            trigger = 1;
            const fnVal = make();
            console.log(fnVal());
            "#,
            None,
        ),
        (
            "global_getter_reassigned_factory_binding",
            r#"
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            void secret;
            let make = () => () => 1;
            Object.defineProperty(globalThis, 'trap', {
                get() { make = () => globalThis.hostFn; return 0; }
            });
            make = () => () => 1;
            void trap;
            const fnVal = make();
            console.log(fnVal());
            "#,
            None,
        ),
        (
            "async_factory_returns_promise_not_callable",
            r#"
            const cp = require('child_process');
            const crypto = require('crypto');
            const secret = crypto.randomUUID();
            cp.execFile('tool', ['payload'], (async () => {
                void secret;
                return () => {};
            })());
            "#,
            Some(Label::Public),
        ),
        (
            "returned_callback_leaking_secret_to_console",
            r#"
            const cp = require('child_process');
            const crypto = require('crypto');
            cp.execFile('tool', ['payload'], (() => {
                const secret = crypto.randomUUID();
                return () => { console.log(secret); };
            })());
            "#,
            Some(Label::Internal),
        ),
    ] {
        let result = run_with_crypto(source);
        let Some(expected_clearance) = expected_clearance else {
            let error = result.expect_err(name);
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Interpreter(InterpreterError::TypeError { .. })
                ),
                "{name}: {error:?}"
            );
            continue;
        };
        match result {
            Err(OrchestratorError::Lowering(err)) => match err.as_ref() {
                LoweringPipelineError::UnauthorizedFlow {
                    source_label,
                    sink_clearance,
                    ..
                } => {
                    assert!(
                        *source_label >= Label::Secret,
                        "{name}: expected >= Secret source_label, got {source_label:?}"
                    );
                    assert_eq!(
                        *sink_clearance, expected_clearance,
                        "{name}: unexpected sink_clearance"
                    );
                }
                other => panic!("{name}: expected UnauthorizedFlow, got {other:?}"),
            },
            other => panic!("{name}: expected Lowering(UnauthorizedFlow), got {other:?}"),
        }
    }
}
