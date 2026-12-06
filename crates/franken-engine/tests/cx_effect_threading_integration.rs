#![forbid(unsafe_code)]

//! End-to-end integration tests for `bd-rc-2026-11-11-epic-g2vrp.12`:
//! - Single canonical `control_plane` surface shared nominally between
//!   `frankenengine-core` and `frankenengine-engine`.
//! - Single `Cx` + `Budget` + `TraceId` threaded from `ExecutionOrchestrator`
//!   through `baseline_interpreter` into `franken-extension-host`
//!   (`SandboxedHostIo` and `ProcessSpawn`) with structured
//!   `EffectControlReceipt` emission and fail-closed budget/cancellation refusal.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use frankenengine_engine::checkpoint::CancellationToken;
use frankenengine_engine::control_plane::{
    Budget, ContextAdapter, Cx, CxEffectGate, DecisionId, DecisionOutcome, EffectBoundaryKind,
    EffectControlVerdict, EvidenceLedger, HOST_IO_CX_BUDGET_EXHAUSTED, KernelContext, NoCaps,
    PROCESS_SPAWN_CX_BUDGET_EXHAUSTED, PROCESS_SPAWN_EXECUTION_CANCELLED, PolicyId, SchemaVersion,
    TraceId,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoExceptionProvenance, HostIoOutcome, HostIoProvider,
    HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript, SandboxedHostIo,
};
use frankenengine_extension_host::process_spawn::{
    DenyAllProcessSpawn, ProcessSpawnError, ProcessSpawnRequest,
};

fn fs_package(extension_id: &str, source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: extension_id.to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![
            "vm_dispatch".to_string(),
            "heap_allocate".to_string(),
            "fs_read".to_string(),
            "fs_write".to_string(),
        ],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

#[derive(Debug)]
struct CancelAfterFirstEffectHostIo {
    inner: Arc<SandboxedHostIo>,
    token: CancellationToken,
    dispatches: AtomicUsize,
}

impl HostIoProvider for CancelAfterFirstEffectHostIo {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.inner.filesystem_exception_provenance()
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        let count = self.dispatches.fetch_add(1, Ordering::AcqRel) + 1;
        let outcome = self.inner.perform(request, granted);
        if count == 1 {
            self.token.cancel();
        }
        outcome
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        control: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        let count = self.dispatches.fetch_add(1, Ordering::AcqRel) + 1;
        let outcome = self.inner.perform_controlled(request, granted, control);
        if count == 1 {
            self.token.cancel();
        }
        outcome
    }
}

#[test]
fn single_cx_budget_success_surfaces_structured_receipts_on_orchestrator_result() {
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Arc::new(SandboxedHostIo::with_root(dir.path()).expect("sandboxed provider"));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());

    let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder;
    orchestrator.set_host_io(provider, Some(recorder_dyn));
    orchestrator.set_host_effect_cx_budget(5, 2);
    assert_eq!(orchestrator.host_effect_cx_budget(), Some((5, 2)));

    let pkg = fs_package(
        "cx-budget-success",
        "require('fs').writeFileSync('ok.txt', 'cx-budget-ok');\n\
         require('fs').readFileSync('ok.txt', 'utf8');\n",
    );

    let result = orchestrator
        .execute(&pkg)
        .expect("two host effects within 5ms budget must succeed");

    assert_eq!(
        std::fs::read(dir.path().join("ok.txt")).expect("written file"),
        b"cx-budget-ok"
    );
    assert_eq!(result.cx_effect_receipts.len(), 2);
    assert_eq!(
        orchestrator.last_cx_effect_receipts(),
        result.cx_effect_receipts.as_slice()
    );

    let first = &result.cx_effect_receipts[0];
    let second = &result.cx_effect_receipts[1];
    assert_eq!(first.sequence, 1);
    assert_eq!(first.boundary, EffectBoundaryKind::HostIo);
    assert_eq!(first.operation, "fs_write");
    assert_eq!(first.cost_ms, 2);
    assert_eq!(first.budget_before_ms, 5);
    assert_eq!(first.budget_after_ms, 3);
    assert_eq!(first.verdict, EffectControlVerdict::Admitted);
    assert_eq!(first.trace_id.len(), 32);

    assert_eq!(second.sequence, 2);
    assert_eq!(second.trace_id, first.trace_id);
    assert_eq!(second.boundary, EffectBoundaryKind::HostIo);
    assert_eq!(second.operation, "fs_read");
    assert_eq!(second.cost_ms, 2);
    assert_eq!(second.budget_before_ms, 3);
    assert_eq!(second.budget_after_ms, 1);
    assert_eq!(second.verdict, EffectControlVerdict::Admitted);
}

#[test]
fn single_cx_budget_exhaustion_threads_from_orchestrator_to_sandboxed_host_io_and_is_uncatchable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Arc::new(SandboxedHostIo::with_root(dir.path()).expect("sandboxed provider"));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());

    let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder;
    orchestrator.set_host_io(provider, Some(recorder_dyn));
    orchestrator.set_host_effect_cx_budget(2, 1);

    // Untrusted JS attempts 3 host effects under a 2ms budget (1ms each) and
    // wraps the 3rd effect in try/catch to try swallowing the refusal.
    let pkg = fs_package(
        "cx-budget-exhaust",
        "const fs = require('fs');\n\
         fs.writeFileSync('a.txt', 'first');\n\
         fs.readFileSync('a.txt', 'utf8');\n\
         let caught = false;\n\
         try { fs.readFileSync('a.txt', 'utf8'); } catch (e) { caught = true; }\n\
         caught;\n",
    );

    let err = orchestrator
        .execute(&pkg)
        .expect_err("3rd host effect exhausting Cx budget must fail closed and be uncatchable");
    let err_text = err.to_string();
    assert!(
        err_text.contains("host effect dispatch failed for fs:read")
            && err_text.contains("Capability denied"),
        "expected uncatchable host-effect capability denial without leaking private diagnostics, got: {err_text}"
    );
    assert_eq!(
        std::fs::read(dir.path().join("a.txt")).expect("first write reached disk"),
        b"first"
    );

    let receipts = orchestrator.last_cx_effect_receipts();
    assert_eq!(
        receipts.len(),
        3,
        "expected 2 admitted + 1 exhausted receipt"
    );
    assert_eq!(receipts[0].verdict, EffectControlVerdict::Admitted);
    assert_eq!(receipts[0].budget_before_ms, 2);
    assert_eq!(receipts[0].budget_after_ms, 1);
    assert_eq!(receipts[1].verdict, EffectControlVerdict::Admitted);
    assert_eq!(receipts[1].budget_before_ms, 1);
    assert_eq!(receipts[1].budget_after_ms, 0);
    assert_eq!(receipts[2].verdict, EffectControlVerdict::BudgetExhausted);
    assert_eq!(receipts[2].budget_before_ms, 0);
    assert_eq!(receipts[2].budget_after_ms, 0);
    assert_eq!(receipts[2].trace_id, receipts[0].trace_id);
}

#[test]
fn mid_execution_cx_cancellation_refuses_second_sandboxed_host_io_effect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(SandboxedHostIo::with_root(dir.path()).expect("sandboxed provider"));
    let token = CancellationToken::new();
    let wrapped = Arc::new(CancelAfterFirstEffectHostIo {
        inner,
        token: token.clone(),
        dispatches: AtomicUsize::new(0),
    });

    let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    orchestrator.set_host_io(wrapped.clone(), None);
    orchestrator.set_cancellation_token(token);

    let pkg = fs_package(
        "cx-mid-run-cancel",
        "const fs = require('fs');\n\
         fs.writeFileSync('once.txt', 'written-before-cancel');\n\
         try { fs.readFileSync('once.txt', 'utf8'); } catch (e) {}\n",
    );

    let err = orchestrator
        .execute(&pkg)
        .expect_err("mid-execution cancellation must abort before second host effect");
    assert_eq!(
        wrapped.dispatches.load(Ordering::Acquire),
        1,
        "second host effect must never reach SandboxedHostIo after cancellation"
    );
    assert_eq!(
        std::fs::read(dir.path().join("once.txt")).expect("first write"),
        b"written-before-cancel"
    );
    let receipts = orchestrator.last_cx_effect_receipts();
    assert!(
        !receipts.is_empty(),
        "first admitted receipt must be retained after cancellation; err={err}"
    );
    assert_eq!(receipts[0].verdict, EffectControlVerdict::Admitted);
}

#[test]
fn control_plane_nominal_type_identity_across_core_and_engine_with_cx_effect_gate() {
    // Compile-time + runtime nominal type identity across crates: zero fork drift.
    let trace_id: frankenengine_core::control_plane::TraceId =
        TraceId::from_parts(1_700_000_000_000, 123);
    let _decision_id: frankenengine_core::control_plane::DecisionId =
        DecisionId::from_parts(1_700_000_000_000, 456);
    let _policy_id: frankenengine_core::control_plane::PolicyId =
        PolicyId::new("cx.effect.policy", 1);
    let _schema_version: frankenengine_core::control_plane::SchemaVersion =
        SchemaVersion::new(1, 0, 0);
    let budget: frankenengine_core::control_plane::Budget = Budget::new(3);
    let mut kernel_cx: frankenengine_core::control_plane::KernelContext<'_, NoCaps> =
        KernelContext::new(Cx::new(trace_id, budget, NoCaps));
    let gate: frankenengine_core::control_plane::CxEffectGate =
        CxEffectGate::from_context(&kernel_cx);

    let _assert_outcome_same: fn(
        DecisionOutcome,
    ) -> frankenengine_core::control_plane::DecisionOutcome = |outcome| outcome;
    let _assert_ledger_same: fn(
        EvidenceLedger,
    ) -> frankenengine_core::control_plane::EvidenceLedger = |entry| entry;

    // Exercise SandboxedHostIo directly through CxEffectGate.
    let dir = tempfile::tempdir().expect("tempdir");
    let fs_provider = SandboxedHostIo::with_root(dir.path()).expect("sandboxed provider");
    let granted = [HostIoCapability::FsWrite, HostIoCapability::FsRead];
    gate.perform_host_io(
        &fs_provider,
        &HostIoRequest::FsWrite {
            path: "direct.txt".to_string(),
            data: b"direct".to_vec(),
        },
        &granted,
        2,
    )
    .expect("2ms write admitted");

    // ProcessSpawn shares the same CxEffectGate budget: requesting 2ms with 1ms left fails closed.
    let proc_provider = DenyAllProcessSpawn;
    let proc_req = ProcessSpawnRequest::Cleanup {
        handle: "h-budget".to_string(),
    };
    let proc_err = gate
        .perform_process_spawn(&proc_provider, &proc_req, &[], 2)
        .expect_err("process spawn exceeding remaining 1ms Cx budget must fail closed");
    assert!(matches!(
        *proc_err,
        ProcessSpawnError::Denied { ref reason }
            if reason.starts_with(PROCESS_SPAWN_CX_BUDGET_EXHAUSTED)
    ));

    // A subsequent HostIo call against the same exhausted gate also fails closed with the
    // canonical HostIo Cx budget-exhausted reason.
    let host_io_err = gate
        .perform_host_io(
            &fs_provider,
            &HostIoRequest::FsRead {
                path: "direct.txt".to_string(),
            },
            &granted,
            2,
        )
        .expect_err("host io exceeding remaining 1ms Cx budget must fail closed");
    assert!(matches!(
        host_io_err,
        frankenengine_extension_host::host_io::HostIoError::Denied { reason }
            if reason.starts_with(HOST_IO_CX_BUDGET_EXHAUSTED)
    ));

    // Synchronize consumed budget back into canonical KernelContext.
    assert_eq!(
        gate.sync_consumed_budget_to(&mut kernel_cx).expect("sync"),
        2
    );
    assert_eq!(kernel_cx.budget().remaining_ms(), 1);

    // Cancellation also refuses ProcessSpawn fail-closed.
    let cancel_cx = KernelContext::new(Cx::new(trace_id, Budget::new(10), NoCaps));
    let cancel_gate = CxEffectGate::from_context(&cancel_cx);
    cancel_gate.cancel();
    let cancel_err = cancel_gate
        .perform_process_spawn(&proc_provider, &proc_req, &[], 1)
        .expect_err("cancelled Cx gate must refuse ProcessSpawn");
    assert!(matches!(
        *cancel_err,
        ProcessSpawnError::Denied { ref reason } if reason == PROCESS_SPAWN_EXECUTION_CANCELLED
    ));
}
