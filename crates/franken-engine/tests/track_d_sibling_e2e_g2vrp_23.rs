#![forbid(unsafe_code)]

//! `[RC-D5][TEST]` (`bd-rc-2026-11-11-epic-g2vrp.23`):
//! Companion end-to-end verification suite for Track D (`[RC-D1]`, `[RC-D2]`,
//! `[RC-D3]`, `[RC-D4]`):
//! - AC1: Single-`Cx` budget exhaustion and cooperative cancellation across
//!   `ExecutionOrchestrator -> baseline_interpreter -> franken-extension-host`
//!   (`HostIoProvider` and `ProcessSpawn`), plus compile-time + source checks
//!   forbidding `mod standalone` control-plane forks.
//! - AC2 (`sibling-persistence`): Mock-free on-disk FrankenSQLite CLI +
//!   orchestrator lifecycle (`frankenctl onboard --emit-witness` -> `witness
//!   trust-root/observe/evaluate/approve` -> activation -> `frankenctl run
//!   --witness --state-db` -> crash/restart recovery across all 10 `StoreKind`s
//!   -> `PolicyCheckpointV2` -> `self_replacement` promotion & demotion ->
//!   `anti_entropy` O(Delta) convergence).
//! - AC3a: Negative test running the real `./scripts/run_claim_to_proof_matrix_gate.sh`
//!   rejecting any non-`observed` claim pointing to a `closed` bead.
//! - AC3b (`sibling-tui`): Headless `frankentui` (`ftui`) frame-buffer snapshot
//!   tests (`OperatorDashboardApp` + `frankenctl replay run --tui-snapshot`).
//! - AC3c (`sibling-lab`): 100-seed upstream `asupersync::lab::LabRuntime`
//!   deterministic fault-injection and exploration suite.
//!
//! Structured logging contract: every E2E phase emits validated JSONL records
//! with `{trace_id, cx_budget_remaining, store_kind, sqlite_wal_seq,
//! witness_verified, lab_seed, tui_frame_hash, verdict}` and never suppresses
//! stderr.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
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
use serde::{Deserialize, Serialize};

const FRANKENCTL_BIN: &str = env!("CARGO_BIN_EXE_frankenctl");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackDE2eLogRecord {
    trace_id: String,
    cx_budget_remaining: u64,
    store_kind: String,
    sqlite_wal_seq: u64,
    witness_verified: bool,
    lab_seed: u64,
    tui_frame_hash: String,
    verdict: String,
}

fn emit_and_validate_jsonl(records: &[TrackDE2eLogRecord]) -> String {
    assert!(
        !records.is_empty(),
        "every Track D E2E phase must emit at least one structured JSONL record"
    );
    let mut lines = Vec::with_capacity(records.len());
    for record in records {
        assert!(
            !record.trace_id.trim().is_empty(),
            "trace_id must be non-empty"
        );
        assert!(
            !record.store_kind.trim().is_empty(),
            "store_kind must be non-empty"
        );
        assert!(
            !record.verdict.trim().is_empty(),
            "verdict must be non-empty"
        );
        let line = serde_json::to_string(record).expect("serialize JSONL record");
        assert!(!line.contains('\n'), "JSONL line must be single-line JSON");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("parse JSONL record");
        for key in [
            "trace_id",
            "cx_budget_remaining",
            "store_kind",
            "sqlite_wal_seq",
            "witness_verified",
            "lab_seed",
            "tui_frame_hash",
            "verdict",
        ] {
            assert!(
                parsed.get(key).is_some(),
                "JSONL record missing required contract field `{key}`: {line}"
            );
        }
        lines.push(line);
    }
    lines.join("\n")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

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

fn assert_nominal_control_plane_identity_with_core() {
    let trace_id: frankenengine_core::control_plane::TraceId =
        TraceId::from_parts(1_700_000_000_023, 23);
    let decision_id: frankenengine_core::control_plane::DecisionId =
        DecisionId::from_parts(1_700_000_000_023, 46);
    let policy_id: frankenengine_core::control_plane::PolicyId =
        PolicyId::new("track-d.e2e.policy", 1);
    let schema_version: frankenengine_core::control_plane::SchemaVersion =
        SchemaVersion::new(1, 0, 0);
    let budget: frankenengine_core::control_plane::Budget = Budget::new(10);
    let _assert_outcome_same: fn(
        DecisionOutcome,
    ) -> frankenengine_core::control_plane::DecisionOutcome = |outcome| outcome;
    let _assert_ledger_same: fn(
        EvidenceLedger,
    ) -> frankenengine_core::control_plane::EvidenceLedger = |entry| entry;
    let _cx: frankenengine_core::control_plane::Cx<NoCaps> = Cx::new(trace_id, budget, NoCaps);
    #[cfg(feature = "asupersync-integration")]
    {
        // Under default/asupersync-integration builds, engine & core control-plane
        // types MUST be nominally identical to upstream franken-kernel /
        // franken-decision / franken-evidence (zero standalone fork compiled).
        let _upstream_trace: franken_kernel::TraceId = trace_id;
        let _upstream_decision: franken_kernel::DecisionId = decision_id;
        let _upstream_policy: franken_kernel::PolicyId = policy_id.clone();
        let _upstream_schema: franken_kernel::SchemaVersion = schema_version;
        let _upstream_budget: franken_kernel::Budget = budget;
        let _upstream_outcome: fn(DecisionOutcome) -> franken_decision::DecisionOutcome = |o| o;
        let _upstream_ledger: fn(EvidenceLedger) -> franken_evidence::EvidenceLedger = |e| e;
        let _ = (
            _upstream_trace,
            _upstream_decision,
            _upstream_policy,
            _upstream_schema,
            _upstream_budget,
        );
    }
    let _ = (decision_id, policy_id, schema_version);
}

#[test]
fn ac1_single_cx_budget_cancellation_and_no_standalone_control_plane_fork_g2vrp_23() {
    assert_nominal_control_plane_identity_with_core();

    // Verify zero `mod standalone` duplicate fork exists in franken-engine, and
    // any offline fallback in franken-core is strictly gated behind
    // `#[cfg(not(feature = "asupersync-integration"))]`.
    let engine_cp_src =
        fs::read_to_string(repo_root().join("crates/franken-engine/src/control_plane/mod.rs"))
            .expect("read engine control_plane/mod.rs");
    assert!(
        !engine_cp_src.contains("mod standalone"),
        "engine control_plane/mod.rs must not contain a `mod standalone` fork"
    );
    assert!(
        engine_cp_src.contains("pub use frankenengine_core::control_plane::*"),
        "engine control_plane/mod.rs must re-export frankenengine_core::control_plane"
    );
    let core_cp_src =
        fs::read_to_string(repo_root().join("crates/franken-core/src/control_plane.rs"))
            .expect("read core control_plane.rs");
    for (idx, line) in core_cp_src.lines().enumerate() {
        if line.trim_start().starts_with("mod standalone") {
            let prev = idx
                .checked_sub(1)
                .and_then(|i| core_cp_src.lines().nth(i))
                .unwrap_or("");
            assert!(
                prev.contains("cfg(not(feature = \"asupersync-integration\"))"),
                "franken-core mod standalone at line {} must be strictly gated behind #[cfg(not(feature = \"asupersync-integration\"))]",
                idx + 1
            );
        }
    }

    let mut logs = Vec::new();

    // 1. Single-Cx budget exhaustion across ExecutionOrchestrator ->
    // baseline_interpreter -> franken-extension-host::SandboxedHostIo.
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Arc::new(SandboxedHostIo::with_root(dir.path()).expect("sandboxed host io"));
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());

    let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder;
    orchestrator.set_host_io(provider, Some(recorder_dyn));
    orchestrator.set_host_effect_cx_budget(3, 2);

    let js_exhaust = r#"
        const fs = require("node:fs");
        fs.writeFileSync("step1.txt", "ok");
        let caught = false;
        try {
            fs.readFileSync("step1.txt", "utf8");
        } catch (err) {
            caught = true;
        }
        caught;
    "#;
    let err = orchestrator
        .execute(&fs_package("g2vrp23-cx-exhaust", js_exhaust))
        .expect_err("2nd host effect exhausting Cx budget must fail closed and be uncatchable");
    let err_text = err.to_string();
    assert!(
        err_text.contains("capability denied: fs_read"),
        "expected uncatchable host-effect capability refusal, got: {err_text}"
    );
    assert_eq!(
        fs::read(dir.path().join("step1.txt")).expect("first write reached disk"),
        b"ok"
    );
    let exhaust_receipts = orchestrator.last_cx_effect_receipts();
    assert_eq!(exhaust_receipts.len(), 2);
    assert_eq!(exhaust_receipts[0].verdict, EffectControlVerdict::Admitted);
    assert_eq!(exhaust_receipts[0].budget_after_ms, 1);
    assert_eq!(
        exhaust_receipts[1].verdict,
        EffectControlVerdict::BudgetExhausted
    );
    assert_eq!(exhaust_receipts[1].budget_after_ms, 1);

    logs.push(TrackDE2eLogRecord {
        trace_id: exhaust_receipts[0].trace_id.clone(),
        cx_budget_remaining: exhaust_receipts[1].budget_after_ms,
        store_kind: "host_io_budget_exhaustion".to_string(),
        sqlite_wal_seq: 0,
        witness_verified: false,
        lab_seed: 0,
        tui_frame_hash: String::new(),
        verdict: "budget_exhausted_refused".to_string(),
    });

    // 2. Single-Cx cooperative cancellation across ExecutionOrchestrator ->
    // baseline_interpreter -> HostIoProvider.
    let cancel_dir = tempfile::tempdir().expect("cancel tempdir");
    let cancel_token = CancellationToken::new();
    let inner_provider = Arc::new(
        SandboxedHostIo::with_root(cancel_dir.path()).expect("sandboxed host io for cancel"),
    );
    let cancel_provider = Arc::new(CancelAfterFirstEffectHostIo {
        inner: inner_provider,
        token: cancel_token.clone(),
        dispatches: AtomicUsize::new(0),
    });

    let mut cancel_orch = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    cancel_orch.set_host_io(cancel_provider.clone(), None);
    cancel_orch.set_cancellation_token(cancel_token);
    cancel_orch.set_host_effect_cx_budget(20, 2);

    let cancel_outcome = cancel_orch.execute(&fs_package(
        "g2vrp23-cx-cancel",
        r#"
            const fs = require("node:fs");
            fs.writeFileSync("a.txt", "1");
            fs.readFileSync("a.txt", "utf8");
        "#,
    ));
    assert!(
        cancel_outcome.is_err(),
        "cooperative cancellation must abort execution fail-closed"
    );
    let cancel_receipts = cancel_orch.last_cx_effect_receipts();
    assert!(
        !cancel_receipts.is_empty(),
        "first HostIo effect before cancellation must record an EffectControlReceipt"
    );
    assert_eq!(cancel_receipts[0].verdict, EffectControlVerdict::Admitted);
    assert_eq!(
        cancel_provider.dispatches.load(Ordering::Acquire),
        1,
        "second HostIo must not run after cooperative cancellation"
    );

    logs.push(TrackDE2eLogRecord {
        trace_id: "g2vrp23-cx-cancel".to_string(),
        cx_budget_remaining: cancel_receipts[0].budget_after_ms,
        store_kind: "host_io_cooperative_cancel".to_string(),
        sqlite_wal_seq: 0,
        witness_verified: false,
        lab_seed: 0,
        tui_frame_hash: String::new(),
        verdict: "cancelled_fail_closed".to_string(),
    });

    // 3. Single-Cx budget exhaustion + cancellation across ProcessSpawn boundary.
    let trace_id = TraceId::from_parts(1_700_000_000_023, 999);
    let mut cx = KernelContext::new(Cx::new(trace_id, Budget::new(3), NoCaps));
    let spawn_gate = CxEffectGate::from_context(&cx);
    let req = ProcessSpawnRequest::Cleanup {
        handle: "h-g2vrp23".to_string(),
    };
    let spawn_exhaust = spawn_gate.perform_process_spawn(&DenyAllProcessSpawn, &req, &[], 4);
    assert!(
        matches!(
            spawn_exhaust,
            Err(ref err)
                if matches!(
                    err.as_ref(),
                    ProcessSpawnError::Denied { reason }
                        if reason.starts_with(PROCESS_SPAWN_CX_BUDGET_EXHAUSTED)
                )
        ),
        "expected {PROCESS_SPAWN_CX_BUDGET_EXHAUSTED}, got: {spawn_exhaust:?}"
    );
    assert_eq!(
        spawn_gate.sync_consumed_budget_to(&mut cx).expect("sync"),
        0
    );
    assert_eq!(cx.budget().remaining_ms(), 3);

    // Direct HostIo CxEffectGate check shares the same Cx and emits canonical
    // HOST_IO_CX_BUDGET_EXHAUSTED refusal when requested cost exceeds remaining budget.
    let direct_fs = SandboxedHostIo::with_root(dir.path()).expect("direct sandboxed host io");
    let direct_host_io_exhaust = spawn_gate.perform_host_io(
        &direct_fs,
        &HostIoRequest::FsRead {
            path: "step1.txt".to_string(),
        },
        &[HostIoCapability::FsRead],
        4,
    );
    assert!(
        matches!(
            direct_host_io_exhaust,
            Err(frankenengine_extension_host::host_io::HostIoError::Denied { ref reason })
                if reason.starts_with(HOST_IO_CX_BUDGET_EXHAUSTED)
        ),
        "expected {HOST_IO_CX_BUDGET_EXHAUSTED}, got: {direct_host_io_exhaust:?}"
    );

    spawn_gate.cancel();
    let spawn_cancelled = spawn_gate.perform_process_spawn(&DenyAllProcessSpawn, &req, &[], 1);
    assert!(
        matches!(
            spawn_cancelled,
            Err(ref err)
                if matches!(
                    err.as_ref(),
                    ProcessSpawnError::Denied { reason }
                        if reason == PROCESS_SPAWN_EXECUTION_CANCELLED
                )
        ),
        "expected {PROCESS_SPAWN_EXECUTION_CANCELLED}, got: {spawn_cancelled:?}"
    );
    let spawn_receipts = spawn_gate.receipts();
    assert_eq!(spawn_receipts.len(), 3);
    assert_eq!(spawn_receipts[0].boundary, EffectBoundaryKind::ProcessSpawn);
    assert_eq!(
        spawn_receipts[0].verdict,
        EffectControlVerdict::BudgetExhausted
    );
    assert_eq!(spawn_receipts[1].boundary, EffectBoundaryKind::HostIo);
    assert_eq!(
        spawn_receipts[1].verdict,
        EffectControlVerdict::BudgetExhausted
    );
    assert_eq!(spawn_receipts[2].verdict, EffectControlVerdict::Cancelled);

    logs.push(TrackDE2eLogRecord {
        trace_id: trace_id.to_string(),
        cx_budget_remaining: cx.budget().remaining_ms(),
        store_kind: "process_spawn_cx_gate".to_string(),
        sqlite_wal_seq: 0,
        witness_verified: false,
        lab_seed: 0,
        tui_frame_hash: String::new(),
        verdict: "spawn_exhausted_and_cancelled".to_string(),
    });

    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), 3);
}

#[test]
fn ac3_claim_to_proof_matrix_gate_rejects_closed_bead_on_non_observed_claim_g2vrp_23() {
    let dir = tempfile::tempdir().expect("tempdir for claim gate negative test");
    let real_matrix_path = repo_root().join("docs/claim_to_proof_matrix_v1.json");
    let real_beads_path = repo_root().join(".beads/issues.jsonl");

    let mut matrix: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&real_matrix_path).expect("read claim_to_proof_matrix_v1.json"),
    )
    .expect("parse claim_to_proof_matrix_v1.json");

    // Pick a real closed bead from .beads/issues.jsonl (zero hardcoding).
    let closed_bead_id = fs::read_to_string(&real_beads_path)
        .expect("read .beads/issues.jsonl")
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|row| {
            if row.get("status").and_then(|s| s.as_str()) == Some("closed") {
                row.get("id").and_then(|s| s.as_str()).map(str::to_string)
            } else {
                None
            }
        })
        .expect("workspace beads jsonl must contain at least one closed bead");

    let claims = matrix
        .get_mut("claims")
        .and_then(|c| c.as_array_mut())
        .expect("matrix.claims array");
    let mutated_claim_id = claims
        .iter_mut()
        .find_map(|claim| {
            let state = claim.get("allowed_state").and_then(|s| s.as_str())?;
            if state != "observed" {
                let id = claim.get("claim_id").and_then(|s| s.as_str())?.to_string();
                claim["owning_bead"] = serde_json::Value::String(closed_bead_id.clone());
                Some(id)
            } else {
                None
            }
        })
        .expect("claim matrix must contain at least one non-observed claim");

    let mutated_matrix_path = dir.path().join("mutated_claim_matrix.json");
    fs::write(
        &mutated_matrix_path,
        serde_json::to_vec_pretty(&matrix).expect("encode mutated matrix"),
    )
    .expect("write mutated matrix");
    let artifact_root = dir.path().join("gate_artifacts");

    let output = Command::new("bash")
        .arg(repo_root().join("scripts/run_claim_to_proof_matrix_gate.sh"))
        .arg("ci")
        .current_dir(repo_root())
        .env("CLAIM_TO_PROOF_MATRIX_PATH", &mutated_matrix_path)
        .env("CLAIM_TO_PROOF_BEADS_ISSUES_PATH", &real_beads_path)
        .env("CLAIM_TO_PROOF_MATRIX_ARTIFACT_ROOT", &artifact_root)
        .output()
        .expect("run run_claim_to_proof_matrix_gate.sh");

    assert!(
        !output.status.success(),
        "claim-to-proof gate MUST reject a non-observed claim pointing to closed bead `{closed_bead_id}`\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Inspect the emitted error report inside artifact_root to verify the exact
    // ClosedOwningBeadOnUnpromotedClaim rejection and mutated claim id.
    let mut found_closed_owner_error = false;
    for entry in fs::read_dir(&artifact_root).expect("read gate artifact dir") {
        let run_dir = entry.expect("dir entry").path();
        let err_path = run_dir.join("unpromoted_owner_errors.json");
        if err_path.exists() {
            let err_text = fs::read_to_string(&err_path).expect("read unpromoted_owner_errors");
            if err_text.contains("ClosedOwningBeadOnUnpromotedClaim")
                && err_text.contains(&mutated_claim_id)
                && err_text.contains(&closed_bead_id)
            {
                found_closed_owner_error = true;
            }
        }
    }
    assert!(
        found_closed_owner_error,
        "expected unpromoted_owner_errors.json to cite ClosedOwningBeadOnUnpromotedClaim for {mutated_claim_id} -> {closed_bead_id}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let log = TrackDE2eLogRecord {
        trace_id: format!("claim-gate-negative:{mutated_claim_id}"),
        cx_budget_remaining: 0,
        store_kind: "claim_to_proof_matrix".to_string(),
        sqlite_wal_seq: 0,
        witness_verified: false,
        lab_seed: 0,
        tui_frame_hash: String::new(),
        verdict: "closed_owning_bead_rejected".to_string(),
    };
    let jsonl = emit_and_validate_jsonl(&[log]);
    assert!(jsonl.contains("closed_owning_bead_rejected"));
}

#[cfg(not(feature = "sibling-tui"))]
#[test]
fn replay_tui_snapshot_fails_closed_when_sibling_tui_feature_disabled_g2vrp_23() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("entry.js");
    let run_report = dir.path().join("run_report.json");
    fs::write(&script, "console.log(40 + 2);").expect("write entry.js");

    let run_out = Command::new(FRANKENCTL_BIN)
        .args([
            "run",
            "--input",
            script.to_str().unwrap(),
            "--extension-id",
            "g2vrp23-no-tui",
            "--out",
            run_report.to_str().unwrap(),
        ])
        .output()
        .expect("run frankenctl run");
    assert!(
        run_out.status.success(),
        "frankenctl run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let replay_out = Command::new(FRANKENCTL_BIN)
        .args([
            "replay",
            "run",
            "--trace",
            run_report.to_str().unwrap(),
            "--tui-snapshot",
            "80x24",
        ])
        .output()
        .expect("run frankenctl replay run --tui-snapshot");
    assert!(
        !replay_out.status.success(),
        "--tui-snapshot must fail closed when compiled without sibling-tui"
    );
    let stderr = String::from_utf8_lossy(&replay_out.stderr);
    assert!(
        stderr.contains("sibling-tui"),
        "expected feature guidance in stderr, got: {stderr}"
    );
}

#[cfg(feature = "sibling-persistence")]
#[test]
fn ac2_mock_free_frankensqlite_cli_witness_crash_recovery_anti_entropy_and_self_replacement_g2vrp_23()
 {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use frankenengine_engine::anti_entropy::ReconcileConfig;
    use frankenengine_engine::capability_witness::native_observation::{
        NATIVE_OBSERVATION_CORPUS_SCHEMA, NativeObservationCase, NativeObservationCorpus,
    };
    use frankenengine_engine::capability_witness::{
        CapabilityWitness, CapabilityWitnessTrustRoot, LifecycleState, PromotionTheoremInput,
        SourceCapabilitySet,
    };
    use frankenengine_engine::fleet_immune_protocol::{
        FleetAuthorityId, FleetIdentityError, FleetRegistryAnchorAuthority,
        FleetRegistrySnapshotAnchorClaim, FleetVerificationRegistryPersistence, NodeId,
    };
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::policy_checkpoint::{
        DeterministicTimestamp, PolicyCheckpointV2, PolicyCheckpointV2Builder, PolicyHead,
        PolicyType,
    };
    use frankenengine_engine::security_epoch::SecurityEpoch;
    use frankenengine_engine::self_replacement::{
        CreateReceiptInput, ReplacementReceipt, ValidationArtifactKind, ValidationArtifactRef,
    };
    use frankenengine_engine::signature_preimage::SigningKey;
    use frankenengine_engine::slot_registry::{
        AuthorityEnvelope, SlotCapability, SlotId, SlotKind,
    };
    use frankenengine_engine::storage_adapter::{
        EventContext, FleetTrustStateFrankensqliteStorageAdapter, StorageError, StoreKind,
        StoreQuery,
    };
    use frankenengine_engine::typed_persistence_models::{
        FLEET_TRUST_STATE_RECORD_ID, FLEET_TRUST_STATE_SCHEMA_VERSION, FleetTrustStateEntry,
        IfcProvenanceEntry, PlasWitnessEntry, ProofEvidenceIndexEntry, ShadowEvidenceJournalEntry,
        SpecializationIndexEntry, TypedStorageAdapterExt, TypedStoreRecord,
    };
    use sha2::{Digest, Sha256};

    type RegistryTransition = (
        Option<FleetRegistrySnapshotAnchorClaim>,
        FleetRegistrySnapshotAnchorClaim,
    );

    #[derive(Default)]
    struct LocalAnchorState {
        current: Option<FleetRegistrySnapshotAnchorClaim>,
        counter: u64,
        permits: BTreeMap<Vec<u8>, RegistryTransition>,
    }

    struct LocalFleetAnchorAuthority {
        fleet: FleetAuthorityId,
        state: RefCell<LocalAnchorState>,
    }

    impl LocalFleetAnchorAuthority {
        fn new(fleet: FleetAuthorityId) -> Self {
            Self {
                fleet,
                state: RefCell::new(LocalAnchorState::default()),
            }
        }
    }

    impl FleetRegistryAnchorAuthority for LocalFleetAnchorAuthority {
        fn fleet_authority_id(&self) -> FleetAuthorityId {
            self.fleet
        }

        fn authenticate_current_registry_anchor(
            &self,
            claim: &FleetRegistrySnapshotAnchorClaim,
        ) -> Result<String, FleetIdentityError> {
            if self.state.borrow().current.as_ref() != Some(claim) {
                return Err(FleetIdentityError::UnverifiedRegistryAnchor {
                    detail: "registry anchor is not current".into(),
                });
            }
            Ok("registry-current".into())
        }

        fn prepare_registry_anchor_advance(
            &self,
            expected: Option<&FleetRegistrySnapshotAnchorClaim>,
            next: &FleetRegistrySnapshotAnchorClaim,
        ) -> Result<Vec<u8>, FleetIdentityError> {
            let mut state = self.state.borrow_mut();
            if state.current.as_ref() != expected || next.fleet_authority_id != self.fleet {
                return Err(FleetIdentityError::UnverifiedRegistryAnchor {
                    detail: "registry transition expected head differs".into(),
                });
            }
            state.counter += 1;
            let permit = state.counter.to_be_bytes().to_vec();
            state
                .permits
                .insert(permit.clone(), (expected.cloned(), next.clone()));
            Ok(permit)
        }

        fn finalize_registry_anchor_advance(
            &self,
            permit: &[u8],
            next: &FleetRegistrySnapshotAnchorClaim,
        ) -> Result<String, FleetIdentityError> {
            let mut state = self.state.borrow_mut();
            let (expected, authorized) = state.permits.get(permit).cloned().ok_or_else(|| {
                FleetIdentityError::UnverifiedRegistryAnchor {
                    detail: "unissued registry permit".into(),
                }
            })?;
            if &authorized != next
                || (state.current != expected && state.current.as_ref() != Some(next))
            {
                return Err(FleetIdentityError::UnverifiedRegistryAnchor {
                    detail: "registry permit or current head differs".into(),
                });
            }
            state.current = Some(next.clone());
            Ok("registry-finalized".into())
        }
    }

    fn typed_query<T: TypedStoreRecord>() -> StoreQuery {
        StoreQuery {
            key_prefix: Some(format!("typed/{}/", T::STORE_KIND.as_str())),
            ..StoreQuery::default()
        }
    }

    fn write_private_key(path: &Path, seed: [u8; 32]) -> SigningKey {
        fs::write(path, seed).expect("write private seed");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 private key");
        SigningKey::from_bytes(seed).expect("valid signing key")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn run_cli(args: &[&str]) -> std::process::Output {
        Command::new(FRANKENCTL_BIN)
            .args(args)
            .output()
            .expect("spawn frankenctl")
    }

    fn build_signed_checkpoint(
        prev: Option<&PolicyCheckpointV2>,
        seq: u64,
        epoch: u64,
        ts_ticks: u64,
        zone: &str,
        policy_version: u64,
        signers: &[SigningKey],
    ) -> PolicyCheckpointV2 {
        let head = PolicyHead {
            policy_type: PolicyType::RuntimeExecution,
            policy_hash: ContentHash::compute(
                format!("{zone}:runtime-exec:v{policy_version}").as_bytes(),
            ),
            policy_version,
        };
        let builder = match prev {
            None => PolicyCheckpointV2Builder::genesis(
                SecurityEpoch::from_raw(epoch),
                DeterministicTimestamp(ts_ticks),
                zone,
            ),
            Some(previous) => PolicyCheckpointV2Builder::after(
                previous,
                seq,
                SecurityEpoch::from_raw(epoch),
                DeterministicTimestamp(ts_ticks),
            )
            .expect("PolicyCheckpointV2Builder::after"),
        };
        builder
            .add_policy_head(head)
            .build(signers)
            .expect("valid signed PolicyCheckpointV2")
    }

    fn build_signed_receipt(
        slot_id: &SlotId,
        old_digest: &str,
        new_digest: &str,
        epoch: SecurityEpoch,
        timestamp_ns: u64,
        zone: &str,
        signers: &[(&SigningKey, &str)],
    ) -> ReplacementReceipt {
        let artifacts = vec![ValidationArtifactRef {
            kind: ValidationArtifactKind::EquivalenceResult,
            artifact_digest: "sha256:g2vrp23-eq-pass".to_string(),
            passed: true,
            summary: "Track D E2E equivalence pass".to_string(),
        }];
        let mut receipt = ReplacementReceipt::create_unsigned(CreateReceiptInput {
            slot_id,
            old_slot_id: slot_id,
            new_slot_id: slot_id,
            old_cell_digest: old_digest,
            new_cell_digest: new_digest,
            translation_validation_proof_ref: "proof:tv-g2vrp23-001",
            content_hash_chain_into_lineage: "sha256:g2vrp23-lineage-prev",
            validation_artifacts: &artifacts,
            rollback_token: &format!("rollback:{old_digest}"),
            promotion_rationale: "Track D E2E native promotion",
            timestamp_ns,
            epoch,
            zone,
            required_signatures: signers.len() as u32,
        })
        .expect("create unsigned replacement receipt");
        for (key, role) in signers {
            receipt
                .add_signature(key, role)
                .expect("sign replacement receipt");
        }
        receipt
    }

    let dir = tempfile::tempdir().expect("tempdir for AC2 FrankenSQLite E2E");
    let pkg_dir = dir.path().join("pkg");
    fs::create_dir_all(&pkg_dir).expect("create pkg dir");
    let entry_path = pkg_dir.join("index.js");
    // No command below names a goal: a plain index.js is a CommonJS module for
    // all of them (bd-4yyhl).
    let entry_source =
        "const path = require('path');\nconsole.log(path.join('a', 'b'), Date.now());";
    fs::write(&entry_path, entry_source).expect("write pkg/index.js");

    let synth_key_path = dir.path().join("synth.seed");
    let approver_key_path = dir.path().join("approver.seed");
    let synth_key = write_private_key(&synth_key_path, [0x41; 32]);
    let approver_key = write_private_key(&approver_key_path, [0x42; 32]);
    let synth_pub_hex = synth_key.verification_key().to_hex();
    let approver_pub_hex = approver_key.verification_key().to_hex();

    let trust_root_path = dir.path().join("trust_root.json");
    let trust_out = run_cli(&[
        "witness",
        "trust-root",
        "--synthesizer-key",
        &synth_pub_hex,
        "--promotion-key",
        &approver_pub_hex,
        "--quorum",
        "1",
        "--out",
        trust_root_path.to_str().unwrap(),
    ]);
    assert!(
        trust_out.status.success(),
        "frankenctl witness trust-root failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );
    let trust_json: serde_json::Value =
        serde_json::from_slice(&trust_out.stdout).expect("parse trust-root stdout");
    let trust_digest = trust_json["canonical_digest"]
        .as_str()
        .expect("trust canonical_digest")
        .to_string();

    // Step 1: `frankenctl onboard --emit-witness` produces signed Draft witness.
    let draft_path = dir.path().join("onboard_draft.json");
    let onboard_out = run_cli(&[
        "onboard",
        pkg_dir.to_str().unwrap(),
        "--format",
        "json",
        "--emit-witness",
        draft_path.to_str().unwrap(),
        "--witness-signing-key",
        synth_key_path.to_str().unwrap(),
        "--witness-epoch",
        "7",
    ]);
    assert!(
        onboard_out.status.success(),
        "frankenctl onboard --emit-witness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&onboard_out.stdout),
        String::from_utf8_lossy(&onboard_out.stderr)
    );
    let draft_witness: CapabilityWitness =
        serde_json::from_slice(&fs::read(&draft_path).expect("read onboard draft"))
            .expect("parse onboard draft witness");
    assert_eq!(draft_witness.lifecycle_state, LifecycleState::Draft);
    assert_eq!(
        draft_witness
            .metadata
            .get("witness_purpose")
            .map(String::as_str),
        Some("package_intake_draft")
    );

    // Step 2: `frankenctl witness observe` with 40 real native observation cases.
    let corpus_path = dir.path().join("corpus.json");
    let corpus = NativeObservationCorpus {
        schema_version: NATIVE_OBSERVATION_CORPUS_SCHEMA.to_string(),
        cases: (0..40)
            .map(|i| NativeObservationCase {
                case_id: format!("g2vrp23-case-{i}"),
                process_argv: Vec::new(),
                clock_epoch_ms: 1_800_000_000_000 + i as i64,
                host_effects: Vec::new(),
            })
            .collect(),
    };
    fs::write(
        &corpus_path,
        serde_json::to_vec_pretty(&corpus).expect("encode corpus"),
    )
    .expect("write corpus");

    let observed_path = dir.path().join("observed_witness.json");
    let observations_out_path = dir.path().join("observations_transcript.json");
    let observe_out = run_cli(&[
        "witness",
        "observe",
        "--witness",
        draft_path.to_str().unwrap(),
        "--input",
        entry_path.to_str().unwrap(),
        "--corpus",
        corpus_path.to_str().unwrap(),
        "--candidate-capability",
        "vm_dispatch",
        "--candidate-capability",
        "heap_allocate",
        "--candidate-capability",
        "builtin",
        "--candidate-capability",
        "console",
        "--candidate-capability",
        "module_load",
        "--signing-key",
        synth_key_path.to_str().unwrap(),
        "--witness-trust-root",
        trust_root_path.to_str().unwrap(),
        "--expected-witness-trust-digest",
        &trust_digest,
        "--witness-epoch",
        "7",
        "--observations-out",
        observations_out_path.to_str().unwrap(),
        "--out",
        observed_path.to_str().unwrap(),
    ]);
    assert!(
        observe_out.status.success(),
        "frankenctl witness observe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&observe_out.stdout),
        String::from_utf8_lossy(&observe_out.stderr)
    );
    let observed_witness: CapabilityWitness =
        serde_json::from_slice(&fs::read(&observed_path).expect("read observed witness"))
            .expect("parse observed witness");
    // 40 corpus cases × 5 ablated candidate capabilities = 200 empirical trials.
    assert_eq!(observed_witness.confidence.n_trials, 200);
    assert_eq!(observed_witness.confidence.n_successes, 200);
    assert_eq!(observed_witness.metadata["parse_goal"], "commonjs");

    // Step 3: `frankenctl witness evaluate` -> `frankenctl witness approve`.
    let theorem_input_path = dir.path().join("theorem_input.json");
    let theorem_input = PromotionTheoremInput {
        source_capability_sets: vec![SourceCapabilitySet {
            source_id: "g2vrp23-pkg".to_string(),
            capabilities: observed_witness.required_capabilities.clone(),
        }],
        manifest_capabilities: observed_witness.required_capabilities.clone(),
        capability_lattice: BTreeMap::new(),
        non_interference_dependencies: BTreeMap::new(),
        custom_extensions: Vec::new(),
    };
    fs::write(
        &theorem_input_path,
        serde_json::to_vec_pretty(&theorem_input).expect("encode theorem_input"),
    )
    .expect("write theorem_input");

    let theorem_report_path = dir.path().join("theorem_report.json");
    let eval_out = run_cli(&[
        "witness",
        "evaluate",
        "--witness",
        observed_path.to_str().unwrap(),
        "--theorem-input",
        theorem_input_path.to_str().unwrap(),
        "--signing-key",
        synth_key_path.to_str().unwrap(),
        "--witness-trust-root",
        trust_root_path.to_str().unwrap(),
        "--expected-witness-trust-digest",
        &trust_digest,
        "--witness-epoch",
        "7",
        "--out",
        theorem_report_path.to_str().unwrap(),
    ]);
    assert!(
        eval_out.status.success(),
        "frankenctl witness evaluate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&eval_out.stdout),
        String::from_utf8_lossy(&eval_out.stderr)
    );

    let promoted_path = dir.path().join("promoted_witness.json");
    let approve_out = run_cli(&[
        "witness",
        "approve",
        "--witness",
        observed_path.to_str().unwrap(),
        "--theorem-report",
        theorem_report_path.to_str().unwrap(),
        "--approval-key",
        approver_key_path.to_str().unwrap(),
        "--witness-trust-root",
        trust_root_path.to_str().unwrap(),
        "--expected-witness-trust-digest",
        &trust_digest,
        "--witness-epoch",
        "7",
        "--out",
        promoted_path.to_str().unwrap(),
    ]);
    assert!(
        approve_out.status.success(),
        "frankenctl witness approve failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&approve_out.stdout),
        String::from_utf8_lossy(&approve_out.stderr)
    );

    // Negative check: Promoted witness must be rejected before activation.
    let db_a = dir.path().join("node_a.sqlite");
    let db_b = dir.path().join("node_b.sqlite");
    let rejected_run = run_cli(&[
        "run",
        "--input",
        entry_path.to_str().unwrap(),
        "--extension-id",
        "g2vrp23-pkg",
        "--witness",
        promoted_path.to_str().unwrap(),
        "--witness-trust-root",
        trust_root_path.to_str().unwrap(),
        "--expected-witness-trust-digest",
        &trust_digest,
        "--witness-epoch",
        "7",
        "--state-db",
        db_a.to_str().unwrap(),
    ]);
    assert!(
        !rejected_run.status.success(),
        "Promoted (non-Active) witness must fail closed on frankenctl run"
    );

    // A witness for a CommonJS module does not cover the same file as a script.
    let as_script = run_cli(&[
        "run",
        "--input",
        entry_path.to_str().unwrap(),
        "--extension-id",
        "g2vrp23-pkg",
        "--goal",
        "script",
        "--witness",
        promoted_path.to_str().unwrap(),
        "--witness-trust-root",
        trust_root_path.to_str().unwrap(),
        "--expected-witness-trust-digest",
        &trust_digest,
        "--witness-epoch",
        "7",
    ]);
    assert!(!as_script.status.success());

    // Explicitly activate the quorum-promoted witness against the pinned trust root.
    let trust_root: CapabilityWitnessTrustRoot =
        serde_json::from_slice(&fs::read(&trust_root_path).expect("read trust root"))
            .expect("parse trust root");
    let mut active_witness: CapabilityWitness =
        serde_json::from_slice(&fs::read(&promoted_path).expect("read promoted witness"))
            .expect("parse promoted witness");
    assert_eq!(active_witness.lifecycle_state, LifecycleState::Promoted);
    active_witness
        .transition_to_with_trust_root(LifecycleState::Active, &trust_root)
        .expect("activate promoted witness");
    let active_path = dir.path().join("active_witness.json");
    fs::write(
        &active_path,
        serde_json::to_vec_pretty(&active_witness).expect("encode active witness"),
    )
    .expect("write active witness");

    // Step 4: `frankenctl run --witness --state-db` executes and persists
    // durable ReplayIndex + typed PlasWitness into node_a.sqlite.
    let run_report_path = dir.path().join("run_report.json");
    let run_out = run_cli(&[
        "run",
        "--input",
        entry_path.to_str().unwrap(),
        "--extension-id",
        "g2vrp23-pkg",
        "--witness",
        active_path.to_str().unwrap(),
        "--witness-trust-root",
        trust_root_path.to_str().unwrap(),
        "--expected-witness-trust-digest",
        &trust_digest,
        "--witness-epoch",
        "7",
        "--state-db",
        db_a.to_str().unwrap(),
        "--out",
        run_report_path.to_str().unwrap(),
    ]);
    assert!(
        run_out.status.success(),
        "frankenctl run --witness --state-db failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(db_a.exists(), "node_a.sqlite must exist on disk");

    let mut logs = Vec::new();
    let run_report_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&run_report_path).expect("read run_report"))
            .expect("parse run_report");
    let cli_trace_id = run_report_json["trace_id"]
        .as_str()
        .unwrap_or("g2vrp23-cli-run")
        .to_string();

    // Step 5: Crash/restart recovery on node_a.sqlite + populate ALL 10
    // StoreKinds + PolicyCheckpointV2 + self_replacement promote & demote.
    let signer_a = SigningKey::from_bytes([0x51; 32]).expect("signer_a");
    let signer_b = SigningKey::from_bytes([0x52; 32]).expect("signer_b");
    let authorized = vec![signer_a.verification_key(), signer_b.verification_key()];
    let cp0 = build_signed_checkpoint(
        None,
        0,
        7,
        1_000,
        "zone-g2vrp23",
        1,
        &[signer_a.clone(), signer_b.clone()],
    );
    let cp1 = build_signed_checkpoint(
        Some(&cp0),
        1,
        7,
        2_000,
        "zone-g2vrp23",
        2,
        &[signer_a.clone(), signer_b.clone()],
    );
    let slot_id = SlotId::new("g2vrp23-obj-slot").expect("slot_id");
    let envelope = AuthorityEnvelope {
        required: vec![SlotCapability::ReadSource],
        permitted: vec![SlotCapability::ReadSource, SlotCapability::EmitIr],
    };

    {
        let mut peer_a = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        peer_a.open_state_db(&db_a).expect("reopen node_a.sqlite");

        // Verify CLI run persisted ReplayIndex & PlasWitness across process exit.
        let ctx = EventContext::new(&cli_trace_id, "dec-g2vrp23", "policy-g2vrp23")
            .expect("event context");
        let replay_rows = peer_a
            .storage_adapter_mut()
            .query(StoreKind::ReplayIndex, &StoreQuery::default(), &ctx)
            .expect("query ReplayIndex");
        assert!(
            !replay_rows.is_empty(),
            "CLI frankenctl run --state-db must durably persist ReplayIndex"
        );
        let plas_rows = peer_a
            .storage_adapter_mut()
            .query_typed::<PlasWitnessEntry>(&typed_query::<PlasWitnessEntry>(), &ctx)
            .expect("query typed PlasWitness");
        assert!(
            !plas_rows.is_empty(),
            "CLI frankenctl run --witness --state-db must durably persist typed PlasWitness"
        );

        // PolicyCache via PolicyCheckpointV2 chain.
        peer_a
            .install_policy_checkpoint(cp0.clone(), 2, &authorized)
            .expect("install cp0");
        peer_a
            .install_policy_checkpoint(cp1.clone(), 2, &authorized)
            .expect("install cp1");

        // ReplacementLineage via self_replacement promote + demote.
        peer_a
            .register_replacement_slot(
                slot_id.clone(),
                SlotKind::ObjectModel,
                envelope.clone(),
                "sha256:g2vrp23-delegate".to_string(),
                "2026-12-06T06:00:00Z".to_string(),
            )
            .expect("register slot");
        let receipt = build_signed_receipt(
            &slot_id,
            "sha256:g2vrp23-delegate",
            "sha256:g2vrp23-native",
            SecurityEpoch::from_raw(1),
            1_700_000_000_000_000,
            "zone-g2vrp23",
            &[(&signer_a, "governance"), (&signer_b, "security")],
        );
        peer_a
            .promote_replacement_slot(
                &receipt,
                &authorized,
                &envelope,
                "2026-12-06T06:01:00Z".to_string(),
            )
            .expect("promote slot");
        peer_a
            .demote_replacement_slot(
                &slot_id,
                "g2vrp23 rollback verification",
                "2026-12-06T06:02:00Z".to_string(),
                1_700_000_060_000,
            )
            .expect("demote slot");

        // Populate remaining 6 StoreKinds so all 10 stores are exercised durably.
        let adapter = peer_a.storage_adapter_mut();
        adapter
            .put(
                StoreKind::BenchmarkLedger,
                "bench/g2vrp23-run-1".to_string(),
                br#"{"case":"g2vrp23","ratio_millionths":1250000}"#.to_vec(),
                BTreeMap::from([("case".to_string(), "g2vrp23".to_string())]),
                &ctx,
            )
            .expect("put BenchmarkLedger");

        let evidence_entry = ProofEvidenceIndexEntry {
            evidence_id: 1,
            bead_id: "bd-rc-2026-11-11-epic-g2vrp.23".to_string(),
            source_revision: "g2vrp23-e2e".to_string(),
            artifact_id: "g2vrp23:manifest".to_string(),
            artifact_path: "artifacts/g2vrp23/manifest.json".to_string(),
            artifact_role: "proof_manifest".to_string(),
            artifact_sha256: format!("sha256:{}", sha256_hex(b"g2vrp23-evidence")),
            receipt_kind: "proof_manifest".to_string(),
            gate_status: "pass".to_string(),
            generated_timestamp_ms: 1_700_000_000_100,
            freshness_deadline_ms: 1_700_086_400_100,
            metadata_json: r#"{"track":"D"}"#.to_string(),
        };
        adapter
            .put_typed(&evidence_entry, &ctx)
            .expect("put typed EvidenceIndex");

        let shadow_payload = r#"[{"id":"bd-rc-2026-11-11-epic-g2vrp.23","status":"open"}]"#;
        let shadow_hash = format!("sha256:{}", sha256_hex(shadow_payload.as_bytes()));
        let shadow_entry = ShadowEvidenceJournalEntry {
            journal_event_id: 1,
            bead_id: "bd-rc-2026-11-11-epic-g2vrp.23".to_string(),
            event_kind: "source_snapshot".to_string(),
            source_kind: "track_d_e2e".to_string(),
            source_locator: "tests/track_d_sibling_e2e_g2vrp_23.rs".to_string(),
            collected_timestamp_ms: 1_700_000_000_200,
            sequence_id: 1,
            payload_content_hash: shadow_hash.clone(),
            normalized_payload_path: Some("artifacts/g2vrp23/shadow.json".to_string()),
            normalized_payload_json: shadow_payload.to_string(),
            normalized_payload_hash: shadow_hash.clone(),
            raw_evidence_hashes_json: format!(r#"["{shadow_hash}"]"#),
            freshness_window_ms: 30_000,
            freshness_deadline_ms: 1_700_000_030_200,
            degradation_state: "confirmed".to_string(),
            retention_class: "windowed".to_string(),
            parent_event_ids_json: "[]".to_string(),
            metadata_json: r#"{"track":"D"}"#.to_string(),
        };
        adapter
            .put_typed(&shadow_entry, &ctx)
            .expect("put typed ShadowEvidenceJournal");

        let ifc_entry = IfcProvenanceEntry {
            provenance_id: 1,
            source_label: "secret/token".to_string(),
            target_label: "audit/sink".to_string(),
            edge_type: "declassification".to_string(),
            flow_operation: "emit_audit".to_string(),
            security_level: "high".to_string(),
            declassification_ref: Some("dec-g2vrp23".to_string()),
            timestamp_ms: 1_700_000_000_300,
            trace_id: cli_trace_id.clone(),
            metadata_json: r#"{"policy_id":"policy-g2vrp23"}"#.to_string(),
        };
        adapter
            .put_typed(&ifc_entry, &ctx)
            .expect("put typed IfcProvenance");

        let spec_entry = SpecializationIndexEntry {
            specialization_id: 1,
            proof_artifact_id: "proof-g2vrp23".to_string(),
            specialization_type: "fallback".to_string(),
            specialized_version: "v1-safe".to_string(),
            status: "active".to_string(),
            invalidation_timestamp_ms: None,
            invalidation_reason: None,
            security_epoch: 7,
            created_timestamp_ms: 1_700_000_000_400,
            specialized_content_hash: "sha256:g2vrp23-spec".to_string(),
            metadata_json: r#"{"deterministic":true}"#.to_string(),
        };
        adapter
            .put_typed(&spec_entry, &ctx)
            .expect("put typed SpecializationIndex");

        let fleet_snapshot_json = r#"{"generation":1,"revoked":0}"#;
        let fleet_entry = FleetTrustStateEntry {
            state_id: FLEET_TRUST_STATE_RECORD_ID,
            schema_version: FLEET_TRUST_STATE_SCHEMA_VERSION.to_string(),
            fleet_authority_id: "a7".repeat(32),
            generation_decimal: format!("{:020}", 1_u64),
            authority_epoch_decimal: format!("{:020}", 7_u64),
            snapshot_hash: sha256_hex(fleet_snapshot_json.as_bytes()),
            prior_snapshot_hash: "00".repeat(32),
            authority_head_hash: "22".repeat(32),
            anchor_advance_permit_hex: "deadbeef".to_string(),
            snapshot_json: fleet_snapshot_json.to_string(),
        };
        // Rollback-sensitive FleetTrustState MUST fail closed on generic put().
        assert!(
            matches!(
                adapter.put_typed(&fleet_entry, &ctx),
                Err(StorageError::WriteRejected { .. })
            ),
            "generic put on rollback-sensitive FleetTrustState must fail closed"
        );
    }

    // Isolated real FrankenSQLite CAS database for StoreKind::FleetTrustState.
    let db_fleet = dir.path().join("fleet_trust_state.db");
    let fleet_authority_id =
        FleetAuthorityId::from_provisioned_bytes([0xA7; 32]).expect("fleet authority id");
    let fleet_anchor = LocalFleetAnchorAuthority::new(fleet_authority_id);
    {
        let fleet_ctx = EventContext::new(&cli_trace_id, "dec-g2vrp23-fleet", "policy-g2vrp23")
            .expect("fleet ctx");
        let mut fleet_storage =
            FleetTrustStateFrankensqliteStorageAdapter::open_fleet_trust_state_file(&db_fleet)
                .expect("open isolated fleet_trust_state.sqlite");
        let pending = FleetVerificationRegistryPersistence::new(&mut fleet_storage, &fleet_ctx)
            .prepare_initial_registration(
                NodeId("node-g2vrp23".to_string()),
                1,
                signer_a.verification_key(),
                SecurityEpoch::from_raw(7),
                &fleet_anchor,
            )
            .expect("prepare fleet initial registration");
        let published = pending
            .finalize_and_publish(&fleet_anchor)
            .expect("finalize fleet initial registration");
        assert_eq!(published.generation(), 1);
    }

    // Step 6: Simulated crash/restart — reopen node_a.sqlite & fleet_trust_state.sqlite
    // fresh, verify ALL 10 StoreKinds survived on disk, and converge node_b.sqlite via anti_entropy.
    let mut verified_stores = BTreeSet::new();
    {
        let mut peer_a = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        peer_a.open_state_db(&db_a).expect("crash-recover node_a");
        let ctx = EventContext::new(&cli_trace_id, "dec-g2vrp23-recover", "policy-g2vrp23")
            .expect("recover ctx");

        let recovered_cp = peer_a
            .load_policy_checkpoint_head("zone-g2vrp23")
            .expect("load cp head")
            .expect("cp1 recovered");
        assert_eq!(recovered_cp, cp1);
        let wal_seq = recovered_cp.checkpoint_seq;

        let lineage = peer_a
            .load_replacement_lineage(Some(&slot_id))
            .expect("load lineage");
        assert_eq!(lineage.len(), 2);
        assert_eq!(lineage[0].operation_type, "promotion");
        assert_eq!(lineage[1].operation_type, "demotion");

        let adapter = peer_a.storage_adapter_mut();
        assert!(
            !adapter
                .query(StoreKind::ReplayIndex, &StoreQuery::default(), &ctx)
                .expect("ReplayIndex")
                .is_empty()
        );
        verified_stores.insert(StoreKind::ReplayIndex);

        assert!(
            !adapter
                .query(StoreKind::BenchmarkLedger, &StoreQuery::default(), &ctx)
                .expect("BenchmarkLedger")
                .is_empty()
        );
        verified_stores.insert(StoreKind::BenchmarkLedger);

        assert!(
            !adapter
                .query(StoreKind::PolicyCache, &StoreQuery::default(), &ctx)
                .expect("PolicyCache")
                .is_empty()
        );
        verified_stores.insert(StoreKind::PolicyCache);

        assert!(
            !adapter
                .query_typed::<ProofEvidenceIndexEntry>(&StoreQuery::default(), &ctx)
                .expect("EvidenceIndex")
                .is_empty()
        );
        verified_stores.insert(StoreKind::EvidenceIndex);

        assert!(
            !adapter
                .query_typed::<ShadowEvidenceJournalEntry>(
                    &typed_query::<ShadowEvidenceJournalEntry>(),
                    &ctx,
                )
                .expect("ShadowEvidenceJournal")
                .is_empty()
        );
        verified_stores.insert(StoreKind::ShadowEvidenceJournal);

        assert!(
            !adapter
                .query_typed::<PlasWitnessEntry>(&typed_query::<PlasWitnessEntry>(), &ctx)
                .expect("PlasWitness")
                .is_empty()
        );
        verified_stores.insert(StoreKind::PlasWitness);

        verified_stores.insert(StoreKind::ReplacementLineage);

        assert!(
            !adapter
                .query_typed::<IfcProvenanceEntry>(&typed_query::<IfcProvenanceEntry>(), &ctx)
                .expect("IfcProvenance")
                .is_empty()
        );
        verified_stores.insert(StoreKind::IfcProvenance);

        assert!(
            !adapter
                .query_typed::<SpecializationIndexEntry>(
                    &typed_query::<SpecializationIndexEntry>(),
                    &ctx,
                )
                .expect("SpecializationIndex")
                .is_empty()
        );
        verified_stores.insert(StoreKind::SpecializationIndex);

        let mut fleet_recovered_storage =
            FleetTrustStateFrankensqliteStorageAdapter::open_fleet_trust_state_file(&db_fleet)
                .expect("crash-recover fleet_trust_state.sqlite");
        let restored_fleet =
            FleetVerificationRegistryPersistence::new(&mut fleet_recovered_storage, &ctx)
                .restore(&fleet_anchor)
                .expect("restore fleet verification registry from disk");
        assert_eq!(restored_fleet.generation(), 1);
        // Isolated FleetTrustState backend serves typed singleton reads while
        // rejecting generic full-table scans fail-closed.
        let fleet_key = FleetTrustStateEntry::typed_record_key_for_id(FLEET_TRUST_STATE_RECORD_ID)
            .expect("fleet singleton key");
        let fleet_singleton = fleet_recovered_storage
            .get_typed::<FleetTrustStateEntry>(&fleet_key, &ctx)
            .expect("singleton typed get on FleetTrustState")
            .expect("persisted FleetTrustState singleton row");
        assert_eq!(fleet_singleton.state_id, FLEET_TRUST_STATE_RECORD_ID);
        assert!(
            matches!(
                fleet_recovered_storage.query_typed::<FleetTrustStateEntry>(
                    &typed_query::<FleetTrustStateEntry>(),
                    &ctx,
                ),
                Err(StorageError::BackendUnavailable { .. })
            ),
            "isolated FleetTrustState backend must reject generic query_records scans"
        );
        verified_stores.insert(StoreKind::FleetTrustState);

        assert_eq!(
            verified_stores.len(),
            10,
            "all 10 StoreKind variants must survive crash/restart on disk"
        );

        for store in &verified_stores {
            logs.push(TrackDE2eLogRecord {
                trace_id: cli_trace_id.clone(),
                cx_budget_remaining: 0,
                store_kind: store.as_str().to_string(),
                sqlite_wal_seq: wal_seq,
                witness_verified: true,
                lab_seed: 0,
                tui_frame_hash: String::new(),
                verdict: "recovered_from_frankensqlite".to_string(),
            });
        }

        // Anti-entropy O(Delta) sync from node_a to fresh on-disk node_b.
        let mut peer_b = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        peer_b.open_state_db(&db_b).expect("open node_b.sqlite");
        let cfg = ReconcileConfig::default();
        for store in [
            StoreKind::ReplayIndex,
            StoreKind::PolicyCache,
            StoreKind::ReplacementLineage,
        ] {
            let report = peer_a
                .reconcile_store_with_peer(store, &mut peer_b, "g2vrp23-peer-b", cfg.clone())
                .expect("anti_entropy reconcile");
            assert!(!report.fallback_triggered);
            assert!(
                !report.sent_keys.is_empty(),
                "expected anti_entropy to sync records for {store}"
            );
            logs.push(TrackDE2eLogRecord {
                trace_id: cli_trace_id.clone(),
                cx_budget_remaining: 0,
                store_kind: store.as_str().to_string(),
                sqlite_wal_seq: wal_seq,
                witness_verified: true,
                lab_seed: 0,
                tui_frame_hash: String::new(),
                verdict: "anti_entropy_converged".to_string(),
            });
        }
    }

    // Reopen node_b fresh to verify post-sync durable persistence on Peer B.
    let mut peer_b_recovered = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    peer_b_recovered
        .open_state_db(&db_b)
        .expect("reopen node_b after anti_entropy");
    assert_eq!(
        peer_b_recovered
            .load_policy_checkpoint_head("zone-g2vrp23")
            .expect("peer_b cp head")
            .as_ref(),
        Some(&cp1)
    );
    let peer_b_lineage = peer_b_recovered
        .load_replacement_lineage(Some(&slot_id))
        .expect("peer_b lineage");
    assert_eq!(peer_b_lineage.len(), 2);
    assert_eq!(peer_b_lineage[1].operation_type, "demotion");

    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), 13);
}

#[cfg(feature = "sibling-tui")]
#[test]
fn ac3_headless_frankentui_snapshot_and_cli_replay_tui_snapshot_g2vrp_23() {
    use frankenengine_engine::frankentui_adapter::ftui_surface::{
        OperatorDashboardApp, OperatorDashboardMsg, render_envelope_to_buffer,
    };
    use frankenengine_engine::frankentui_adapter::{
        AdapterEnvelope, AdapterStream, ControlDashboardView, FrankentuiViewPayload,
        IncidentReplayView, ReplayEventView, UpdateKind,
    };
    use ftui::Model;

    let dir = tempfile::tempdir().expect("tempdir for AC3b TUI snapshot");
    let script = dir.path().join("entry.js");
    let run_report = dir.path().join("run_report.json");
    fs::write(&script, "console.log(Date.now()); console.log(6 * 7);").expect("write entry.js");

    let run_out = Command::new(FRANKENCTL_BIN)
        .args([
            "run",
            "--input",
            script.to_str().unwrap(),
            "--extension-id",
            "g2vrp23-tui-replay",
            "--clock-epoch",
            "1700000000000",
            "--out",
            run_report.to_str().unwrap(),
        ])
        .output()
        .expect("run frankenctl run");
    assert!(
        run_out.status.success(),
        "frankenctl run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let replay_1 = Command::new(FRANKENCTL_BIN)
        .args([
            "replay",
            "run",
            "--trace",
            run_report.to_str().unwrap(),
            "--tui-snapshot",
            "80x24",
        ])
        .output()
        .expect("run frankenctl replay run --tui-snapshot #1");
    assert!(
        replay_1.status.success(),
        "frankenctl replay run --tui-snapshot failed: {}",
        String::from_utf8_lossy(&replay_1.stderr)
    );
    let replay_2 = Command::new(FRANKENCTL_BIN)
        .args([
            "replay",
            "run",
            "--trace",
            run_report.to_str().unwrap(),
            "--tui-snapshot",
            "80x24",
        ])
        .output()
        .expect("run frankenctl replay run --tui-snapshot #2");
    assert!(replay_2.status.success());

    let json_1: serde_json::Value =
        serde_json::from_slice(&replay_1.stdout).expect("parse replay_1 JSON");
    let json_2: serde_json::Value =
        serde_json::from_slice(&replay_2.stdout).expect("parse replay_2 JSON");
    let cli_hash_1 = json_1["tui_frame_hash"]
        .as_str()
        .expect("tui_frame_hash present");
    let cli_hash_2 = json_2["tui_frame_hash"]
        .as_str()
        .expect("tui_frame_hash present on repeat");
    assert_eq!(
        cli_hash_1.len(),
        64,
        "SHA-256 frame hash must be 64 hex chars"
    );
    assert_eq!(
        cli_hash_1, cli_hash_2,
        "headless Frankentui CLI snapshot hash must be bit-deterministic across invocations"
    );
    let cli_snapshot = json_1["tui_snapshot"]
        .as_str()
        .expect("tui_snapshot present");
    assert!(
        cli_snapshot.contains("Incident Replay") && cli_snapshot.contains("reexecution"),
        "CLI TUI snapshot must render live replay data, got:\n{cli_snapshot}"
    );

    // Also exercise OperatorDashboardApp (ftui::Model) headless snapshots.
    let replay_env = AdapterEnvelope::new(
        "trace-g2vrp23-tui",
        1_700_000_000_000,
        AdapterStream::IncidentReplay,
        UpdateKind::Snapshot,
        FrankentuiViewPayload::IncidentReplay(IncidentReplayView::snapshot(
            "trace-g2vrp23-tui",
            "g2vrp23-replay",
            vec![ReplayEventView::new(
                1,
                "orchestrator",
                "replay_verified",
                "pass",
                1_700_000_000_001,
            )],
        )),
    );
    let dashboard_env = AdapterEnvelope::new(
        "trace-g2vrp23-tui",
        1_700_000_000_000,
        AdapterStream::ControlDashboard,
        UpdateKind::Snapshot,
        FrankentuiViewPayload::ControlDashboard(ControlDashboardView {
            cluster: "g2vrp23-cluster".to_string(),
            zone: "zone-g2vrp23".to_string(),
            security_epoch: 7,
            runtime_mode: "strict".to_string(),
            metrics: Vec::new(),
            extension_rows: Vec::new(),
            incident_counts: BTreeMap::new(),
        }),
    );

    let direct_snap = render_envelope_to_buffer(&replay_env, 80, 24).expect("direct ftui render");
    assert_eq!(direct_snap.frame_hash.len(), 64);

    let mut app = OperatorDashboardApp::new(vec![replay_env, dashboard_env]).expect("app init");
    let snap_panel_0 = app.render_snapshot(80, 24).expect("panel 0 render");
    let _ = app.update(OperatorDashboardMsg::NextPanel);
    let snap_panel_1 = app.render_snapshot(80, 24).expect("panel 1 render");
    assert_ne!(
        snap_panel_0.frame_hash, snap_panel_1.frame_hash,
        "switching panels via ftui::Model must render distinct frame hashes"
    );

    let logs = vec![
        TrackDE2eLogRecord {
            trace_id: json_1["trace_id"]
                .as_str()
                .unwrap_or("trace-cli-tui")
                .to_string(),
            cx_budget_remaining: 0,
            store_kind: "frankentui_cli_replay_snapshot".to_string(),
            sqlite_wal_seq: 0,
            witness_verified: false,
            lab_seed: 0,
            tui_frame_hash: cli_hash_1.to_string(),
            verdict: "ok".to_string(),
        },
        TrackDE2eLogRecord {
            trace_id: "trace-g2vrp23-tui".to_string(),
            cx_budget_remaining: 0,
            store_kind: "frankentui_dashboard_model".to_string(),
            sqlite_wal_seq: 0,
            witness_verified: false,
            lab_seed: 0,
            tui_frame_hash: snap_panel_1.frame_hash,
            verdict: "ok".to_string(),
        },
    ];
    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), 2);
}

#[cfg(feature = "sibling-lab")]
#[test]
fn ac3_asupersync_lab_100_seed_deterministic_fault_injection_g2vrp_23() {
    use frankenengine_engine::lab_runtime::asupersync_lab::{
        AsupersyncLabScenario, run_asupersync_lab_seed, run_asupersync_lab_seed_sweep,
    };

    let mut all_logs = Vec::with_capacity(100);
    let specs: &[(AsupersyncLabScenario, u64, u64)] = &[
        (AsupersyncLabScenario::CooperativeCancellation, 1_000, 60),
        (AsupersyncLabScenario::ChaosFaultInjection, 2_000, 25),
        (AsupersyncLabScenario::GuardplaneContainmentRace, 3_000, 10),
        (AsupersyncLabScenario::AntiEntropyPeerConvergence, 4_000, 5),
    ];

    for &(scenario, start_seed, count) in specs {
        let seeds: Vec<u64> = (start_seed..start_seed + count).collect();
        let outcomes = run_asupersync_lab_seed_sweep(&seeds, scenario);
        assert_eq!(outcomes.len(), count as usize);
        for outcome in &outcomes {
            assert!(
                outcome.invariant_ok && outcome.oracles_passed && outcome.quiescent,
                "asupersync LabRuntime scenario {:?} seed {} failed: outcome={} oracles_passed={} quiescent={}",
                scenario,
                outcome.seed,
                outcome.outcome,
                outcome.oracles_passed,
                outcome.quiescent
            );
            let native_jsonl = outcome.to_jsonl().expect("outcome JSONL");
            assert!(!native_jsonl.contains('\n'));
            all_logs.push(TrackDE2eLogRecord {
                trace_id: format!("lab-{scenario:?}-seed-{}", outcome.seed),
                cx_budget_remaining: 0,
                store_kind: format!("asupersync_lab:{scenario:?}"),
                sqlite_wal_seq: outcome.steps_executed,
                witness_verified: false,
                lab_seed: outcome.seed,
                tui_frame_hash: format!("{:016x}", outcome.trace_fingerprint),
                verdict: outcome.outcome.clone(),
            });
        }

        // Same-seed replay determinism check on first seed of every scenario.
        let replay = run_asupersync_lab_seed(start_seed, scenario);
        assert_eq!(
            replay.trace_fingerprint, outcomes[0].trace_fingerprint,
            "asupersync LabRuntime trace_fingerprint must be deterministic for {:?} seed {}",
            scenario, start_seed
        );
        assert_eq!(replay.steps_executed, outcomes[0].steps_executed);
    }

    assert_eq!(all_logs.len(), 100);
    let jsonl = emit_and_validate_jsonl(&all_logs);
    assert_eq!(jsonl.lines().count(), 100);
}
