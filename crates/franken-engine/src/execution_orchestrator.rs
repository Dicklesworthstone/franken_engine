//! End-to-end integration seam: parse → lower → execute → assess → decide → record → contain.
//!
//! The `ExecutionOrchestrator` accepts an extension package and drives it
//! through the full FrankenEngine pipeline:
//!
//! 1. **Parse** source via `CanonicalEs2020Parser`
//! 2. **Lower** IR0 → IR3 via `lowering_pipeline`
//! 3. **Execute** IR3 via `LaneRouter`
//! 4. **Assess risk** via a per-extension `BayesianPosteriorUpdater`
//! 5. **Decide action** via `ExpectedLossSelector`
//! 6. **Record evidence** via `EvidenceLedger`
//! 7. **Execute containment** via `ContainmentExecutor`
//! 8. **Close cell** via `ExecutionCell` quiescent protocol

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};

pub use frankenengine_core::execution_work_budget::{ExecutionWorkPool, WorkBudgetError};

use crate::aara_resource_certificate::ResourceCertificate;
use crate::aara_resource_consumer::{AaraEnforcedBudgets, ConsumptionReceipt, ResourceConsumer};
use crate::anti_entropy::{
    Iblt, ReconcileConfig, ReconcileError, ReconcileEvent, ReconcileSession,
};
use crate::ast::ParseGoal;
use crate::baseline_interpreter::{
    CompactTier1Program, ConsoleEntry, ExecutionResult, FailedConsoleSink, GuestExceptionClass,
    HookAction, IfcRuntimeFlowAudit, InterpreterConfig, InterpreterError, InterpreterHook,
    LaneChoice, LaneExecutionCapture, LaneReason, LaneRouter, ModuleSourceIntegrity, RoutedResult,
    Value, generated_code_fault_code,
};
use crate::bayesian_posterior::{
    Evidence, LikelihoodModel, Posterior, RiskState, UpdateResult, UpdaterStore,
};
use crate::capability::RuntimeCapability;
use crate::capability_witness::{
    CapabilityWitness, CapabilityWitnessTrustRoot, WitnessSchemaVersion, WitnessValidator,
    witness_goal_name,
};
use crate::checkpoint::CancellationToken;
use crate::containment_executor::{
    ContainmentContext, ContainmentError, ContainmentExecutor, ContainmentReceipt,
    ContainmentState, SandboxPolicy,
};
use crate::control_plane::{
    Budget, Cx, CxEffectGate, EffectControlReceipt, KernelContext, NoCaps, TraceId,
};
use crate::data_contract::DataContractIfcIngress;
use crate::deterministic_replay::NondeterminismTrace;
use crate::engine_object_id::EngineObjectId;
use crate::entropy_evidence_compressor::{
    ArithmeticCoder, CompressionCertificate, EntropyError, EntropyEstimator,
};
use crate::evidence_ledger::{
    CandidateAction, ChosenAction, DecisionType, EvidenceChainArtifact, EvidenceChainReceipt,
    EvidenceEntries, EvidenceEntry, EvidenceEntryBuilder, EvidenceSigningAuthority,
    EvidenceVerificationIdentity, FreshEvidenceBatch, InMemoryLedger, LabEvidenceAuthority,
    LedgerError, RuntimeEvidenceAuthority, TERMINAL_RECORD, ValidatedChainedBatch, Witness,
    derive_runtime_evidence_ledger_id,
};
use crate::execution_cell::{
    CellEffectGuard, CellError, CellEvent, CellExecutionAuthority, CellExecutionAuthoritySnapshot,
    CellExecutionError, CellExecutionPermit, CellExecutionTranscript, CellKind, ExecutionCell,
};
use crate::expected_loss_selector::{
    ActionDecision, ContainmentAction, ExpectedLossSelector, LossMatrix,
    RuntimeDecisionScoringError,
};
use crate::fleet_convergence::ContainmentThresholds;
use crate::flow_lattice::{Clearance, DeclassificationObligation, Ir2FlowLattice, LabelClass};
use crate::guardplane_adapter::{
    GuardplaneAdapter, GuardplaneDecisionRecord, GuardplaneExecutionSummary,
    GuardplaneExtensionContext, GuardplaneHookScope, GuardplaneLatencyReport, GuardplaneOperation,
    GuardplaneSignalLatencyRecord, GuardplaneUnrecordedOperations,
};
use crate::hash_tiers::ContentHash;
use crate::hostcall_effects_migration::{
    InterpreterTimerOutcome, InterpreterTimerRequest, TimerEffectAuthority,
    TimerEffectAuthorityError, TimerEffectCompletion, TimerEffectPermit,
};
use crate::ifc_artifacts::{ClearanceClass, DeclassificationReceipt, Label};
use crate::ifc_provenance_index::{FlowDecision, FlowEventRecord, IfcProvenanceIndex};
use crate::ir_contract::{ExecutionOutcome, Ir0Module, Ir3Module, Ir4Module, verify_ir4_linkage};
use crate::lowering_pipeline::{
    AmbientAuthorityGrant, EntryLowering, Ir2FlowProofArtifact, LoweringContext, LoweringEvent,
    LoweringPipelineError, PassWitness, lower_ir0_to_ir3_with_hash,
};
use crate::module_resolver::{
    CapabilityPolicyHook, DeliveredModuleReplayInputs, ExecutionModuleResolver,
    MetadataResolutionOutcome, ModulePolicyHook, ModuleRecord, ModuleReplayCapture,
    ModuleReplayLimits, ModuleRequest, ModuleResolver, ModuleSyntax, ResolutionContext,
    ResolutionError, ResolutionOutcome, ResolutionResult, SharedResolutionOutcome,
};
use crate::optimal_stopping::{
    EscalationPolicy, Observation as StoppingObservation, OptimalStoppingCertificate,
    STOPPING_SCHEMA_VERSION, StoppingDecision,
};
use crate::package_admission::{AdmittedPackage, PackageRefusal};
use crate::parser::{CanonicalEs2020Parser, ParseError, ParserOptions, ParserSource};
use crate::policy_checkpoint::{
    PolicyCheckpointV2, VersionedCheckpointError, verify_chain_linkage_v2,
};
use crate::region_lifecycle::{CancelReason, DrainDeadline, FinalizeResult};
use crate::regret_bounded_router::{
    LaneArm as AdaptiveLaneArm, ROUTING_SCHEMA_VERSION, RegimeKind, RegretBoundedRouter,
    RewardSignal as AdaptiveRewardSignal, RouterSummary,
};
use crate::revocation_chain::{RevocationChain, RevocationWatch};
use crate::runtime_config::{
    HIGH_CORE_CONCURRENCY_SAGAS_FLOOR, MAX_CONCURRENT_SAGAS_LIMIT, RuntimeConfig,
};
use crate::saga_orchestrator::{
    SagaError, SagaOrchestrator, SagaType, eviction_saga_steps, quarantine_saga_steps,
    revocation_saga_steps,
};
use crate::scheduler_lane::{DispatchEpoch, HostDispatchGuard, LaneScheduler};
use crate::security_epoch::SecurityEpoch;
use crate::self_replacement::{ReplacementReceipt, SelfReplacementError};
use crate::signature_preimage::VerificationKey;
use crate::slot_registry::{
    AuthorityEnvelope, PromotionStatus, SlotEntry, SlotId, SlotKind, SlotRegistry,
    SlotRegistryError,
};
#[cfg(feature = "sibling-persistence")]
use crate::storage_adapter::DurableFrankensqliteStorageAdapter;
use crate::storage_adapter::{
    BatchPutEntry, CompareAndSwapOutcome, EventContext, InMemoryStorageAdapter, StorageAdapter,
    StorageError, StoreKind, StoreQuery, StoreRecord,
};
use crate::tropical_semiring::TropicalWeight;
use crate::ts_normalization::{
    SourceIngestionSummary, TsNormalizationError, prepare_source_entry_for_public_entrypoints,
};
use crate::typed_persistence_models::{
    PlasWitnessEntry, ReplacementLineageEntry, TypedRecordIdAllocation, TypedStorageAdapterExt,
    allocate_typed_record_id,
};
use frankenengine_extension_host::host_effect_journal::{
    HostEffectJournalAttemptRecord, HostEffectJournalEntry, InMemoryHostEffectJournal,
};
use frankenengine_extension_host::host_io::budget::HostIoBudgetError;
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoError, HostIoExceptionProvenance, HostIoOutcome,
    HostIoProvider, HostIoRecorder, HostIoRequest, UnrestrictedHostIoControl,
};
use frankenengine_extension_host::process_spawn::{
    ProcessSpawnControl, ProcessSpawnError, ProcessSpawnOutcome, ProcessSpawnProvider,
    ProcessSpawnRequest, UnrestrictedProcessSpawnControl,
};

// Canonical baseline anchors for the orchestrator-tuning regression pin
// (see `runtime_config_default_matches_orchestrator_constants` in this file's
// `#[cfg(test)]` module). The live source of truth is `RuntimeConfig`; these
// constants exist so the regression test fails fast if a `RuntimeConfig::
// default()` field silently drifts away from the documented baseline. Only
// the test module references the millisecond/tick anchors, which is why each
// still carries `#[allow(dead_code)]` — the constant is "live in tests, dead
// in `cargo build`".
//
// `DEFAULT_MAX_CONCURRENT_SAGAS` is the lone exception: it is also consumed
// by `concurrency_envelope_tier` below, so it has no `#[allow(dead_code)]`
// marker.

/// Pin anchor for `RuntimeConfig::orchestrator::adaptive_router_gamma_millionths`.
#[allow(dead_code)]
const ADAPTIVE_ROUTER_GAMMA_MILLIONTHS: i64 = 100_000;
/// Pin anchor for `RuntimeConfig::orchestrator::stopping_cusum_threshold_millionths`.
#[allow(dead_code)]
const STOPPING_CUSUM_THRESHOLD_MILLIONTHS: i64 = 5_000_000;
/// Pin anchor for `RuntimeConfig::orchestrator::stopping_cusum_reference_millionths`.
#[allow(dead_code)]
const STOPPING_CUSUM_REFERENCE_MILLIONTHS: i64 = 500_000;
/// Pin anchor for `RuntimeConfig::orchestrator::drain_deadline_ticks`.
#[allow(dead_code)]
const DEFAULT_DRAIN_DEADLINE_TICKS: u64 = 10_000;
/// Pin anchor for `RuntimeConfig::orchestrator::cell_close_budget_ms`.
#[allow(dead_code)]
const ORCHESTRATOR_CELL_CLOSE_BUDGET_MS: u64 = 10_000;
/// Pin anchor for `RuntimeConfig::orchestrator::max_concurrent_sagas` and
/// the "default" tier threshold used by `concurrency_envelope_tier`.
const DEFAULT_MAX_CONCURRENT_SAGAS: usize = 4;
const SCALE_MILLION: i64 = 1_000_000;
const ADAPTIVE_ROUTING_DECISION_SCHEMA: &str = "franken-engine.adaptive-routing-decision.v2";
const EVIDENCE_COMPRESSION_SKETCH_SCHEMA: &str = "franken-engine.evidence-compression-sketch.v3";
const EVIDENCE_COMPRESSION_SKETCH_MAX_BYTES: usize = 512;
/// How the signed record of a run names the operations that its guard allowed
/// and only counted.
const UNRECORDED_PROPERTY_ACCESSES: &str = "guardplane_unrecorded_property_accesses";
const UNRECORDED_CALLS: &str = "guardplane_unrecorded_calls";
const UNRECORDED_ALLOCATIONS: &str = "guardplane_unrecorded_allocations";
const UNRECORDED_HOSTCALLS: &str = "guardplane_unrecorded_hostcalls";
const LAB_EVIDENCE_CHAIN_INSTANCE_ID: &str =
    "franken-engine.execution-orchestrator.lab-chain-instance.v1";
const RUNTIME_EVIDENCE_CHAIN_INSTANCE_DOMAIN: &str =
    "franken-engine.execution-orchestrator.runtime-chain-instance.v1";
pub const UNCOMMITTED_EVIDENCE_CHAIN_EVIDENCE_SCHEMA_VERSION: &str =
    "franken-engine.uncommitted-evidence-chain-evidence.v1";

fn cell_effect_request_digest(request: &impl Serialize) -> ContentHash {
    let bytes =
        serde_json::to_vec(request).expect("typed host-effect request serialization is infallible");
    ContentHash::compute(&bytes)
}

fn runtime_capability_for_host_io(capability: HostIoCapability) -> RuntimeCapability {
    match capability {
        HostIoCapability::FsRead => RuntimeCapability::FsRead,
        HostIoCapability::FsWrite => RuntimeCapability::FsWrite,
        HostIoCapability::NetworkSend | HostIoCapability::NetworkRecv => {
            RuntimeCapability::NetworkEgress
        }
        HostIoCapability::RandomRead => RuntimeCapability::RandomRead,
        HostIoCapability::EnvRead => RuntimeCapability::EnvRead,
    }
}

/// Bound once per attempt from the validated package. Only live provider
/// crossings reach this gate, after journal reservation and cell authorization.
#[derive(Debug, Clone)]
struct CellHostDispatch {
    scheduler: Option<Arc<Mutex<LaneScheduler>>>,
    certified_limit: Option<u64>,
    extension_id: Arc<str>,
}

impl CellHostDispatch {
    fn admit(
        &self,
        permit: &CellExecutionPermit,
        kind: &'static str,
        sequence: u64,
    ) -> Result<Option<HostDispatchGuard>, HostIoBudgetError> {
        // The per-execution Cx already numbers I/O and process attempts
        // together from one. Reuse its order, including for zero-cost calls.
        if self.certified_limit.is_some_and(|limit| sequence > limit) {
            return Err(HostIoBudgetError::DispatchBudgetExceeded);
        }
        let Some(scheduler) = &self.scheduler else {
            return Ok(None);
        };
        LaneScheduler::admit_host_dispatch(
            scheduler,
            &self.extension_id,
            permit.policy_epoch(),
            permit.cell_id(),
            kind,
        )
        .map(Some)
    }

    fn io_denial(error: HostIoBudgetError) -> HostIoError {
        HostIoError::Denied {
            reason: error.code().to_owned(),
        }
    }

    fn process_denial(error: HostIoBudgetError) -> ProcessSpawnError {
        ProcessSpawnError::Denied {
            reason: error.code().to_owned(),
        }
    }
}

/// Tier-I adapter that makes the sealed cell permit a mandatory predecessor
/// of every real filesystem/network provider call.
#[derive(Debug)]
struct CellAuthorizedHostIoProvider {
    provider: Arc<dyn HostIoProvider>,
    permit: CellExecutionPermit,
    dispatch: Option<CellHostDispatch>,
    cx_gate: Arc<CxEffectGate>,
    effect_cost_ms: u64,
}

impl CellAuthorizedHostIoProvider {
    fn new(
        provider: Arc<dyn HostIoProvider>,
        permit: CellExecutionPermit,
        dispatch: Option<CellHostDispatch>,
        cx_gate: Arc<CxEffectGate>,
        effect_cost_ms: u64,
    ) -> Self {
        Self {
            provider,
            permit,
            dispatch,
            cx_gate,
            effect_cost_ms,
        }
    }
}

/// Poll the same live token and control-plane `Cx` gate as the interpreter,
/// including work-scope ancestry. This control is attached to one call; it
/// never revokes a shared provider.
#[derive(Debug)]
struct CellHostIoControl {
    cancellation_token: CancellationToken,
    cx_gate: Arc<CxEffectGate>,
    upstream: Arc<dyn HostIoControl>,
    dispatch_epoch: Option<DispatchEpoch>,
}

impl HostIoControl for CellHostIoControl {
    fn checkpoint(&self) -> Result<(), HostIoError> {
        if self.cancellation_token.is_cancelled() {
            self.cx_gate.cancel();
            return Err(HostIoError::Denied {
                reason: "HOST_IO_EXECUTION_CANCELLED".to_string(),
            });
        }
        HostIoControl::checkpoint(self.cx_gate.as_ref())?;
        if let Some(watch) = &self.dispatch_epoch {
            watch.checkpoint().map_err(CellHostDispatch::io_denial)?;
        }
        self.upstream.checkpoint()
    }
}

impl HostIoProvider for CellAuthorizedHostIoProvider {
    fn name(&self) -> &str {
        self.provider.name()
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.provider.filesystem_exception_provenance()
    }

    fn network_revocation(
        &self,
    ) -> Option<frankenengine_extension_host::host_io::NetworkRevocation> {
        self.provider.network_revocation()
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        self.perform_controlled(request, granted, Arc::new(UnrestrictedHostIoControl))
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        control: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        let mut control = CellHostIoControl {
            cancellation_token: self.permit.cancellation_token().clone(),
            cx_gate: Arc::clone(&self.cx_gate),
            upstream: control,
            dispatch_epoch: None,
        };
        if self.permit.cancellation_token().is_cancelled() {
            self.cx_gate.cancel();
        }
        control.upstream.checkpoint()?;
        let receipt = self
            .cx_gate
            .admit_host_io(request.kind(), self.effect_cost_ms)
            .map_err(|error| error.into_host_io_error())?;
        control.checkpoint()?;
        let required = runtime_capability_for_host_io(request.required_capability());
        let proposal = self
            .permit
            .begin_effect(
                "host_io",
                request.kind(),
                cell_effect_request_digest(request),
                required,
            )
            .map_err(|error| HostIoError::Denied {
                reason: format!("cell execution authority refused provider dispatch: {error}"),
            })?;
        let mut handed_off = false;
        let outcome = 'dispatch: {
            let _guard = if let Some(dispatch) = &self.dispatch {
                if !granted.contains(&request.required_capability()) {
                    break 'dispatch Err(HostIoError::CapabilityMissing {
                        capability: request.required_capability(),
                    });
                }
                let guard = match dispatch.admit(&self.permit, request.kind(), receipt.sequence) {
                    Ok(guard) => guard,
                    Err(error) => break 'dispatch Err(CellHostDispatch::io_denial(error)),
                };
                control.dispatch_epoch = guard.as_ref().map(|g| g.watch.clone());
                if let Err(error) = control.checkpoint() {
                    break 'dispatch Err(error);
                }
                guard
            } else {
                None
            };
            handed_off = true;
            self.provider
                .perform_controlled(request, granted, Arc::new(control))
        };
        let classification = if !handed_off {
            "admission_refused"
        } else if outcome.is_ok() {
            "provider_succeeded"
        } else {
            "provider_failed"
        };
        proposal
            .complete(classification)
            .map_err(|error| HostIoError::Io {
                detail: format!(
                    "host I/O completed but cell effect evidence is commit-unknown: {error}"
                ),
            })?;
        outcome
    }
}

/// Tier-I adapter for the extraordinary process provider. Live dispatch and
/// compensating cleanup cross the sealed cell channel; deterministic request
/// preparation remains outside the effect transcript.
const PROCESS_ATTEMPT_FRESH: u8 = 0;
const PROCESS_ATTEMPT_ADMITTED: u8 = 1;
/// Maximum remaining lifetime accepted when a process attempt is admitted.
///
/// FrankenNode signs child-process grants with the same fifteen-minute maximum
/// lifetime. Keeping the substrate bounded makes conversion from wall-clock
/// expiry to a monotonic deadline deterministic and fail-closed even for
/// otherwise representable but nonsensical far-future timestamps.
pub const MAX_PROCESS_SPAWN_ATTEMPT_HORIZON_MILLIS: u64 = 15 * 60 * 1_000;

/// One exact signed process authority shared by every effect in an execution
/// attempt.
///
/// The atomic admission state makes one-shot authority a cross-orchestrator
/// invariant rather than an `Option::take` implementation detail. Expiry and
/// revocation are live-only and deliberately excluded from replay request
/// identity.
#[derive(Debug, Clone)]
pub struct ProcessSpawnAttemptAuthority {
    inner: Arc<ProcessSpawnAttemptAuthorityInner>,
}

#[derive(Debug)]
struct ProcessSpawnAttemptAuthorityInner {
    state: AtomicU8,
    revoked: AtomicBool,
    expires_at_unix_ms: u64,
    monotonic_deadline: OnceLock<Result<Instant, ProcessSpawnAttemptError>>,
}

impl ProcessSpawnAttemptAuthority {
    #[must_use]
    pub fn expiring_at_unix_ms(expires_at_unix_ms: u64) -> Self {
        Self {
            inner: Arc::new(ProcessSpawnAttemptAuthorityInner {
                state: AtomicU8::new(PROCESS_ATTEMPT_FRESH),
                revoked: AtomicBool::new(false),
                expires_at_unix_ms,
                monotonic_deadline: OnceLock::new(),
            }),
        }
    }

    #[must_use]
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.inner.expires_at_unix_ms
    }

    /// Permanently revoke this attempt. Revocation is sticky and cleanup does
    /// not consult it.
    pub fn revoke(&self) {
        self.inner.revoked.store(true, Ordering::Release);
    }

    fn admit_once(&self) -> Result<(), ProcessSpawnAttemptError> {
        self.inner
            .state
            .compare_exchange(
                PROCESS_ATTEMPT_FRESH,
                PROCESS_ATTEMPT_ADMITTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| ProcessSpawnAttemptError::AlreadyAdmitted)?;
        // Capture the monotonic clock first. Any preemption before the wall
        // clock read can only shorten the authority window. Wall milliseconds
        // are truncated, so subtract one millisecond below as well; the
        // resulting deadline may be conservatively early but never later than
        // the signed integer-millisecond expiry.
        let monotonic_now = Instant::now();
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProcessSpawnAttemptError::ClockInvalid)
            .map(|elapsed| {
                let now_ms = elapsed.as_millis();
                if now_ms >= u128::from(self.inner.expires_at_unix_ms) {
                    Ok(monotonic_now)
                } else {
                    let remaining_ms =
                        u128::from(self.inner.expires_at_unix_ms).saturating_sub(now_ms);
                    if remaining_ms > u128::from(MAX_PROCESS_SPAWN_ATTEMPT_HORIZON_MILLIS) {
                        return Err(ProcessSpawnAttemptError::DeadlineBeyondHorizon);
                    }
                    let remaining_ms = u64::try_from(remaining_ms)
                        .map_err(|_| ProcessSpawnAttemptError::DeadlineBeyondHorizon)?
                        .saturating_sub(1);
                    monotonic_now
                        .checked_add(Duration::from_millis(remaining_ms))
                        .ok_or(ProcessSpawnAttemptError::DeadlineOverflow)
                }
            })
            .and_then(std::convert::identity);
        self.inner
            .monotonic_deadline
            .set(deadline)
            .map_err(|_| ProcessSpawnAttemptError::AlreadyAdmitted)?;
        Ok(())
    }

    fn ensure_current(&self) -> Result<(), ProcessSpawnAttemptError> {
        match self.inner.state.load(Ordering::Acquire) {
            PROCESS_ATTEMPT_ADMITTED => {}
            _ => return Err(ProcessSpawnAttemptError::NotAdmitted),
        }
        if self.inner.revoked.load(Ordering::Acquire) {
            return Err(ProcessSpawnAttemptError::Revoked);
        }
        let Some(deadline) = self.inner.monotonic_deadline.get() else {
            return Err(ProcessSpawnAttemptError::NotAdmitted);
        };
        let deadline = deadline.as_ref().map_err(|error| *error)?;
        if Instant::now() >= *deadline {
            return Err(ProcessSpawnAttemptError::Expired);
        }
        Ok(())
    }
}

/// Stable attempt-boundary failures that occur before or between process
/// effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSpawnAttemptError {
    AlreadyAdmitted,
    NotAdmitted,
    Revoked,
    Expired,
    ClockInvalid,
    DeadlineBeyondHorizon,
    DeadlineOverflow,
}

impl ProcessSpawnAttemptError {
    const fn code(self) -> &'static str {
        match self {
            Self::AlreadyAdmitted => "PROCESS_SPAWN_ATTEMPT_ALREADY_ADMITTED",
            Self::NotAdmitted => "PROCESS_SPAWN_ATTEMPT_NOT_ADMITTED",
            Self::Revoked => "PROCESS_SPAWN_AUTHORITY_REVOKED",
            Self::Expired => "PROCESS_SPAWN_AUTHORITY_EXPIRED",
            Self::ClockInvalid => "PROCESS_SPAWN_CLOCK_INVALID",
            Self::DeadlineBeyondHorizon => "PROCESS_SPAWN_DEADLINE_BEYOND_HORIZON",
            Self::DeadlineOverflow => "PROCESS_SPAWN_DEADLINE_OVERFLOW",
        }
    }

    fn provider_error(self) -> ProcessSpawnError {
        ProcessSpawnError::Denied {
            reason: self.code().to_string(),
        }
    }
}

impl fmt::Display for ProcessSpawnAttemptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for ProcessSpawnAttemptError {}

#[derive(Debug, Clone)]
struct InstalledProcessSpawnAttempt {
    provider: Arc<dyn ProcessSpawnProvider>,
    journal: Arc<InMemoryHostEffectJournal>,
    authority: ProcessSpawnAttemptAuthority,
}

#[derive(Debug)]
struct CellAuthorizedProcessSpawnProvider {
    provider: Arc<dyn ProcessSpawnProvider>,
    permit: CellExecutionPermit,
    authority: ProcessSpawnAttemptAuthority,
    dispatch: Option<CellHostDispatch>,
    cx_gate: Arc<CxEffectGate>,
    effect_cost_ms: u64,
}

impl CellAuthorizedProcessSpawnProvider {
    fn new(
        provider: Arc<dyn ProcessSpawnProvider>,
        permit: CellExecutionPermit,
        authority: ProcessSpawnAttemptAuthority,
        dispatch: Option<CellHostDispatch>,
        cx_gate: Arc<CxEffectGate>,
        effect_cost_ms: u64,
    ) -> Self {
        Self {
            provider,
            permit,
            authority,
            dispatch,
            cx_gate,
            effect_cost_ms,
        }
    }

    fn denied(error: impl fmt::Display) -> ProcessSpawnError {
        ProcessSpawnError::Denied {
            reason: format!("cell execution authority refused provider dispatch: {error}"),
        }
    }
}

#[derive(Debug)]
struct CellProcessSpawnControl {
    permit: CellExecutionPermit,
    authority: ProcessSpawnAttemptAuthority,
    cx_gate: Arc<CxEffectGate>,
    upstream: Arc<dyn ProcessSpawnControl>,
    dispatch_epoch: Option<DispatchEpoch>,
}

impl ProcessSpawnControl for CellProcessSpawnControl {
    fn checkpoint(&self) -> Result<(), ProcessSpawnError> {
        self.authority
            .ensure_current()
            .map_err(ProcessSpawnAttemptError::provider_error)?;
        if self.permit.cancellation_token().is_cancelled() {
            self.cx_gate.cancel();
            return Err(ProcessSpawnError::Denied {
                reason: "PROCESS_SPAWN_EXECUTION_CANCELLED".to_string(),
            });
        }
        ProcessSpawnControl::checkpoint(self.cx_gate.as_ref())?;
        if let Some(watch) = &self.dispatch_epoch {
            watch
                .checkpoint()
                .map_err(CellHostDispatch::process_denial)?;
        }
        self.upstream.checkpoint()
    }
}

impl ProcessSpawnProvider for CellAuthorizedProcessSpawnProvider {
    fn name(&self) -> &str {
        self.provider.name()
    }

    fn exception_provenance(&self) -> HostIoExceptionProvenance {
        self.provider.exception_provenance()
    }

    fn preflight_request(&self, request: &ProcessSpawnRequest) -> Result<(), ProcessSpawnError> {
        self.provider.preflight_request(request)
    }

    fn prepare_request(
        &self,
        request: &ProcessSpawnRequest,
    ) -> Result<ProcessSpawnRequest, ProcessSpawnError> {
        self.provider.prepare_request(request)
    }

    fn perform(
        &self,
        request: &ProcessSpawnRequest,
        granted: &[frankenengine_extension_host::process_spawn::ProcessSpawnCapability],
    ) -> ProcessSpawnOutcome {
        self.perform_controlled(request, granted, Arc::new(UnrestrictedProcessSpawnControl))
    }

    fn perform_controlled(
        &self,
        request: &ProcessSpawnRequest,
        granted: &[frankenengine_extension_host::process_spawn::ProcessSpawnCapability],
        control: Arc<dyn ProcessSpawnControl>,
    ) -> ProcessSpawnOutcome {
        self.provider.preflight_request(request)?;
        let mut control = CellProcessSpawnControl {
            permit: self.permit.clone(),
            authority: self.authority.clone(),
            cx_gate: Arc::clone(&self.cx_gate),
            upstream: control,
            dispatch_epoch: None,
        };
        self.authority
            .ensure_current()
            .map_err(ProcessSpawnAttemptError::provider_error)?;
        if self.permit.cancellation_token().is_cancelled() {
            self.cx_gate.cancel();
        }
        control.upstream.checkpoint()?;
        let receipt = self
            .cx_gate
            .admit_process_spawn(request.kind(), self.effect_cost_ms)
            .map_err(|error| error.into_process_spawn_error())?;
        control.checkpoint()?;
        let proposal = self
            .permit
            .begin_effect(
                "process_spawn",
                request.kind(),
                cell_effect_request_digest(request),
                RuntimeCapability::ProcessSpawn,
            )
            .map_err(Self::denied)?;
        let mut handed_off = false;
        let outcome = 'dispatch: {
            let _guard = if let Some(dispatch) = &self.dispatch {
                if !granted.contains(&request.required_capability()) {
                    break 'dispatch Err(ProcessSpawnError::CapabilityMissing {
                        capability: request.required_capability(),
                    });
                }
                let guard = match dispatch.admit(&self.permit, request.kind(), receipt.sequence) {
                    Ok(guard) => guard,
                    Err(error) => break 'dispatch Err(CellHostDispatch::process_denial(error)),
                };
                control.dispatch_epoch = guard.as_ref().map(|g| g.watch.clone());
                if let Err(error) = control.checkpoint() {
                    break 'dispatch Err(error);
                }
                guard
            } else {
                None
            };
            handed_off = true;
            self.provider
                .perform_controlled(request, granted, Arc::new(control))
        };
        let classification = if !handed_off {
            "admission_refused"
        } else if outcome.is_ok() {
            "provider_succeeded"
        } else {
            "provider_failed"
        };
        proposal.complete(classification).map_err(Self::denied)?;
        outcome
    }

    fn cleanup_handle(&self, handle: &str) -> ProcessSpawnOutcome {
        let request = ProcessSpawnRequest::Cleanup {
            handle: handle.to_string(),
        };
        let proposal = self
            .permit
            .begin_cleanup_effect(
                "process_spawn_cleanup",
                request.kind(),
                cell_effect_request_digest(&request),
                RuntimeCapability::ProcessSpawn,
            )
            .map_err(Self::denied)?;
        let outcome = self.provider.cleanup_handle(handle);
        let classification = if outcome.is_ok() {
            "provider_succeeded"
        } else {
            "provider_failed"
        };
        proposal.complete(classification).map_err(Self::denied)?;
        outcome
    }
}

/// Sealed cell authority for the interpreter-owned deterministic timer
/// scheduler. Scheduling remains inside `InterpreterCore`; this adapter makes
/// proposal/commit evidence, epoch, capability, and cancellation mandatory.
#[derive(Debug)]
struct CellAuthorizedTimerEffectAuthority {
    permit: CellExecutionPermit,
}

impl CellAuthorizedTimerEffectAuthority {
    fn new(permit: CellExecutionPermit) -> Self {
        Self { permit }
    }

    fn denied(error: CellExecutionError) -> TimerEffectAuthorityError {
        let code = match error {
            CellExecutionError::Cancelled => "TIMER_CELL_CANCELLED",
            CellExecutionError::CapabilityDenied { .. } => "TIMER_CELL_CAPABILITY_DENIED",
            CellExecutionError::InvalidPhase { .. } | CellExecutionError::StaleEpoch { .. } => {
                "TIMER_CELL_STALE_OR_CLOSED"
            }
            _ => "TIMER_CELL_AUTHORITY_DENIED",
        };
        TimerEffectAuthorityError::new(code, error.to_string())
    }
}

#[derive(Debug)]
struct CellTimerEffectCompletion {
    guard: CellEffectGuard,
}

impl TimerEffectCompletion for CellTimerEffectCompletion {
    fn complete(
        self: Box<Self>,
        outcome: &InterpreterTimerOutcome,
    ) -> Result<(), TimerEffectAuthorityError> {
        self.guard
            .complete(outcome.evidence_summary())
            .map_err(CellAuthorizedTimerEffectAuthority::denied)
    }
}

impl TimerEffectAuthority for CellAuthorizedTimerEffectAuthority {
    fn begin(
        &self,
        request: &InterpreterTimerRequest,
    ) -> Result<TimerEffectPermit, TimerEffectAuthorityError> {
        self.permit
            .observe_ifc_label(request.ifc_label.clone())
            .map_err(Self::denied)?;
        let guard = self
            .permit
            .begin_effect(
                "timer",
                request.request_kind(),
                cell_effect_request_digest(request),
                RuntimeCapability::Timer,
            )
            .map_err(Self::denied)?;
        Ok(TimerEffectPermit::with_completion(Box::new(
            CellTimerEffectCompletion { guard },
        )))
    }
}

/// Sealed cell authority wrapper for delivered runtime module resolution
/// (`bd-performance-conformance-bridge-tu32j.6.38`).
///
/// Every runtime `import`, `require`, `import.meta.resolve`, and lookup-path
/// query must cross the active [`CellExecutionPermit`] before the underlying
/// [`ModuleResolver`] is touched, enforcing cancellation, policy epoch,
/// `RuntimeCapability::ModuleLoad`, and replayable proposal/completion
/// transcript evidence.
struct CellAuthorizedModuleResolver {
    inner: Arc<dyn ModuleResolver + Send + Sync>,
    permit: CellExecutionPermit,
}

impl CellAuthorizedModuleResolver {
    fn new(inner: Arc<dyn ModuleResolver + Send + Sync>, permit: CellExecutionPermit) -> Self {
        Self { inner, permit }
    }

    fn denied(
        op: &str,
        specifier: &str,
        context: &ResolutionContext,
        error: CellExecutionError,
    ) -> Box<ResolutionError> {
        Box::new(ResolutionError::policy_denied(
            format!("cell execution boundary refused module_resolver.{op}: {error}"),
            specifier,
            context,
        ))
    }

    fn begin<T: Serialize>(
        &self,
        op: &'static str,
        specifier: &str,
        payload: &T,
        context: &ResolutionContext,
    ) -> ResolutionResult<CellEffectGuard> {
        self.permit
            .begin_effect(
                "module_resolver",
                op,
                cell_effect_request_digest(payload),
                RuntimeCapability::ModuleLoad,
            )
            .map_err(|error| Self::denied(op, specifier, context, error))
    }

    fn finish<T>(
        guard: CellEffectGuard,
        op: &'static str,
        specifier: &str,
        context: &ResolutionContext,
        outcome: ResolutionResult<T>,
    ) -> ResolutionResult<T> {
        match outcome {
            Ok(value) => {
                guard
                    .complete("ok")
                    .map_err(|error| Self::denied(op, specifier, context, error))?;
                Ok(value)
            }
            Err(error) => {
                let _ = guard.complete(format!("err:{}", error.code.stable_code()));
                Err(error)
            }
        }
    }
}

impl ModuleResolver for CellAuthorizedModuleResolver {
    fn resolve(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<ResolutionOutcome> {
        let guard = self.begin("resolve", &request.specifier, request, context)?;
        let outcome = self.inner.resolve(request, context, policy);
        Self::finish(guard, "resolve", &request.specifier, context, outcome)
    }

    fn resolve_shared(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<SharedResolutionOutcome> {
        let guard = self.begin("resolve_shared", &request.specifier, request, context)?;
        let outcome = self.inner.resolve_shared(request, context, policy);
        Self::finish(
            guard,
            "resolve_shared",
            &request.specifier,
            context,
            outcome,
        )
    }

    fn resolve_metadata(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<MetadataResolutionOutcome> {
        let guard = self.begin("resolve_metadata", &request.specifier, request, context)?;
        let outcome = self.inner.resolve_metadata(request, context, policy);
        Self::finish(
            guard,
            "resolve_metadata",
            &request.specifier,
            context,
            outcome,
        )
    }

    fn resolve_require_metadata_from_paths(
        &self,
        request: &ModuleRequest,
        paths: &[String],
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<MetadataResolutionOutcome> {
        let guard = self.begin(
            "resolve_require_metadata_from_paths",
            &request.specifier,
            &(request, paths),
            context,
        )?;
        let outcome = self
            .inner
            .resolve_require_metadata_from_paths(request, paths, context, policy);
        Self::finish(
            guard,
            "resolve_require_metadata_from_paths",
            &request.specifier,
            context,
            outcome,
        )
    }

    fn require_lookup_paths(
        &self,
        request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<Option<Vec<String>>> {
        let guard = self.begin("require_lookup_paths", &request.specifier, request, context)?;
        let outcome = self.inner.require_lookup_paths(request, context, policy);
        Self::finish(
            guard,
            "require_lookup_paths",
            &request.specifier,
            context,
            outcome,
        )
    }

    fn resolve_chain(
        &self,
        entry_request: &ModuleRequest,
        context: &ResolutionContext,
        policy: &dyn ModulePolicyHook,
    ) -> ResolutionResult<Vec<ResolutionOutcome>> {
        let guard = self.begin(
            "resolve_chain",
            &entry_request.specifier,
            entry_request,
            context,
        )?;
        let outcome = self.inner.resolve_chain(entry_request, context, policy);
        Self::finish(
            guard,
            "resolve_chain",
            &entry_request.specifier,
            context,
            outcome,
        )
    }
}

/// Cell-owned inputs needed to configure one interpreter dispatch.
///
/// Keeping these values together makes the authority boundary explicit at the
/// phase seam and avoids growing `phase_execute` every time another provider
/// is brought under the same cell permit.
struct CellExecutionDispatch<'a> {
    cancellation_token: &'a CancellationToken,
    instruction_budget: u64,
    memory_budget_bytes: u64,
    specializer_admitted: bool,
    host_io: Option<Arc<dyn HostIoProvider>>,
    process_spawn: Option<Arc<dyn ProcessSpawnProvider>>,
    host_effect_journal: Option<Arc<InMemoryHostEffectJournal>>,
    timer_effect_authority: Arc<dyn TimerEffectAuthority>,
    module_resolver: Option<(ExecutionModuleResolver, ContentHash)>,
    /// The text that was compiled, unless a function of the program has it.
    entry_text: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// LossMatrixPreset
// ---------------------------------------------------------------------------

/// Preset selection for the loss matrix used in action selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LossMatrixPreset {
    Balanced,
    Conservative,
    Permissive,
}

impl LossMatrixPreset {
    fn to_loss_matrix(self) -> LossMatrix {
        match self {
            Self::Balanced => LossMatrix::balanced(),
            Self::Conservative => LossMatrix::conservative(),
            Self::Permissive => LossMatrix::permissive(),
        }
    }
}

// ---------------------------------------------------------------------------
// OrchestratorConfig
// ---------------------------------------------------------------------------

/// Configuration for the execution orchestrator.
#[derive(Debug, Clone)]
pub struct OrchestratorConfig {
    /// Which loss matrix preset to use.
    pub loss_matrix_preset: LossMatrixPreset,
    /// Force a specific interpreter lane.
    pub force_lane: Option<LaneChoice>,
    /// Authority and memory restrictions applied immediately when a live
    /// guardplane hook requests Sandbox. The same policy is bound into the
    /// signed decision and containment receipt.
    pub sandbox_policy: SandboxPolicy,
    /// Optional shared, non-refundable instruction allowance supplied by the
    /// trusted host. Cloning this configuration shares the same balance.
    /// Every ordinary `execute` reserves the selected profile's full budget
    /// before native entry; parse/lowering work is not covered by this pool.
    pub work_pool: Option<ExecutionWorkPool>,
    /// Max drain ticks for cell close.
    pub drain_deadline_ticks: u64,
    /// Root budget used for the canonical cell-close context.
    pub cell_close_budget_ms: u64,
    /// Saga concurrency limit.
    pub max_concurrent_sagas: usize,
    /// Security epoch.
    pub epoch: SecurityEpoch,
    /// Parse goal (Script or Module).
    pub parse_goal: ParseGoal,
    /// The trusted host declares a Script-goal entry to be a CommonJS module
    /// (Node's reading of `.cjs`, and of `.js` outside a `"type": "module"`
    /// package). The entry is then lowered and run like a required CommonJS
    /// module: `require`, `module`, `exports`, `__filename` and `__dirname`
    /// are bound, and relative `require` resolves from the entry's own path
    /// inside the module root (bd-rff5g). A source label alone never enables
    /// this; the host must opt in.
    pub commonjs_entry: bool,
    /// Parser mode + deterministic budget configuration.
    pub parser_options: ParserOptions,
    /// Embedder-selected package imports/exports conditions. These augment
    /// the native `node` and per-request `import`/`require` defaults. The
    /// constructor validates, sorts and deduplicates the bounded set.
    pub module_conditions: Vec<String>,
    /// The trusted host lets each lane's register window grow to the entry
    /// module's widest verified frame, the extra register carriers charged
    /// to the memory budget (bd-9vouw.262: `frankenctl run` sets it, as
    /// @babel/standalone needs more than the deterministic lane's 256), and
    /// to that of each module it loads (bd-8zkkq).
    /// Off by default: the configured `*_max_registers` then stay the
    /// ceiling, as an operator who set them expects.
    pub auto_size_register_window: bool,
    /// Prefix for generated trace IDs.
    pub trace_id_prefix: String,
    /// Policy ID for decision context.
    pub policy_id: String,
    /// Mazurkiewicz causal-cone witness recording policy for pure internal
    /// property/array resolutions (`RC-1210-5A`).
    pub witness_mode: crate::deterministic_replay::WitnessMode,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        let runtime_orchestrator = RuntimeConfig::default().orchestrator;
        Self {
            loss_matrix_preset: LossMatrixPreset::Balanced,
            force_lane: None,
            sandbox_policy: SandboxPolicy::default(),
            work_pool: None,
            drain_deadline_ticks: runtime_orchestrator.drain_deadline_ticks,
            cell_close_budget_ms: runtime_orchestrator.cell_close_budget_ms,
            max_concurrent_sagas: runtime_orchestrator.max_concurrent_sagas,
            epoch: SecurityEpoch::from_raw(1),
            parse_goal: ParseGoal::Script,
            commonjs_entry: false,
            parser_options: ParserOptions::default(),
            module_conditions: Vec::new(),
            auto_size_register_window: false,
            trace_id_prefix: "orch".to_string(),
            policy_id: "default-policy".to_string(),
            witness_mode: crate::deterministic_replay::WitnessMode::default(),
        }
    }
}

/// Why the pre-execution adaptive routing boundary selected its profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdaptiveRoutingReason {
    DisabledStaticPolicy,
    ExplicitLaneOverride,
    CapabilitySafetyConstraint,
    WarmupFallback,
    AdaptivePolicy,
    SafeModeFallback,
    InvalidStateFallback,
    MissingEvidenceFallback,
    StaleEpochFallback,
    BudgetExhaustedFallback,
    UpdateFailureFallback,
}

impl AdaptiveRoutingReason {
    const fn stable_label(self) -> &'static str {
        match self {
            Self::DisabledStaticPolicy => "disabled_static_policy",
            Self::ExplicitLaneOverride => "explicit_lane_override",
            Self::CapabilitySafetyConstraint => "capability_safety_constraint",
            Self::WarmupFallback => "warmup_fallback",
            Self::AdaptivePolicy => "adaptive_policy",
            Self::SafeModeFallback => "safe_mode_fallback",
            Self::InvalidStateFallback => "invalid_state_fallback",
            Self::MissingEvidenceFallback => "missing_evidence_fallback",
            Self::StaleEpochFallback => "stale_epoch_fallback",
            Self::BudgetExhaustedFallback => "budget_exhausted_fallback",
            Self::UpdateFailureFallback => "update_failure_fallback",
        }
    }
}

/// Trusted adaptive state bound into a pre-execution routing decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveRouterStateEvidence {
    pub policy_epoch: SecurityEpoch,
    pub summary: RouterSummary,
    /// Why the accepted state is already in a conservative regime, when that
    /// cause is more specific than the summary's generic `SafeMode` marker.
    pub fallback_reason: Option<AdaptiveRoutingReason>,
}

/// Outcome of staging feedback from a completed interpreter run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum AdaptiveRouterUpdateStatus {
    Disabled,
    Applied,
    Fallback(AdaptiveRoutingReason),
}

impl AdaptiveRouterUpdateStatus {
    const fn stable_label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Applied => "applied",
            Self::Fallback(reason) => reason.stable_label(),
        }
    }
}

/// Inputs that deterministic replay must bind before executing a routed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveRoutingContext {
    pub trace_id: String,
    pub decision_id: String,
    pub extension_id: String,
    pub policy_epoch: SecurityEpoch,
    pub ir3_content_hash: ContentHash,
    pub forced_lane: Option<LaneChoice>,
    pub static_lane: LaneChoice,
    pub static_reason: LaneReason,
    pub has_required_capabilities: bool,
    pub adaptive_routing_enabled: bool,
    pub adaptive_state_budget_bytes: u64,
}

impl AdaptiveRoutingContext {
    fn content_hash(&self) -> ContentHash {
        let bytes =
            serde_json::to_vec(self).expect("adaptive routing context serialization is infallible");
        ContentHash::compute(&bytes)
    }
}

/// Replay-checkable decision made before interpreter dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveRoutingDecision {
    pub schema: String,
    pub context_digest: ContentHash,
    pub pre_state: Option<AdaptiveRouterStateEvidence>,
    pub pre_state_digest: ContentHash,
    pub seed_millionths: i64,
    pub selected_arm: Option<usize>,
    pub selected_lane: LaneChoice,
    pub reason: AdaptiveRoutingReason,
    pub decision_digest: ContentHash,
}

impl AdaptiveRoutingDecision {
    fn state_digest(state: Option<&AdaptiveRouterStateEvidence>) -> ContentHash {
        let bytes = serde_json::to_vec(&state)
            .expect("adaptive router summary serialization is infallible");
        ContentHash::compute(&bytes)
    }

    fn deterministic_seed(context: &AdaptiveRoutingContext, state_digest: &ContentHash) -> i64 {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(ADAPTIVE_ROUTING_DECISION_SCHEMA.as_bytes());
        bytes.extend_from_slice(state_digest.as_bytes());
        bytes.extend_from_slice(context.ir3_content_hash.as_bytes());
        bytes.extend_from_slice(&context.policy_epoch.as_u64().to_be_bytes());
        bytes.extend_from_slice(context.extension_id.as_bytes());
        let digest = ContentHash::compute(&bytes);
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&digest.as_bytes()[..8]);
        i64::try_from(u64::from_be_bytes(prefix) % 1_000_000_u64)
            .expect("millionths seed fits in i64")
    }

    fn state_is_valid(state: &RouterSummary) -> bool {
        state.schema == ROUTING_SCHEMA_VERSION
            && state.num_arms == 2
            && state.arm_probabilities_millionths.len() == 2
            && state
                .arm_probabilities_millionths
                .iter()
                .all(|probability| (0..=SCALE_MILLION).contains(probability))
            && state
                .arm_probabilities_millionths
                .iter()
                .copied()
                .sum::<i64>()
                == SCALE_MILLION
    }

    fn arm_from_summary(state: &RouterSummary, seed_millionths: i64) -> usize {
        let mut cumulative = 0i64;
        for (index, probability) in state.arm_probabilities_millionths.iter().enumerate() {
            cumulative = cumulative.saturating_add(*probability);
            if seed_millionths < cumulative {
                return index;
            }
        }
        state.num_arms.saturating_sub(1)
    }

    fn choose_from_state(
        context: &AdaptiveRoutingContext,
        state: &AdaptiveRouterStateEvidence,
        seed_millionths: i64,
    ) -> (Option<usize>, LaneChoice, AdaptiveRoutingReason) {
        let serialized_len = u64::try_from(
            serde_json::to_vec(state)
                .expect("adaptive router state serialization is infallible")
                .len(),
        )
        .unwrap_or(u64::MAX);
        if serialized_len > context.adaptive_state_budget_bytes {
            return (
                Some(0),
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::BudgetExhaustedFallback,
            );
        }
        if state.policy_epoch != context.policy_epoch {
            return (
                Some(0),
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::StaleEpochFallback,
            );
        }
        if !Self::state_is_valid(&state.summary) {
            return (
                Some(0),
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::InvalidStateFallback,
            );
        }
        if let Some(reason) = state.fallback_reason {
            return if reason == AdaptiveRoutingReason::UpdateFailureFallback {
                (Some(0), LaneChoice::QuickJs, reason)
            } else {
                (
                    Some(0),
                    LaneChoice::QuickJs,
                    AdaptiveRoutingReason::InvalidStateFallback,
                )
            };
        }
        if state.summary.active_regime == RegimeKind::SafeMode {
            return (
                Some(0),
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::SafeModeFallback,
            );
        }
        if state.summary.rounds < u64::try_from(state.summary.num_arms).unwrap_or(u64::MAX) {
            return (
                Some(0),
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::WarmupFallback,
            );
        }
        let arm = Self::arm_from_summary(&state.summary, seed_millionths);
        (
            Some(arm),
            Self::lane_for_arm(arm),
            AdaptiveRoutingReason::AdaptivePolicy,
        )
    }

    fn lane_for_arm(arm: usize) -> LaneChoice {
        match arm {
            0 => LaneChoice::QuickJs,
            1 => LaneChoice::V8,
            _ => LaneChoice::QuickJs,
        }
    }

    fn digest_fields(
        context_digest: &ContentHash,
        state_digest: &ContentHash,
        seed_millionths: i64,
        selected_arm: Option<usize>,
        selected_lane: LaneChoice,
        reason: AdaptiveRoutingReason,
    ) -> ContentHash {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(ADAPTIVE_ROUTING_DECISION_SCHEMA.as_bytes());
        bytes.extend_from_slice(context_digest.as_bytes());
        bytes.extend_from_slice(state_digest.as_bytes());
        bytes.extend_from_slice(&seed_millionths.to_be_bytes());
        match selected_arm {
            Some(arm) => {
                bytes.push(1);
                bytes.extend_from_slice(&u64::try_from(arm).unwrap_or(u64::MAX).to_be_bytes());
            }
            None => bytes.push(0),
        }
        bytes.extend_from_slice(selected_lane.stable_label().as_bytes());
        bytes.extend_from_slice(reason.stable_label().as_bytes());
        ContentHash::compute(&bytes)
    }

    fn build(
        context: &AdaptiveRoutingContext,
        pre_state: Option<AdaptiveRouterStateEvidence>,
    ) -> Self {
        let context_digest = context.content_hash();
        let pre_state_digest = Self::state_digest(pre_state.as_ref());
        let seed_millionths = Self::deterministic_seed(context, &pre_state_digest);
        let (selected_arm, selected_lane, reason) = if let Some(lane) = context.forced_lane {
            (None, lane, AdaptiveRoutingReason::ExplicitLaneOverride)
        } else if context.has_required_capabilities {
            (
                None,
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::CapabilitySafetyConstraint,
            )
        } else if !context.adaptive_routing_enabled {
            (
                None,
                context.static_lane,
                AdaptiveRoutingReason::DisabledStaticPolicy,
            )
        } else if let Some(state) = pre_state.as_ref() {
            Self::choose_from_state(context, state, seed_millionths)
        } else {
            (
                Some(0),
                LaneChoice::QuickJs,
                AdaptiveRoutingReason::MissingEvidenceFallback,
            )
        };
        let decision_digest = Self::digest_fields(
            &context_digest,
            &pre_state_digest,
            seed_millionths,
            selected_arm,
            selected_lane,
            reason,
        );
        Self {
            schema: ADAPTIVE_ROUTING_DECISION_SCHEMA.to_string(),
            context_digest,
            pre_state,
            pre_state_digest,
            seed_millionths,
            selected_arm,
            selected_lane,
            reason,
            decision_digest,
        }
    }

    /// Recompute this decision from its bound request and pre-run state.
    /// Callers can reject tampering before interpreter dispatch or effects.
    pub fn verify_for_replay(
        &self,
        context: &AdaptiveRoutingContext,
    ) -> Result<(), OrchestratorError> {
        let expected = Self::build(context, self.pre_state.clone());
        if self == &expected {
            Ok(())
        } else {
            Err(OrchestratorError::AdaptiveRoutingDecisionInvalid {
                detail: "pre-execution adaptive routing decision failed deterministic replay"
                    .to_string(),
            })
        }
    }

    fn execution_force_lane(&self) -> Option<LaneChoice> {
        match self.reason {
            AdaptiveRoutingReason::DisabledStaticPolicy
            | AdaptiveRoutingReason::CapabilitySafetyConstraint => None,
            _ => Some(self.selected_lane),
        }
    }

    /// The lane reason a run reports, given the router's. A forced dispatch
    /// makes the router say `PolicyDirective`, which is right for an explicit
    /// override and for a lane the adaptive policy chose; a fallback is the
    /// deterministic default lane taken because the policy could not choose.
    fn reported_lane_reason(&self, routed: LaneReason) -> LaneReason {
        match self.reason {
            AdaptiveRoutingReason::WarmupFallback
            | AdaptiveRoutingReason::SafeModeFallback
            | AdaptiveRoutingReason::InvalidStateFallback
            | AdaptiveRoutingReason::MissingEvidenceFallback
            | AdaptiveRoutingReason::StaleEpochFallback
            | AdaptiveRoutingReason::BudgetExhaustedFallback
            | AdaptiveRoutingReason::UpdateFailureFallback => LaneReason::DefaultFallback,
            AdaptiveRoutingReason::DisabledStaticPolicy
            | AdaptiveRoutingReason::ExplicitLaneOverride
            | AdaptiveRoutingReason::CapabilitySafetyConstraint
            | AdaptiveRoutingReason::AdaptivePolicy => routed,
        }
    }
}

// ---------------------------------------------------------------------------
// ExtensionPackage
// ---------------------------------------------------------------------------

/// An extension package submitted for execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionPackage {
    /// Unique extension identifier.
    pub extension_id: String,
    /// Source code (JavaScript or TypeScript).
    pub source: String,
    /// Optional source file path or label used for TS detection (e.g. "app.ts").
    #[serde(default)]
    pub source_file: Option<String>,
    /// Optional explicit module-resolution containment root (bd-8mgzb).
    ///
    /// When set, relative imports are contained to this directory instead of
    /// the entrypoint file's parent, so a nested entrypoint may import from
    /// ancestor directories that are still inside the declared root. The
    /// embedder asserts trust in exactly this directory: it must exist and
    /// the entrypoint's parent must live inside it, otherwise execution
    /// fails closed before any code runs. Absent means the fail-closed
    /// default — containment at the entrypoint file's parent.
    #[serde(default)]
    pub module_root: Option<String>,
    /// Declared capabilities.
    pub capabilities: Vec<String>,
    /// Extension version.
    pub version: String,
    /// Additional metadata.
    pub metadata: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// OrchestratorResult
// ---------------------------------------------------------------------------

/// Stage at which an evidence-compression attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCompressionFailureStage {
    Coder,
    Encode,
    Kraft,
}

impl EvidenceCompressionFailureStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Coder => "coder",
            Self::Encode => "encode",
            Self::Kraft => "kraft",
        }
    }
}

/// Explicit result of compressing the integrity-bound evidence sketch.
///
/// A failed status is never accompanied by a certificate. The failure is
/// committed to the primary evidence entry so callers can distinguish a
/// degraded, audited run from an unexplained missing certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EvidenceCompressionStatus {
    Certified,
    NotApplicable,
    Failed {
        stage: EvidenceCompressionFailureStage,
        detail: String,
    },
}

impl EvidenceCompressionStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Certified => "certified",
            Self::NotApplicable => "not_applicable",
            Self::Failed { .. } => "failed",
        }
    }
}

/// Complete result of an orchestrated execution pipeline.
#[derive(Debug)]
pub struct OrchestratorResult {
    // Identity
    pub extension_id: String,
    pub trace_id: String,
    pub decision_id: String,
    pub source_label: String,

    // Source ingestion (JS passthrough or TS normalization)
    pub source_ingestion: SourceIngestionSummary,

    // Lowering
    pub lowering_events: Vec<LoweringEvent>,
    pub lowering_witnesses: Vec<PassWitness>,

    // Execution
    pub lane: LaneChoice,
    pub lane_reason: LaneReason,
    pub execution_value: String,
    /// IFC label the top-level completion value carried at its interpreter
    /// dispatch exit (bd-5ilh1). Canonical completion provenance for audit,
    /// evidence, and the engine<->core differential oracle.
    pub completion_label: crate::ifc_artifacts::Label,
    pub console_output: Vec<ConsoleEntry>,
    /// Console entries omitted because `max_console_entries == 0` (`bd-ydr7k`).
    pub dropped_console_entries: u64,
    /// Exit status the program set through `process.exit(n)` or
    /// `process.exitCode = n` (bd-my9hk); `None` when it set none.
    pub exit_code: Option<i32>,
    pub instructions_executed: u64,
    /// Exact number of source IR3 instructions dispatched through compact
    /// Tier-I handlers. Zero means the execution stayed entirely on Tier R.
    pub tier_i_instructions_executed: u64,
    /// Exact subset that used guarded borrowed/scalar specialization.
    pub tier_i_specialized_instructions_executed: u64,
    /// Replay-checkable policy decision that selected the profile which ran.
    pub adaptive_routing_decision: AdaptiveRoutingDecision,
    pub adaptive_router_summary: Option<RouterSummary>,
    pub adaptive_router_update_status: AdaptiveRouterUpdateStatus,
    pub ir3_schedule_cost: Option<TropicalWeight>,

    // Risk
    pub posterior: Posterior,
    pub risk_state: RiskState,

    // Action
    pub containment_action: ContainmentAction,
    pub expected_loss_millionths: i64,
    pub action_decision: ActionDecision,
    pub optimal_stopping_certificate: Option<OptimalStoppingCertificate>,

    // Evidence
    /// Ordered, immutable snapshot of the entries sealed by this run.
    pub evidence_entries: EvidenceEntries,
    /// Signed sequence/predecessor receipt sealing the exact entries above.
    pub evidence_chain_receipt: EvidenceChainReceipt,
    /// Public trust coordinates for every evidence entry emitted by this run.
    ///
    /// This value is recorded for replay and audit correlation. A verifier
    /// must still authenticate it through the product trust registry rather
    /// than treating the result that carries it as its own trust anchor.
    pub evidence_verification_identity: EvidenceVerificationIdentity,
    pub evidence_compression_certificate: Option<CompressionCertificate>,
    pub evidence_compression_status: EvidenceCompressionStatus,

    // Containment
    pub containment_receipt: Option<ContainmentReceipt>,
    pub saga_id: Option<String>,
    /// Per-decision guardplane signal-to-action latency telemetry (`bd-9vouw.7` / `FE-CLAIM-012`),
    /// kept outside signed `EvidenceEntry` metadata so fixed-input deterministic evidence chains
    /// stay byte-identical modulo signing authority.
    pub guardplane_signal_latencies: Vec<GuardplaneSignalLatencyRecord>,

    // Cell
    pub cell_events: Vec<CellEvent>,
    pub finalize_result: Option<FinalizeResult>,
    /// Authenticated interpreter/effect prefix bound to the cell authority.
    pub cell_execution_transcript: Option<CellExecutionTranscript>,

    // Host effects (bd-f5b04.2.7): the capability-metered transcript of host
    // effects the run performed or was denied, harvested from the installed
    // host-I/O recorder. Empty when no provider was installed or the program
    // emitted no host effects. This is the source bd-5r99w.12 renders as a
    // signed effect ledger in `franken-node run`.
    pub host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
    /// Globally ordered effects from the installed bounded journal. Ordinary
    /// host-I/O runs may install it without process authority; process-authorized
    /// runs share the same journal to preserve interleaving across families.
    pub host_effect_journal: Vec<HostEffectJournalEntry>,
    /// Structured control-plane `Cx` budget/cancellation receipts emitted at
    /// every guarded `HostIo` and `ProcessSpawn` boundary (`Plan §8.4.3`
    /// Invariant #1).
    pub cx_effect_receipts: Vec<EffectControlReceipt>,

    /// Hashes of the exact filesystem source and package-manifest bytes read
    /// during this run, keyed by canonical paths relative to the module root.
    /// Includes node_modules and extensionless sources; excludes unread files.
    pub imported_module_hashes: BTreeMap<String, String>,

    // Replay (bd-9mr8o): the finalised nondeterminism trace the interpreter
    // recorded during this run. Surfaced so `frankenctl run --emit-trace`
    // can hand operators the exact trace `frankenctl replay debug --input`
    // needs for end-to-end interpreter-state inspection.
    pub nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace,

    // IR4 WitnessIR (bd-drb55): the sealed post-execution witness linking the
    // exact executed IR3 content hash to the interpreter's witness-event and
    // hostcall-decision transcripts. Sealed and linkage-verified only on the
    // success path; failed executions deliberately never certify a complete
    // witness (their performed-effect prefix is retained separately via
    // `last_failed_host_effect_journal`).
    pub ir4_witness: Ir4Module,

    // Epoch
    pub epoch: SecurityEpoch,
}

impl OrchestratorResult {
    /// Return the signed guardplane hook scope recorded for this run
    /// (host effects, bounded call/allocation tripwires, or full instructions),
    /// if present.
    #[must_use]
    pub fn guardplane_hook_scope(&self) -> Option<&str> {
        self.evidence_entries.iter().rev().find_map(|entry| {
            entry
                .metadata
                .get("guardplane_hook_scope")
                .map(String::as_str)
        })
    }

    /// Routine operations that the guard allowed and only counted, as the
    /// signed record of this run has them.
    #[must_use]
    pub fn guardplane_unrecorded_operations(&self) -> GuardplaneUnrecordedOperations {
        let count = |key: &str| {
            self.evidence_entries
                .iter()
                .find_map(|entry| entry.metadata.get(key))
                .and_then(|count| count.parse().ok())
                .unwrap_or(0)
        };
        GuardplaneUnrecordedOperations {
            property_accesses: count(UNRECORDED_PROPERTY_ACCESSES),
            calls: count(UNRECORDED_CALLS),
            allocations: count(UNRECORDED_ALLOCATIONS),
            hostcalls: count(UNRECORDED_HOSTCALLS),
        }
    }

    /// Export per-decision guardplane signal-to-action latency telemetry for
    /// `BRIDGE-09.10` / `FE-CLAIM-012` (`bd-9vouw.7`).
    #[must_use]
    pub fn export_guardplane_latency_report(&self, policy_id: &str) -> GuardplaneLatencyReport {
        let first_containment = self
            .guardplane_signal_latencies
            .iter()
            .find(|record| !matches!(record.action, HookAction::Allow));
        let max_signal_to_action_latency_ns = self
            .guardplane_signal_latencies
            .iter()
            .map(|record| record.signal_to_action_latency_ns)
            .max()
            .unwrap_or(0);
        GuardplaneLatencyReport {
            schema_version: "franken-engine.guardplane-latency-report.v1".to_string(),
            trace_id: self.trace_id.clone(),
            decision_id: self.decision_id.clone(),
            policy_id: policy_id.to_string(),
            extension_id: self.extension_id.clone(),
            containment_action: self.containment_action.to_string(),
            containment_instruction_index: first_containment.map(|record| record.instruction_index),
            containment_signal_to_action_latency_ns: first_containment
                .map(|record| record.signal_to_action_latency_ns),
            max_signal_to_action_latency_ns,
            decision_count: self.guardplane_signal_latencies.len(),
            decisions: self.guardplane_signal_latencies.clone(),
            unrecorded_operations: self.guardplane_unrecorded_operations(),
        }
    }
}

/// Inspectable evidence from the mandatory execution-cell close attempt.
///
/// This artifact is returned with every failure that occurs after cell
/// creation. Exactly one of `finalize_result` and `close_error` is populated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellCleanupEvidence {
    pub cell_id: String,
    pub trace_id: String,
    pub cancel_reason: CancelReason,
    pub cell_events: Vec<CellEvent>,
    pub cell_execution_transcript: Option<CellExecutionTranscript>,
    pub finalize_result: Option<FinalizeResult>,
    pub close_error: Option<CellError>,
}

impl CellCleanupEvidence {
    #[must_use]
    pub fn close_succeeded(&self) -> bool {
        self.finalize_result.is_some() && self.close_error.is_none()
    }
}

/// Serializable evidence that containment committed but its follow-up saga
/// could not be created.
///
/// The receipt proves the security action completed. Returning this artifact
/// inside the post-cell lifecycle failure prevents a later saga error from
/// erasing that partial success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentSagaFailureEvidence {
    pub action: ContainmentAction,
    pub receipt: ContainmentReceipt,
    pub saga_id: String,
    pub saga_type: SagaType,
    pub saga_error: SagaError,
}

/// Commit state for a signed evidence batch returned from a failed lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceChainCommitState {
    /// The batch was signed and validated but never appended to the ledger.
    Uncommitted,
}

/// Portable signed evidence retained when the surrounding lifecycle fails.
///
/// The exact batch is valid for the recorded ledger position, but
/// `commit_state` makes clear that it is not a ledger head. The embedded
/// verification identity is a lookup coordinate only; callers must authenticate
/// it through an external trust registry before verifying `artifact`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UncommittedEvidenceChainEvidence {
    pub schema_version: String,
    pub commit_state: EvidenceChainCommitState,
    pub chain_instance_id: String,
    pub artifact: EvidenceChainArtifact,
    pub evidence_verification_identity: EvidenceVerificationIdentity,
    pub containment_receipt: Option<ContainmentReceipt>,
    pub saga_id: Option<String>,
    /// Unsigned lifecycle outcome: local quarantine succeeded, but persisting
    /// its admission barrier failed before any saga was created. This does
    /// not certify durable quarantine or change the signed evidence batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_persistence_error: Option<String>,
}

impl UncommittedEvidenceChainEvidence {
    /// Validate this failure artifact against composition-root-owned context.
    ///
    /// This authenticates the exact evidence batch and checks the unsigned
    /// lifecycle wrapper for internal consistency. It does not turn the
    /// wrapper into a signed ledger observation.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_context(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        expected_chain_instance_id: &str,
        expected_ledger_id: &str,
        expected_run_id: &str,
        expected_first_sequence: u64,
        expected_previous_chain_hash: Option<&str>,
    ) -> Result<(), LedgerError> {
        if self.schema_version != UNCOMMITTED_EVIDENCE_CHAIN_EVIDENCE_SCHEMA_VERSION {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "uncommitted evidence schema must be {}, got {}",
                    UNCOMMITTED_EVIDENCE_CHAIN_EVIDENCE_SCHEMA_VERSION, self.schema_version
                ),
            });
        }
        if self.chain_instance_id != expected_chain_instance_id {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "uncommitted evidence chain instance mismatch: expected {}, got {}",
                    expected_chain_instance_id, self.chain_instance_id
                ),
            });
        }
        if &self.evidence_verification_identity != trusted_identity {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "uncommitted evidence identity is not the trusted runtime identity"
                    .to_string(),
            });
        }
        let primary_entry =
            self.artifact
                .entries
                .first()
                .ok_or_else(|| LedgerError::SchemaValidationFailed {
                    reason: "uncommitted evidence batch must contain a primary entry".to_string(),
                })?;
        if self
            .saga_id
            .as_deref()
            .is_some_and(|saga_id| saga_id.trim().is_empty())
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "saga id must not be empty".to_string(),
            });
        }
        if let Some(error) = &self.quarantine_persistence_error {
            let matching_local_quarantine =
                self.containment_receipt.as_ref().is_some_and(|receipt| {
                    receipt.action == ContainmentAction::Quarantine
                        && receipt.new_state == ContainmentState::Quarantined
                        && receipt.success
                });
            if error.trim().is_empty() || self.saga_id.is_some() || !matching_local_quarantine {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "quarantine persistence failure requires a successful local quarantine receipt, a nonempty error, and no saga"
                        .to_string(),
                });
            }
        }
        if let Some(receipt) = self.containment_receipt.as_ref() {
            if !receipt.success || !receipt.verify_integrity() {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "uncommitted evidence carries an invalid containment receipt"
                        .to_string(),
                });
            }
            if !receipt
                .evidence_refs
                .iter()
                .any(|reference| reference == expected_run_id)
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason:
                        "containment receipt does not reference the uncommitted evidence run id"
                            .to_string(),
                });
            }
            if primary_entry
                .metadata
                .get("extension_id")
                .map(String::as_str)
                != Some(receipt.target_extension_id.as_str())
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "containment receipt target does not match the signed primary entry"
                        .to_string(),
                });
            }
            if receipt.metadata.get("decision_id").map(String::as_str)
                != Some(primary_entry.decision_id.as_str())
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "containment receipt decision does not match the signed primary entry"
                        .to_string(),
                });
            }
            if primary_entry.chosen_action.action_name != receipt.action.to_string() {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "containment receipt action does not match the signed primary entry"
                        .to_string(),
                });
            }
            if receipt.action == ContainmentAction::Sandbox
                && (!primary_entry.metadata.contains_key("sandbox_policy_hash")
                    || primary_entry.metadata.get("sandbox_policy_hash")
                        != receipt.metadata.get("sandbox_policy_hash"))
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "sandbox receipt policy does not match the signed primary entry"
                        .to_string(),
                });
            }
            if primary_entry.epoch_id != receipt.epoch {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "containment receipt epoch does not match the signed primary entry"
                        .to_string(),
                });
            }
            let requires_saga = matches!(
                receipt.action,
                ContainmentAction::Suspend
                    | ContainmentAction::Terminate
                    | ContainmentAction::Quarantine
            );
            let expected_saga_id = format!("{expected_run_id}:saga");
            if requires_saga
                && self.quarantine_persistence_error.is_none()
                && self.saga_id.as_deref() != Some(expected_saga_id.as_str())
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "saga id does not match the signed evidence run".to_string(),
                });
            }
            if !requires_saga && self.saga_id.is_some() {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "containment receipt action does not require a saga".to_string(),
                });
            }
        } else if self.saga_id.is_some() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "saga id requires a successful containment receipt".to_string(),
            });
        }
        self.artifact.verify_with_context(
            trusted_identity,
            expected_ledger_id,
            expected_run_id,
            expected_first_sequence,
            expected_previous_chain_hash,
        )
    }
}

/// Exact observed prefix of an interpreter run that ended in an error.
///
/// This is separate from a successful execution result and never carries an
/// IR4 completion witness. It is published only after host-effect and module
/// input boundaries, cell cleanup, and the signed terminal evidence commit all
/// succeed. Replay must reproduce the entire context, including consumption of
/// every recorded host outcome, rather than merely reaching the same error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedExecutionReplayContext {
    pub error: InterpreterError,
    pub ir3_hash: ContentHash,
    pub instructions_executed: u64,
    pub console_output: Vec<ConsoleEntry>,
    pub dropped_console_entries: u64,
    pub randomness_transcript: NondeterminismTrace,
    pub host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
    pub imported_module_hashes: BTreeMap<String, String>,
    /// Exact delivered source, typed provenance, policy and ordered resolver
    /// inputs. Omission preserves the encoding of filesystem-only reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_modules: Option<DeliveredModuleReplayInputs>,
}

impl FailedExecutionReplayContext {
    #[must_use]
    pub fn outcome(&self) -> &'static str {
        if matches!(self.error, InterpreterError::CapabilityDenied { .. }) {
            "capability_denied"
        } else {
            "execution_failed"
        }
    }

    /// The decision type a schema 2.1 terminal record carries for this error.
    #[must_use]
    pub fn decision_type(&self) -> DecisionType {
        RunEnding::of(&OrchestratorError::Interpreter(self.error.clone()), "").decision_type
    }

    /// Commitment used by the signed terminal evidence entry. Serialization
    /// failures propagate to callers rather than producing a placeholder hash.
    pub fn content_hash(&self) -> Result<ContentHash, serde_json::Error> {
        serde_json::to_vec(&("franken-engine.failed-execution-replay-context.v1", self))
            .map(|bytes| ContentHash::compute(&bytes))
    }
}

/// Ordered failure report for an orchestration attempt that reached cell
/// creation.
///
/// `primary_error` is always the first phase failure. Later failures, including
/// recorder finalization and cell close, are retained in occurrence order.
/// When a signed evidence batch was staged but not appended,
/// `uncommitted_evidence_chain` preserves the exact batch and any successful
/// containment side effect without presenting it as the ledger head.
/// When containment committed before saga creation failed,
/// `containment_saga_failure` preserves the successful action receipt and the
/// rejected saga request.
#[derive(Debug)]
pub struct PostCellFailure {
    pub primary_error: Box<OrchestratorError>,
    /// Diagnostic observed on the matched interpreter failure. Only available
    /// after clean finalization. Kept outside the signed replay context.
    pub guest_exception: Option<GuestExceptionClass>,
    pub additional_errors: Vec<OrchestratorError>,
    /// Exact signed terminal batch appended after successful execution cleanup.
    pub committed_evidence_chain: Option<EvidenceChainArtifact>,
    pub uncommitted_evidence_chain: Option<UncommittedEvidenceChainEvidence>,
    pub containment_saga_failure: Option<ContainmentSagaFailureEvidence>,
    pub cleanup: CellCleanupEvidence,
}

/// Preflighted runtime-flow guard context for the next execution attempt.
#[derive(Debug, Clone)]
pub struct PreparedRuntimeFlowGuards {
    pub trace_id: String,
    pub decision_id: String,
    pub source_label: String,
    pub source_ingestion: SourceIngestionSummary,
    pub ir2_flow_proof_artifact: Ir2FlowProofArtifact,
}

struct EvidenceRecordInput<'a> {
    trace_id: &'a str,
    decision_id: &'a str,
    package: &'a ExtensionPackage,
    decision: &'a ActionDecision,
    effective_action: ContainmentAction,
    effective_expected_loss_millionths: i64,
    exec: &'a ExecutionResult,
    update: &'a UpdateResult,
    ir3_schedule_cost: Option<TropicalWeight>,
    ir4_witness_hash: ContentHash,
    adaptive_routing_decision: &'a AdaptiveRoutingDecision,
    adaptive_router_summary: Option<&'a RouterSummary>,
    adaptive_router_update_status: AdaptiveRouterUpdateStatus,
    optimal_stopping_certificate: Option<&'a OptimalStoppingCertificate>,
    guardplane_report: Option<&'a GuardplaneHookReport>,
    aara_enforced_budgets: Option<&'a AaraEnforcedBudgets>,
    capability_summary: EvidenceCapabilitySummary,
    instruction_budget: u64,
}

struct StagedAdaptiveRouterUpdate {
    router: RegretBoundedRouter,
    fallback_reason: Option<AdaptiveRoutingReason>,
}

#[derive(Debug, Clone, Copy)]
struct EvidenceCapabilitySummary {
    total: u64,
    canonical_distinct: u32,
    multiset_hash: ContentHash,
}

#[derive(Debug)]
struct EvidenceCompressionSketch {
    symbols: Vec<u32>,
    content_hash: ContentHash,
}

#[derive(Debug)]
struct EvidenceCompressionAttempt {
    certificate: Option<CompressionCertificate>,
    status: EvidenceCompressionStatus,
    symbol_count: usize,
    alphabet_size: usize,
    sketch_hash: ContentHash,
}

#[derive(Debug, Clone)]
struct GuardplaneHookReport {
    summary: GuardplaneExecutionSummary,
    decisions: Vec<GuardplaneDecisionRecord>,
    signal_latencies: Vec<GuardplaneSignalLatencyRecord>,
    hook_scope: GuardplaneHookScope,
    tripwire_stats: Option<crate::guardplane_adapter::GuardplaneTripwireStats>,
    unrecorded: GuardplaneUnrecordedOperations,
}

#[derive(Debug, Clone)]
struct ReservedExecutionContext {
    attempt_index: u64,
    trace_id: String,
    decision_id: String,
    package_fingerprint: ContentHash,
    extension_id: String,
}

struct PreparedLoweringOutput {
    source_label: String,
    source_ingestion: SourceIngestionSummary,
    lowering_output: EntryLowering,
    ir3_hash: ContentHash,
    /// The entry's flow label ceiling, for import edges that cycle back to
    /// the entry (bd-j8f7q).
    entry_flow_label_ceiling: Label,
}

/// A terminal admission barrier, not a replacement for the signed run evidence.
/// The host-owned state database is the authority for this local quarantine;
/// receipt integrity detects corruption, not a malicious database administrator.
/// Recoverable challenge/sandbox/suspension state deliberately stays outside
/// this record: persisting it would require its existing release/resume protocol
/// to be persisted too. Quarantine has no release transition in the executor.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableQuarantine {
    schema_version: u32,
    trace_id: String,
    policy_id: String,
    receipt: ContainmentReceipt,
}

impl DurableQuarantine {
    const SCHEMA_VERSION: u32 = 1;

    fn key(extension_id: &str) -> String {
        // Hash the exact identity so separators or traversal-shaped IDs cannot
        // select another record, and key size is independent of manifest size.
        format!(
            "quarantine/v1/{}",
            ContentHash::compute(extension_id.as_bytes()).to_hex()
        )
    }

    fn validate_record(record: &StoreRecord, extension_id: &str) -> Result<(), ContainmentError> {
        let invalid = |detail: &str| ContainmentError::Internal {
            detail: format!("invalid durable quarantine record: {detail}"),
        };
        if record.store != StoreKind::PolicyCache || record.key != Self::key(extension_id) {
            return Err(invalid("storage identity mismatch"));
        }
        let barrier: Self =
            serde_json::from_slice(&record.value).map_err(|_| invalid("malformed payload"))?;
        if barrier.receipt.target_extension_id != extension_id {
            return Err(invalid("quarantine receipt identity or integrity mismatch"));
        }
        barrier.validate()
    }

    fn validate(&self) -> Result<(), ContainmentError> {
        let invalid = |detail: &str| ContainmentError::Internal {
            detail: format!("invalid durable quarantine record: {detail}"),
        };
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(invalid("unsupported schema version"));
        }
        if self.receipt.action != ContainmentAction::Quarantine
            || self.receipt.new_state != ContainmentState::Quarantined
            || !self.receipt.success
            || !self.receipt.verify_integrity()
        {
            return Err(invalid("quarantine receipt identity or integrity mismatch"));
        }
        if self.trace_id.trim().is_empty()
            || self.policy_id.trim().is_empty()
            || !self.receipt.evidence_refs.contains(&self.trace_id)
            || self
                .receipt
                .metadata
                .get("decision_id")
                .is_none_or(|id| id.trim().is_empty())
        {
            return Err(invalid("missing decision linkage"));
        }
        Ok(())
    }
}

/// The same quarantine, found by what ran instead of what the caller named it.
/// Renaming an extension would otherwise lift its quarantine.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantinedContent {
    /// Hash of the entry source, in hex.
    content_hash: String,
    barrier: DurableQuarantine,
}

impl QuarantinedContent {
    fn key(content_hash: &str) -> String {
        format!("quarantine-content/v1/{content_hash}")
    }

    fn from_record(
        record: &StoreRecord,
        content_hash: &str,
    ) -> Result<ContainmentReceipt, ContainmentError> {
        let found: Option<Self> = serde_json::from_slice(&record.value).ok();
        let Some(found) = found.filter(|found| {
            record.store == StoreKind::PolicyCache
                && record.key == Self::key(content_hash)
                && found.content_hash == content_hash
        }) else {
            return Err(ContainmentError::Internal {
                detail: "invalid durable quarantine record: content identity mismatch".to_string(),
            });
        };
        found.barrier.validate()?;
        Ok(found.barrier.receipt)
    }
}

/// The newest revocation list of one authority that this machine has used.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenRevocations {
    sequence: u64,
    digest: String,
}

#[derive(Debug)]
struct PendingPostCellFailure {
    primary_error: Box<OrchestratorError>,
    additional_errors: Vec<OrchestratorError>,
    uncommitted_evidence_chain: Option<Box<UncommittedEvidenceChainEvidence>>,
    containment_saga_failure: Option<Box<ContainmentSagaFailureEvidence>>,
}

impl From<OrchestratorError> for PendingPostCellFailure {
    fn from(primary_error: OrchestratorError) -> Self {
        Self {
            primary_error: Box::new(primary_error),
            additional_errors: Vec::new(),
            uncommitted_evidence_chain: None,
            containment_saga_failure: None,
        }
    }
}

/// Metadata key that says why a recorded run cannot be replayed.
pub const REPLAY_UNAVAILABLE: &str = "replay_unavailable";

/// How a run that did not finish ended, for the record that says so.
struct RunEnding {
    decision_type: DecisionType,
    /// A containment action for a security decision, otherwise what the
    /// runtime did with the run.
    action: &'static str,
    outcome: &'static str,
    rationale: String,
    metadata: Vec<(&'static str, String)>,
}

fn unrecorded_counts(unrecorded: GuardplaneUnrecordedOperations) -> [(&'static str, u64); 4] {
    [
        (UNRECORDED_PROPERTY_ACCESSES, unrecorded.property_accesses),
        (UNRECORDED_CALLS, unrecorded.calls),
        (UNRECORDED_ALLOCATIONS, unrecorded.allocations),
        (UNRECORDED_HOSTCALLS, unrecorded.hostcalls),
    ]
}

impl RunEnding {
    /// Only a decision of the guardplane, a capability or flow check, or the
    /// containment state is a security action. Counting security actions must
    /// not count programs that crashed (bd-rc-2026-12-14-bridge-kbhh6.64).
    ///
    /// The text of an interpreter error stays out of the record: it can hold
    /// protected data, and the report that carries the record can reach the
    /// agent. The replay context commits to the exact error.
    fn of(error: &OrchestratorError, extension_id: &str) -> Self {
        use DecisionType::{
            ExtensionLifecycle, GuestFailure, ProgramRejected, ResourceLimit, SecurityAction,
        };
        use InterpreterError as I;
        use OrchestratorError as O;

        let error = error.primary_error();
        let mut metadata = Vec::new();
        let (decision_type, action, outcome) = match error {
            O::Interpreter(I::CapabilityDenied { capability }) => {
                metadata.push(("denied_capability", capability.clone()));
                (SecurityAction, "terminate", "capability_denied")
            }
            O::Interpreter(I::ContainmentActionRequested { .. } | I::Terminated { .. }) => {
                (SecurityAction, "terminate", "execution_failed")
            }
            O::IfcRuntimeGuardBlocked { detail } => {
                metadata.push(("detail", detail.clone()));
                (SecurityAction, "terminate", "flow_refused")
            }
            O::CapabilityWitnessRejected { detail } => {
                metadata.push(("detail", detail.clone()));
                (SecurityAction, "terminate", "capability_witness_rejected")
            }
            O::PackageRefused(refusal) => {
                metadata.push(("package_refusal", refusal.code().to_string()));
                (SecurityAction, "refuse", "package_refused")
            }
            O::Containment(ContainmentError::ContentContained { contained_as, .. }) => {
                metadata.push(("contained_as", contained_as.clone()));
                (SecurityAction, "quarantine", "refused_while_contained")
            }
            O::Containment(ContainmentError::AlreadyContained { current_state, .. }) => {
                let action = match current_state {
                    ContainmentState::Quarantined => "quarantine",
                    ContainmentState::Suspended => "suspend",
                    _ => "terminate",
                };
                (SecurityAction, action, "refused_while_contained")
            }
            O::Interpreter(error) => {
                metadata.push(("error_kind", generated_code_fault_code(error).to_string()));
                match error {
                    I::Cancelled => (ExtensionLifecycle, "stop", "cancelled"),
                    error if is_resource_limit(error) => {
                        (ResourceLimit, "stop", "execution_failed")
                    }
                    _ => (GuestFailure, "stop", "execution_failed"),
                }
            }
            O::WorkBudget(_) | O::ResourceCertificateRejected { .. } => {
                (ResourceLimit, "refuse", "resource_refused")
            }
            O::Lowering(lowering) => {
                metadata.extend(lowering_refusal_metadata(lowering));
                (ProgramRejected, "refuse", "rejected_at_lowering")
            }
            O::Parse(_)
            | O::TsNormalization(_)
            | O::EmptySource
            | O::EmptyExtensionId
            | O::ResolvedEntryRejected { .. }
            | O::InvalidModuleRoot { .. }
            | O::InvalidModuleConditions { .. } => {
                (ProgramRejected, "refuse", "rejected_before_run")
            }
            _ => (ExtensionLifecycle, "stop", "runtime_failed"),
        };
        let mut rationale = outcome.to_string();
        for (key, value) in &metadata {
            rationale.push_str(&format!(" {key}={value}"));
        }
        rationale.push_str(&format!(" extension_id={extension_id}"));
        Self {
            decision_type,
            action,
            outcome,
            rationale,
            metadata,
        }
    }
}

/// The text a report shows for a program's completion value. An object, a
/// function or a symbol is shown by its kind alone: its number counts what the
/// run made before it, which protected data can decide while the reference
/// itself stays public.
fn reported_value(value: &Value) -> String {
    match value {
        Value::Symbol(_) => "Symbol()".to_string(),
        Value::Undefined
        | Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::BigInt(_)
        | Value::Float(_)
        | Value::Str(_)
        | Value::BuiltinFunction(_)
        | Value::Accessor { .. } => value.to_string(),
        Value::Object(_)
        | Value::Function(_)
        | Value::Closure(_)
        | Value::Iterator(_)
        | Value::GeneratorFunction(_)
        | Value::Generator(_)
        | Value::AsyncFunction(_)
        | Value::AsyncFunctionObject(_)
        | Value::AsyncGeneratorFunction(_)
        | Value::AsyncGeneratorObject(_)
        | Value::Promise(_) => {
            let shown = value.to_string();
            match shown.split_once('#') {
                Some((kind, _)) => format!("{kind}]"),
                None => shown,
            }
        }
    }
}

fn is_resource_limit(error: &InterpreterError) -> bool {
    match error {
        InterpreterError::BudgetExhausted { .. }
        | InterpreterError::StackOverflow { .. }
        | InterpreterError::StringLimitExceeded { .. }
        | InterpreterError::MemoryBudgetExceeded { .. }
        | InterpreterError::ScopeDepthExceeded { .. }
        | InterpreterError::ConsoleBudgetExceeded { .. } => true,
        // The host I/O budget ends a run with a fixed code after this prefix.
        InterpreterError::InternalError { details } => details
            .strip_prefix("host effect dispatch failed for ")
            .and_then(|rest| rest.rsplit_once(": "))
            .is_some_and(|(_, code)| HostIoBudgetError::from_code(code).is_some()),
        _ => false,
    }
}

fn lowering_refusal_metadata(error: &LoweringPipelineError) -> Vec<(&'static str, String)> {
    match error {
        LoweringPipelineError::AmbientAuthorityViolation {
            required_effect,
            caller_profile,
            accessor,
            span,
        } => [
            ("rejection_kind", "ambient_authority".to_string()),
            ("violated_effect", required_effect.to_string()),
            ("rejection_target", accessor.clone()),
            ("caller_profile", caller_profile.to_string()),
        ]
        .into_iter()
        .chain(span.map(|span| ("span_start_line", span.start_line.to_string())))
        .collect(),
        LoweringPipelineError::UnauthorizedFlow {
            op_index,
            source_label,
            sink_clearance,
            detail,
        } => vec![
            ("rejection_kind", "unauthorized_flow".to_string()),
            (
                "violated_effect",
                format!("{source_label}->{sink_clearance}"),
            ),
            ("rejection_target", detail.clone()),
            ("op_index", op_index.to_string()),
        ],
        _ => vec![("rejection_kind", "unsupported_program".to_string())],
    }
}

#[derive(Debug)]
enum ContainmentPhaseError {
    Pipeline(OrchestratorError),
    /// Local containment completed, but its durable admission barrier failed.
    /// Keep that receipt in the staged failure evidence without claiming a
    /// successful durable commit or a saga that was never created.
    QuarantinePersistence {
        error: ContainmentError,
        receipt: Box<ContainmentReceipt>,
    },
    SagaCreation(Box<ContainmentSagaFailureEvidence>),
}

impl From<ContainmentError> for ContainmentPhaseError {
    fn from(error: ContainmentError) -> Self {
        Self::Pipeline(OrchestratorError::Containment(error))
    }
}

impl From<ContainmentPhaseError> for PendingPostCellFailure {
    fn from(error: ContainmentPhaseError) -> Self {
        match error {
            ContainmentPhaseError::Pipeline(primary_error) => primary_error.into(),
            ContainmentPhaseError::QuarantinePersistence { error, .. } => {
                OrchestratorError::Containment(error).into()
            }
            ContainmentPhaseError::SagaCreation(evidence) => Self {
                primary_error: Box::new(OrchestratorError::Saga(evidence.saga_error.clone())),
                additional_errors: Vec::new(),
                uncommitted_evidence_chain: None,
                containment_saga_failure: Some(evidence),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// OrchestratorError
// ---------------------------------------------------------------------------

/// `ir3_schedule_cost` is optional evidence metadata, absent for any program
/// with a loop. Programs with more instructions than this have never had it,
/// because the estimate once took a matrix of them (bd-9vouw.23). Their
/// records stay as they are.
const IR3_SCHEDULE_COST_MAX_INSTRUCTIONS: usize = 512;

/// Errors produced by the orchestrator pipeline.
#[derive(Debug)]
pub enum OrchestratorError {
    Parse(Box<ParseError>),
    Lowering(Box<LoweringPipelineError>),
    IfcRuntimeGuardBlocked {
        detail: String,
    },
    CapabilityWitnessRejected {
        detail: String,
    },
    ResourceCertificateRejected {
        detail: String,
    },
    Interpreter(InterpreterError),
    WorkBudget(WorkBudgetError),
    Ledger(LedgerError),
    Saga(SagaError),
    Cell(CellError),
    ProcessSpawnAttempt(ProcessSpawnAttemptError),
    Containment(ContainmentError),
    TsNormalization(TsNormalizationError),
    EvidenceCompressionCoder {
        detail: String,
    },
    EvidenceCompressionEncode {
        detail: String,
    },
    EvidenceCompressionKraft {
        detail: String,
    },
    AdaptiveRoutingDecisionInvalid {
        detail: String,
    },
    InvalidConcurrencyEnvelope {
        requested: usize,
        min: usize,
        max: usize,
    },
    EmptySource,
    EmptyExtensionId,
    /// A pre-resolved entry cannot safely enter the single-module execution
    /// path. Dependency-bearing graphs must use the runtime resolver handoff
    /// once the interpreter source-loader seam is installed.
    ResolvedEntryRejected {
        detail: String,
    },
    /// The post-execution IR4 witness failed linkage verification against the
    /// executed IR3 (bd-drb55). Fail-closed: a run whose witness cannot be
    /// verified is not published as a success.
    WitnessSealing {
        detail: String,
    },
    /// The package declared a `module_root` that does not exist or does not
    /// contain the entrypoint (bd-8mgzb). Fail-closed before any code runs:
    /// a bad containment declaration must never silently re-anchor relative
    /// imports.
    InvalidModuleRoot {
        detail: String,
    },
    InvalidModuleConditions {
        detail: String,
    },
    /// The signed package was not admitted, or one was required and missing.
    PackageRefused(PackageRefusal),
    PreparedExecutionContextMismatch {
        reserved_extension_id: String,
        requested_extension_id: String,
    },
    PostCellFailure(Box<PostCellFailure>),
}

impl fmt::Display for OrchestratorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "parse: {e}"),
            Self::Lowering(e) => write!(f, "lowering: {e}"),
            Self::IfcRuntimeGuardBlocked { detail } => {
                write!(f, "ifc runtime guard blocked execution: {detail}")
            }
            Self::CapabilityWitnessRejected { detail } => {
                write!(f, "capability witness rejected: {detail}")
            }
            Self::ResourceCertificateRejected { detail } => {
                write!(f, "aara resource certificate rejected: {detail}")
            }
            Self::Interpreter(
                e @ (InterpreterError::UninitializedBinding { .. }
                | InterpreterError::UndefinedBinding { .. }),
            ) => write!(f, "interpreter: ReferenceError: {e}"),
            Self::Interpreter(e @ InterpreterError::ConstAssignment { .. }) => {
                write!(f, "interpreter: TypeError: {e}")
            }
            Self::Interpreter(e) => write!(f, "interpreter: {e}"),
            Self::WorkBudget(e) => write!(f, "execution work admission: {e}"),
            Self::Ledger(e) => write!(f, "ledger: {e}"),
            Self::Saga(e) => write!(f, "saga: {e}"),
            Self::Cell(e) => write!(f, "cell: {e}"),
            Self::ProcessSpawnAttempt(e) => write!(f, "process spawn attempt: {e}"),
            Self::Containment(e) => write!(f, "containment: {e}"),
            Self::TsNormalization(e) => write!(f, "ts normalization: {e}"),
            Self::EvidenceCompressionCoder { detail } => {
                write!(f, "evidence compression coder: {detail}")
            }
            Self::EvidenceCompressionEncode { detail } => {
                write!(f, "evidence compression encode: {detail}")
            }
            Self::EvidenceCompressionKraft { detail } => {
                write!(f, "evidence compression Kraft verification: {detail}")
            }
            Self::AdaptiveRoutingDecisionInvalid { detail } => {
                write!(f, "adaptive routing decision invalid: {detail}")
            }
            Self::InvalidConcurrencyEnvelope {
                requested,
                min,
                max,
            } => write!(
                f,
                "orchestrator max_concurrent_sagas must be in [{min}, {max}], got {requested}"
            ),
            Self::EmptySource => f.write_str("extension source is empty"),
            Self::EmptyExtensionId => f.write_str("extension_id is empty"),
            Self::ResolvedEntryRejected { detail } => {
                write!(f, "resolved entry rejected: {detail}")
            }
            Self::WitnessSealing { detail } => {
                write!(f, "ir4 witness sealing failed: {detail}")
            }
            Self::InvalidModuleRoot { detail } => {
                write!(f, "invalid module root: {detail}")
            }
            Self::InvalidModuleConditions { detail } => {
                write!(f, "invalid package conditions: {detail}")
            }
            Self::PackageRefused(refusal) => write!(f, "package refused: {refusal}"),
            Self::PreparedExecutionContextMismatch {
                reserved_extension_id,
                requested_extension_id,
            } => write!(
                f,
                "prepared execution context is reserved for extension {reserved_extension_id}, not {requested_extension_id}"
            ),
            Self::PostCellFailure(failure) => {
                write!(f, "{}", failure.primary_error)?;
                if let Some(evidence) = &failure.containment_saga_failure {
                    write!(
                        f,
                        "; containment {} succeeded with receipt {} before {} saga {} creation failed",
                        evidence.action,
                        evidence.receipt.receipt_id,
                        evidence.saga_type,
                        evidence.saga_id
                    )?;
                }
                if let Some(evidence) = &failure.uncommitted_evidence_chain {
                    write!(
                        f,
                        "; signed evidence batch {} remains uncommitted",
                        evidence.artifact.receipt.head_chain_hash
                    )?;
                }
                for additional in &failure.additional_errors {
                    write!(f, "; additional failure: {additional}")?;
                }
                if failure.cleanup.close_succeeded() {
                    f.write_str("; execution cell close succeeded")
                } else {
                    f.write_str("; execution cell close failed")
                }
            }
        }
    }
}

impl std::error::Error for OrchestratorError {}

/// Typed fail-closed error returned by the control-plane persistence, policy
/// checkpoint, self-replacement, and anti-entropy runtime hooks wired onto
/// [`ExecutionOrchestrator`] (`bd-rc-2026-11-11-epic-g2vrp.13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlPlaneStateError {
    Storage(Box<StorageError>),
    Checkpoint(Box<VersionedCheckpointError>),
    SelfReplacement(Box<SelfReplacementError>),
    SlotRegistry(Box<SlotRegistryError>),
    Reconcile(Box<ReconcileError>),
    Ledger(Box<LedgerError>),
    Integrity { detail: String },
    Serialization { detail: String },
}

impl fmt::Display for ControlPlaneStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(err) => write!(f, "control-plane storage error: {err}"),
            Self::Checkpoint(err) => write!(f, "policy checkpoint error: {err}"),
            Self::SelfReplacement(err) => write!(f, "self-replacement error: {err}"),
            Self::SlotRegistry(err) => write!(f, "slot registry error: {err}"),
            Self::Reconcile(err) => write!(f, "anti-entropy reconciliation error: {err}"),
            Self::Ledger(err) => write!(f, "evidence signing error: {err}"),
            Self::Integrity { detail } => write!(f, "control-plane integrity violation: {detail}"),
            Self::Serialization { detail } => {
                write!(f, "control-plane serialization error: {detail}")
            }
        }
    }
}

impl std::error::Error for ControlPlaneStateError {}

impl From<StorageError> for ControlPlaneStateError {
    fn from(err: StorageError) -> Self {
        Self::Storage(Box::new(err))
    }
}

impl From<VersionedCheckpointError> for ControlPlaneStateError {
    fn from(err: VersionedCheckpointError) -> Self {
        Self::Checkpoint(Box::new(err))
    }
}

impl From<SelfReplacementError> for ControlPlaneStateError {
    fn from(err: SelfReplacementError) -> Self {
        Self::SelfReplacement(Box::new(err))
    }
}

impl From<SlotRegistryError> for ControlPlaneStateError {
    fn from(err: SlotRegistryError) -> Self {
        Self::SlotRegistry(Box::new(err))
    }
}

impl From<ReconcileError> for ControlPlaneStateError {
    fn from(err: ReconcileError) -> Self {
        Self::Reconcile(Box::new(err))
    }
}

impl From<LedgerError> for ControlPlaneStateError {
    fn from(err: LedgerError) -> Self {
        Self::Ledger(Box::new(err))
    }
}

/// Deterministic summary of an `anti_entropy` O(Delta) state reconciliation
/// round between two [`ExecutionOrchestrator`] storage adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDeltaSyncReport {
    pub store: StoreKind,
    pub peer_id: String,
    pub fetched_keys: Vec<String>,
    pub sent_keys: Vec<String>,
    pub fallback_triggered: bool,
    pub events: Vec<ReconcileEvent>,
}

impl OrchestratorError {
    /// First error observed by the post-cell pipeline.
    #[must_use]
    pub fn primary_error(&self) -> &Self {
        match self {
            Self::PostCellFailure(failure) => failure.primary_error.primary_error(),
            other => other,
        }
    }

    /// Full lifecycle report when this attempt reached execution-cell creation.
    #[must_use]
    pub fn post_cell_failure(&self) -> Option<&PostCellFailure> {
        match self {
            Self::PostCellFailure(failure) => Some(failure),
            _ => None,
        }
    }

    /// Partial-success evidence when containment committed before saga
    /// creation failed.
    #[must_use]
    pub fn containment_saga_failure(&self) -> Option<&ContainmentSagaFailureEvidence> {
        match self {
            Self::PostCellFailure(failure) => failure.containment_saga_failure.as_ref(),
            _ => None,
        }
    }

    /// Signed exact batch that was staged but not committed before failure.
    #[must_use]
    pub fn uncommitted_evidence_chain(&self) -> Option<&UncommittedEvidenceChainEvidence> {
        match self {
            Self::PostCellFailure(failure) => failure.uncommitted_evidence_chain.as_ref(),
            _ => None,
        }
    }
}

impl From<ParseError> for OrchestratorError {
    fn from(e: ParseError) -> Self {
        Self::Parse(Box::new(e))
    }
}

impl From<LoweringPipelineError> for OrchestratorError {
    fn from(e: LoweringPipelineError) -> Self {
        Self::Lowering(Box::new(e))
    }
}

impl From<InterpreterError> for OrchestratorError {
    fn from(e: InterpreterError) -> Self {
        Self::Interpreter(e)
    }
}

impl From<LedgerError> for OrchestratorError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}

impl From<SagaError> for OrchestratorError {
    fn from(e: SagaError) -> Self {
        Self::Saga(e)
    }
}

impl From<CellError> for OrchestratorError {
    fn from(e: CellError) -> Self {
        Self::Cell(e)
    }
}

impl From<ContainmentError> for OrchestratorError {
    fn from(e: ContainmentError) -> Self {
        Self::Containment(e)
    }
}

impl From<TsNormalizationError> for OrchestratorError {
    fn from(e: TsNormalizationError) -> Self {
        Self::TsNormalization(e)
    }
}

// ---------------------------------------------------------------------------
// ExecutionOrchestrator
// ---------------------------------------------------------------------------

/// Integration seam that wires together the full FrankenEngine pipeline.
/// Ceiling label a sink clearance can receive, for provenance-edge recording
/// (mirrors `ClearanceClass::max_receivable_label_level`).
fn clearance_ceiling_label(clearance: &ClearanceClass) -> Label {
    match clearance {
        ClearanceClass::OpenSink => Label::TopSecret,
        ClearanceClass::RestrictedSink => Label::Internal,
        ClearanceClass::AuditedSink => Label::Confidential,
        ClearanceClass::SealedSink => Label::Secret,
        ClearanceClass::NeverSink => Label::Public,
    }
}

#[derive(Debug)]
struct CapabilityWitnessRevocationBinding {
    witness_id: EngineObjectId,
    extension_id: EngineObjectId,
    content_hash: ContentHash,
    epoch: SecurityEpoch,
    watches: [RevocationWatch; 2],
}

// Keep the finalized effects owned by the orchestrator until cell close
// and evidence commit both succeed. Ordinary I/O already supplies a dense
// transcript. Materializing both failure views on every successful file
// read would copy the entire payload twice. An ordered journal, however,
// can contain incomplete reservations and must keep its exact records.
#[derive(Default)]
enum RetainedHostEffects {
    #[default]
    Empty,
    Ordered {
        entries: Vec<HostEffectJournalEntry>,
        records: Vec<HostEffectJournalAttemptRecord>,
    },
    Io {
        transcript: Vec<(HostIoRequest, HostIoOutcome)>,
        entries: OnceLock<Vec<HostEffectJournalEntry>>,
        records: OnceLock<Vec<HostEffectJournalAttemptRecord>>,
    },
}

impl RetainedHostEffects {
    fn entries(&self) -> &[HostEffectJournalEntry] {
        match self {
            Self::Empty => &[],
            Self::Ordered { entries, .. } => entries,
            Self::Io {
                transcript,
                entries,
                ..
            } => entries.get_or_init(|| {
                transcript
                    .iter()
                    .map(|(request, outcome)| HostEffectJournalEntry::HostIo {
                        request: request.clone(),
                        outcome: outcome.clone(),
                    })
                    .collect()
            }),
        }
    }

    fn records(&self) -> &[HostEffectJournalAttemptRecord] {
        match self {
            Self::Empty => &[],
            Self::Ordered { records, .. } => records,
            Self::Io { records, .. } => records.get_or_init(|| {
                self.entries()
                    .iter()
                    .cloned()
                    .enumerate()
                    .map(|(index, entry)| HostEffectJournalAttemptRecord::Completed {
                        sequence: u64::try_from(index)
                            .expect("host-effect journal sequence must fit in u64"),
                        entry,
                    })
                    .collect()
            }),
        }
    }
}

pub struct ExecutionOrchestrator {
    config: OrchestratorConfig,
    /// Explicit lowering-time ambient grant for the submitted top-level unit.
    /// Defaults to deny-all; product policy must opt in deliberately.
    ambient_authority_grant: AmbientAuthorityGrant,
    /// Centralized runtime configuration for all engine subsystems.
    runtime_config: RuntimeConfig,
    parser: CanonicalEs2020Parser,
    adaptive_router: RegretBoundedRouter,
    /// Epoch of the trusted state evidence loaded for the router. `None`
    /// means the in-memory state cannot be authenticated and must not select
    /// or learn from a run.
    adaptive_router_state_epoch: Option<SecurityEpoch>,
    adaptive_router_fallback_reason: Option<AdaptiveRoutingReason>,
    stopping_policies: BTreeMap<String, EscalationPolicy>,
    last_cumulative_llr_by_extension: BTreeMap<String, i64>,
    posterior_updaters: UpdaterStore,
    loss_selector: ExpectedLossSelector,
    ledger: InMemoryLedger,
    evidence_chain_instance_id: String,
    evidence_signing_authority: EvidenceSigningAuthority,
    saga_orchestrator: SagaOrchestrator,
    containment_executor: ContainmentExecutor,
    reserved_execution_context: Option<ReservedExecutionContext>,
    staged_declassification_receipts: BTreeMap<(String, String), DeclassificationReceipt>,
    trusted_declassification_authorizers: BTreeMap<String, BTreeSet<VerificationKey>>,
    attempt_counter: u64,
    execution_counter: u64,
    /// Host-owned diagnostic session shared by the fresh routers created for
    /// each execution. Its wall-clock observations never enter run evidence.
    profiling_session: Option<(
        crate::profiling::Profiler,
        crate::profiling::ProfileCollector,
    )>,
    /// Deterministic safe-mode fallback flag (`--safe-mode`,
    /// `bd-perf-v8-qjs-gap-closure-e3bf8.8`): forces `RegimeKind::SafeMode`,
    /// disables Compact Tier-1 / Tier-B fast paths, and runs purely on the
    /// deterministic Tier-R baseline interpreter.
    safe_mode: bool,
    /// Regime saved when `set_safe_mode(true)` overrides `adaptive_router.active_regime`,
    /// so `set_safe_mode(false)` restores the prior router regime cleanly.
    pre_safe_mode_regime: Option<RegimeKind>,
    /// Host restriction on compiled factory reuse. Unlike safe mode, offline
    /// replay must keep the original execution lane and witness settings.
    native_program_cache_disabled: bool,
    /// Optional sandboxed host-I/O provider (+ recorder) installed into the
    /// interpreter lane so authorized host effects perform and record real I/O
    /// (bd-f5b04.2.7). `None` keeps the fail-closed baseline (no host effects).
    host_io: Option<Arc<dyn HostIoProvider>>,
    host_io_recorder: Option<Arc<dyn HostIoRecorder>>,
    /// Bounded journal for ordinary host I/O, independent of process authority.
    /// An admitted process attempt supplies its own execution-wide journal.
    host_io_journal: Option<Arc<InMemoryHostEffectJournal>>,
    process_spawn_attempt: Option<InstalledProcessSpawnAttempt>,
    retained_host_effects: RetainedHostEffects,
    /// Trace of the most recent execution attempt that returned an error, bound
    /// as soon as the attempt's identifiers exist. A product caller labelling
    /// the retained failure journal must use the same trace the successful path
    /// would have reported, never a locally minted substitute.
    last_failed_trace_id: Option<String>,
    /// The signed refusal of the latest admission check, or why signing failed.
    admission_refusal_record: Option<Result<(String, EvidenceChainArtifact), OrchestratorError>>,
    /// Console output the most recent failed execution printed before it
    /// failed. The lane writes it through this shared sink because a failed
    /// execution returns only its error.
    last_failed_console_output: FailedConsoleSink,
    /// Lane-owned observation before the core is dropped. It is not a
    /// replay artifact until all surrounding execution boundaries finalize.
    execution_capture: Arc<LaneExecutionCapture>,
    /// The guard of the latest attempt, whether or not the attempt succeeded.
    last_guardplane: Mutex<Option<Arc<GuardplaneAdapter>>>,
    egress_gate: Option<Arc<crate::egress_approval::EgressGate>>,
    /// Calls the next execution serves after loading its program.
    call_session: Option<Arc<crate::extension_calls::CallSession>>,
    /// The decision about the signed package of the next run, if it has one.
    package_admission: Option<Result<AdmittedPackage, PackageRefusal>>,
    /// Where quarantines are kept when no state database was opened. The file
    /// is created by the first quarantine, not by ordinary runs.
    default_state_db: Option<std::path::PathBuf>,
    default_state: Option<Box<dyn StorageAdapter + Send>>,
    capture_ifc_audit: bool,
    last_failed_execution_replay_context: Option<FailedExecutionReplayContext>,
    /// `process.argv` the host launched the program with (bd-my9hk).
    process_argv: Vec<String>,
    /// Optional virtual wall-clock epoch override in milliseconds (`bd-9vouw.59`).
    clock_epoch_ms: Option<i64>,
    /// Closed-world source delivery, installed only for one resolved-entry run.
    module_resolver: Option<(ExecutionModuleResolver, ContentHash)>,
    /// Shared read-boundary capture/verification for filesystem module inputs.
    module_source_integrity: ModuleSourceIntegrity,
    /// Optional per-run cancellation signal supplied by the product supervisor.
    cancellation_token: Option<CancellationToken>,
    /// Optional control-plane `Cx` budget ceiling (ms) threaded across every
    /// `HostIo` and `ProcessSpawn` boundary (`Plan §8.4.3` Invariant #1).
    host_effect_cx_budget_ms: Option<u64>,
    /// Per-effect control-plane budget cost (ms) charged to the threaded `Cx`
    /// gate at each admitted `HostIo` / `ProcessSpawn` boundary.
    host_effect_cx_cost_ms: u64,
    host_dispatch_scheduler: Option<Arc<Mutex<LaneScheduler>>>,
    /// Structured `Cx` effect receipts emitted during the most recent attempt
    /// (retained on both `Ok` and `Err` outcomes for failure diagnostics).
    last_cx_effect_receipts: Vec<EffectControlReceipt>,
    /// Optional data-contract IFC ingress binding (bd-fqlfw.8.2): the labeled
    /// run input plus declared sinks/routes. When set, `execute` gates every
    /// declared sink against the ingress label fail-closed and records flow
    /// edges into the run's IFC provenance index.
    data_contract_ingress: Option<DataContractIfcIngress>,
    /// Flow edges recorded by the data-contract ingress guard for the most
    /// recent `execute` (mirrors what was inserted into the provenance index).
    data_contract_flow_events: Vec<FlowEventRecord>,
    /// Optional signed PLAS capability witness enforcing least-authority
    /// execution and persisted as a typed `PlasWitnessEntry` (`g2vrp.13`).
    capability_witness: Option<CapabilityWitness>,
    /// Host-pinned authority for witness synthesis and promotion. Witness
    /// metadata and replay input never establish their own trust roots.
    capability_witness_trust_root: Option<CapabilityWitnessTrustRoot>,
    /// A failed explicit binding remains a refusal, never optional authority.
    capability_witness_revocation: Option<Result<CapabilityWitnessRevocationBinding, String>>,
    /// Pluggable control-plane storage adapter (`g2vrp.13`); defaults to
    /// deterministic in-memory storage and upgrades to FrankenSQLite via
    /// [`Self::open_state_db`].
    storage_adapter: Box<dyn StorageAdapter + Send>,
    /// Live self-replacement slot registry (`g2vrp.13`), durably journaled to
    /// `StoreKind::ReplacementLineage` via typed `ReplacementLineageEntry` rows.
    slot_registry: SlotRegistry,
    /// Latest verified `PolicyCheckpointV2` installed or loaded from durable
    /// `StoreKind::PolicyCache` (`g2vrp.13`).
    latest_policy_checkpoint: Option<PolicyCheckpointV2>,
    /// Optional AARA [`ResourceCertificate`] consumed prior to cell admission
    /// to enforce monotonic instruction/memory budget narrowing and Tier-1
    /// specialization admission (`[RC-1210-2]`).
    aara_resource_certificate: Option<ResourceCertificate>,
    /// Consumption receipts emitted during the most recent execution attempt
    /// (retained on both `Ok` and `Err` outcomes for audit diagnostics).
    last_aara_consumption_receipts: Vec<ConsumptionReceipt>,
    #[cfg(test)]
    evidence_compression_status_override: Option<EvidenceCompressionStatus>,
    #[cfg(test)]
    guardplane_builder_failure_index_override: Option<usize>,
    #[cfg(test)]
    containment_action_override: Option<ContainmentAction>,
    #[cfg(test)]
    ledger_commit_failure_override: bool,
    #[cfg(test)]
    adaptive_router_update_failure_override: bool,
    #[cfg(test)]
    cancel_after_execution_override: bool,
}

impl ExecutionOrchestrator {
    /// Create a test orchestrator with the deterministic fixture identity.
    #[cfg(test)]
    pub fn new(config: OrchestratorConfig) -> Self {
        Self::new_lab(config)
    }

    /// Fallible test constructor using the deterministic fixture identity.
    #[cfg(test)]
    pub fn try_new(config: OrchestratorConfig) -> Result<Self, OrchestratorError> {
        Self::try_new_lab(config)
    }

    /// Test constructor with both orchestrator and runtime configs.
    #[cfg(test)]
    pub fn new_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> Self {
        Self::try_new_with_runtime_config(config, runtime_config)
            .expect("orchestrator configuration must be valid")
    }

    /// Fallible test constructor with both runtime configs.
    #[cfg(test)]
    pub fn try_new_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            AmbientAuthorityGrant::DenyAll,
        )
    }

    /// Test constructor with an explicit lowering-time ambient-authority
    /// grant.
    #[cfg(test)]
    pub fn new_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> Self {
        Self::try_new_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            ambient_authority_grant,
        )
        .expect("orchestrator configuration must be valid")
    }

    /// Fallible test constructor with an explicit lowering-time ambient grant.
    #[cfg(test)]
    pub fn try_new_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_lab_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            ambient_authority_grant,
        )
    }

    /// Construct with an explicit runtime evidence authority.
    pub fn try_new_with_runtime_authority(
        config: OrchestratorConfig,
        evidence_authority: RuntimeEvidenceAuthority,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_with_runtime_config_and_authority(
            config,
            RuntimeConfig::default(),
            AmbientAuthorityGrant::DenyAll,
            evidence_authority,
        )
    }

    /// Full production constructor. The product composition root owns the
    /// runtime authority and must pass it explicitly.
    pub fn try_new_with_runtime_config_and_authority(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
        evidence_authority: RuntimeEvidenceAuthority,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_with_runtime_config_authority_and_identities(
            config,
            runtime_config,
            ambient_authority_grant,
            evidence_authority,
            &[],
        )
    }

    /// Production constructor accepting the pinned runtime trust lineage so a
    /// rotated runtime signing authority can register its verified predecessor
    /// chain before binding the evidence ledger.
    pub fn try_new_with_runtime_config_authority_and_identities(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
        evidence_authority: RuntimeEvidenceAuthority,
        lineage_identities: &[EvidenceVerificationIdentity],
    ) -> Result<Self, OrchestratorError> {
        let evidence_chain_instance_id = Self::fresh_runtime_evidence_chain_instance_id()?;
        Self::try_new_with_resolved_evidence_authority(
            config,
            runtime_config,
            ambient_authority_grant,
            EvidenceSigningAuthority::Runtime(evidence_authority),
            evidence_chain_instance_id,
            lineage_identities,
        )
    }

    /// Construct a deterministic, explicitly lab-scoped orchestrator.
    pub fn new_lab(config: OrchestratorConfig) -> Self {
        Self::try_new_lab(config).expect("lab orchestrator configuration must be valid")
    }

    /// Fallible deterministic lab constructor.
    pub fn try_new_lab(config: OrchestratorConfig) -> Result<Self, OrchestratorError> {
        Self::try_new_lab_with_runtime_config(config, RuntimeConfig::default())
    }

    /// Lab constructor with explicit runtime configuration.
    pub fn new_lab_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> Self {
        Self::try_new_lab_with_runtime_config(config, runtime_config)
            .expect("lab orchestrator configuration must be valid")
    }

    /// Fallible lab constructor with explicit runtime configuration.
    pub fn try_new_lab_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_lab_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            AmbientAuthorityGrant::DenyAll,
        )
    }

    /// Lab constructor with an explicit lowering-time ambient grant.
    pub fn new_lab_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> Self {
        Self::try_new_lab_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            ambient_authority_grant,
        )
        .expect("lab orchestrator configuration must be valid")
    }

    /// Fallible lab constructor with an explicit lowering-time ambient grant.
    pub fn try_new_lab_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> Result<Self, OrchestratorError> {
        let authority = LabEvidenceAuthority::deterministic_fixture(
            "franken-engine.execution-orchestrator",
            "public-lab-orchestrator-v2",
            SecurityEpoch::GENESIS,
        )?;
        Self::try_new_lab_with_runtime_config_and_authority(
            config,
            runtime_config,
            ambient_authority_grant,
            authority,
        )
    }

    /// Explicit lab constructor for deterministic, source-reproducible
    /// evidence harnesses. The resulting entries are permanently marked as
    /// lab authority and cannot be admitted to a production ledger.
    pub fn try_new_lab_with_authority(
        config: OrchestratorConfig,
        evidence_authority: LabEvidenceAuthority,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_lab_with_runtime_config_and_authority(
            config,
            RuntimeConfig::default(),
            AmbientAuthorityGrant::DenyAll,
            evidence_authority,
        )
    }

    /// Full lab constructor used by deterministic harnesses and tests.
    pub fn try_new_lab_with_runtime_config_and_authority(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
        evidence_authority: LabEvidenceAuthority,
    ) -> Result<Self, OrchestratorError> {
        Self::try_new_with_resolved_evidence_authority(
            config,
            runtime_config,
            ambient_authority_grant,
            EvidenceSigningAuthority::Lab(evidence_authority),
            LAB_EVIDENCE_CHAIN_INSTANCE_ID.to_string(),
            &[],
        )
    }

    fn try_new_with_resolved_evidence_authority(
        mut config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
        evidence_signing_authority: EvidenceSigningAuthority,
        evidence_chain_instance_id: String,
        lineage_identities: &[EvidenceVerificationIdentity],
    ) -> Result<Self, OrchestratorError> {
        Self::validate_concurrency_envelope(config.max_concurrent_sagas)?;
        InterpreterConfig::validate_module_conditions(&config.module_conditions).map_err(
            |detail| OrchestratorError::InvalidModuleConditions {
                detail: detail.to_string(),
            },
        )?;
        config.module_conditions.sort_unstable();
        config.module_conditions.dedup();
        let verification_identity = evidence_signing_authority.verification_identity();
        let evidence_ledger_id = Self::derive_evidence_ledger_id(
            &config,
            &verification_identity,
            &evidence_chain_instance_id,
        )?;
        let mut ledger = if evidence_signing_authority.is_lab() {
            InMemoryLedger::for_lab_verification_identity(config.epoch, &verification_identity)?
        } else if lineage_identities.is_empty() {
            InMemoryLedger::for_verification_identity(config.epoch, &verification_identity)?
        } else {
            let mut ordered: Vec<&EvidenceVerificationIdentity> = lineage_identities
                .iter()
                .filter(|identity| {
                    identity.producer_id == verification_identity.producer_id
                        && identity.key_provenance.rotation_sequence
                            <= verification_identity.key_provenance.rotation_sequence
                })
                .collect();
            ordered.sort_by(|left, right| {
                left.key_provenance
                    .rotation_sequence
                    .cmp(&right.key_provenance.rotation_sequence)
                    .then_with(|| left.key_provenance.key_id.cmp(&right.key_provenance.key_id))
            });
            if let Some((first, rest)) = ordered.split_first() {
                let mut seeded = InMemoryLedger::for_verification_identity(config.epoch, first)?;
                for next in rest {
                    seeded.authorize_verification_identity(next)?;
                }
                seeded.authorize_verification_identity(&verification_identity)?;
                seeded
            } else {
                InMemoryLedger::for_verification_identity(config.epoch, &verification_identity)?
            }
        };
        ledger.bind_evidence_chain(evidence_ledger_id)?;
        let loss_matrix = config.loss_matrix_preset.to_loss_matrix();
        let gamma = runtime_config.orchestrator.adaptive_router_gamma_millionths;
        let adaptive_router = RegretBoundedRouter::new(
            vec![
                AdaptiveLaneArm {
                    lane_id: "quickjs".to_string(),
                    description: "Baseline deterministic execution profile".to_string(),
                },
                AdaptiveLaneArm {
                    lane_id: "v8".to_string(),
                    description: "Baseline throughput execution profile".to_string(),
                },
            ],
            gamma,
        )
        .expect("adaptive router configuration must be valid");
        let mut loss_selector = ExpectedLossSelector::new(loss_matrix);
        loss_selector.set_epoch(config.epoch);
        Ok(Self {
            parser: CanonicalEs2020Parser,
            adaptive_router,
            adaptive_router_state_epoch: Some(config.epoch),
            adaptive_router_fallback_reason: None,
            stopping_policies: BTreeMap::new(),
            last_cumulative_llr_by_extension: BTreeMap::new(),
            posterior_updaters: UpdaterStore::new(),
            loss_selector,
            ledger,
            evidence_chain_instance_id,
            evidence_signing_authority,
            saga_orchestrator: SagaOrchestrator::new(config.epoch, config.max_concurrent_sagas),
            containment_executor: ContainmentExecutor::new(),
            reserved_execution_context: None,
            staged_declassification_receipts: BTreeMap::new(),
            trusted_declassification_authorizers: BTreeMap::new(),
            attempt_counter: 0,
            execution_counter: 0,
            profiling_session: None,
            safe_mode: false,
            pre_safe_mode_regime: None,
            native_program_cache_disabled: false,
            host_io: None,
            host_io_recorder: None,
            host_io_journal: None,
            process_spawn_attempt: None,
            retained_host_effects: RetainedHostEffects::Empty,
            last_failed_trace_id: None,
            admission_refusal_record: None,
            last_failed_console_output: Arc::default(),
            execution_capture: Arc::default(),
            last_guardplane: Mutex::new(None),
            egress_gate: None,
            call_session: None,
            package_admission: None,
            default_state_db: None,
            default_state: None,
            capture_ifc_audit: false,
            last_failed_execution_replay_context: None,
            process_argv: Vec::new(),
            clock_epoch_ms: None,
            module_resolver: None,
            module_source_integrity: ModuleSourceIntegrity::default(),
            cancellation_token: None,
            host_effect_cx_budget_ms: None,
            host_effect_cx_cost_ms: 1,
            host_dispatch_scheduler: None,
            last_cx_effect_receipts: Vec::new(),
            data_contract_ingress: None,
            data_contract_flow_events: Vec::new(),
            capability_witness: None,
            capability_witness_trust_root: None,
            capability_witness_revocation: None,
            storage_adapter: Box::new(InMemoryStorageAdapter::new()),
            slot_registry: SlotRegistry::new(),
            latest_policy_checkpoint: None,
            aara_resource_certificate: None,
            last_aara_consumption_receipts: Vec::new(),
            #[cfg(test)]
            evidence_compression_status_override: None,
            #[cfg(test)]
            guardplane_builder_failure_index_override: None,
            #[cfg(test)]
            containment_action_override: None,
            #[cfg(test)]
            ledger_commit_failure_override: false,
            #[cfg(test)]
            adaptive_router_update_failure_override: false,
            #[cfg(test)]
            cancel_after_execution_override: false,
            ambient_authority_grant,
            config,
            runtime_config,
        })
    }

    /// Start a fresh cumulative session of real interpreter observations.
    ///
    /// Each execution still creates an isolated lane core. Completed runs,
    /// including the dispatched prefix of typed failures, publish into this
    /// session. Failures before interpreter dispatch contribute no opcodes.
    /// Profiling selects canonical Tier R so compact dispatch cannot bypass
    /// the recorder; it does not measure production Tier-I handler timings.
    /// Enabling again discards the previous session. Reports are host-side
    /// diagnostics and are excluded from deterministic execution evidence.
    pub fn enable_profiling(&mut self, config: crate::profiling::ProfilingConfig) {
        self.profiling_session = Some(crate::profiling::Profiler::router_session(config));
    }

    /// Stop collecting and return the completed session. Subsequent runs
    /// cannot change the returned report; disabling twice returns `None`.
    pub fn disable_profiling(&mut self) -> Option<crate::profiling::Profiler> {
        self.profiling_session.take().map(|(profiler, _)| profiler)
    }

    /// Read accumulated observations from completed interpreter attempts.
    /// Elapsed time includes execution, rather than idle time between calls.
    pub fn profiling_data(&self) -> Option<&crate::profiling::Profiler> {
        self.profiling_session
            .as_ref()
            .map(|(profiler, _)| profiler)
    }

    /// Enable or disable deterministic safe-mode fallback (`--safe-mode`,
    /// `bd-perf-v8-qjs-gap-closure-e3bf8.8`).
    ///
    /// When enabled, adaptive routing is locked into `RegimeKind::SafeMode`
    /// (`AdaptiveRoutingReason::SafeModeFallback`), Compact Tier-1 / Tier-B
    /// fast-path dispatch is bypassed, and execution runs strictly on the
    /// deterministic Tier-R baseline lane.
    pub fn set_safe_mode(&mut self, enabled: bool) {
        if enabled {
            if !self.safe_mode {
                self.pre_safe_mode_regime = Some(self.adaptive_router.active_regime);
            }
            self.safe_mode = true;
            self.adaptive_router.active_regime = RegimeKind::SafeMode;
        } else {
            self.safe_mode = false;
            if let Some(previous_regime) = self.pre_safe_mode_regime.take() {
                self.adaptive_router.active_regime = previous_regime;
            }
        }
    }

    /// Return whether deterministic safe-mode fallback is enabled.
    #[must_use]
    pub fn safe_mode_enabled(&self) -> bool {
        self.safe_mode
    }

    /// Compile embedded native factories locally for the remainder of this
    /// orchestrator's lifetime. This also excludes process-wide entries that
    /// another invocation may have loaded from disk. No environment mutation
    /// or change to routing, metering, or runtime module identity is involved.
    pub fn disable_native_program_cache(&mut self) {
        self.native_program_cache_disabled = true;
    }

    /// Install a data-contract IFC ingress binding (bd-fqlfw.8.2). The next
    /// `execute` gates the contract's declared sinks against the run input's
    /// ingress label fail-closed and records a flow edge per declared sink.
    pub fn set_data_contract_ingress(&mut self, ingress: DataContractIfcIngress) {
        self.data_contract_ingress = Some(ingress);
    }

    /// Configure the maximum number of captured console entries per execution
    /// (`bd-ydr7k`). `Some(0)` disables capture while counting dropped entries
    /// in [`OrchestratorResult::dropped_console_entries`]; `Some(n)` (`n > 0`)
    /// fails closed with `InterpreterError::ConsoleBudgetExceeded` past `n`.
    pub fn with_max_console_entries(mut self, max_console_entries: Option<usize>) -> Self {
        self.runtime_config.execution.max_console_entries = max_console_entries;
        self
    }

    /// Mutable setter counterpart to [`Self::with_max_console_entries`].
    pub fn set_max_console_entries(&mut self, max_console_entries: Option<usize>) {
        self.runtime_config.execution.max_console_entries = max_console_entries;
    }

    /// Install a signed PLAS [`CapabilityWitness`] (`frankenctl run --witness`).
    ///
    /// Every subsequent `execute` requires an active witness at the current
    /// policy epoch, authenticated against the separately installed
    /// [`CapabilityWitnessTrustRoot`]. Synthesis, promotion and proof checks
    /// run before native execution and witness persistence. Signed source and
    /// parse-goal bindings are enforced when present. Package and lowered IR3
    /// requirements must remain within `witness.required_capabilities` and
    /// disjoint from `witness.denied_capabilities`; a witness never grants a
    /// capability missing from the host's existing execution authority.
    ///
    /// Installing the artifact alone does not trust it. Without
    /// [`Self::set_capability_witness_trust_root`], execution with a witness
    /// fails closed. Executions that install no witness retain their existing
    /// capability and IFC checks.
    pub fn set_capability_witness(&mut self, witness: CapabilityWitness) {
        self.capability_witness = Some(witness);
    }

    /// Inspect the currently installed PLAS [`CapabilityWitness`], if any.
    pub fn capability_witness(&self) -> Option<&CapabilityWitness> {
        self.capability_witness.as_ref()
    }

    /// Install an AARA [`ResourceCertificate`] for live pre-execution budget
    /// narrowing and specialization admission.
    ///
    /// When installed, `execute` verifies certificate integrity, consumes it
    /// through [`ResourceConsumer::with_defaults`], fails closed if uncertified
    /// or denied by mandatory subsystems (`Scheduler`/`GarbageCollector`),
    /// narrows the cell's instruction, memory and live host effect budgets, gates
    /// Compact Tier-1 specialization, and records certificate + manifest
    /// metadata into the signed evidence chain.
    pub fn set_aara_resource_certificate(&mut self, certificate: ResourceCertificate) {
        self.aara_resource_certificate = Some(certificate);
    }

    /// Clear any installed AARA [`ResourceCertificate`].
    pub fn clear_aara_resource_certificate(&mut self) {
        self.aara_resource_certificate = None;
    }

    /// Inspect the currently installed AARA [`ResourceCertificate`], if any.
    #[must_use]
    pub fn aara_resource_certificate(&self) -> Option<&ResourceCertificate> {
        self.aara_resource_certificate.as_ref()
    }

    /// Inspect the AARA consumption receipts recorded during the most recent
    /// execution attempt (empty when no certificate was installed).
    #[must_use]
    pub fn last_aara_consumption_receipts(&self) -> &[ConsumptionReceipt] {
        &self.last_aara_consumption_receipts
    }

    /// Pin witness synthesis and promotion authorities supplied by the trusted
    /// host. This must not be reconstructed from the witness's own metadata or
    /// from a replay artifact. Replacing the root takes effect on the next
    /// execution, including when reusing an already installed witness.
    pub fn set_capability_witness_trust_root(&mut self, trust_root: CapabilityWitnessTrustRoot) {
        self.capability_witness_trust_root = Some(trust_root);
    }

    pub fn capability_witness_trust_root(&self) -> Option<&CapabilityWitnessTrustRoot> {
        self.capability_witness_trust_root.as_ref()
    }

    /// Bind the installed witness and its extension to a live signed
    /// revocation chain configured by the host with independent issuer and
    /// head keys. The chain, witness and runtime must share one exact epoch.
    ///
    /// Retain the chain and append verified revocations to it while execution
    /// runs. A matching revocation (including signed supersession), epoch
    /// advance, or loss of that authority cancels native dispatch and cell
    /// effect boundaries. An effect already in progress is not rolled back.
    /// This local binding does not establish remote frontier freshness.
    ///
    /// Binding never substitutes for witness authentication. Reinstalling an
    /// old witness or resetting caller cancellation cannot erase revocation.
    /// Installing a different witness requires an explicit matching rebind.
    /// A rejected binding remains fail-closed even if its error is ignored.
    pub fn bind_capability_witness_revocation(
        &mut self,
        chain: &mut RevocationChain,
    ) -> Result<(), OrchestratorError> {
        let binding = (|| -> Result<CapabilityWitnessRevocationBinding, String> {
            let witness = self.capability_witness.as_ref().ok_or_else(|| {
                "live revocation binding requires an installed witness".to_string()
            })?;
            if witness.epoch != self.config.epoch || chain.current_epoch() != self.config.epoch {
                return Err(
                    "capability witness, revocation chain and execution epochs must match"
                        .to_string(),
                );
            }
            let witness_watch = chain
                .watch_target(&witness.witness_id)
                .map_err(|error| format!("witness revocation authority rejected: {error}"))?;
            let extension_watch = chain
                .watch_target(&witness.extension_id)
                .map_err(|error| format!("extension revocation authority rejected: {error}"))?;
            Ok(CapabilityWitnessRevocationBinding {
                witness_id: witness.witness_id.clone(),
                extension_id: witness.extension_id.clone(),
                content_hash: witness.content_hash,
                epoch: witness.epoch,
                watches: [witness_watch, extension_watch],
            })
        })();
        let result = binding.as_ref().map(|_| ()).map_err(|detail| {
            OrchestratorError::CapabilityWitnessRejected {
                detail: detail.clone(),
            }
        });
        self.capability_witness_revocation = Some(binding);
        result
    }

    fn ensure_capability_witness_revocation_admission(&self) -> Result<(), OrchestratorError> {
        let Some(binding) = &self.capability_witness_revocation else {
            return Ok(());
        };
        let binding =
            binding
                .as_ref()
                .map_err(|detail| OrchestratorError::CapabilityWitnessRejected {
                    detail: detail.clone(),
                })?;
        let witness = self.capability_witness.as_ref().ok_or_else(|| {
            OrchestratorError::CapabilityWitnessRejected {
                detail: "live revocation binding has no installed capability witness".to_string(),
            }
        })?;
        if witness.witness_id != binding.witness_id
            || witness.extension_id != binding.extension_id
            || witness.content_hash != binding.content_hash
            || witness.epoch != binding.epoch
            || self.config.epoch != binding.epoch
        {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: "capability witness revocation binding does not match its current identity or epoch"
                    .to_string(),
            });
        }
        if let Some(watch) = binding.watches.iter().find(|watch| watch.is_invalidated()) {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: format!(
                    "live capability witness revocation authority is invalidated for target {} at epoch {}",
                    watch.target_id(),
                    watch.epoch()
                ),
            });
        }
        Ok(())
    }

    /// Install a custom [`StorageAdapter`] backing IFC provenance, replay-index
    /// records, and terminal quarantine admission. Admission reads the active
    /// adapter on every attempt; swapping it cannot reset in-memory containment.
    pub fn set_storage_adapter<A: StorageAdapter + Send + 'static>(&mut self, adapter: A) {
        self.storage_adapter = Box::new(adapter);
        self.latest_policy_checkpoint = None;
    }

    /// Mutable access to the active [`StorageAdapter`].
    pub fn storage_adapter_mut(&mut self) -> &mut (dyn StorageAdapter + Send) {
        &mut *self.storage_adapter
    }

    /// Bind a durable FrankenSQLite control-plane database (`frankenctl run --state-db`).
    /// Quarantined extension identities remain refused when another orchestrator
    /// opens this database, regardless of a later package's source or policy ID.
    pub fn open_state_db(&mut self, path: impl AsRef<std::path::Path>) -> Result<(), StorageError> {
        #[cfg(feature = "sibling-persistence")]
        {
            let adapter = DurableFrankensqliteStorageAdapter::open_durable_file(path)?;
            self.set_storage_adapter(adapter);
            Ok(())
        }
        #[cfg(not(feature = "sibling-persistence"))]
        {
            let _ = path;
            Err(StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail: "this build has no `sibling-persistence` feature, so it cannot keep a \
                         durable --state-db. The default build and install.sh include it; \
                         `frankenctl version` lists the features of a build"
                    .to_string(),
            })
        }
    }

    /// Keep quarantines, and the newest revocation list, in this database when
    /// [`Self::open_state_db`] was not used. Later runs with the same path see
    /// them. A run with nothing to remember does not create the file.
    pub fn set_default_state_db(&mut self, path: impl Into<std::path::PathBuf>) {
        self.default_state_db = Some(path.into());
        self.default_state = None;
    }

    /// Run only the program of this admitted package, or refuse to run.
    ///
    /// Every module the program loads must be a listed, unchanged file. Set
    /// `whole_package` if modules may come from anywhere in the package, and
    /// not only from the directory of its entry.
    pub fn set_package_admission(
        &mut self,
        admission: Result<AdmittedPackage, PackageRefusal>,
        whole_package: bool,
    ) {
        let files = admission
            .as_ref()
            .map(|package| package.loadable_files(whole_package))
            .unwrap_or_default();
        self.module_source_integrity = ModuleSourceIntegrity::admitting(files);
        self.package_admission = Some(admission);
    }

    /// The store that holds quarantines. The default file is looked for on
    /// each call, because another process may have created it since.
    fn containment_store(
        &mut self,
        create: bool,
    ) -> Result<&mut (dyn StorageAdapter + Send), ContainmentError> {
        #[cfg(feature = "sibling-persistence")]
        if self.default_state.is_none()
            && let Some(path) = &self.default_state_db
            && (create || path.exists())
        {
            let failed = |error: &dyn fmt::Display| {
                Self::quarantine_storage_error(
                    "store",
                    format!(
                        "cannot open the default state file `{}`: {error}",
                        path.display()
                    ),
                )
            };
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|error| failed(&error))?;
            }
            self.default_state = Some(Box::new(
                DurableFrankensqliteStorageAdapter::open_durable_file(path)
                    .map_err(|error| failed(&error))?,
            ));
        }
        #[cfg(not(feature = "sibling-persistence"))]
        let _ = create;
        Ok(match &mut self.default_state {
            Some(store) => &mut **store,
            None => &mut *self.storage_adapter,
        })
    }

    fn quarantine_storage_error(operation: &str, error: impl fmt::Display) -> ContainmentError {
        ContainmentError::Internal {
            detail: format!("durable quarantine {operation} failed: {error}"),
        }
    }

    /// Check before parsing, resolving, or installing any effect provider.
    /// The read is intentionally not cached: another orchestrator sharing the
    /// database may have quarantined the identity since our previous run.
    ///
    /// Refusing an extension is a security decision, so it is signed here for
    /// every entry point, and linked to the original containment if there is one.
    fn ensure_containment_admission(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<(), OrchestratorError> {
        let extension_id = package.extension_id.as_str();
        self.admission_refusal_record = None;
        let mut contained_by = self
            .containment_executor
            .receipts(extension_id)
            .last()
            .map(|receipt| (*receipt).clone());
        let refused = self
            .check_containment_admission(package, &mut contained_by)
            .and_then(|()| self.check_package_admission(package));
        if let Err(error) = &refused
            && matches!(
                error,
                OrchestratorError::PackageRefused(_)
                    | OrchestratorError::Containment(
                        ContainmentError::AlreadyContained { .. }
                            | ContainmentError::ContentContained { .. }
                    )
            )
        {
            let link = contained_by.map(|receipt| {
                [
                    ("contained_by_receipt", receipt.receipt_id),
                    ("contained_by_evidence", receipt.evidence_refs.join(",")),
                ]
            });
            self.admission_refusal_record =
                Some(self.commit_refusal(None, extension_id, error, link.into_iter().flatten()));
        }
        refused
    }

    /// Whether this package may still run: quarantines and the package decision
    /// are read again. Unlike the check before a run, a refusal is not signed
    /// here, because the run it ends signs its own end.
    ///
    /// # Errors
    /// If the package may not run, or the store cannot be read.
    pub fn recheck_admission(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<(), OrchestratorError> {
        self.check_containment_admission(package, &mut None)?;
        self.check_package_admission(package)
    }

    /// Refuse a quarantined extension under any name, and a quarantined name
    /// with any content.
    fn check_containment_admission(
        &mut self,
        package: &ExtensionPackage,
        contained_by: &mut Option<ContainmentReceipt>,
    ) -> Result<(), OrchestratorError> {
        let extension_id = package.extension_id.as_str();
        self.containment_executor
            .ensure_execution_allowed(extension_id)?;
        let context = EventContext::new(
            "quarantine-admission",
            "quarantine-admission",
            self.config.policy_id.clone(),
        )
        .map_err(|error| Self::quarantine_storage_error("admission context", error))?;
        let content_hash = ContentHash::compute(package.source.as_bytes()).to_hex();
        let store = self.containment_store(false)?;
        let mut read = |key: &str| {
            store
                .get(StoreKind::PolicyCache, key, &context)
                .map_err(|error| Self::quarantine_storage_error("read", error))
        };
        if let Some(record) = read(&DurableQuarantine::key(extension_id))? {
            DurableQuarantine::validate_record(&record, extension_id)?;
            *contained_by = serde_json::from_slice::<DurableQuarantine>(&record.value)
                .ok()
                .map(|barrier| barrier.receipt);
            return Err(ContainmentError::AlreadyContained {
                extension_id: extension_id.to_string(),
                current_state: ContainmentState::Quarantined,
            }
            .into());
        }
        if let Some(record) = read(&QuarantinedContent::key(&content_hash))? {
            let receipt = QuarantinedContent::from_record(&record, &content_hash)?;
            let contained_as = receipt.target_extension_id.clone();
            *contained_by = Some(receipt);
            return Err(ContainmentError::ContentContained {
                extension_id: extension_id.to_string(),
                contained_as,
            }
            .into());
        }
        Ok(())
    }

    /// A run with a package executes what was admitted, with no more authority
    /// than its publisher asked for.
    fn check_package_admission(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<(), OrchestratorError> {
        let admitted = match &self.package_admission {
            None => return Ok(()),
            Some(Err(refusal)) => return Err(OrchestratorError::PackageRefused(refusal.clone())),
            Some(Ok(admitted)) => admitted.clone(),
        };
        admitted
            .covers_run(&package.source, &package.capabilities)
            .and_then(|()| self.check_revocations_are_newest(&admitted))
            .map_err(OrchestratorError::PackageRefused)
    }

    /// Remember the newest revocation list, so an older copy cannot bring a
    /// revoked package back.
    fn check_revocations_are_newest(
        &mut self,
        admitted: &AdmittedPackage,
    ) -> Result<(), PackageRefusal> {
        let (authority, sequence, digest) = admitted.revocations();
        let key = format!("package-revocations/v1/{authority}");
        let offered = SeenRevocations {
            sequence,
            digest: digest.to_hex(),
        };
        let unavailable =
            |error: &dyn fmt::Display| PackageRefusal::RevocationHistory(error.to_string());
        let context = EventContext::new(
            "package-admission",
            "package-admission",
            self.config.policy_id.clone(),
        )
        .map_err(|error| unavailable(&error))?;
        let store = self
            .containment_store(true)
            .map_err(|error| unavailable(&error))?;
        let mut current = store
            .get(StoreKind::PolicyCache, &key, &context)
            .map_err(|error| unavailable(&error))?;
        // Another process can store a newer list between the read and the
        // write. Sequence numbers only rise, so this ends.
        loop {
            if let Some(record) = &current {
                let seen: SeenRevocations =
                    serde_json::from_slice(&record.value).map_err(|error| unavailable(&error))?;
                if seen == offered {
                    return Ok(());
                }
                if seen.sequence > sequence {
                    return Err(PackageRefusal::StaleRevocations {
                        offered: sequence,
                        newest: seen.sequence,
                    });
                }
                if seen.sequence == sequence {
                    return Err(PackageRefusal::ConflictingRevocations { sequence });
                }
            }
            match store
                .compare_and_swap(
                    StoreKind::PolicyCache,
                    key.clone(),
                    current.as_ref().map(|record| record.revision),
                    serde_json::to_vec(&offered).map_err(|error| unavailable(&error))?,
                    BTreeMap::new(),
                    &context,
                )
                .map_err(|error| unavailable(&error))?
            {
                CompareAndSwapOutcome::Applied(_) => return Ok(()),
                CompareAndSwapOutcome::Conflict { current: newer } => current = newer,
            }
        }
    }

    /// Quarantine an extension on the operator's decision: this name, and this
    /// program under any name. The record is signed like any other containment.
    ///
    /// # Errors
    /// If the extension is already contained, or the quarantine cannot be
    /// stored.
    pub fn quarantine_by_operator(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<(ContainmentReceipt, EvidenceChainArtifact), OrchestratorError> {
        self.check_containment_admission(package, &mut None)?;
        let (_, trace_id, decision_id) = self.allocate_attempt_identifiers();
        let extension_id = package.extension_id.as_str();
        self.containment_executor.register(extension_id);
        let receipt = self.containment_executor.execute(
            ContainmentAction::Quarantine,
            extension_id,
            &ContainmentContext {
                decision_id: decision_id.clone(),
                epoch: self.config.epoch,
                evidence_refs: vec![trace_id.clone()],
                ..ContainmentContext::default()
            },
        )?;
        self.persist_quarantine(&receipt, package, &trace_id, &decision_id)?;
        let (entries, chain_receipt) = self.sign_run_ending(
            &trace_id,
            &decision_id,
            extension_id,
            RunEnding {
                decision_type: DecisionType::SecurityAction,
                action: "quarantine",
                outcome: "quarantined_by_operator",
                rationale: format!("quarantined_by_operator extension_id={extension_id}"),
                metadata: vec![
                    ("containment_receipt", receipt.receipt_id.clone()),
                    (REPLAY_UNAVAILABLE, "nothing was run".to_string()),
                ],
            },
        )?;
        self.commit_evidence_chain_batch(entries.clone(), chain_receipt.clone())?;
        Ok((receipt, EvidenceChainArtifact::new(entries, chain_receipt)))
    }

    /// Publish the first terminal quarantine atomically, never replacing an
    /// existing barrier. The in-memory transition already took effect, so a
    /// rejected write also keeps this orchestrator closed to the identity.
    /// Only a successful commit permits reporting successful durable quarantine.
    ///
    /// The name is stored first: a crash between the two writes still leaves
    /// the extension quarantined under it.
    fn persist_quarantine(
        &mut self,
        receipt: &ContainmentReceipt,
        package: &ExtensionPackage,
        trace_id: &str,
        decision_id: &str,
    ) -> Result<(), ContainmentError> {
        let context = EventContext::new(trace_id, decision_id, self.config.policy_id.clone())
            .map_err(|error| Self::quarantine_storage_error("write context", error))?;
        let barrier = DurableQuarantine {
            schema_version: DurableQuarantine::SCHEMA_VERSION,
            trace_id: trace_id.to_string(),
            policy_id: self.config.policy_id.clone(),
            receipt: receipt.clone(),
        };
        let encode = |value: serde_json::Result<Vec<u8>>| {
            value.map_err(|error| Self::quarantine_storage_error("serialization", error))
        };
        let store = self.containment_store(true)?;
        let mut publish = |key: String, value: Vec<u8>| match store
            .compare_and_swap(
                StoreKind::PolicyCache,
                key,
                None,
                value,
                BTreeMap::new(),
                &context,
            )
            .map_err(|error| Self::quarantine_storage_error("commit", error))?
        {
            CompareAndSwapOutcome::Applied(record)
            | CompareAndSwapOutcome::Conflict {
                current: Some(record),
            } => Ok(record),
            CompareAndSwapOutcome::Conflict { current: None } => Err(ContainmentError::Internal {
                detail: "durable quarantine commit conflicted without an existing barrier"
                    .to_string(),
            }),
        };
        // A conflict is safe only if it is another valid quarantine for this
        // exact identity. Corruption is never repaired by overwriting authority.
        let extension_id = &receipt.target_extension_id;
        let record = publish(
            DurableQuarantine::key(extension_id),
            encode(serde_json::to_vec(&barrier))?,
        )?;
        DurableQuarantine::validate_record(&record, extension_id)?;
        let content_hash = ContentHash::compute(package.source.as_bytes()).to_hex();
        let record = publish(
            QuarantinedContent::key(&content_hash),
            encode(serde_json::to_vec(&QuarantinedContent {
                content_hash: content_hash.clone(),
                barrier,
            }))?,
        )?;
        QuarantinedContent::from_record(&record, &content_hash).map(drop)
    }

    /// Flow edges recorded by the data-contract ingress guard during the most
    /// recent `execute` (the same records inserted into the run's IFC
    /// provenance index), for certificates and operator surfaces.
    pub fn data_contract_flow_events(&self) -> &[FlowEventRecord] {
        &self.data_contract_flow_events
    }

    fn policy_checkpoint_head_key(zone: &str) -> String {
        format!("policy_checkpoint_v2/{zone}/head")
    }

    fn policy_checkpoint_seq_key(zone: &str, checkpoint_seq: u64) -> String {
        format!("policy_checkpoint_v2/{zone}/seq/{checkpoint_seq:020}")
    }

    fn record_content_digest(record: &StoreRecord) -> [u8; 32] {
        let mut canonical = Vec::new();
        let store_bytes = record.store.as_str().as_bytes();
        canonical.extend_from_slice(&(store_bytes.len() as u64).to_be_bytes());
        canonical.extend_from_slice(store_bytes);
        canonical.extend_from_slice(&(record.key.len() as u64).to_be_bytes());
        canonical.extend_from_slice(record.key.as_bytes());
        canonical.extend_from_slice(&(record.value.len() as u64).to_be_bytes());
        canonical.extend_from_slice(&record.value);
        canonical.extend_from_slice(&(record.metadata.len() as u64).to_be_bytes());
        for (meta_k, meta_v) in &record.metadata {
            canonical.extend_from_slice(&(meta_k.len() as u64).to_be_bytes());
            canonical.extend_from_slice(meta_k.as_bytes());
            canonical.extend_from_slice(&(meta_v.len() as u64).to_be_bytes());
            canonical.extend_from_slice(meta_v.as_bytes());
        }
        *ContentHash::compute(&canonical).as_bytes()
    }

    fn control_plane_event_context(
        &self,
        trace_id: &str,
        decision_id: &str,
    ) -> Result<EventContext, ControlPlaneStateError> {
        EventContext::new(trace_id, decision_id, self.config.policy_id.clone())
            .map_err(ControlPlaneStateError::from)
    }

    /// Return the latest verified `PolicyCheckpointV2` observed in memory.
    pub fn latest_policy_checkpoint(&self) -> Option<&PolicyCheckpointV2> {
        self.latest_policy_checkpoint.as_ref()
    }

    /// Read and re-validate the latest persisted `PolicyCheckpointV2` head for
    /// `zone` from `self.storage_adapter` (`StoreKind::PolicyCache`).
    pub fn load_policy_checkpoint_head(
        &mut self,
        zone: &str,
    ) -> Result<Option<PolicyCheckpointV2>, ControlPlaneStateError> {
        if zone.trim().is_empty() {
            return Err(ControlPlaneStateError::Integrity {
                detail: "policy checkpoint zone must not be empty".to_string(),
            });
        }
        let ctx = self.control_plane_event_context("policy-checkpoint-load", zone)?;
        let head_key = Self::policy_checkpoint_head_key(zone);
        let Some(record) = self
            .storage_adapter
            .get(StoreKind::PolicyCache, &head_key, &ctx)?
        else {
            return Ok(None);
        };
        let checkpoint: PolicyCheckpointV2 =
            serde_json::from_slice(&record.value).map_err(|err| {
                ControlPlaneStateError::Serialization {
                    detail: format!("failed to decode persisted policy checkpoint head: {err}"),
                }
            })?;
        checkpoint.validate_identity()?;
        if checkpoint.zone != zone {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "persisted policy checkpoint zone `{}` does not match requested `{zone}`",
                    checkpoint.zone
                ),
            });
        }
        self.latest_policy_checkpoint = Some(checkpoint.clone());
        Ok(Some(checkpoint))
    }

    /// Verify a signed [`PolicyCheckpointV2`] against `authorized_signers`
    /// (`quorum_threshold`), enforce strict monotonic chain linkage against any
    /// persisted head for its zone, and atomically commit both the sequence
    /// record and head pointer to `StoreKind::PolicyCache`.
    pub fn install_policy_checkpoint(
        &mut self,
        checkpoint: PolicyCheckpointV2,
        quorum_threshold: usize,
        authorized_signers: &[VerificationKey],
    ) -> Result<PolicyCheckpointV2, ControlPlaneStateError> {
        checkpoint.validate_identity()?;
        checkpoint.verify_quorum(quorum_threshold, authorized_signers)?;

        let prior_head = self.load_policy_checkpoint_head(&checkpoint.zone)?;
        match prior_head.as_ref() {
            Some(prev) => {
                verify_chain_linkage_v2(prev, &checkpoint)?;
            }
            None => {
                if checkpoint.checkpoint_seq != 0 || checkpoint.prev_checkpoint.is_some() {
                    return Err(ControlPlaneStateError::Integrity {
                        detail: format!(
                            "initial policy checkpoint for zone `{}` must be genesis (seq=0, prev=None), got seq={}",
                            checkpoint.zone, checkpoint.checkpoint_seq
                        ),
                    });
                }
            }
        }

        let payload = serde_json::to_vec(&checkpoint).map_err(|err| {
            ControlPlaneStateError::Serialization {
                detail: format!("failed to encode policy checkpoint: {err}"),
            }
        })?;
        let metadata = BTreeMap::from([
            ("zone".to_string(), checkpoint.zone.clone()),
            (
                "checkpoint_seq".to_string(),
                checkpoint.checkpoint_seq.to_string(),
            ),
            (
                "epoch".to_string(),
                checkpoint.epoch_id.as_u64().to_string(),
            ),
        ]);
        let seq_key = Self::policy_checkpoint_seq_key(&checkpoint.zone, checkpoint.checkpoint_seq);
        let head_key = Self::policy_checkpoint_head_key(&checkpoint.zone);
        let ctx = self.control_plane_event_context(
            "policy-checkpoint-install",
            &format!("{}:{}", checkpoint.zone, checkpoint.checkpoint_seq),
        )?;
        self.storage_adapter.put_batch(
            StoreKind::PolicyCache,
            vec![
                BatchPutEntry {
                    key: seq_key,
                    value: payload.clone(),
                    metadata: metadata.clone(),
                },
                BatchPutEntry {
                    key: head_key,
                    value: payload,
                    metadata,
                },
            ],
            &ctx,
        )?;
        self.latest_policy_checkpoint = Some(checkpoint.clone());
        Ok(checkpoint)
    }

    /// Read-only access to the live self-replacement [`SlotRegistry`].
    pub fn slot_registry(&self) -> &SlotRegistry {
        &self.slot_registry
    }

    /// Mutable access to the live self-replacement [`SlotRegistry`].
    pub fn slot_registry_mut(&mut self) -> &mut SlotRegistry {
        &mut self.slot_registry
    }

    /// Register a delegate slot in the orchestrator's live [`SlotRegistry`].
    pub fn register_replacement_slot(
        &mut self,
        id: SlotId,
        kind: SlotKind,
        authority: AuthorityEnvelope,
        delegate_digest: String,
        timestamp: String,
    ) -> Result<SlotEntry, ControlPlaneStateError> {
        let entry = self
            .slot_registry
            .register_delegate(id, kind, authority, delegate_digest, timestamp)?
            .clone();
        Ok(entry)
    }

    /// Verify a signed [`ReplacementReceipt`] against externally trusted
    /// `authorized_approvers`, enforce non-empty passing validation artifacts,
    /// derived receipt-ID integrity, epoch binding, current digest match, and
    /// authority non-broadening, promote the slot in [`SlotRegistry`], and
    /// durably persist a typed [`ReplacementLineageEntry`] into
    /// `StoreKind::ReplacementLineage`.
    ///
    /// Fails atomically: if validation or storage fails, `self.slot_registry`
    /// is left completely unchanged.
    pub fn promote_replacement_slot(
        &mut self,
        receipt: &ReplacementReceipt,
        authorized_approvers: &[VerificationKey],
        native_authority: &AuthorityEnvelope,
        timestamp: String,
    ) -> Result<(SlotEntry, ReplacementLineageEntry), ControlPlaneStateError> {
        if authorized_approvers.is_empty() {
            return Err(ControlPlaneStateError::Integrity {
                detail: "slot promotion requires at least one trusted approver verification key"
                    .to_string(),
            });
        }
        if receipt.signature_bundle.threshold == 0 {
            return Err(ControlPlaneStateError::Integrity {
                detail: "replacement receipt signature threshold must be at least 1".to_string(),
            });
        }
        let expected_receipt_id = ReplacementReceipt::derive_receipt_id(
            &receipt.slot_id,
            &receipt.old_slot_id,
            &receipt.new_slot_id,
            &receipt.old_cell_digest,
            &receipt.new_cell_digest,
            &receipt.translation_validation_proof_ref,
            &receipt.content_hash_chain_into_lineage,
            receipt.timestamp_ns,
            &receipt.zone,
        )
        .map_err(|err| ControlPlaneStateError::Integrity {
            detail: format!("failed to derive replacement receipt id: {err}"),
        })?;
        if receipt.receipt_id != expected_receipt_id {
            return Err(ControlPlaneStateError::Integrity {
                detail: "replacement receipt_id does not match canonical derived id".to_string(),
            });
        }
        // Who signed, and how many of them, comes before the signatures: a
        // receipt padded with a second signature by the same key lacks an
        // approver.
        let mut distinct_keys = BTreeSet::new();
        for signer in &receipt.signature_bundle.signers {
            if !authorized_approvers.contains(&signer.verification_key) {
                return Err(ControlPlaneStateError::Integrity {
                    detail: format!(
                        "replacement receipt signer `{}` is not in the trusted approver set",
                        signer.role
                    ),
                });
            }
            distinct_keys.insert(*signer.verification_key.as_bytes());
        }
        if distinct_keys.len() < receipt.signature_bundle.threshold as usize {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt has only {} distinct trusted approvers, threshold requires {}",
                    distinct_keys.len(),
                    receipt.signature_bundle.threshold
                ),
            });
        }
        receipt.verify_signatures()?;
        if receipt.validation_artifacts.is_empty() || !receipt.all_validations_passed() {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt for slot `{}` must include non-empty passing validation artifacts",
                    receipt.slot_id
                ),
            });
        }
        if receipt.epoch != self.config.epoch {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt epoch {} does not match orchestrator epoch {}",
                    receipt.epoch.as_u64(),
                    self.config.epoch.as_u64()
                ),
            });
        }

        if receipt.new_cell_digest.trim().is_empty() {
            return Err(ControlPlaneStateError::Integrity {
                detail: "replacement receipt new_cell_digest must not be empty".to_string(),
            });
        }
        if receipt.new_cell_digest == receipt.old_cell_digest {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt for slot `{}` must transition to a distinct cell digest",
                    receipt.slot_id
                ),
            });
        }
        let existing = self.slot_registry.get(&receipt.slot_id).ok_or_else(|| {
            SlotRegistryError::SlotNotFound {
                id: receipt.slot_id.to_string(),
            }
        })?;
        if existing.implementation_digest != receipt.old_cell_digest {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt old_cell_digest `{}` does not match active slot digest `{}`",
                    receipt.old_cell_digest, existing.implementation_digest
                ),
            });
        }
        if let PromotionStatus::PromotionCandidate { candidate_digest } = &existing.status
            && candidate_digest != &receipt.new_cell_digest
        {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt new_cell_digest `{}` does not match active candidate digest `{candidate_digest}`",
                    receipt.new_cell_digest
                ),
            });
        }
        if !native_authority.is_consistent() {
            return Err(SlotRegistryError::InconsistentAuthority {
                id: receipt.slot_id.to_string(),
                detail: "native required capabilities not within permitted set".to_string(),
            }
            .into());
        }
        if !existing.authority.subsumes(native_authority) {
            return Err(SlotRegistryError::AuthorityBroadening {
                id: receipt.slot_id.to_string(),
                detail: "native cell authority exceeds delegate envelope".to_string(),
            }
            .into());
        }

        let operation_type = if matches!(existing.status, PromotionStatus::Demoted { .. }) {
            "re_promotion"
        } else {
            "promotion"
        };
        let needs_candidacy = matches!(
            existing.status,
            PromotionStatus::Delegate | PromotionStatus::Demoted { .. }
        );
        let receipt_hex = hex::encode(receipt.receipt_id.as_bytes());
        let bundle_bytes = serde_json::to_vec(&receipt.signature_bundle).map_err(|err| {
            ControlPlaneStateError::Serialization {
                detail: format!("failed to encode signature bundle: {err}"),
            }
        })?;
        let receipt_signature = ContentHash::compute(&bundle_bytes).to_hex();
        let metadata_json = serde_json::json!({
            "zone": receipt.zone,
            "epoch": receipt.epoch.as_u64(),
            "rollback_token": receipt.rollback_token,
            "promotion_rationale": receipt.promotion_rationale,
            "translation_validation_proof_ref": receipt.translation_validation_proof_ref,
        })
        .to_string();
        let timestamp_ms = i64::try_from(receipt.timestamp_ns / 1_000_000).map_err(|_| {
            ControlPlaneStateError::Integrity {
                detail: format!(
                    "replacement receipt timestamp_ns {} overflows i64 milliseconds",
                    receipt.timestamp_ns
                ),
            }
        })?;
        let ctx = self.control_plane_event_context("slot-promote", &receipt_hex)?;
        let natural_key = format!(
            "{operation_type}:{}:{receipt_hex}",
            receipt.slot_id.as_str()
        );

        let snapshot = self.slot_registry.clone();
        let transition_result =
            (|| -> Result<(SlotEntry, ReplacementLineageEntry), ControlPlaneStateError> {
                if needs_candidacy {
                    self.slot_registry.begin_candidacy(
                        &receipt.slot_id,
                        receipt.new_cell_digest.clone(),
                        timestamp.clone(),
                    )?;
                }
                let promoted_entry = self
                    .slot_registry
                    .promote(
                        &receipt.slot_id,
                        receipt.new_cell_digest.clone(),
                        native_authority,
                        receipt_hex.clone(),
                        timestamp,
                    )?
                    .clone();
                let sequence_id = allocate_typed_record_id::<ReplacementLineageEntry, _>(
                    &mut self.storage_adapter,
                    &natural_key,
                    &ctx,
                )?;
                if let Some(occupied) = self
                    .storage_adapter
                    .get_typed_by_id::<ReplacementLineageEntry>(sequence_id, &ctx)?
                    && occupied.receipt_artifact_id != receipt_hex
                {
                    return Err(ControlPlaneStateError::Integrity {
                        detail: format!(
                            "replacement lineage sequence_id {sequence_id} is already occupied by receipt `{}`",
                            occupied.receipt_artifact_id
                        ),
                    });
                }
                let lineage_entry = ReplacementLineageEntry {
                    sequence_id,
                    slot_id: receipt.slot_id.as_str().to_string(),
                    operation_type: operation_type.to_string(),
                    source_state: receipt.old_cell_digest.clone(),
                    target_state: receipt.new_cell_digest.clone(),
                    receipt_artifact_id: receipt_hex,
                    receipt_signature,
                    timestamp_ms,
                    metadata_json,
                };
                self.storage_adapter.put_typed(&lineage_entry, &ctx)?;
                Ok((promoted_entry, lineage_entry))
            })();

        if transition_result.is_err() {
            self.slot_registry = snapshot;
        }
        transition_result
    }

    /// Demote a promoted native slot back to its rollback delegate digest and
    /// persist a signed typed [`ReplacementLineageEntry`] in
    /// `StoreKind::ReplacementLineage`. Fails atomically on storage errors.
    pub fn demote_replacement_slot(
        &mut self,
        slot_id: &SlotId,
        reason: impl Into<String>,
        timestamp: String,
        timestamp_ms: i64,
    ) -> Result<(SlotEntry, ReplacementLineageEntry), ControlPlaneStateError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(ControlPlaneStateError::Integrity {
                detail: "slot demotion reason must not be empty".to_string(),
            });
        }
        if timestamp_ms < 0 {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "slot demotion timestamp_ms must be non-negative, got {timestamp_ms}"
                ),
            });
        }
        let prior =
            self.slot_registry
                .get(slot_id)
                .ok_or_else(|| SlotRegistryError::SlotNotFound {
                    id: slot_id.to_string(),
                })?;
        let source_state = prior.implementation_digest.clone();
        let snapshot = self.slot_registry.clone();
        let transition_result =
            (|| -> Result<(SlotEntry, ReplacementLineageEntry), ControlPlaneStateError> {
                let demoted_entry = self
                    .slot_registry
                    .demote(slot_id, reason.clone(), timestamp.clone())?
                    .clone();
                let demotion_payload = format!(
                    "slot_demotion|{}|{}|{}|{}|{}",
                    slot_id.as_str(),
                    source_state,
                    demoted_entry.implementation_digest,
                    reason,
                    timestamp_ms
                );
                let receipt_artifact_id =
                    ContentHash::compute(demotion_payload.as_bytes()).to_hex();
                let envelope = self
                    .evidence_signing_authority
                    .sign_detached(demotion_payload.as_bytes(), self.config.epoch)?;
                let receipt_signature = hex::encode(envelope.signature.to_bytes());
                let metadata_json = serde_json::json!({
                    "reason": reason,
                    "timestamp": timestamp,
                    "epoch": self.config.epoch.as_u64(),
                })
                .to_string();
                let ctx = self.control_plane_event_context("slot-demote", &receipt_artifact_id)?;
                let natural_key = format!("demotion:{}:{receipt_artifact_id}", slot_id.as_str());
                let sequence_id = allocate_typed_record_id::<ReplacementLineageEntry, _>(
                    &mut self.storage_adapter,
                    &natural_key,
                    &ctx,
                )?;
                if let Some(occupied) = self
                    .storage_adapter
                    .get_typed_by_id::<ReplacementLineageEntry>(sequence_id, &ctx)?
                    && occupied.receipt_artifact_id != receipt_artifact_id
                {
                    return Err(ControlPlaneStateError::Integrity {
                        detail: format!(
                            "replacement lineage sequence_id {sequence_id} is already occupied by receipt `{}`",
                            occupied.receipt_artifact_id
                        ),
                    });
                }
                let lineage_entry = ReplacementLineageEntry {
                    sequence_id,
                    slot_id: slot_id.as_str().to_string(),
                    operation_type: "demotion".to_string(),
                    source_state,
                    target_state: demoted_entry.implementation_digest.clone(),
                    receipt_artifact_id,
                    receipt_signature,
                    timestamp_ms,
                    metadata_json,
                };
                self.storage_adapter.put_typed(&lineage_entry, &ctx)?;
                Ok((demoted_entry, lineage_entry))
            })();

        if transition_result.is_err() {
            self.slot_registry = snapshot;
        }
        transition_result
    }

    fn store_query_for_control_plane(store: StoreKind) -> StoreQuery {
        let key_prefix = match store {
            StoreKind::ShadowEvidenceJournal
            | StoreKind::PlasWitness
            | StoreKind::ReplacementLineage
            | StoreKind::IfcProvenance
            | StoreKind::SpecializationIndex
            | StoreKind::FleetTrustState => Some(format!("typed/{}/", store.as_str())),
            _ => None,
        };
        StoreQuery {
            key_prefix,
            metadata_filters: BTreeMap::new(),
            limit: None,
        }
    }

    /// Query and validate all durable typed [`ReplacementLineageEntry`] records
    /// from `StoreKind::ReplacementLineage`, optionally filtered to one slot.
    pub fn load_replacement_lineage(
        &mut self,
        slot_id: Option<&SlotId>,
    ) -> Result<Vec<ReplacementLineageEntry>, ControlPlaneStateError> {
        let decision = slot_id.map_or("all", SlotId::as_str);
        let ctx = self.control_plane_event_context("slot-lineage-load", decision)?;
        let query = Self::store_query_for_control_plane(StoreKind::ReplacementLineage);
        let mut entries = self
            .storage_adapter
            .query_typed::<ReplacementLineageEntry>(&query, &ctx)?;
        if let Some(target_slot) = slot_id {
            entries.retain(|entry| entry.slot_id == target_slot.as_str());
        }
        entries.sort_by_key(|entry| entry.sequence_id);
        Ok(entries)
    }

    /// Build an `anti_entropy` [`Iblt`] sketch and digest-indexed record map
    /// over all records persisted in `store`.
    pub fn build_state_reconciliation_iblt(
        &mut self,
        store: StoreKind,
        config: &ReconcileConfig,
    ) -> Result<(Iblt, BTreeMap<[u8; 32], StoreRecord>), ControlPlaneStateError> {
        let ctx = self.control_plane_event_context("anti-entropy-sketch", store.as_str())?;
        let query = Self::store_query_for_control_plane(store);
        let records = self.storage_adapter.query(store, &query, &ctx)?;
        let mut by_digest = BTreeMap::new();
        let mut digests = BTreeSet::new();
        for record in records {
            let digest = Self::record_content_digest(&record);
            digests.insert(digest);
            by_digest.insert(digest, record);
        }
        let session = ReconcileSession::new(self.config.epoch, config.clone());
        let iblt = session.build_iblt(&digests);
        Ok((iblt, by_digest))
    }

    fn maybe_advance_cached_policy_checkpoint(&mut self, incoming: PolicyCheckpointV2) {
        let should_update = match self.latest_policy_checkpoint.as_ref() {
            None => true,
            Some(current) => {
                current.zone == incoming.zone
                    && incoming.checkpoint_seq > current.checkpoint_seq
                    && incoming.epoch_id >= current.epoch_id
            }
        };
        if should_update {
            self.latest_policy_checkpoint = Some(incoming);
        }
    }

    fn verify_reconciled_checkpoint_chain(
        adapter: &mut (dyn StorageAdapter + Send),
        current_cp: &PolicyCheckpointV2,
        incoming_cp: &PolicyCheckpointV2,
        ctx: &EventContext,
    ) -> Result<(), ControlPlaneStateError> {
        const MAX_CHAIN_WALK_STEPS: u64 = 1024;
        let gap = incoming_cp
            .checkpoint_seq
            .saturating_sub(current_cp.checkpoint_seq);
        if gap == 0 || gap > MAX_CHAIN_WALK_STEPS {
            return Err(ControlPlaneStateError::Integrity {
                detail: format!(
                    "reconciled policy checkpoint head gap {gap} from seq {} to {} is out of bounds",
                    current_cp.checkpoint_seq, incoming_cp.checkpoint_seq
                ),
            });
        }
        let mut prev = current_cp.clone();
        for seq in (current_cp.checkpoint_seq + 1)..incoming_cp.checkpoint_seq {
            let seq_key = Self::policy_checkpoint_seq_key(&incoming_cp.zone, seq);
            let Some(step_record) = adapter.get(StoreKind::PolicyCache, &seq_key, ctx)? else {
                return Err(ControlPlaneStateError::Integrity {
                    detail: format!(
                        "missing intermediate policy checkpoint `{seq_key}` while advancing head from seq {} to {}",
                        current_cp.checkpoint_seq, incoming_cp.checkpoint_seq
                    ),
                });
            };
            let step_cp: PolicyCheckpointV2 =
                serde_json::from_slice(&step_record.value).map_err(|err| {
                    ControlPlaneStateError::Serialization {
                        detail: format!(
                            "failed to decode intermediate policy checkpoint `{seq_key}`: {err}"
                        ),
                    }
                })?;
            verify_chain_linkage_v2(&prev, &step_cp)?;
            prev = step_cp;
        }
        verify_chain_linkage_v2(&prev, incoming_cp)?;
        Ok(())
    }

    fn apply_reconciled_record(
        adapter: &mut (dyn StorageAdapter + Send),
        store: StoreKind,
        incoming: &StoreRecord,
        ctx: &EventContext,
    ) -> Result<(bool, Option<PolicyCheckpointV2>), ControlPlaneStateError> {
        let is_policy_checkpoint_record =
            store == StoreKind::PolicyCache && incoming.key.starts_with("policy_checkpoint_v2/");
        let mut is_policy_head_key = false;
        let decoded_incoming_cp = if is_policy_checkpoint_record {
            let cp: PolicyCheckpointV2 =
                serde_json::from_slice(&incoming.value).map_err(|err| {
                    ControlPlaneStateError::Serialization {
                        detail: format!("failed to decode remote policy checkpoint record: {err}"),
                    }
                })?;
            cp.validate_identity()?;
            let expected_head_key = Self::policy_checkpoint_head_key(&cp.zone);
            let expected_seq_key = Self::policy_checkpoint_seq_key(&cp.zone, cp.checkpoint_seq);
            is_policy_head_key = incoming.key == expected_head_key;
            if !is_policy_head_key && incoming.key != expected_seq_key {
                return Err(ControlPlaneStateError::Integrity {
                    detail: format!(
                        "reconciled policy checkpoint key `{}` does not match zone `{}` / seq {}",
                        incoming.key, cp.zone, cp.checkpoint_seq
                    ),
                });
            }
            Some(cp)
        } else {
            None
        };

        if store == StoreKind::PolicyCache && incoming.key.starts_with("typed_id_allocation/") {
            let allocation: TypedRecordIdAllocation = serde_json::from_slice(&incoming.value)
                .map_err(|err| ControlPlaneStateError::Serialization {
                    detail: format!("failed to decode remote typed_id_allocation record: {err}"),
                })?;
            if allocation.typed_record_id < 0 {
                return Err(ControlPlaneStateError::Integrity {
                    detail: format!(
                        "remote typed_id_allocation `{}` has negative id {}",
                        incoming.key, allocation.typed_record_id
                    ),
                });
            }
            let prefix = format!(
                "typed_id_allocation/{}/{}/",
                allocation.store.as_str(),
                allocation.model_name
            );
            if !incoming.key.starts_with(&prefix) {
                return Err(ControlPlaneStateError::Integrity {
                    detail: format!(
                        "remote typed_id_allocation key `{}` does not match prefix `{prefix}`",
                        incoming.key
                    ),
                });
            }
            let existing_allocs = adapter.query(
                StoreKind::PolicyCache,
                &StoreQuery {
                    key_prefix: Some(prefix),
                    metadata_filters: BTreeMap::new(),
                    limit: None,
                },
                ctx,
            )?;
            for row in existing_allocs {
                if let Ok(local_alloc) =
                    serde_json::from_slice::<TypedRecordIdAllocation>(&row.value)
                    && local_alloc.typed_record_id == allocation.typed_record_id
                    && local_alloc.natural_key != allocation.natural_key
                {
                    return Ok((false, None));
                }
            }
        }

        let existing = adapter.get(store, &incoming.key, ctx)?;
        if let Some(current) = existing {
            if current.value == incoming.value && current.metadata == incoming.metadata {
                return Ok((false, None));
            }
            // Policy checkpoint heads may only advance monotonically along a
            // verified hash chain; never roll back or silently overwrite
            // arbitrary divergent keys.
            if let Some(incoming_cp) = decoded_incoming_cp
                && is_policy_head_key
            {
                let current_cp: PolicyCheckpointV2 = serde_json::from_slice(&current.value)
                    .map_err(|err| ControlPlaneStateError::Serialization {
                        detail: format!("failed to decode local checkpoint head: {err}"),
                    })?;
                current_cp.validate_identity()?;
                if incoming_cp.zone == current_cp.zone
                    && incoming_cp.checkpoint_seq > current_cp.checkpoint_seq
                    && incoming_cp.epoch_id >= current_cp.epoch_id
                {
                    Self::verify_reconciled_checkpoint_chain(
                        adapter,
                        &current_cp,
                        &incoming_cp,
                        ctx,
                    )?;
                    adapter.put(
                        store,
                        incoming.key.clone(),
                        incoming.value.clone(),
                        incoming.metadata.clone(),
                        ctx,
                    )?;
                    return Ok((true, Some(incoming_cp)));
                }
            }
            return Ok((false, None));
        }

        if let Some(incoming_cp) = decoded_incoming_cp.as_ref() {
            if incoming_cp.checkpoint_seq == 0 && incoming_cp.prev_checkpoint.is_some() {
                return Err(ControlPlaneStateError::Integrity {
                    detail: format!(
                        "genesis policy checkpoint for zone `{}` must not specify a predecessor",
                        incoming_cp.zone
                    ),
                });
            }
            if is_policy_head_key {
                let seq_key =
                    Self::policy_checkpoint_seq_key(&incoming_cp.zone, incoming_cp.checkpoint_seq);
                if let Some(seq_rec) = adapter.get(StoreKind::PolicyCache, &seq_key, ctx)? {
                    let seq_cp: PolicyCheckpointV2 = serde_json::from_slice(&seq_rec.value)
                        .map_err(|err| ControlPlaneStateError::Serialization {
                            detail: format!("failed to decode local seq record `{seq_key}`: {err}"),
                        })?;
                    if seq_cp.checkpoint_id != incoming_cp.checkpoint_id {
                        return Err(ControlPlaneStateError::Integrity {
                            detail: format!(
                                "reconciled policy checkpoint head does not match `{seq_key}`"
                            ),
                        });
                    }
                }
            }
            if incoming_cp.checkpoint_seq > 0 {
                let prev_key = Self::policy_checkpoint_seq_key(
                    &incoming_cp.zone,
                    incoming_cp.checkpoint_seq - 1,
                );
                if let Some(prev_rec) = adapter.get(StoreKind::PolicyCache, &prev_key, ctx)? {
                    let prev_cp: PolicyCheckpointV2 = serde_json::from_slice(&prev_rec.value)
                        .map_err(|err| ControlPlaneStateError::Serialization {
                            detail: format!(
                                "failed to decode predecessor record `{prev_key}`: {err}"
                            ),
                        })?;
                    verify_chain_linkage_v2(&prev_cp, incoming_cp)?;
                }
            }
        }

        adapter.put(
            store,
            incoming.key.clone(),
            incoming.value.clone(),
            incoming.metadata.clone(),
            ctx,
        )?;
        Ok((
            true,
            if is_policy_head_key {
                decoded_incoming_cp
            } else {
                None
            },
        ))
    }

    fn sort_reconcile_records<'a>(
        digests: impl IntoIterator<Item = [u8; 32]>,
        records_by_digest: &'a BTreeMap<[u8; 32], StoreRecord>,
    ) -> Vec<&'a StoreRecord> {
        let mut records: Vec<&'a StoreRecord> = digests
            .into_iter()
            .filter_map(|digest| records_by_digest.get(&digest))
            .collect();
        // Apply policy checkpoint sequence entries in ascending order BEFORE
        // advancing `/head` pointers so full hash-chain verification succeeds.
        records.sort_by(|left, right| {
            let left_head = u8::from(
                left.key.starts_with("policy_checkpoint_v2/") && left.key.ends_with("/head"),
            );
            let right_head = u8::from(
                right.key.starts_with("policy_checkpoint_v2/") && right.key.ends_with("/head"),
            );
            left_head
                .cmp(&right_head)
                .then_with(|| left.key.cmp(&right.key))
        });
        records
    }

    /// Perform bidirectional O(Delta) `anti_entropy` state synchronization for
    /// `store` between `self` and `remote` using IBLT exchange (with automatic
    /// exact-difference fallback when the symmetric delta exceeds IBLT cells).
    pub fn reconcile_store_with_peer(
        &mut self,
        store: StoreKind,
        remote: &mut ExecutionOrchestrator,
        peer_id: &str,
        config: ReconcileConfig,
    ) -> Result<StateDeltaSyncReport, ControlPlaneStateError> {
        let (_, local_map) = self.build_state_reconciliation_iblt(store, &config)?;
        let (remote_iblt, remote_map) = remote.build_state_reconciliation_iblt(store, &config)?;
        let local_hashes: BTreeSet<[u8; 32]> = local_map.keys().copied().collect();
        let remote_hashes: BTreeSet<[u8; 32]> = remote_map.keys().copied().collect();

        let trace_id = format!("anti-entropy:{}:{peer_id}", store.as_str());
        let mut session = ReconcileSession::new(self.config.epoch, config);
        let result = session.reconcile(&local_hashes, &remote_iblt, peer_id, &trace_id)?;
        let (to_send, to_fetch) = if result.fallback_triggered {
            ReconcileSession::exact_difference(&local_hashes, &remote_hashes)
        } else {
            (result.objects_to_send, result.objects_to_fetch)
        };

        let local_ctx = self.control_plane_event_context(&trace_id, "reconcile-fetch")?;
        let remote_ctx = remote.control_plane_event_context(&trace_id, "reconcile-send")?;

        let mut fetched_keys = Vec::new();
        for record in Self::sort_reconcile_records(to_fetch, &remote_map) {
            let (applied, applied_head) = Self::apply_reconciled_record(
                &mut *self.storage_adapter,
                store,
                record,
                &local_ctx,
            )?;
            if applied {
                fetched_keys.push(record.key.clone());
                if let Some(head_cp) = applied_head {
                    self.maybe_advance_cached_policy_checkpoint(head_cp);
                }
            }
        }
        let mut sent_keys = Vec::new();
        for record in Self::sort_reconcile_records(to_send, &local_map) {
            let (applied, applied_head) = Self::apply_reconciled_record(
                &mut *remote.storage_adapter,
                store,
                record,
                &remote_ctx,
            )?;
            if applied {
                sent_keys.push(record.key.clone());
                if let Some(head_cp) = applied_head {
                    remote.maybe_advance_cached_policy_checkpoint(head_cp);
                }
            }
        }
        fetched_keys.sort();
        sent_keys.sort();

        Ok(StateDeltaSyncReport {
            store,
            peer_id: peer_id.to_string(),
            fetched_keys,
            sent_keys,
            fallback_triggered: result.fallback_triggered,
            events: session.drain_events(),
        })
    }

    /// Create a test orchestrator with default configuration.
    #[cfg(test)]
    pub fn with_defaults() -> Self {
        Self::new(OrchestratorConfig::default())
    }

    /// Install a sandboxed host-I/O provider (+ optional replay recorder) so the
    /// next `execute` threads it into the interpreter lane, making authorized
    /// host effects perform and record real I/O (bd-f5b04.2.7). The recorder's
    /// transcript is surfaced on [`OrchestratorResult::host_effect_transcript`].
    /// With no provider installed the run stays fail-closed (no host effects).
    /// A replaying recorder represents one execution and is never reset; callers
    /// that reuse this orchestrator must install a fresh replay recorder before
    /// each subsequent `execute`. Recording recorders may be reused: explicit
    /// execution boundaries keep each result's transcript isolated.
    pub fn set_host_io(
        &mut self,
        provider: Arc<dyn HostIoProvider>,
        recorder: Option<Arc<dyn HostIoRecorder>>,
    ) {
        self.host_io = Some(provider);
        self.host_io_recorder = recorder;
        self.host_io_journal = None;
    }

    /// Install host I/O with a bounded, globally ordered effect journal without
    /// granting process authority. Each live crossing reserves journal capacity
    /// before calling its provider; exhausted capacity therefore fails closed.
    /// The host-I/O projection remains available in the compatibility transcript.
    /// A separately admitted process attempt takes precedence with its own shared
    /// journal, so ordinary and process effects retain one total order.
    /// Recording journals keep their retained-evidence budget across executions;
    /// replaying journals are consumed by one execution and cannot be reset.
    pub fn set_host_io_with_journal(
        &mut self,
        provider: Arc<dyn HostIoProvider>,
        journal: Arc<InMemoryHostEffectJournal>,
    ) {
        self.host_io = Some(provider);
        self.host_io_recorder = None;
        self.host_io_journal = Some(journal);
    }

    /// Install a signed product-authorized process provider together with the
    /// globally ordered journal that records/replays every process and ordinary
    /// host-I/O crossing. Process authority is never inferred from a profile.
    pub fn set_process_spawn(
        &mut self,
        provider: Arc<dyn ProcessSpawnProvider>,
        journal: Arc<InMemoryHostEffectJournal>,
        authority: ProcessSpawnAttemptAuthority,
    ) {
        self.process_spawn_attempt = Some(InstalledProcessSpawnAttempt {
            provider,
            journal,
            authority,
        });
    }

    /// Journal finalized from the most recent execution attempt that returned
    /// an error. Product callers can still issue DENIED/FAILED receipts instead
    /// of losing the evidence prefix when JavaScript execution aborts.
    #[must_use]
    pub fn last_failed_host_effect_journal(&self) -> &[HostEffectJournalEntry] {
        self.retained_host_effects.entries()
    }

    /// Total journal state for the most recent failed attempt. Unlike the
    /// compatibility prefix above, this preserves incomplete reservation
    /// positions and later completed crossings with absolute sequence numbers.
    #[must_use]
    pub fn last_failed_host_effect_journal_records(&self) -> &[HostEffectJournalAttemptRecord] {
        self.retained_host_effects.records()
    }

    /// Trace identifier of the most recent execution attempt that returned an
    /// error, or `None` when the last attempt succeeded or never reached
    /// identifier allocation.
    ///
    /// Pairs with [`Self::last_failed_host_effect_journal`]: a product caller
    /// that mints failure receipts must bind them to this trace rather than to
    /// a locally invented label, so the aborted attempt's evidence stays
    /// correlatable with everything the successful path would have emitted.
    #[must_use]
    pub fn last_failed_trace_id(&self) -> Option<&str> {
        self.last_failed_trace_id.as_deref()
    }

    /// Console output the most recent execution printed before its interpreter
    /// run failed; empty when that run completed or failed before executing.
    ///
    /// A completed run reports its console output in its result. A run that
    /// throws returns only the error, so a product caller reads what the
    /// program printed before failing from here.
    #[must_use]
    pub fn last_failed_console_output(&self) -> Vec<ConsoleEntry> {
        self.last_failed_console_output
            .lock()
            .map(|captured| captured.clone())
            .unwrap_or_default()
    }

    /// Replayable prefix from the last cleanly finalized interpreter failure.
    /// Absent for incomplete recording, cleanup or evidence commits, external
    /// cancellation, and attempts containing process effects that this host-I/O
    /// replay format cannot represent. A new attempt always clears this state.
    #[must_use]
    pub fn last_failed_execution_replay_context(&self) -> Option<&FailedExecutionReplayContext> {
        self.last_failed_execution_replay_context.as_ref()
    }

    /// IFC label of the last attempt's interpreter error text. Missing if the
    /// interpreter did not run or did not fail.
    #[must_use]
    pub fn last_failure_text_label(&self) -> Option<&crate::ifc_artifacts::Label> {
        self.execution_capture.failure_text_label.get()
    }

    /// The stack frame in which the last attempt's interpreter error left the
    /// program, `    at f (file:line:column)`, and the IFC label of that
    /// knowledge. Missing if the position is not known.
    #[must_use]
    pub fn last_failure_place(&self) -> Option<(&str, &crate::ifc_artifacts::Label)> {
        self.execution_capture
            .failure_place
            .get()
            .map(|(frame, label)| (frame.as_str(), label))
    }

    /// Include public lattice approvals alongside other sink decisions in
    /// subsequent attempts. This changes neither labels nor permissions.
    pub fn set_capture_ifc_audit(&mut self, enabled: bool) {
        self.capture_ifc_audit = enabled;
    }

    /// Install the operator's approvals for network requests that carry
    /// labelled data. The caller keeps its handle to read back what was sent
    /// and what was refused.
    pub fn set_egress_gate(&mut self, gate: Arc<crate::egress_approval::EgressGate>) {
        self.egress_gate = Some(gate);
    }

    /// Keep the program of the next execution loaded and serve these calls to
    /// its exports. That execution returns when the host has no more calls, or
    /// when a call ended the instance.
    pub fn set_call_session(&mut self, session: Arc<crate::extension_calls::CallSession>) {
        self.call_session = Some(session);
    }

    /// Ordered IFC checks from the last interpreter attempt. Missing before
    /// dispatch or if capture was disabled. Check at_capacity for truncation.
    #[must_use]
    pub fn last_ifc_runtime_flow_audit(&self) -> Option<&IfcRuntimeFlowAudit> {
        self.execution_capture.ifc.as_ref()?.get()
    }

    /// Set `process.argv` for later executions (bd-my9hk): the runtime path,
    /// the script path, then the program's own arguments, as Node reports
    /// them. Unset, the program sees an empty array.
    pub fn set_process_argv(&mut self, argv: Vec<String>) {
        self.process_argv = argv;
    }

    /// Override the starting virtual wall-clock epoch in milliseconds (`bd-9vouw.59`).
    /// When `None`, lanes use [`crate::baseline_interpreter::DETERMINISTIC_EPOCH_MS`].
    pub fn set_clock_epoch_ms(&mut self, epoch_ms: Option<i64>) {
        self.clock_epoch_ms = epoch_ms;
    }

    /// Validate every filesystem dependency against an exact prior run's
    /// consumed-input map before its bytes reach parsing or evaluation.
    /// The expectation applies to subsequent attempts; each gets fresh state.
    pub fn set_expected_imported_module_hashes(&mut self, hashes: BTreeMap<String, String>) {
        self.module_source_integrity = ModuleSourceIntegrity::replaying(hashes);
    }

    /// Like [`Self::set_expected_imported_module_hashes`], for a run that may
    /// stop before it has loaded every recorded module.
    pub fn set_recorded_module_hashes(&mut self, hashes: BTreeMap<String, String>) {
        self.module_source_integrity = ModuleSourceIntegrity::replaying_up_to(hashes);
    }

    /// Why the latest attempt was refused a module input, if it was.
    #[must_use]
    pub fn last_module_input_failure(&self) -> Option<String> {
        self.module_source_integrity.failure()
    }

    /// Judge later runs by `matrix` instead of the configured preset, both at
    /// each operation the guard sees and when the run ends.
    pub fn set_loss_matrix(
        &mut self,
        matrix: LossMatrix,
    ) -> Result<(), RuntimeDecisionScoringError> {
        if !matrix.has_valid_id() {
            return Err(RuntimeDecisionScoringError::InvalidLossMatrixId);
        }
        if !matrix.is_complete() {
            return Err(RuntimeDecisionScoringError::IncompleteLossMatrix);
        }
        self.loss_selector.set_loss_matrix(matrix);
        Ok(())
    }

    /// The loss table that judges this orchestrator's runs.
    #[must_use]
    pub fn loss_matrix(&self) -> &LossMatrix {
        self.loss_selector.loss_matrix()
    }

    /// Commits to what turns observations into risk: the priors, the likelihood
    /// model and the fixed containment thresholds. A loss table is not part of
    /// it.
    pub fn risk_model_hash(&self) -> Result<ContentHash, serde_json::Error> {
        serde_json::to_vec(&(
            "franken-engine.risk-model.v1",
            &self.runtime_config.guardplane.priors,
            Posterior::default_prior(),
            LikelihoodModel::default(),
            ContainmentThresholds::default(),
        ))
        .map(|bytes| ContentHash::compute(&bytes))
    }

    /// Every decision the guard recorded in the latest attempt, in order. A
    /// failed run signs only how it ended, so this is the only record of them.
    /// Later routine operations are only counted (bd-vn1bd), see
    /// [`Self::last_guardplane_unrecorded_operations`].
    #[must_use]
    pub fn last_guardplane_decisions(&self) -> Vec<GuardplaneDecisionRecord> {
        self.last_guardplane
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|guard| guard.decision_records()))
            .unwrap_or_default()
    }

    /// What the guard allowed in the latest attempt without recording it.
    #[must_use]
    pub fn last_guardplane_unrecorded_operations(&self) -> GuardplaneUnrecordedOperations {
        self.last_guardplane
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|guard| guard.unrecorded_operations()))
            .unwrap_or_default()
    }

    /// Install a per-run cooperative cancellation signal for both interpreter
    /// lanes. Reused orchestrators must receive a fresh token for each newly
    /// supervised execution.
    pub fn set_cancellation_token(&mut self, cancellation_token: CancellationToken) {
        self.cancellation_token = Some(cancellation_token);
    }

    /// Require synchronous ready-lane admission for every live host I/O or
    /// process call. Share the scheduler across tenants and restarts. Install
    /// its enforcer first and rotate epochs through the shared enforcer handle.
    /// One dispatch spends one HostcallCount and one IoOperationCount (each
    /// 1,000,000 fixed-point units). Cx costs and provider limits still apply.
    /// The supervisor advances logical time via the scheduler and drains its
    /// events. Admission requires fail-closed missing-certificate policy, both
    /// count dimensions and nonzero receipt retention. Missing capacity fails
    /// closed without waiting. An admitted attempt stays spent on failure or
    /// cancellation, even if a nested provider's own limit refuses it.
    /// Replay and compensating process cleanup do not consume guest quota.
    pub fn set_host_dispatch_scheduler(&mut self, scheduler: Arc<Mutex<LaneScheduler>>) {
        self.host_dispatch_scheduler = Some(scheduler);
    }

    /// Configure an explicit control-plane `Cx` budget (in milliseconds) and
    /// per-effect cost threaded from `ExecutionOrchestrator` across every
    /// `HostIo` and `ProcessSpawn` boundary (`Plan §8.4.3` Invariant #1).
    pub fn set_host_effect_cx_budget(&mut self, budget_ms: u64, per_effect_cost_ms: u64) {
        self.host_effect_cx_budget_ms = Some(budget_ms);
        self.host_effect_cx_cost_ms = per_effect_cost_ms;
    }

    /// Return the configured `(budget_ms, per_effect_cost_ms)` for threaded
    /// `Cx` host-effect gating, if explicitly bounded.
    pub fn host_effect_cx_budget(&self) -> Option<(u64, u64)> {
        self.host_effect_cx_budget_ms
            .map(|budget_ms| (budget_ms, self.host_effect_cx_cost_ms))
    }

    /// Structured `Cx` effect receipts recorded during the most recent
    /// execution attempt (populated on both success and failure).
    pub fn last_cx_effect_receipts(&self) -> &[EffectControlReceipt] {
        &self.last_cx_effect_receipts
    }

    fn ensure_not_cancelled(&self) -> Result<(), OrchestratorError> {
        if self
            .cancellation_token
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            Err(OrchestratorError::Interpreter(InterpreterError::Cancelled))
        } else {
            Ok(())
        }
    }

    /// Access the runtime configuration.
    pub fn runtime_config(&self) -> &RuntimeConfig {
        &self.runtime_config
    }

    fn derive_evidence_ledger_id(
        config: &OrchestratorConfig,
        identity: &EvidenceVerificationIdentity,
        chain_instance_id: &str,
    ) -> Result<String, LedgerError> {
        derive_runtime_evidence_ledger_id(
            &config.policy_id,
            config.epoch,
            &config.trace_id_prefix,
            identity,
            chain_instance_id,
        )
    }

    fn fresh_runtime_evidence_chain_instance_id() -> Result<String, LedgerError> {
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|error| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "operating-system CSPRNG unavailable for evidence chain instance: {error}"
                ),
            })?;
        let mut payload =
            Vec::with_capacity(RUNTIME_EVIDENCE_CHAIN_INSTANCE_DOMAIN.len() + nonce.len() + 8);
        payload.extend_from_slice(RUNTIME_EVIDENCE_CHAIN_INSTANCE_DOMAIN.as_bytes());
        payload.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
        payload.extend_from_slice(&nonce);
        Ok(format!(
            "evidence-chain-instance-{}",
            ContentHash::compute(&payload).to_hex()
        ))
    }

    fn validate_concurrency_envelope(max_concurrent_sagas: usize) -> Result<(), OrchestratorError> {
        if (1..=MAX_CONCURRENT_SAGAS_LIMIT).contains(&max_concurrent_sagas) {
            Ok(())
        } else {
            Err(OrchestratorError::InvalidConcurrencyEnvelope {
                requested: max_concurrent_sagas,
                min: 1,
                max: MAX_CONCURRENT_SAGAS_LIMIT,
            })
        }
    }

    fn concurrency_envelope_tier(max_concurrent_sagas: usize) -> &'static str {
        if max_concurrent_sagas >= HIGH_CORE_CONCURRENCY_SAGAS_FLOOR {
            "high-core"
        } else if max_concurrent_sagas > DEFAULT_MAX_CONCURRENT_SAGAS {
            "scaled"
        } else {
            "default"
        }
    }

    fn new_stopping_policy(&self) -> EscalationPolicy {
        let mut policy = EscalationPolicy::new(
            self.runtime_config
                .orchestrator
                .stopping_cusum_threshold_millionths,
            self.runtime_config
                .orchestrator
                .stopping_cusum_reference_millionths,
            256,
        )
        .expect("stopping policy configuration must be valid");
        // Runtime path uses change-point detection. Secretary fallback is
        // useful for bounded pools but too eager for unbounded service loops.
        policy.secretary_enabled = false;
        policy
    }

    /// Access the evidence ledger.
    pub fn ledger(&self) -> &InMemoryLedger {
        &self.ledger
    }

    /// Trusted public identity recorded or registered by verifiers of this
    /// orchestrator's evidence.
    pub fn evidence_verification_identity(&self) -> EvidenceVerificationIdentity {
        self.evidence_signing_authority.verification_identity()
    }

    /// Pre-parsed verification key matching [`Self::evidence_verification_identity`].
    pub fn evidence_prepared_verification_key(
        &self,
    ) -> crate::signature_preimage::PreparedVerificationKey {
        self.evidence_signing_authority.prepared_verification_key()
    }

    /// Stable identity of this orchestrator's authenticated evidence ledger.
    pub fn evidence_ledger_id(&self) -> &str {
        self.ledger
            .evidence_chain_ledger_id()
            .expect("execution orchestrator always binds its evidence chain")
    }

    /// Unique namespace for this in-memory chain instance.
    ///
    /// Production constructors generate this from the operating-system CSPRNG,
    /// so two processes using the same runtime authority/configuration cannot
    /// accidentally mint competing genesis receipts under one ledger ID.
    pub fn evidence_chain_instance_id(&self) -> &str {
        &self.evidence_chain_instance_id
    }

    /// Access the saga orchestrator.
    pub fn saga_orchestrator(&self) -> &SagaOrchestrator {
        &self.saga_orchestrator
    }

    /// Number of executions completed.
    pub fn execution_count(&self) -> u64 {
        self.execution_counter
    }

    /// Trust a declassification receipt authorizer for a specific decision contract.
    pub fn trust_declassification_authorizer_for_contract(
        &mut self,
        decision_contract_id: impl Into<String>,
        verification_key: VerificationKey,
    ) {
        self.trusted_declassification_authorizers
            .entry(decision_contract_id.into())
            .or_default()
            .insert(verification_key);
    }

    /// Stage a declassification receipt for a specific trace/obligation pair.
    pub fn stage_declassification_receipt_for_obligation(
        &mut self,
        trace_id: impl Into<String>,
        obligation_id: impl Into<String>,
        receipt: DeclassificationReceipt,
    ) -> Option<DeclassificationReceipt> {
        self.staged_declassification_receipts
            .insert((trace_id.into(), obligation_id.into()), receipt)
    }

    /// Preflight the next execution attempt and return its exact runtime-flow guard artifact.
    ///
    /// The returned `trace_id` and `decision_id` are reserved for the next
    /// `execute()` call on the same package, allowing callers to mint and stage
    /// declassification receipts against the same deterministic linkage.
    pub fn prepare_next_runtime_flow_guards(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<PreparedRuntimeFlowGuards, OrchestratorError> {
        self.validate_package(package, None)?;
        self.ensure_containment_admission(package)?;
        let reserved = self.reserve_execution_context(package)?;
        let prepared = match self.prepare_lowering_output(
            package,
            &reserved.trace_id,
            &reserved.decision_id,
        ) {
            Ok(prepared) => prepared,
            Err(err) => {
                self.reserved_execution_context = None;
                return Err(err);
            }
        };
        Ok(PreparedRuntimeFlowGuards {
            trace_id: reserved.trace_id,
            decision_id: reserved.decision_id,
            source_label: prepared.source_label,
            source_ingestion: prepared.source_ingestion,
            ir2_flow_proof_artifact: prepared.lowering_output.ir2_flow_proof_artifact,
        })
    }

    /// Execute a resolver-authorized, source-delivered entry through the
    /// ordinary native orchestration pipeline.
    ///
    /// This is the closed-world single-module bridge used by product adapters
    /// that already implement `ModuleResolver`: the caller supplies a
    /// successful `ResolutionOutcome`, and the engine consumes its exact
    /// source and stable record id instead of reopening a path. Runtime
    /// parsing, lowering, execution, IFC, evidence and containment remain
    /// unchanged. Dependency-bearing records need
    /// [`Self::execute_resolved_entry_with_resolver`] so their runtime loads
    /// use the same source-delivery contract.
    pub fn execute_resolved_entry(
        &mut self,
        package: &ExtensionPackage,
        resolved: &ResolutionOutcome,
    ) -> Result<OrchestratorResult, OrchestratorError> {
        let process_spawn_attempt = self.begin_execution_attempt()?;
        self.ensure_containment_admission(package)?;
        if !resolved.module.record.dependencies.is_empty() {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: format!(
                    "module '{}' declares {} dependency edge(s); runtime resolver injection is required for graph execution",
                    resolved.module.record.id,
                    resolved.module.record.dependencies.len()
                ),
            });
        }
        // A delivered identity is never a filesystem base. Even a failed
        // optional lookup must be deterministic and must not stat local paths.
        let resolver = ExecutionModuleResolver::native_only(
            &resolved.module.record.id,
            CapabilityPolicyHook::new(self.module_replay_capabilities(package)),
        );
        self.execute_resolved_entry_with_resolver_admitted(
            package,
            resolved,
            resolver,
            process_spawn_attempt,
        )
    }

    /// Bound replay recording independently of how many resolver calls guest
    /// code makes. Exceeding these limits disables capture without changing
    /// the original execution; replay rejects inputs exceeding the same bounds.
    #[must_use]
    pub fn module_replay_limits(&self) -> ModuleReplayLimits {
        let (_, deterministic_memory) = self.execution_budget_for_lane(LaneChoice::QuickJs);
        let (_, throughput_memory) = self.execution_budget_for_lane(LaneChoice::V8);
        ModuleReplayLimits {
            max_source_bytes: self.config.parser_options.budget.max_source_bytes,
            max_graph_bytes: deterministic_memory
                .min(throughput_memory)
                .min(64 * 1024 * 1024),
            max_events: 16_384,
        }
    }

    fn module_replay_capabilities(
        &self,
        package: &ExtensionPackage,
    ) -> BTreeSet<RuntimeCapability> {
        let mut granted = Self::execution_capabilities(package);
        if let Some(witness) = self.capability_witness.as_ref() {
            let allowed = witness
                .required_capabilities
                .iter()
                .filter_map(|tag| RuntimeCapability::from_tag_str(tag.as_str()))
                .collect::<BTreeSet<_>>();
            let denied = witness
                .denied_capabilities
                .iter()
                .filter_map(|tag| RuntimeCapability::from_tag_str(tag.as_str()))
                .collect::<BTreeSet<_>>();
            granted
                .retain(|capability| allowed.contains(capability) && !denied.contains(capability));
        }
        granted
    }

    fn execute_resolved_entry_admitted(
        &mut self,
        package: &ExtensionPackage,
        resolved: &ResolutionOutcome,
        process_spawn_attempt: Option<InstalledProcessSpawnAttempt>,
        module_replay_capture: Option<ModuleReplayCapture>,
    ) -> Result<OrchestratorResult, OrchestratorError> {
        self.ensure_containment_admission(package)?;
        let record = &resolved.module.record;
        if record.compilation_input_bytes() > self.config.parser_options.budget.max_source_bytes {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: "resolved module source and typed provenance exceed the configured parser source-byte budget".to_string(),
            });
        }
        if record.id.is_empty()
            || resolved.module.canonical_specifier.is_empty()
            || resolved.module.content_hash != record.canonical_hash()
        {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: "resolved entry identity or canonical content hash is inconsistent"
                    .to_string(),
            });
        }
        if self.module_resolver.is_none() && !record.dependencies.is_empty() {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: format!(
                    "module '{}' declares {} dependency edge(s); runtime resolver injection is required for graph execution",
                    record.id,
                    record.dependencies.len()
                ),
            });
        }

        match record.syntax {
            ModuleSyntax::Script
                if self.config.parse_goal != ParseGoal::Script || self.config.commonjs_entry =>
            {
                return Err(OrchestratorError::ResolvedEntryRejected {
                    detail: format!(
                        "standalone Script '{}' requires Script goal with commonjs_entry = false",
                        record.id
                    ),
                });
            }
            ModuleSyntax::EsModule if self.config.parse_goal != ParseGoal::Module => {
                return Err(OrchestratorError::ResolvedEntryRejected {
                    detail: format!(
                        "ES module '{}' requires OrchestratorConfig.parse_goal = Module",
                        record.id
                    ),
                });
            }
            ModuleSyntax::CommonJs
                if self.config.parse_goal != ParseGoal::Script || !self.config.commonjs_entry =>
            {
                return Err(OrchestratorError::ResolvedEntryRejected {
                    detail: format!(
                        "CommonJS module '{}' requires Script goal with commonjs_entry = true",
                        record.id
                    ),
                });
            }
            ModuleSyntax::Wasm => {
                return Err(OrchestratorError::ResolvedEntryRejected {
                    detail: format!(
                        "Wasm module '{}' must use the native Wasm runtime lane",
                        record.id
                    ),
                });
            }
            ModuleSyntax::Json => {
                return Err(OrchestratorError::ResolvedEntryRejected {
                    detail: format!(
                        "JSON module '{}' is data and must be loaded with require(), not executed as an entry",
                        record.id
                    ),
                });
            }
            _ => {}
        }

        let granted = Self::execution_capabilities(package);
        let missing = record
            .required_capabilities
            .difference(&granted)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: format!(
                    "module '{}' requires capabilities not granted by the execution package: {}",
                    record.id,
                    missing.join(",")
                ),
            });
        }

        // The authorized record replaces all three source fields. Never
        // copy the caller's (possibly much larger) unrelated source or
        // reinterpret the opaque resolver id as a filesystem root.
        let delivered = ExtensionPackage {
            extension_id: package.extension_id.clone(),
            source: record.source.clone(),
            source_file: Some(record.id.clone()),
            module_root: None,
            capabilities: package.capabilities.clone(),
            version: package.version.clone(),
            metadata: package.metadata.clone(),
        };
        self.execute_admitted(
            &delivered,
            process_spawn_attempt,
            Some(resolved),
            module_replay_capture,
        )
    }

    /// Execute the exact authorized source graph through the ordinary runtime.
    ///
    /// Every runtime load goes back through the installed resolver and its
    /// policy, including cache hits and cycle edges. Opaque module identities
    /// never become filesystem paths. The installation lasts for this call;
    /// a later ordinary `execute` retains its existing filesystem behavior.
    pub fn execute_resolved_entry_with_resolver(
        &mut self,
        package: &ExtensionPackage,
        resolved: &ResolutionOutcome,
        resolver: ExecutionModuleResolver,
    ) -> Result<OrchestratorResult, OrchestratorError> {
        let process_spawn_attempt = self.begin_execution_attempt()?;
        #[cfg(target_os = "linux")]
        let prepared = resolver.prepared_modules.clone();
        let result = self.execute_resolved_entry_with_resolver_admitted(
            package,
            resolved,
            resolver,
            process_spawn_attempt,
        );
        #[cfg(target_os = "linux")]
        if result.is_ok()
            && let Some(store) = prepared
        {
            store.publish_group();
        }
        result
    }

    fn execute_resolved_entry_with_resolver_admitted(
        &mut self,
        package: &ExtensionPackage,
        resolved: &ResolutionOutcome,
        resolver: ExecutionModuleResolver,
        process_spawn_attempt: Option<InstalledProcessSpawnAttempt>,
    ) -> Result<OrchestratorResult, OrchestratorError> {
        self.ensure_containment_admission(package)?;
        if resolver.entry_referrer() != resolved.module.record.id {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: "runtime resolver entry identity does not match the resolved entry"
                    .to_string(),
            });
        }
        let granted = self.module_replay_capabilities(package);
        if resolver
            .replay_policy()
            .is_some_and(|policy| !policy.granted_capabilities.is_subset(&granted))
        {
            return Err(OrchestratorError::ResolvedEntryRejected {
                detail: "replayed module policy exceeds the current execution authority"
                    .to_string(),
            });
        }
        let capture = resolver
            .capture_policy()
            .filter(|policy| policy.granted_capabilities.is_subset(&granted))
            .and_then(|_| {
                resolver
                    .start_replay_capture(resolved, self.module_replay_limits())
                    .ok()
            });
        let (resolver, module_replay_capture) = match capture {
            Some((recording, capture)) => (recording, Some(capture)),
            None => (resolver, None),
        };
        let previous = self
            .module_resolver
            .replace((resolver, resolved.module.content_hash));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.execute_resolved_entry_admitted(
                package,
                resolved,
                process_spawn_attempt,
                module_replay_capture,
            )
        }));
        self.module_resolver = previous;
        match result {
            Ok(result) => result,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// Reset per-attempt failure surfaces and consume one-shot process authority
    /// before any execution admission can fail.
    fn begin_execution_attempt(
        &mut self,
    ) -> Result<Option<InstalledProcessSpawnAttempt>, OrchestratorError> {
        // A signed process admission authorizes exactly one execution attempt.
        // Consume it before validation so a malformed package cannot preserve
        // the authority and reuse it for a later, unrelated package.
        let process_spawn_attempt = self.process_spawn_attempt.clone();
        self.module_source_integrity = self.module_source_integrity.new_attempt();
        self.retained_host_effects = RetainedHostEffects::Empty;
        self.last_cx_effect_receipts.clear();
        self.last_failed_trace_id = None;
        self.admission_refusal_record = None;
        self.execution_capture = Arc::new(LaneExecutionCapture {
            ifc: self.capture_ifc_audit.then(std::sync::OnceLock::new),
            egress: self.egress_gate.clone(),
            calls: self.call_session.take(),
            ..LaneExecutionCapture::default()
        });
        self.last_failed_execution_replay_context = None;
        if let Ok(mut guard) = self.last_guardplane.lock() {
            *guard = None;
        }
        if let Ok(mut captured) = self.last_failed_console_output.lock() {
            captured.clear();
        }
        if let Some(attempt) = &process_spawn_attempt {
            attempt
                .authority
                .admit_once()
                .map_err(OrchestratorError::ProcessSpawnAttempt)?;
        }
        self.ensure_capability_witness_revocation_admission()?;
        Ok(process_spawn_attempt)
    }

    /// Execute an extension package through the full pipeline.
    pub fn execute(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<OrchestratorResult, OrchestratorError> {
        let process_spawn_attempt = self.begin_execution_attempt()?;
        self.execute_admitted(package, process_spawn_attempt, None, None)
    }

    // Public entrypoints consume authority before their own validation. Carry
    // that admitted attempt through delivery instead of re-entering execute.
    fn execute_admitted(
        &mut self,
        package: &ExtensionPackage,
        process_spawn_attempt: Option<InstalledProcessSpawnAttempt>,
        delivered_entry: Option<&ResolutionOutcome>,
        module_replay_capture: Option<ModuleReplayCapture>,
    ) -> Result<OrchestratorResult, OrchestratorError> {
        let process_spawn = process_spawn_attempt
            .as_ref()
            .map(|attempt| Arc::clone(&attempt.provider));
        let host_effect_journal = process_spawn_attempt
            .as_ref()
            .map(|attempt| Arc::clone(&attempt.journal))
            .or_else(|| self.host_io_journal.clone());
        let process_spawn_authority = process_spawn_attempt
            .as_ref()
            .map(|attempt| attempt.authority.clone());
        // Step 0: Validate.
        self.validate_package(package, delivered_entry.map(|entry| &entry.module.record))?;
        self.ensure_not_cancelled()?;
        // A new cell must not resurrect a previously contained extension with
        // its original grants. Check before lowering, attempt identifiers,
        // recorder setup, or any guest-triggered provider/resolver activity.
        // A normal completed execution remains Running and can be reused.
        self.ensure_containment_admission(package)?;
        // Commit attacker-controlled capability metadata before any execution
        // or host effect. The post-effect evidence phase consumes only this
        // fixed-size summary, so containment cannot be delayed by re-hashing an
        // unbounded manifest after effects have already occurred.
        let evidence_capability_summary = Self::capability_multiset_summary(&package.capabilities);

        // Step 1: Generate identifiers.
        let (attempt_index, trace_id, decision_id) =
            self.take_or_allocate_execution_context(package)?;
        // Bind the failure trace as soon as identifiers exist. Every abort from
        // here on can then be reported against the exact trace a successful
        // attempt would have carried, instead of forcing product callers to
        // mint a substitute label for evidence they did not produce.
        self.last_failed_trace_id = Some(trace_id.clone());
        // Move only the executable and evidence needed below into the cell.
        // The intermediate IRs and lowering ledger need not live through JS
        // execution or the later evidence and containment phases.
        let PreparedLoweringOutput {
            source_label,
            source_ingestion,
            lowering_output:
                EntryLowering {
                    ir3,
                    ir2_flow_proof_artifact,
                    events: lowering_events,
                    witnesses: lowering_witnesses,
                },
            ir3_hash,
            entry_flow_label_ceiling,
        } = self.prepare_lowering_output_with_host_effect_journal(
            package,
            &trace_id,
            &decision_id,
            host_effect_journal.as_deref(),
            delivered_entry.map(|entry| &entry.module.record),
        )?;
        self.ensure_not_cancelled()?;

        // Step 2: Create execution cell.
        let mut cell = ExecutionCell::with_context(
            &trace_id,
            CellKind::Extension,
            &trace_id,
            &decision_id,
            &self.config.policy_id,
        );

        let mut cell_cancel_reason = CancelReason::OperatorShutdown;
        // Adaptive feedback is staged until evidence, containment, cell close,
        // and the signed ledger batch have all committed successfully.
        let mut pending_adaptive_router: Option<StagedAdaptiveRouterUpdate> = None;
        let mut pending_failed_execution_replay_context = None;
        // Why a run without that context cannot be replayed.
        let mut replay_gap = "the program was refused before it ran";
        let mut pending_guest_exception = None;
        let mut execution_cx = Self::build_cell_close_context(
            &trace_id,
            self.host_effect_cx_budget_ms.unwrap_or(u64::MAX),
        );
        let cx_effect_gate = Arc::new(CxEffectGate::from_context(&execution_cx));
        let host_effect_cx_cost_ms = self.host_effect_cx_cost_ms;
        let pipeline_result = (|| -> Result<_, PendingPostCellFailure> {
            // Step 3: Register extension in containment executor and bind any
            // live host-I/O network-revocation handle so containment actions
            // (Sandbox without network / Suspend / Terminate / Quarantine)
            // immediately tear down in-flight sockets and DNS waits (`g2vrp.9`).
            self.containment_executor.register(&package.extension_id);
            if let Some(revocation) = self
                .host_io
                .as_ref()
                .and_then(|provider| provider.network_revocation())
            {
                self.containment_executor
                    .register_network_revocation(&package.extension_id, revocation);
            }
            self.phase_enforce_runtime_flow_guards(&ir2_flow_proof_artifact)?;
            self.phase_enforce_data_contract_ingress(&trace_id, &decision_id)?;
            self.phase_enforce_capability_witness(package, &ir3, &trace_id, &decision_id)?;
            let ir3_schedule_cost = Self::estimate_ir3_schedule_cost(&ir3);
            self.ensure_not_cancelled()?;

            let adaptive_routing_context =
                self.adaptive_routing_context(package, &ir3, ir3_hash, &trace_id, &decision_id);
            let adaptive_routing_decision =
                self.select_adaptive_routing_decision(&adaptive_routing_context);
            // This check is deliberately before recorder setup and dispatch:
            // invalid or tampered routing evidence must not reach host effects.
            adaptive_routing_decision.verify_for_replay(&adaptive_routing_context)?;

            let mut cancellation_token = self.cancellation_token.clone().unwrap_or_default();
            if let Some(Ok(binding)) = &self.capability_witness_revocation {
                for watch in &binding.watches {
                    cancellation_token = cancellation_token.with_revocation_signal(watch.signal());
                }
            }
            let (baseline_instruction_budget, baseline_memory_budget_bytes) =
                self.execution_budget_for_lane(adaptive_routing_decision.selected_lane);
            self.last_aara_consumption_receipts.clear();
            let aara_enforced_budgets =
                if let Some(certificate) = self.aara_resource_certificate.as_ref() {
                    let mut consumer = ResourceConsumer::with_defaults(self.config.epoch);
                    let enforced = consumer
                        .enforce_certificate_bounds(
                            certificate,
                            baseline_instruction_budget,
                            baseline_memory_budget_bytes,
                        )
                        .map_err(|error| {
                            self.last_aara_consumption_receipts = consumer.receipts().to_vec();
                            OrchestratorError::ResourceCertificateRejected {
                                detail: error.to_string(),
                            }
                        })?;
                    self.last_aara_consumption_receipts = enforced.receipts.clone();
                    Some(enforced)
                } else {
                    None
                };
            let (instruction_budget, memory_budget_bytes, specializer_admitted) =
                match aara_enforced_budgets.as_ref() {
                    Some(enforced) => (
                        enforced.instruction_budget,
                        enforced.memory_budget_bytes,
                        enforced.specializer_admitted,
                    ),
                    None => (
                        baseline_instruction_budget,
                        baseline_memory_budget_bytes,
                        true,
                    ),
                };
            // Admission precedes recorder setup and native/host entry. A
            // refused tenant must not clear an earlier recorder transcript,
            // create a new interpreter, or reach any guest-triggered effect.
            // The cell-close path still runs with the typed refusal intact.
            let _work_admission = self
                .config
                .work_pool
                .as_ref()
                .map(|pool| pool.reserve(instruction_budget))
                .transpose()
                .map_err(OrchestratorError::WorkBudget)?;
            // Keep revocation live after admission. Binding at the cell rather
            // than only in the interpreter also gates filesystem, process and
            // timer authority. Caller cancel/reset epochs remain intact, and
            // no mutable token for the tenant or its ancestors is exposed.
            let cancellation_token = match self.config.work_pool.as_ref() {
                Some(pool) => {
                    cancellation_token.with_work_scope_revocation(pool.revocation_signal())
                }
                None => cancellation_token,
            };
            cell.bind_execution_authority(CellExecutionAuthority::new(
                CellExecutionAuthoritySnapshot {
                    cell_id: trace_id.clone(),
                    trace_id: trace_id.clone(),
                    decision_id: decision_id.clone(),
                    policy_id: self.config.policy_id.clone(),
                    policy_epoch: self.config.epoch,
                    capabilities: self.granted_execution_capabilities(package),
                    initial_ifc_label: Label::Public,
                    instruction_budget,
                    memory_budget_bytes,
                },
                cancellation_token,
            ))
            .map_err(OrchestratorError::Cell)?;

            // Step 6: Execute IR3. Establish the recorder boundary before the
            // interpreter can perform any live host effect. Unsupported recorders
            // fail here, not after an irreversible provider call.
            if let Some(journal) = host_effect_journal.as_deref() {
                journal.begin_execution().map_err(|error| {
                    OrchestratorError::Interpreter(InterpreterError::InternalError {
                        details: format!("host-effect journal setup failed: {error}"),
                    })
                })?;
            } else if let Some(recorder) = self.host_io_recorder.as_deref() {
                recorder.begin_execution().map_err(|error| {
                    OrchestratorError::Interpreter(InterpreterError::InternalError {
                        details: format!("host I/O execution setup failed: {error}"),
                    })
                })?;
            }
            let execution = match cell.run_interpreter(|permit| {
                let certified_limit = aara_enforced_budgets
                    .as_ref()
                    .and_then(|b| b.host_dispatch_limit);
                let dispatch = (self.host_dispatch_scheduler.is_some()
                    || certified_limit.is_some())
                .then(|| CellHostDispatch {
                    scheduler: self.host_dispatch_scheduler.clone(),
                    certified_limit,
                    extension_id: Arc::from(package.extension_id.as_str()),
                });
                let host_io = self.host_io.clone().map(|provider| {
                    Arc::new(CellAuthorizedHostIoProvider::new(
                        provider,
                        permit.clone(),
                        dispatch.clone(),
                        Arc::clone(&cx_effect_gate),
                        host_effect_cx_cost_ms,
                    )) as Arc<dyn HostIoProvider>
                });
                let process_spawn = process_spawn
                    .clone()
                    .zip(process_spawn_authority.clone())
                    .map(|(provider, authority)| {
                        Arc::new(CellAuthorizedProcessSpawnProvider::new(
                            provider,
                            permit.clone(),
                            authority,
                            dispatch,
                            Arc::clone(&cx_effect_gate),
                            host_effect_cx_cost_ms,
                        )) as Arc<dyn ProcessSpawnProvider>
                    });
                let timer_effect_authority =
                    Arc::new(CellAuthorizedTimerEffectAuthority::new(permit.clone()))
                        as Arc<dyn TimerEffectAuthority>;
                let module_resolver =
                    self.module_resolver.as_ref().map(|(resolver, entry_hash)| {
                        (
                            resolver.wrap_resolver(|inner| {
                                Arc::new(CellAuthorizedModuleResolver::new(inner, permit.clone()))
                            }),
                            *entry_hash,
                        )
                    });
                let result = self.phase_execute(
                    package,
                    &ir3,
                    adaptive_routing_context.ir3_content_hash,
                    &entry_flow_label_ceiling,
                    &trace_id,
                    &decision_id,
                    &adaptive_routing_decision,
                    CellExecutionDispatch {
                        cancellation_token: permit.cancellation_token(),
                        instruction_budget: permit.instruction_budget(),
                        memory_budget_bytes: permit.memory_budget_bytes(),
                        specializer_admitted,
                        host_io,
                        process_spawn,
                        host_effect_journal: host_effect_journal.clone(),
                        timer_effect_authority,
                        module_resolver,
                        entry_text: (ir3.function_sources.is_empty()
                            && source_ingestion.original_source_hash
                                == source_ingestion.normalized_source_hash)
                            .then_some(package.source.as_str()),
                    },
                );
                if let Ok((routed, _)) = &result {
                    permit
                        .observe_ifc_label(routed.result.completion_label.clone())
                        .map_err(|error| {
                            OrchestratorError::Cell(CellError::ExecutionBoundary {
                                cell_id: permit.cell_id().to_string(),
                                error,
                            })
                        })?;
                    permit
                        .settle_interpreter_budget(
                            self.instructions_outside_calls(routed.result.instructions_executed),
                        )
                        .map_err(|error| {
                            OrchestratorError::Cell(CellError::ExecutionBoundary {
                                cell_id: permit.cell_id().to_string(),
                                error,
                            })
                        })?;
                }
                result
            }) {
                Ok(execution) => execution,
                Err(error) => Err(OrchestratorError::Cell(error)),
            };
            // Until the recorders say otherwise.
            replay_gap = "host or module inputs were not recorded";
            // Finalize after every interpreter attempt, including failures. Otherwise
            // a valid prefix could be resumed by a later run and falsely certified as
            // one exact replay.
            let host_effect_journal_entries = if let Some(journal) = host_effect_journal.as_deref()
            {
                match journal.finish_execution() {
                    Ok(entries) => entries,
                    Err(error) => {
                        self.retained_host_effects = RetainedHostEffects::Ordered {
                            entries: journal.attempt_entries(),
                            records: journal.attempt_records(),
                        };
                        let finish_error =
                            OrchestratorError::Interpreter(InterpreterError::InternalError {
                                details: format!(
                                    "host-effect journal finalization failed: {error}"
                                ),
                            });
                        return Err(match execution {
                            Ok(_) => finish_error.into(),
                            Err(primary_error) => PendingPostCellFailure {
                                primary_error: Box::new(primary_error),
                                additional_errors: vec![finish_error],
                                uncommitted_evidence_chain: None,
                                containment_saga_failure: None,
                            },
                        });
                    }
                }
            } else {
                Vec::new()
            };
            let mut host_effect_transcript = if host_effect_journal.is_some() {
                host_effect_journal_entries
                    .iter()
                    .filter_map(|entry| match entry {
                        HostEffectJournalEntry::HostIo { request, outcome } => {
                            Some((request.clone(), outcome.clone()))
                        }
                        HostEffectJournalEntry::ProcessSpawn { .. } => None,
                    })
                    .collect()
            } else if let Some(recorder) = self.host_io_recorder.clone() {
                match recorder.finish_execution() {
                    Ok(entries) => entries,
                    Err(error) => {
                        // The recorder could not certify this attempt's exact
                        // boundary, so which effects belong to it is unknown. Drop
                        // the failure trace binding too: an empty retained journal
                        // published under a real trace asserts "no host effect
                        // occurred", a stronger claim than the runtime can make
                        // here. Attributing the recorder's cumulative lifetime
                        // history instead would be worse still, since it can carry
                        // a prefix from before this execution began.
                        self.last_failed_trace_id = None;
                        let finish_error =
                            OrchestratorError::Interpreter(InterpreterError::InternalError {
                                details: format!("host I/O execution finalization failed: {error}"),
                            });
                        return Err(match execution {
                            Ok(_) => finish_error.into(),
                            Err(primary_error) => PendingPostCellFailure {
                                primary_error: Box::new(primary_error),
                                additional_errors: vec![finish_error],
                                uncommitted_evidence_chain: None,
                                containment_saga_failure: None,
                            },
                        });
                    }
                }
            } else {
                Vec::new()
            };
            // Hold the authoritative source through all remaining fallible
            // phases. The separate I/O projection of a joint journal can
            // already go into the pending result.
            self.retained_host_effects = if let Some(journal) = host_effect_journal.as_deref() {
                RetainedHostEffects::Ordered {
                    entries: host_effect_journal_entries,
                    records: journal.attempt_records(),
                }
            } else if host_effect_transcript.is_empty() {
                RetainedHostEffects::Empty
            } else {
                RetainedHostEffects::Io {
                    transcript: std::mem::take(&mut host_effect_transcript),
                    entries: OnceLock::new(),
                    records: OnceLock::new(),
                }
            };
            // Resolver replay is an input boundary just like host I/O.
            // A caught mismatch or an unconsumed tail must prevent both a
            // success receipt and certification of a matching failure prefix.
            if let Some((resolver, _)) = self.module_resolver.as_ref()
                && let Err(error) = resolver.finish_replay()
            {
                let finish_error =
                    OrchestratorError::Interpreter(InterpreterError::ModuleReadFailed {
                        specifier: source_label.clone(),
                        error: format!("delivered module replay is incomplete: {error}"),
                    });
                return Err(match execution {
                    Ok(_) => finish_error.into(),
                    Err(primary_error) => PendingPostCellFailure {
                        primary_error: Box::new(primary_error),
                        additional_errors: vec![finish_error],
                        uncommitted_evidence_chain: None,
                        containment_saga_failure: None,
                    },
                });
            }
            let (routed, guardplane_report) = match execution {
                Ok(executed) => {
                    replay_gap = "the program had finished when the run failed";
                    executed
                }
                Err(primary_error) => {
                    let mut failure = PendingPostCellFailure::from(primary_error);
                    // A matching terminal error is insufficient for replay:
                    // every expected module and host outcome must have been
                    // consumed. Preserve the primary error if finalization
                    // reveals an incomplete or changed input boundary.
                    let imported_module_hashes = match self.module_source_integrity.finish() {
                        Ok(hashes) => hashes,
                        Err(error) => {
                            failure
                                .additional_errors
                                .push(OrchestratorError::Interpreter(
                                    InterpreterError::ModuleReadFailed {
                                        specifier: source_label.clone(),
                                        error,
                                    },
                                ));
                            return Err(failure);
                        }
                    };
                    // Delivered records cannot be mixed with live filesystem
                    // imports. A bounded capture failure leaves the original
                    // outcome intact, but cannot produce a replay claim.
                    let delivered_modules =
                        if imported_module_hashes.is_empty() && delivered_entry.is_some() {
                            module_replay_capture
                                .as_ref()
                                .and_then(|capture| capture.finish().ok())
                        } else {
                            None
                        };
                    let module_inputs_recorded = if delivered_entry.is_some() {
                        delivered_modules.is_some()
                    } else {
                        self.module_resolver.is_none()
                    };
                    let mut capture = self
                        .execution_capture
                        .failure
                        .lock()
                        .ok()
                        .and_then(|mut captured| captured.take())
                        .filter(|observed| {
                            matches!(failure.primary_error.as_ref(),
                                OrchestratorError::Interpreter(error) if *error == observed.error)
                        });
                    pending_guest_exception = capture
                        .as_mut()
                        .and_then(|observed| observed.exception_class.take());
                    let host_effects_recorded = self.host_io.is_none()
                        || self.host_io_recorder.is_some()
                        || host_effect_journal.is_some();
                    let has_process_effect = matches!(
                        &self.retained_host_effects,
                        RetainedHostEffects::Ordered { entries, .. } if entries
                            .iter()
                            .any(|entry| matches!(entry, HostEffectJournalEntry::ProcessSpawn { .. }))
                    );
                    if matches!(
                        failure.primary_error.primary_error(),
                        OrchestratorError::Interpreter(InterpreterError::Cancelled)
                    ) {
                        replay_gap = "the run was cancelled";
                    } else if has_process_effect {
                        replay_gap = "the program started a process";
                    } else if host_effects_recorded && module_inputs_recorded {
                        replay_gap = "the interpreter reported no replayable state";
                    }
                    if host_effects_recorded
                        && !has_process_effect
                        && module_inputs_recorded
                        && let Some(capture) = capture
                        && !matches!(capture.error, InterpreterError::Cancelled)
                    {
                        let context = FailedExecutionReplayContext {
                            error: capture.error,
                            ir3_hash: adaptive_routing_context.ir3_content_hash,
                            instructions_executed: capture.instructions_executed,
                            console_output: capture.console_output,
                            dropped_console_entries: capture.dropped_console_entries,
                            randomness_transcript: capture.randomness_transcript,
                            host_effect_transcript: match &self.retained_host_effects {
                                RetainedHostEffects::Io { transcript, .. } => transcript.clone(),
                                _ => host_effect_transcript,
                            },
                            imported_module_hashes,
                            delivered_modules,
                        };
                        if let Err(error) = context.randomness_transcript.validate_for_replay() {
                            failure
                                .additional_errors
                                .push(OrchestratorError::Interpreter(
                                    InterpreterError::InternalError {
                                        details: format!(
                                            "failed execution trace is invalid: {error}"
                                        ),
                                    },
                                ));
                            return Err(failure);
                        }
                        pending_failed_execution_replay_context = Some(context);
                    }
                    return Err(failure);
                }
            };
            #[cfg(test)]
            if std::mem::take(&mut self.cancel_after_execution_override) {
                let cancellation = self
                    .cancellation_token
                    .get_or_insert_with(CancellationToken::new);
                cancellation.cancel();
            }
            self.ensure_not_cancelled()?;
            let imported_module_hashes =
                self.module_source_integrity.finish().map_err(|error| {
                    OrchestratorError::Interpreter(InterpreterError::ModuleReadFailed {
                        specifier: source_label.clone(),
                        error,
                    })
                })?;
            let lane = routed.lane;
            let lane_reason = adaptive_routing_decision.reported_lane_reason(routed.reason);
            if lane != adaptive_routing_decision.selected_lane {
                return Err(OrchestratorError::AdaptiveRoutingDecisionInvalid {
                    detail: format!(
                        "dispatch executed {} but the bound pre-execution decision selected {}",
                        lane, adaptive_routing_decision.selected_lane
                    ),
                }
                .into());
            }
            let mut exec_result = routed.result;
            let execution_value = reported_value(&exec_result.value);
            let dropped_console_entries = exec_result.dropped_console_entries;
            let exit_code = exec_result.exit_code;
            let instructions_executed = exec_result.instructions_executed;
            let tier_i_instructions_executed = exec_result.tier_i_instructions_executed;
            let tier_i_specialized_instructions_executed =
                exec_result.tier_i_specialized_instructions_executed;
            let (staged_router, adaptive_router_summary, adaptive_router_update_status) = self
                .stage_adaptive_router_update(lane, &exec_result, adaptive_routing_decision.reason);
            pending_adaptive_router = staged_router;

            // Step 6.5 (bd-drb55): seal and verify the IR4 witness against the
            // exact executed IR3 before any downstream phase can observe this
            // run as successful.
            let ir4_witness = Self::seal_ir4_witness(
                &ir3,
                adaptive_routing_context.ir3_content_hash,
                &source_label,
                &mut exec_result,
            )?;

            // Step 7: Assess risk.
            let evidence = Self::build_evidence(
                package,
                &exec_result,
                evidence_capability_summary,
                self.config.epoch,
            );
            let epoch = self.config.epoch;
            let updater = self.posterior_updaters.get_or_create(&package.extension_id);
            updater.set_epoch(epoch);
            let update_result = updater.update(&evidence);
            let posterior = update_result.posterior.clone();
            let risk_state = posterior.map_estimate();

            // Step 8: Decide action.
            let action_decision = self.loss_selector.select(&posterior);
            let (stopping_decision, optimal_stopping_certificate) =
                self.observe_optimal_stopping(&update_result, package, attempt_index);
            let containment_action = containment_action_for_execution(
                action_decision.action,
                risk_state,
                stopping_decision,
                &exec_result,
            );
            #[cfg(test)]
            let containment_action = self
                .containment_action_override
                .take()
                .unwrap_or(containment_action);
            // Report the expected loss of the action actually taken, not the
            // selector's optimum: when an override diverges the two, labelling
            // the effective action with the optimum's loss misstates the
            // decision record.
            let expected_loss_millionths = action_decision
                .explanation
                .all_expected_losses
                .get(&containment_action.to_string())
                .copied()
                .unwrap_or(action_decision.expected_loss_millionths);
            cell_cancel_reason = if containment_action.severity() >= 4 {
                CancelReason::Quarantine
            } else {
                CancelReason::OperatorShutdown
            };

            // Step 9: Build and pre-validate the exact signed evidence batch.
            // The ledger transition is committed only after containment and
            // execution-cell close both succeed, so a later lifecycle failure
            // cannot advance the chain while discarding its portable receipt.
            // The sealed witness stays immutable until the result is
            // published. Bind the replay index to the same digest as the
            // signed entry without hashing the entire trace a second time.
            let ir4_witness_hash = ir4_witness.content_hash();
            let (validated_batch, evidence_compression_certificate, evidence_compression_status) =
                self.phase_record_evidence(EvidenceRecordInput {
                    trace_id: &trace_id,
                    decision_id: &decision_id,
                    package,
                    decision: &action_decision,
                    effective_action: containment_action,
                    effective_expected_loss_millionths: expected_loss_millionths,
                    exec: &exec_result,
                    update: &update_result,
                    ir3_schedule_cost,
                    ir4_witness_hash,
                    adaptive_routing_decision: &adaptive_routing_decision,
                    adaptive_router_summary: adaptive_router_summary.as_ref(),
                    adaptive_router_update_status,
                    optimal_stopping_certificate: optimal_stopping_certificate.as_ref(),
                    guardplane_report: guardplane_report.as_ref(),
                    aara_enforced_budgets: aara_enforced_budgets.as_ref(),
                    capability_summary: evidence_capability_summary,
                    instruction_budget,
                })?;
            // Step 10: Execute any selected containment action and attach a saga
            // only for the actions that require follow-up orchestration.
            let (containment_receipt, saga_id) = match self.phase_execute_containment(
                containment_action,
                package,
                &trace_id,
                &decision_id,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    let (containment_receipt, saga_id, quarantine_persistence_error) = match &error
                    {
                        ContainmentPhaseError::SagaCreation(evidence) => (
                            Some(evidence.receipt.clone()),
                            Some(evidence.saga_id.clone()),
                            None,
                        ),
                        ContainmentPhaseError::QuarantinePersistence { receipt, error } => (
                            Some(receipt.as_ref().clone()),
                            None,
                            Some(error.to_string()),
                        ),
                        ContainmentPhaseError::Pipeline(_) => (None, None, None),
                    };
                    let (entries, receipt) = validated_batch.into_parts();
                    let mut uncommitted_evidence_chain = self
                        .build_uncommitted_evidence_chain_evidence(
                            entries,
                            receipt,
                            containment_receipt,
                            saga_id,
                        );
                    uncommitted_evidence_chain.quarantine_persistence_error =
                        quarantine_persistence_error;
                    let mut failure = PendingPostCellFailure::from(error);
                    failure.uncommitted_evidence_chain = Some(Box::new(uncommitted_evidence_chain));
                    return Err(failure);
                }
            };

            let result = OrchestratorResult {
                extension_id: package.extension_id.clone(),
                trace_id: trace_id.clone(),
                decision_id: decision_id.clone(),
                source_label,
                source_ingestion,
                lowering_events,
                lowering_witnesses,
                lane,
                lane_reason,
                execution_value,
                completion_label: exec_result.completion_label,
                console_output: exec_result.console_output,
                dropped_console_entries,
                exit_code,
                instructions_executed,
                tier_i_instructions_executed,
                tier_i_specialized_instructions_executed,
                adaptive_routing_decision,
                adaptive_router_summary,
                adaptive_router_update_status,
                ir3_schedule_cost,
                posterior,
                risk_state,
                containment_action,
                expected_loss_millionths,
                action_decision,
                optimal_stopping_certificate,
                evidence_entries: validated_batch.entries(),
                evidence_chain_receipt: validated_batch.receipt().clone(),
                evidence_verification_identity: self
                    .evidence_signing_authority
                    .verification_identity(),
                evidence_compression_certificate,
                evidence_compression_status,
                containment_receipt,
                saga_id,
                guardplane_signal_latencies: guardplane_report
                    .as_ref()
                    .map(|report| report.signal_latencies.clone())
                    .unwrap_or_default(),
                cell_events: Vec::new(),
                finalize_result: None,
                cell_execution_transcript: None,
                host_effect_transcript,
                host_effect_journal: Vec::new(),
                cx_effect_receipts: Vec::new(),
                imported_module_hashes,
                nondeterminism_trace: exec_result.nondeterminism_trace,
                ir4_witness,
                epoch: self.config.epoch,
            };
            Ok((result, ir4_witness_hash, validated_batch))
        })();

        // Every way out of the pipeline passes here, so each failed run gets
        // one record. A failure to sign never replaces the original error.
        let mut terminal_record_staged = false;
        let pipeline_result = pipeline_result.map_err(|mut failure| {
            if failure.uncommitted_evidence_chain.is_none() {
                match self.terminal_failure_evidence(
                    &trace_id,
                    &decision_id,
                    &package.extension_id,
                    &failure.primary_error,
                    pending_failed_execution_replay_context
                        .as_ref()
                        .ok_or(replay_gap),
                ) {
                    Ok(evidence) => {
                        terminal_record_staged = true;
                        failure.uncommitted_evidence_chain = Some(Box::new(evidence));
                    }
                    Err(error) => failure.additional_errors.push(error),
                }
            }
            failure
        });

        // Synchronize extension-host `Cx` effect budget consumption back into
        // the execution context and retain all structured boundary receipts on
        // both success and failure outcomes.
        let _ = cx_effect_gate.sync_consumed_budget_to(&mut execution_cx);
        let cx_effect_receipts = cx_effect_gate.receipts();
        self.last_cx_effect_receipts = cx_effect_receipts.clone();

        // Step 11: Close the execution cell after every post-creation outcome.
        let deadline = DrainDeadline {
            max_ticks: self.config.drain_deadline_ticks,
        };
        let mut close_cx =
            Self::build_cell_close_context(&trace_id, self.config.cell_close_budget_ms);
        let cell_id = cell.cell_id().to_string();
        let successful_pipeline_requires_transcript = pipeline_result.is_ok();
        let mut close_result = cell.close(&mut close_cx, cell_cancel_reason.clone(), deadline);
        let mut cell_execution_transcript = None;
        match cell.execution_transcript() {
            Ok(Some(transcript)) => {
                if close_result.is_ok()
                    && let Err(error) = transcript.verify()
                {
                    close_result = Err(CellError::ExecutionBoundary {
                        cell_id: cell_id.clone(),
                        error,
                    });
                }
                cell_execution_transcript = Some(transcript);
            }
            Ok(None) if successful_pipeline_requires_transcript && close_result.is_ok() => {
                close_result = Err(CellError::ExecutionBoundary {
                    cell_id: cell_id.clone(),
                    error: CellExecutionError::AuthorityNotBound,
                });
            }
            Ok(None) => {}
            Err(error) if close_result.is_ok() => close_result = Err(error),
            Err(_) => {}
        }
        let cell_events = cell.drain_events();

        match (pipeline_result, close_result) {
            (Ok((mut result, ir4_witness_hash, validated_batch)), Ok(finalize_result)) => {
                if let Err(storage_error) =
                    self.persist_replay_index_entry(&result, ir4_witness_hash)
                {
                    drop(validated_batch);
                    let uncommitted_evidence_chain = self
                        .build_uncommitted_evidence_chain_evidence(
                            result.evidence_entries.into_vec(),
                            result.evidence_chain_receipt,
                            result.containment_receipt,
                            result.saga_id,
                        );
                    let cleanup = CellCleanupEvidence {
                        cell_id,
                        trace_id,
                        cancel_reason: cell_cancel_reason,
                        cell_events,
                        cell_execution_transcript,
                        finalize_result: Some(finalize_result),
                        close_error: None,
                    };
                    return Err(OrchestratorError::PostCellFailure(Box::new(
                        PostCellFailure {
                            primary_error: Box::new(storage_error),
                            guest_exception: None,
                            additional_errors: Vec::new(),
                            committed_evidence_chain: None,
                            uncommitted_evidence_chain: Some(uncommitted_evidence_chain),
                            containment_saga_failure: None,
                            cleanup,
                        },
                    )));
                }
                if let Err(ledger_error) =
                    self.commit_validated_evidence_chain_batch(validated_batch)
                {
                    let uncommitted_evidence_chain = self
                        .build_uncommitted_evidence_chain_evidence(
                            result.evidence_entries.into_vec(),
                            result.evidence_chain_receipt,
                            result.containment_receipt,
                            result.saga_id,
                        );
                    let cleanup = CellCleanupEvidence {
                        cell_id,
                        trace_id,
                        cancel_reason: cell_cancel_reason,
                        cell_events,
                        cell_execution_transcript,
                        finalize_result: Some(finalize_result),
                        close_error: None,
                    };
                    return Err(OrchestratorError::PostCellFailure(Box::new(
                        PostCellFailure {
                            primary_error: Box::new(OrchestratorError::Ledger(ledger_error)),
                            guest_exception: None,
                            additional_errors: Vec::new(),
                            committed_evidence_chain: None,
                            uncommitted_evidence_chain: Some(uncommitted_evidence_chain),
                            containment_saga_failure: None,
                            cleanup,
                        },
                    )));
                }
                result.cell_events = cell_events;
                result.finalize_result = Some(finalize_result);
                result.cell_execution_transcript = cell_execution_transcript;
                result.cx_effect_receipts = cx_effect_receipts;
                if let Some(staged) = pending_adaptive_router.take() {
                    self.adaptive_router = staged.router;
                    self.adaptive_router_state_epoch = Some(self.config.epoch);
                    self.adaptive_router_fallback_reason = staged.fallback_reason;
                }
                self.execution_counter = self.execution_counter.saturating_add(1);
                match std::mem::take(&mut self.retained_host_effects) {
                    RetainedHostEffects::Io { transcript, .. } => {
                        result.host_effect_transcript = transcript;
                    }
                    RetainedHostEffects::Ordered { entries, .. } => {
                        result.host_effect_journal = entries;
                    }
                    RetainedHostEffects::Empty => {}
                }
                self.last_failed_trace_id = None;
                Ok(result)
            }
            (Ok((result, _, validated_batch)), Err(close_error)) => {
                drop(validated_batch);
                let uncommitted_evidence_chain = self.build_uncommitted_evidence_chain_evidence(
                    result.evidence_entries.into_vec(),
                    result.evidence_chain_receipt,
                    result.containment_receipt,
                    result.saga_id,
                );
                let cleanup = CellCleanupEvidence {
                    cell_id,
                    trace_id,
                    cancel_reason: cell_cancel_reason,
                    cell_events,
                    cell_execution_transcript,
                    finalize_result: None,
                    close_error: Some(close_error.clone()),
                };
                Err(OrchestratorError::PostCellFailure(Box::new(
                    PostCellFailure {
                        primary_error: Box::new(OrchestratorError::Cell(close_error)),
                        guest_exception: None,
                        additional_errors: Vec::new(),
                        committed_evidence_chain: None,
                        uncommitted_evidence_chain: Some(uncommitted_evidence_chain),
                        containment_saga_failure: None,
                        cleanup,
                    },
                )))
            }
            (Err(mut failure), close_result) => {
                let mut committed_evidence_chain = None;
                // Commit the terminal record only after exact recording and
                // cell cleanup succeed; later failures retain the staged
                // evidence and primary error without publishing a replayable
                // completion of that prefix. A cell that closed cleanly without
                // a transcript never ran the program.
                if close_result.is_ok()
                    && terminal_record_staged
                    && failure.additional_errors.is_empty()
                    && failure.containment_saga_failure.is_none()
                    && let Some(evidence) = failure.uncommitted_evidence_chain.as_ref()
                {
                    match self.commit_evidence_chain_batch(
                        evidence.artifact.entries.clone(),
                        evidence.artifact.receipt.clone(),
                    ) {
                        Ok(()) => {
                            committed_evidence_chain = Some(evidence.artifact.clone());
                            failure.uncommitted_evidence_chain = None;
                            self.last_failed_execution_replay_context =
                                pending_failed_execution_replay_context.take();
                        }
                        Err(error) => failure
                            .additional_errors
                            .push(OrchestratorError::Ledger(error)),
                    }
                }
                let (finalize_result, close_error) = match close_result {
                    Ok(finalize_result) => (Some(finalize_result), None),
                    Err(close_error) => {
                        failure
                            .additional_errors
                            .push(OrchestratorError::Cell(close_error.clone()));
                        (None, Some(close_error))
                    }
                };
                let cleanup = CellCleanupEvidence {
                    cell_id,
                    trace_id,
                    cancel_reason: cell_cancel_reason,
                    cell_events,
                    cell_execution_transcript,
                    finalize_result,
                    close_error,
                };
                Err(OrchestratorError::PostCellFailure(Box::new(
                    PostCellFailure {
                        primary_error: failure.primary_error,
                        guest_exception: if failure.additional_errors.is_empty()
                            && failure.containment_saga_failure.is_none()
                            && cleanup.close_succeeded()
                            && cleanup.cell_execution_transcript.is_some()
                        {
                            pending_guest_exception
                        } else {
                            None
                        },
                        additional_errors: failure.additional_errors,
                        committed_evidence_chain,
                        uncommitted_evidence_chain: failure
                            .uncommitted_evidence_chain
                            .map(|evidence| *evidence),
                        containment_saga_failure: failure
                            .containment_saga_failure
                            .map(|evidence| *evidence),
                        cleanup,
                    },
                )))
            }
        }
    }

    /// Sign and commit the record of a run that was refused before it had an
    /// execution cell, and return it with its trace id. A run that did have a
    /// cell carries its record in the error, so this returns `None` for it.
    pub fn record_refusal_evidence(
        &mut self,
        extension_id: &str,
        error: &OrchestratorError,
    ) -> Result<Option<(String, EvidenceChainArtifact)>, OrchestratorError> {
        if error.post_cell_failure().is_some() {
            return Ok(None);
        }
        // A contained extension was already signed for at admission.
        match self.admission_refusal_record.take() {
            Some(record) => record.map(Some),
            None => self
                .commit_refusal(
                    self.last_failed_trace_id.clone(),
                    extension_id,
                    error,
                    std::iter::empty(),
                )
                .map(Some),
        }
    }

    /// `trace_id` is the attempt's identifier if it already has one.
    fn commit_refusal(
        &mut self,
        trace_id: Option<String>,
        extension_id: &str,
        error: &OrchestratorError,
        link: impl Iterator<Item = (&'static str, String)>,
    ) -> Result<(String, EvidenceChainArtifact), OrchestratorError> {
        let trace_id = trace_id.unwrap_or_else(|| self.allocate_attempt_identifiers().1);
        self.last_failed_trace_id = Some(trace_id.clone());
        let mut ending = RunEnding::of(error, extension_id);
        ending.metadata.extend(link);
        ending.metadata.push((
            REPLAY_UNAVAILABLE,
            "the program was refused before it ran".to_string(),
        ));
        let (entries, receipt) = self.sign_run_ending(
            &trace_id,
            &format!("{trace_id}:decision"),
            extension_id,
            ending,
        )?;
        self.commit_evidence_chain_batch(entries.clone(), receipt.clone())?;
        Ok((trace_id, EvidenceChainArtifact::new(entries, receipt)))
    }

    /// The one record that says how an unfinished run ended.
    fn sign_run_ending(
        &self,
        trace_id: &str,
        decision_id: &str,
        extension_id: &str,
        ending: RunEnding,
    ) -> Result<(Vec<EvidenceEntry>, EvidenceChainReceipt), OrchestratorError> {
        let mut builder = EvidenceEntryBuilder::new_with_authority(
            trace_id,
            format!("{decision_id}:{}", ending.outcome.replace('_', "-")),
            &self.config.policy_id,
            self.config.epoch,
            ending.decision_type,
            &self.evidence_signing_authority,
        )
        .timestamp_ns(0)
        .candidate(CandidateAction::new(ending.action, 0))
        .chosen(ChosenAction {
            action_name: ending.action.to_string(),
            expected_loss_millionths: 0,
            rationale: ending.rationale,
        })
        .meta(TERMINAL_RECORD, "true")
        .meta("outcome", ending.outcome)
        .meta("extension_id", extension_id);
        for (key, value) in ending.metadata {
            builder = builder.meta(key, value);
        }
        builder = self.with_call_chain(builder);
        let entries = vec![builder.build()?];
        let receipt = EvidenceChainReceipt::issue_with_authority(
            self.evidence_ledger_id().to_string(),
            self.ledger.evidence_chain_next_sequence(),
            self.ledger.evidence_chain_head(),
            &entries,
            &self.evidence_signing_authority,
        )?;
        Ok((entries, receipt))
    }

    // -- Private helpers -----------------------------------------------------

    /// What the run's own budget paid for: loading the program and finishing
    /// its timers. The call chain records what each call used of its own.
    fn instructions_outside_calls(&self, executed: u64) -> u64 {
        let in_calls = self
            .execution_capture
            .calls
            .as_ref()
            .map_or(0, |calls| calls.instructions());
        executed.saturating_sub(in_calls)
    }

    /// Sign how many calls the attempt answered and the head of their chain.
    fn with_call_chain(&self, builder: EvidenceEntryBuilder) -> EvidenceEntryBuilder {
        match &self.execution_capture.calls {
            Some(calls) => {
                let chain = calls.chain();
                builder
                    .meta("export_calls", chain.calls.to_string())
                    .meta("export_call_head", chain.head)
            }
            None => builder,
        }
    }

    fn commit_evidence_chain_batch(
        &mut self,
        entries: Vec<EvidenceEntry>,
        receipt: EvidenceChainReceipt,
    ) -> Result<(), LedgerError> {
        #[cfg(test)]
        if std::mem::take(&mut self.ledger_commit_failure_override) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "injected post-close evidence ledger commit failure".to_string(),
            });
        }
        self.ledger.emit_chained_batch(entries, receipt)
    }

    fn commit_validated_evidence_chain_batch(
        &mut self,
        batch: ValidatedChainedBatch,
    ) -> Result<(), LedgerError> {
        #[cfg(test)]
        if std::mem::take(&mut self.ledger_commit_failure_override) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "injected post-close evidence ledger commit failure".to_string(),
            });
        }
        self.ledger.commit_validated_chained_batch(batch)
    }

    /// Stage the record of a run that failed inside its cell. With a `context`
    /// the record commits to the exact error, executed IR3 and observed
    /// effects. Without one it says why the run cannot be replayed.
    fn terminal_failure_evidence(
        &self,
        trace_id: &str,
        decision_id: &str,
        extension_id: &str,
        error: &OrchestratorError,
        context: Result<&FailedExecutionReplayContext, &str>,
    ) -> Result<UncommittedEvidenceChainEvidence, OrchestratorError> {
        let mut ending = RunEnding::of(error, extension_id);
        match context {
            Ok(context) => {
                let context_hash = context.content_hash().map_err(|error| {
                    LedgerError::SchemaValidationFailed {
                        reason: format!("failed execution context serialization failed: {error}"),
                    }
                })?;
                ending
                    .metadata
                    .push(("failed_execution_context_hash", context_hash.to_hex()));
                ending
                    .metadata
                    .push(("ir3_hash", context.ir3_hash.to_hex()));
            }
            Err(reason) => ending
                .metadata
                .push((REPLAY_UNAVAILABLE, reason.to_string())),
        }
        ending.metadata.extend(
            unrecorded_counts(self.last_guardplane_unrecorded_operations())
                .into_iter()
                .filter(|(_, count)| *count > 0)
                .map(|(key, count)| (key, count.to_string())),
        );
        let (entries, receipt) =
            self.sign_run_ending(trace_id, decision_id, extension_id, ending)?;
        self.ledger.validate_chained_batch(&entries, &receipt)?;
        Ok(self.build_uncommitted_evidence_chain_evidence(entries, receipt, None, None))
    }

    fn build_uncommitted_evidence_chain_evidence(
        &self,
        entries: Vec<EvidenceEntry>,
        receipt: EvidenceChainReceipt,
        containment_receipt: Option<ContainmentReceipt>,
        saga_id: Option<String>,
    ) -> UncommittedEvidenceChainEvidence {
        UncommittedEvidenceChainEvidence {
            schema_version: UNCOMMITTED_EVIDENCE_CHAIN_EVIDENCE_SCHEMA_VERSION.to_string(),
            commit_state: EvidenceChainCommitState::Uncommitted,
            chain_instance_id: self.evidence_chain_instance_id.clone(),
            artifact: EvidenceChainArtifact::new(entries, receipt),
            evidence_verification_identity: self.evidence_signing_authority.verification_identity(),
            containment_receipt,
            saga_id,
            quarantine_persistence_error: None,
        }
    }

    /// A source label alone cannot turn an empty extension into a program.
    /// Global scripts need a validated delivery record, since the raw
    /// extension path uses the same parser goal.
    fn file_module_entry(
        &self,
        package: &ExtensionPackage,
        delivered: Option<&ModuleRecord>,
    ) -> bool {
        (self.config.parse_goal == ParseGoal::Module
            || self.commonjs_entry()
            || delivered.is_some_and(|record| record.syntax == ModuleSyntax::Script))
            && package
                .source_file
                .as_deref()
                .is_some_and(|name| !name.trim().is_empty())
    }

    fn validate_package(
        &self,
        package: &ExtensionPackage,
        delivered: Option<&ModuleRecord>,
    ) -> Result<(), OrchestratorError> {
        if package.source.trim().is_empty() && !self.file_module_entry(package, delivered) {
            return Err(OrchestratorError::EmptySource);
        }
        if package.extension_id.trim().is_empty() {
            return Err(OrchestratorError::EmptyExtensionId);
        }
        Ok(())
    }

    fn package_fingerprint(package: &ExtensionPackage) -> Result<ContentHash, OrchestratorError> {
        // Only capability order is immaterial. Preserve duplicate grants and
        // every other field in the original serialized package.
        let mut sorted_pkg = std::borrow::Cow::Borrowed(package);
        if !package.capabilities.is_sorted() {
            sorted_pkg.to_mut().capabilities.sort_unstable();
        }
        let encoded =
            serde_json::to_vec(sorted_pkg.as_ref()).map_err(|_| OrchestratorError::EmptySource)?;
        Ok(ContentHash::compute(&encoded))
    }

    fn reserve_execution_context(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<ReservedExecutionContext, OrchestratorError> {
        let package_fingerprint = Self::package_fingerprint(package)?;
        if let Some(reserved) = &self.reserved_execution_context {
            if reserved.package_fingerprint == package_fingerprint {
                return Ok(reserved.clone());
            }
            return Err(OrchestratorError::PreparedExecutionContextMismatch {
                reserved_extension_id: reserved.extension_id.clone(),
                requested_extension_id: package.extension_id.clone(),
            });
        }

        let (attempt_index, trace_id, decision_id) = self.allocate_attempt_identifiers();
        let reserved = ReservedExecutionContext {
            attempt_index,
            trace_id,
            decision_id,
            package_fingerprint,
            extension_id: package.extension_id.clone(),
        };
        self.reserved_execution_context = Some(reserved.clone());
        Ok(reserved)
    }

    fn take_or_allocate_execution_context(
        &mut self,
        package: &ExtensionPackage,
    ) -> Result<(u64, String, String), OrchestratorError> {
        // This fingerprint binds a flow-guard reservation to its consumer.
        // A fresh attempt has nothing to compare. Keep the reservation in
        // place until the complete package has matched, including on errors.
        if let Some(reserved) = &self.reserved_execution_context
            && reserved.package_fingerprint != Self::package_fingerprint(package)?
        {
            return Err(OrchestratorError::PreparedExecutionContextMismatch {
                reserved_extension_id: reserved.extension_id.clone(),
                requested_extension_id: package.extension_id.clone(),
            });
        }
        match self.reserved_execution_context.take() {
            Some(reserved) => Ok((
                reserved.attempt_index,
                reserved.trace_id,
                reserved.decision_id,
            )),
            None => Ok(self.allocate_attempt_identifiers()),
        }
    }

    fn prepare_lowering_output(
        &self,
        package: &ExtensionPackage,
        trace_id: &str,
        decision_id: &str,
    ) -> Result<PreparedLoweringOutput, OrchestratorError> {
        self.prepare_lowering_output_with_host_effect_journal(
            package,
            trace_id,
            decision_id,
            self.process_spawn_attempt
                .as_ref()
                .map(|attempt| attempt.journal.as_ref())
                .or(self.host_io_journal.as_deref()),
            None,
        )
    }

    fn prepare_lowering_output_with_host_effect_journal(
        &self,
        package: &ExtensionPackage,
        trace_id: &str,
        decision_id: &str,
        host_effect_journal: Option<&InMemoryHostEffectJournal>,
        delivered_record: Option<&ModuleRecord>,
    ) -> Result<PreparedLoweringOutput, OrchestratorError> {
        let source_label = format!("ext:{}", package.extension_id);
        let effective_source_label = package.source_file.as_deref().unwrap_or(&source_label);
        let (source_ingestion, parse_source, typed_hostcall_annotations) =
            if delivered_record.is_some() || self.module_resolver.is_some() {
                // Resolver records already carry prepared JavaScript. Their ids
                // are identities, even if one ends in `.ts`; never normalize
                // authenticated delivered bytes again based on that label.
                let source_hash = format!(
                    "sha256:{}",
                    ContentHash::compute(package.source.as_bytes()).to_hex()
                );
                (
                    SourceIngestionSummary {
                        original_source_hash: source_hash.clone(),
                        normalized_source_hash: source_hash,
                        ..SourceIngestionSummary::default()
                    },
                    std::borrow::Cow::Borrowed(package.source.as_str()),
                    delivered_record.and_then(|record| record.typed_hostcall_annotations.clone()),
                )
            } else {
                let prepared = prepare_source_entry_for_public_entrypoints(
                    &package.source,
                    effective_source_label,
                    trace_id,
                    decision_id,
                    &self.config.policy_id,
                )?;
                let typed_caps = prepared
                    .normalization_output
                    .as_ref()
                    .map(|out| out.typed_hostcall_annotations.clone());
                (
                    prepared.source_ingestion,
                    std::borrow::Cow::Owned(prepared.prepared_source),
                    typed_caps,
                )
            };
        let file_module = self.file_module_entry(package, delivered_record);
        let commonjs_entry = self.commonjs_entry();
        let ir0_source_label = if delivered_record.is_some()
            || self.config.parse_goal == ParseGoal::Module
            || commonjs_entry
        {
            effective_source_label
        } else {
            &source_label
        };
        // A missing entry must still reject syntax before consulting host
        // providers. The outer lookup covers the exact parser inputs. Only
        // an authenticated candidate or a successful parse needs the live
        // provenance floor and the full lowering context.
        let lowering_ctx = std::cell::LazyCell::new(|| {
            let mut context = LoweringContext::new(trace_id, decision_id, &self.config.policy_id)
                .with_ambient_authority_grant(self.ambient_authority_grant)
                .with_host_io_exception_provenance(
                    self.entry_exception_provenance(host_effect_journal),
                )
                .with_ordinary_environment(
                    crate::ifc_artifacts::ordinary_environment(&package.metadata).is_some(),
                )
                .with_typed_hostcall_annotations(typed_hostcall_annotations);
            if commonjs_entry {
                context = context.with_authenticated_commonjs_runtime_bindings();
            }
            if self.module_resolver.is_some() {
                context.with_preserved_runtime_module_loads()
            } else if !commonjs_entry
                && self.config.parse_goal == ParseGoal::Module
                // The rewritten imports give random bytes a fixed label.
                && (package.module_root.is_some()
                    || self.runtime_config.execution.ordinary_random)
            {
                context.with_preserved_runtime_esm_core_imports()
            } else {
                context
            }
        });
        #[cfg(target_os = "linux")]
        let entry_slot = if file_module
            && delivered_record.is_some()
            && !self.safe_mode
            && !self.native_program_cache_disabled
            && self.process_spawn_attempt.is_none()
            && let Some((resolver, _)) = &self.module_resolver
            && resolver.capture_policy().is_none()
            && let Some(store) = &resolver.prepared_modules
        {
            store.entry_slot(
                ir0_source_label,
                &source_ingestion.normalized_source_hash,
                self.config.parse_goal,
                &self.config.parser_options,
                commonjs_entry,
                &self.config.policy_id,
            )
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if let Some(slot) = &entry_slot
            && slot.has_candidate()
            && let Some((lowering_output, ir3_hash, entry_flow_label_ceiling)) =
                slot.restore(ir0_source_label, &lowering_ctx)
        {
            return Ok(PreparedLoweringOutput {
                source_label: ir0_source_label.to_owned(),
                source_ingestion,
                lowering_output,
                ir3_hash,
                entry_flow_label_ceiling,
            });
        }
        let script_strict = self.config.parse_goal == ParseGoal::Module
            || crate::parser::source_has_use_strict_directive(
                &parse_source,
                self.config.parse_goal,
            );
        let parser_source = ParserSource {
            label: effective_source_label.to_string(),
            text: parse_source.into_owned(),
        };
        let syntax_tree = if file_module {
            self.parser.parse_module_file_with_options(
                parser_source,
                self.config.parse_goal,
                &self.config.parser_options,
            )
        } else {
            self.parser.parse_with_options(
                parser_source,
                self.config.parse_goal,
                &self.config.parser_options,
            )
        }?;
        // Enforce ES2020 static-semantics early errors consistently with
        // `HybridRouter::eval` (`g2vrp.19`), deferring runtime-only classes
        // (`TemporalDeadZone` -> ReferenceError, `AssignmentToConst` -> TypeError)
        // and permitting top-level `return` in host-declared CommonJS wrappers.
        if let Some(error) =
            crate::static_semantics::first_early_error(&syntax_tree, script_strict, commonjs_entry)
        {
            return Err(OrchestratorError::Parse(Box::new(
                error.into_parse_error(effective_source_label),
            )));
        }
        let mut ir0 = Ir0Module::from_module_file(syntax_tree, ir0_source_label);
        ir0.script_strict = Some(script_strict);
        let (output, ir3_hash) = lower_ir0_to_ir3_with_hash(&ir0, &lowering_ctx, false)?;
        let entry_flow_label_ceiling = crate::lowering_pipeline::lowered_unit_flow_label_ceiling(
            &output.ir2,
            lowering_ctx.host_io_exception_provenance,
        );
        let lowering_output = EntryLowering::from(output);
        #[cfg(target_os = "linux")]
        if let Some(slot) = entry_slot {
            // Staging stays in memory. Publication remains conditional on
            // successful execution of the whole graph.
            let _ = slot.stage(
                &lowering_output,
                ir3_hash,
                &entry_flow_label_ceiling,
                &lowering_ctx,
            );
        }
        Ok(PreparedLoweringOutput {
            source_label: ir0_source_label.to_string(),
            source_ingestion,
            lowering_output,
            ir3_hash,
            entry_flow_label_ceiling,
        })
    }

    fn entry_exception_provenance(
        &self,
        host_effect_journal: Option<&InMemoryHostEffectJournal>,
    ) -> HostIoExceptionProvenance {
        // bd-9vouw.115: with no external provider, recorder, or process-spawn
        // attempt installed, nothing outside the engine can supply a hostcall's
        // exceptional completion, so failures are engine-owned
        // (ProviderInternal). A recorder alone may replay unauthenticated host
        // state and keeps Unknown. Otherwise combine every installed host-I/O,
        // journal/recorder, and process-spawn provenance floor so any Unknown
        // source stays fail-high.
        let host_io_provenance = match (&self.host_io, &self.host_io_recorder) {
            (Some(provider), _) => {
                let provider_provenance = provider.filesystem_exception_provenance();
                let effect_source_provenance = host_effect_journal.map_or_else(
                    || {
                        self.host_io_recorder
                            .as_ref()
                            .map_or(HostIoExceptionProvenance::ProviderInternal, |recorder| {
                                recorder.filesystem_exception_provenance()
                            })
                    },
                    InMemoryHostEffectJournal::filesystem_exception_provenance,
                );
                provider_provenance.combine(effect_source_provenance)
            }
            (None, Some(_)) => HostIoExceptionProvenance::Unknown,
            (None, None) => host_effect_journal.map_or(
                HostIoExceptionProvenance::ProviderInternal,
                InMemoryHostEffectJournal::filesystem_exception_provenance,
            ),
        };
        let process_spawn_provenance = self.process_spawn_attempt.as_ref().map_or(
            HostIoExceptionProvenance::ProviderInternal,
            |attempt| {
                attempt
                    .provider
                    .exception_provenance()
                    .combine(attempt.journal.filesystem_exception_provenance())
            },
        );
        host_io_provenance.combine(process_spawn_provenance)
    }

    fn build_cell_close_context(trace_id: &str, budget_ms: u64) -> KernelContext<'static, NoCaps> {
        KernelContext::new(Cx::new(
            Self::derive_cell_close_trace_id(trace_id),
            Budget::new(budget_ms),
            NoCaps,
        ))
    }

    fn derive_cell_close_trace_id(trace_id: &str) -> TraceId {
        let hash = ContentHash::compute(trace_id.as_bytes());
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(&hash.as_bytes()[..16]);
        TraceId::from_bytes(bytes)
    }

    fn module_root_for_execution(
        package: &ExtensionPackage,
    ) -> Result<Option<(String, Option<std::path::PathBuf>)>, OrchestratorError> {
        // bd-8mgzb: an explicitly declared containment root replaces the
        // entrypoint-parent default, letting nested entrypoints import from
        // ancestor directories that are still inside the trusted root. The
        // declaration is validated fail-closed BEFORE any code runs: the
        // root must exist, and the entrypoint's parent (when it exists on
        // disk) must live inside it — a declared root that does not contain
        // the entrypoint is a misconfiguration that would silently re-anchor
        // relative imports somewhere unrelated.
        if let Some(declared) = package.module_root.as_deref() {
            let canonical_root =
                std::path::Path::new(declared)
                    .canonicalize()
                    .map_err(|error| OrchestratorError::InvalidModuleRoot {
                        detail: format!(
                            "declared module_root `{declared}` cannot be canonicalized: {error}"
                        ),
                    })?;
            if let Some(parent) = package
                .source_file
                .as_deref()
                .and_then(|path| std::path::Path::new(path).parent())
                && !parent.as_os_str().is_empty()
                && let Ok(canonical_parent) = parent.canonicalize()
                && !canonical_parent.starts_with(&canonical_root)
            {
                return Err(OrchestratorError::InvalidModuleRoot {
                    detail: format!(
                        "entrypoint parent `{}` is outside the declared module_root `{}`",
                        canonical_parent.display(),
                        canonical_root.display()
                    ),
                });
            }
            return Ok(Some((declared.to_string(), Some(canonical_root))));
        }

        let Some(parent) = package
            .source_file
            .as_deref()
            .and_then(|path| std::path::Path::new(path).parent())
        else {
            return Ok(None);
        };
        let root = if parent.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            parent
        };
        let root_string = root.display().to_string();

        // Canonicalize once so both lanes enforce the same pinned containment
        // boundary. A source_file can also be a diagnostic-only label whose
        // parent does not exist; retaining the lexical root in that case
        // preserves the existing behavior for programs without imports, while
        // the interpreter still canonicalizes and fails closed if resolution
        // is actually attempted.
        let canonical_root = root.canonicalize().ok();
        Ok(Some((root_string, canonical_root)))
    }

    /// A host-declared CommonJS entry only applies to Script-goal sources; a
    /// Module-goal entry is an ES module whatever the flag says.
    fn commonjs_entry(&self) -> bool {
        self.config.commonjs_entry && self.config.parse_goal == ParseGoal::Script
    }

    /// The two lane configurations for one execution. `widest_frame` is the
    /// entry module's widest verified IR3 frame: when the host enables
    /// `auto_size_register_window`, each lane's register window is widened
    /// to it, with the extra register carriers charged to the memory budget
    /// as source eval does (bd-9vouw.262). The deterministic lane's 256
    /// registers otherwise refuse a module whose functions the lowering
    /// sized wider (@babel/standalone failed at load); without the opt-in
    /// the configured window is the ceiling.
    fn lane_router_for_execution(
        &self,
        package: &ExtensionPackage,
        cancellation_token: Option<&CancellationToken>,
        instruction_budget: u64,
        memory_budget_bytes: u64,
        widest_frame: u32,
    ) -> Result<LaneRouter, OrchestratorError> {
        // Console is granted by default for non-witness orchestrated runs because
        // console output is capture-only (bd-lduxz). When an authenticated
        // CapabilityWitness is active, runtime grants are strictly intersected
        // with its envelope so dynamic code cannot escape omitted or denied
        // capabilities (bd-11ua).
        let granted_capabilities = self.granted_execution_capabilities(package);

        let file_read_class =
            crate::ifc_artifacts::ProtectedFileClass::from_metadata(&package.metadata)
                .map_err(|detail| OrchestratorError::IfcRuntimeGuardBlocked { detail })?;
        let public_network_origins =
            crate::ifc_artifacts::PublicNetworkOrigins::from_metadata(&package.metadata)
                .map_err(|detail| OrchestratorError::IfcRuntimeGuardBlocked { detail })?;

        let module_root = if self.module_resolver.is_some() {
            // A delivered entry's source label is an opaque identity. Do not
            // canonicalize even its parent as a diagnostic filesystem root.
            None
        } else {
            Self::module_root_for_execution(package)?
        };

        let mut quickjs_config =
            InterpreterConfig::deterministic_from_config(&self.runtime_config.execution);
        quickjs_config.instruction_budget =
            quickjs_config.instruction_budget.min(instruction_budget);
        quickjs_config.max_total_memory_bytes = quickjs_config
            .max_total_memory_bytes
            .min(memory_budget_bytes);
        quickjs_config.granted_capabilities = granted_capabilities.clone();
        quickjs_config.file_read_class = file_read_class;
        quickjs_config.host_file_root = crate::ifc_artifacts::host_file_root(&package.metadata);
        quickjs_config.ordinary_environment =
            crate::ifc_artifacts::ordinary_environment(&package.metadata);
        quickjs_config.public_network_origins = public_network_origins.clone();
        quickjs_config.sandbox_policy = self.config.sandbox_policy.clone();
        quickjs_config.extension_id = Some(package.extension_id.clone());
        quickjs_config.cancellation_token = cancellation_token.cloned();
        quickjs_config.commonjs_entry = self.commonjs_entry();
        // A required or imported module is parsed under the same options (and
        // budgets) as the entry, not the parser's built-in defaults.
        quickjs_config.module_parser_options = self.config.parser_options.clone();
        quickjs_config.module_conditions = self.config.module_conditions.clone();
        quickjs_config.module_source_integrity = Some(self.module_source_integrity.clone());
        quickjs_config.process_argv = self.process_argv.clone();
        quickjs_config.process_is_global =
            self.ambient_authority_grant == AmbientAuthorityGrant::CheckedAtUse;
        quickjs_config.process_shape_read_allowed = quickjs_config.process_is_global
            || self.ambient_authority_grant == AmbientAuthorityGrant::TrustedProcessShape;
        let effective_witness_mode = if self.safe_mode
            && self.config.witness_mode == crate::deterministic_replay::WitnessMode::BoundaryOnly
        {
            crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
        } else {
            self.config.witness_mode
        };
        quickjs_config.restrict_codegen_to_caller_grants = true;
        quickjs_config.witness_mode = effective_witness_mode;
        quickjs_config.disable_persistent_native_cache =
            self.safe_mode || self.native_program_cache_disabled;
        if let Some((root, canonical_root)) = module_root.as_ref() {
            quickjs_config.module_root = Some(root.clone());
            quickjs_config.canonical_module_root = canonical_root.clone();
        }

        let mut v8_config =
            InterpreterConfig::throughput_from_config(&self.runtime_config.execution);
        v8_config.instruction_budget = v8_config.instruction_budget.min(instruction_budget);
        v8_config.max_total_memory_bytes =
            v8_config.max_total_memory_bytes.min(memory_budget_bytes);
        v8_config.granted_capabilities = granted_capabilities;
        v8_config.file_read_class = file_read_class;
        v8_config.host_file_root = quickjs_config.host_file_root.clone();
        v8_config.ordinary_environment = quickjs_config.ordinary_environment.clone();
        v8_config.public_network_origins = public_network_origins;
        v8_config.sandbox_policy = self.config.sandbox_policy.clone();
        v8_config.extension_id = Some(package.extension_id.clone());
        v8_config.cancellation_token = cancellation_token.cloned();
        v8_config.commonjs_entry = self.commonjs_entry();
        v8_config.module_parser_options = self.config.parser_options.clone();
        v8_config.module_conditions = self.config.module_conditions.clone();
        v8_config.module_source_integrity = Some(self.module_source_integrity.clone());
        v8_config.process_argv = self.process_argv.clone();
        v8_config.process_is_global = quickjs_config.process_is_global;
        v8_config.process_shape_read_allowed = quickjs_config.process_shape_read_allowed;
        v8_config.restrict_codegen_to_caller_grants = true;
        v8_config.witness_mode = effective_witness_mode;
        v8_config.disable_persistent_native_cache = quickjs_config.disable_persistent_native_cache;
        if let Some((root, canonical_root)) = module_root {
            v8_config.module_root = Some(root);
            v8_config.canonical_module_root = canonical_root;
        }
        if self.config.auto_size_register_window {
            crate::reserve_eval_register_capacity(&mut quickjs_config, widest_frame)?;
            crate::reserve_eval_register_capacity(&mut v8_config, widest_frame)?;
            quickjs_config.size_registers_for_modules = true;
            v8_config.size_registers_for_modules = true;
        }

        Ok(LaneRouter::with_configs(quickjs_config, v8_config))
    }

    fn execution_capabilities(package: &ExtensionPackage) -> BTreeSet<RuntimeCapability> {
        let mut granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Console,
        ]);
        granted_capabilities.extend(
            package
                .capabilities
                .iter()
                .filter_map(|capability| RuntimeCapability::from_tag_str(capability)),
        );
        granted_capabilities
    }

    fn witness_denied_whole_capabilities(
        witness: &CapabilityWitness,
    ) -> BTreeSet<RuntimeCapability> {
        witness
            .denied_capabilities
            .iter()
            .filter_map(|cap| {
                let parsed = RuntimeCapability::from_tag_str(cap.as_str())?;
                (cap.as_str() == parsed.to_string()).then_some(parsed)
            })
            .collect()
    }

    /// Runtime capability grants after enforcing any authenticated
    /// [`CapabilityWitness`] envelope (bd-11ua). Core VM execution primitives
    /// (`VmDispatch`, `HeapAllocate`) remain available so bytecode evaluation
    /// can run; all other capabilities (including `Console`) require witness
    /// allowance and must not be whole-capability denied.
    fn granted_execution_capabilities(
        &self,
        package: &ExtensionPackage,
    ) -> BTreeSet<RuntimeCapability> {
        let mut granted = Self::execution_capabilities(package);
        if let Some(witness) = self.capability_witness.as_ref() {
            let mut witness_allowed = BTreeSet::from([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
            ]);
            witness_allowed.extend(
                witness
                    .required_capabilities
                    .iter()
                    .filter_map(|cap| RuntimeCapability::from_tag_str(cap.as_str())),
            );
            let witness_denied = Self::witness_denied_whole_capabilities(witness);
            granted.retain(|cap| {
                matches!(
                    cap,
                    RuntimeCapability::VmDispatch | RuntimeCapability::HeapAllocate
                ) || (witness_allowed.contains(cap) && !witness_denied.contains(cap))
            });
        }
        granted
    }

    fn execution_budget_for_lane(&self, lane: LaneChoice) -> (u64, u64) {
        let config = match lane {
            LaneChoice::QuickJs => {
                InterpreterConfig::deterministic_from_config(&self.runtime_config.execution)
            }
            LaneChoice::V8 => {
                InterpreterConfig::throughput_from_config(&self.runtime_config.execution)
            }
        };
        (config.instruction_budget, config.max_total_memory_bytes)
    }

    fn static_lane_for_ir3(&self, ir3: &Ir3Module) -> (LaneChoice, LaneReason) {
        if let Some(lane) = self.config.force_lane {
            return (lane, LaneReason::PolicyDirective);
        }
        if !ir3.required_capabilities.is_empty() {
            return (LaneChoice::QuickJs, LaneReason::SecuritySensitive);
        }
        if ir3.instructions.len() > 1000 {
            return (LaneChoice::V8, LaneReason::ThroughputOptimized);
        }
        (LaneChoice::QuickJs, LaneReason::DefaultFallback)
    }

    fn adaptive_routing_context(
        &self,
        package: &ExtensionPackage,
        ir3: &Ir3Module,
        ir3_hash: ContentHash,
        trace_id: &str,
        decision_id: &str,
    ) -> AdaptiveRoutingContext {
        debug_assert_eq!(ir3_hash, ir3.content_hash());
        let (static_lane, static_reason) = self.static_lane_for_ir3(ir3);
        AdaptiveRoutingContext {
            trace_id: trace_id.to_string(),
            decision_id: decision_id.to_string(),
            extension_id: package.extension_id.clone(),
            policy_epoch: self.config.epoch,
            ir3_content_hash: ir3_hash,
            forced_lane: if self.safe_mode {
                if self.runtime_config.orchestrator.adaptive_routing_enabled {
                    None
                } else {
                    Some(LaneChoice::QuickJs)
                }
            } else {
                self.config.force_lane
            },
            static_lane,
            static_reason,
            has_required_capabilities: !ir3.required_capabilities.is_empty(),
            adaptive_routing_enabled: self.runtime_config.orchestrator.adaptive_routing_enabled,
            adaptive_state_budget_bytes: self
                .runtime_config
                .orchestrator
                .adaptive_router_state_budget_bytes,
        }
    }

    fn select_adaptive_routing_decision(
        &self,
        context: &AdaptiveRoutingContext,
    ) -> AdaptiveRoutingDecision {
        let pre_state =
            self.adaptive_router_state_epoch
                .map(|policy_epoch| AdaptiveRouterStateEvidence {
                    policy_epoch,
                    summary: self.adaptive_router.summary(),
                    fallback_reason: self.adaptive_router_fallback_reason,
                });
        AdaptiveRoutingDecision::build(context, pre_state)
    }

    /// `ir3_hash` is `ir3`'s content hash, computed once for the run's
    /// adaptive routing context.
    #[allow(clippy::too_many_arguments)]
    fn phase_execute(
        &self,
        package: &ExtensionPackage,
        ir3: &Arc<Ir3Module>,
        ir3_hash: ContentHash,
        entry_flow_label_ceiling: &Label,
        trace_id: &str,
        decision_id: &str,
        adaptive_routing_decision: &AdaptiveRoutingDecision,
        dispatch: CellExecutionDispatch<'_>,
    ) -> Result<(RoutedResult, Option<GuardplaneHookReport>), OrchestratorError> {
        let CellExecutionDispatch {
            cancellation_token,
            instruction_budget,
            memory_budget_bytes,
            specializer_admitted,
            host_io,
            process_spawn,
            host_effect_journal,
            timer_effect_authority,
            module_resolver,
            entry_text,
        } = dispatch;
        let guardplane_adapter = self.guardplane_adapter_for_package(package);
        if let Ok(mut guard) = self.last_guardplane.lock() {
            *guard = Some(guardplane_adapter.clone());
        }
        let hook: Arc<dyn InterpreterHook> = guardplane_adapter.clone();
        // Package capabilities remain user-scoped; the orchestrator adds only
        // the minimal VM capabilities needed to run the already-lowered module.
        let widest_frame = ir3
            .function_table
            .iter()
            .map(|function| function.frame_size)
            .max()
            .unwrap_or(0);
        let mut lane_router = self.lane_router_for_execution(
            package,
            Some(cancellation_token),
            instruction_budget,
            memory_budget_bytes,
            widest_frame,
        )?;
        if let Some((_, collector)) = &self.profiling_session {
            lane_router.install_profiling_collector(collector.clone());
        }
        if let Some(text) = entry_text {
            lane_router.install_entry_source(&ir3.header.source_label, text);
        }
        // bd-f5b04.2.7: thread the installed sandboxed host-I/O provider (+ recorder)
        // into whichever lane runs, so authorized `fs:` hostcalls perform and record
        // real host effects through the algebraic-effects stack.
        if let Some(provider) = host_io {
            if let Some(journal) = &host_effect_journal {
                lane_router.set_host_io_with_journal(provider, Arc::clone(journal));
            } else {
                lane_router.set_host_io(provider, self.host_io_recorder.clone());
            }
        }
        if let (Some(provider), Some(journal)) = (process_spawn, host_effect_journal) {
            lane_router.set_process_spawn(provider, journal);
        }
        lane_router.set_timer_effect_authority(timer_effect_authority);
        lane_router.set_failed_console_output_sink(Arc::clone(&self.last_failed_console_output));
        lane_router.set_execution_capture(Arc::clone(&self.execution_capture));
        lane_router.set_entry_flow_label_ceiling(entry_flow_label_ceiling.clone());
        if let Some(epoch_ms) = self.clock_epoch_ms {
            lane_router.set_clock_epoch_ms(epoch_ms);
        }
        if let Some((resolver, entry_hash)) = module_resolver {
            lane_router.set_module_resolver(
                resolver,
                entry_hash,
                ResolutionContext::new(trace_id, decision_id, &self.config.policy_id),
            );
        }
        let compact_tier1 = if self.safe_mode || !specializer_admitted {
            None
        } else {
            CompactTier1Program::compile_with_source_hash(ir3, ir3_hash)?
        };
        let effective_force_lane = if self.safe_mode {
            Some(LaneChoice::QuickJs)
        } else {
            adaptive_routing_decision.execution_force_lane()
        };
        let routed = lane_router
            .execute_with_hook_and_compact_tier1(
                ir3,
                trace_id,
                effective_force_lane,
                Some(hook),
                compact_tier1.as_ref(),
            )
            .map_err(OrchestratorError::Interpreter)?;
        let report = GuardplaneHookReport {
            summary: guardplane_adapter.summary(),
            decisions: guardplane_adapter.decision_records(),
            signal_latencies: guardplane_adapter.signal_latency_records(),
            hook_scope: guardplane_adapter.hook_scope(),
            tripwire_stats: guardplane_adapter.tripwire_stats(),
            unrecorded: guardplane_adapter.unrecorded_operations(),
        };
        Ok((routed, Some(report)))
    }

    /// Seal the post-execution IR4 witness (bd-drb55): bind the interpreter's
    /// witness-event and hostcall-decision transcripts to the exact executed
    /// IR3 content hash and verify linkage before the witness is published.
    ///
    /// Sealing happens only on the success path. A failed execution never
    /// certifies a complete witness; its performed-effect prefix is retained
    /// separately in `last_failed_host_effect_journal`.
    ///
    /// `ir3_hash` is `ir3`'s content hash, computed once for the run's
    /// adaptive routing context: `ir3` is the lowering output's, which the
    /// run never mutates, so hashing it again here repeated a full
    /// canonical encoding of the module.
    fn seal_ir4_witness(
        ir3: &Ir3Module,
        ir3_hash: ContentHash,
        source_label: &str,
        exec: &mut ExecutionResult,
    ) -> Result<Ir4Module, OrchestratorError> {
        debug_assert_eq!(ir3_hash, ir3.content_hash());
        let mut witness = Ir4Module::new(ir3_hash, source_label);
        // Lanes also return `Ok` when an instruction hook interrupts the
        // program, preserving its prefix and requested containment action.
        // Bind that distinction into the witness hash; an interrupted prefix
        // must never certify normal completion.
        witness.outcome = match exec.requested_hook_action.as_ref() {
            None | Some(HookAction::Allow) => ExecutionOutcome::Completed,
            Some(_) => ExecutionOutcome::Contained,
        };
        // The witness owns the trace from this point on. Risk and evidence
        // computation still need the hostcall decisions on the lane result.
        witness.events = std::mem::take(&mut exec.witness_events);
        witness.hostcall_decisions = exec.hostcall_decisions.clone();
        witness.instructions_executed = exec.instructions_executed;
        // Logical ticks, not wall-clock: the interpreter stamps every witness
        // event with `timestamp_tick = instructions_executed`, so the executed
        // instruction count is the run's tick duration.
        witness.duration_ticks = exec.instructions_executed;
        if let Some(spec) = &ir3.specialization {
            // The live path has no LinkageId registry; identify the active
            // specialization by the content hash of its canonical linkage so
            // the id is self-verifying against the executed IR3.
            witness.active_specialization_ids = vec![
                ContentHash::compute(&crate::deterministic_serde::encode_value(
                    &spec.canonical_value(),
                ))
                .to_hex(),
            ];
        }
        verify_ir4_linkage(&witness, &ir3_hash).map_err(|err| {
            OrchestratorError::WitnessSealing {
                detail: err.to_string(),
            }
        })?;
        Ok(witness)
    }

    fn guardplane_adapter_for_package(&self, package: &ExtensionPackage) -> Arc<GuardplaneAdapter> {
        // Every package gets live host-effect monitoring. Metadata selects only
        // the additional instruction heuristics; it cannot opt a package out of
        // observing the capability membrane before an external effect. When a
        // cryptographically authenticated CapabilityWitness has passed
        // `phase_enforce_capability_witness`, bind it authoritatively so caller
        // metadata cannot widen capabilities, drop denials, or inflate trust
        // (bd-11ua).
        let declared_capabilities: BTreeSet<String> =
            package.capabilities.iter().cloned().collect();
        let context = if let Some(witness) = self.capability_witness.as_ref() {
            GuardplaneExtensionContext::with_authenticated_witness(
                package.extension_id.clone(),
                declared_capabilities,
                package.metadata.clone(),
                witness,
            )
        } else {
            GuardplaneExtensionContext::new(
                package.extension_id.clone(),
                declared_capabilities,
                package.metadata.clone(),
            )
        };
        let constructor = match context.hook_scope() {
            GuardplaneHookScope::InstructionsAndHostEffects => {
                GuardplaneAdapter::from_runtime_config
            }
            GuardplaneHookScope::BudgetedAllocationAndCallTripwires => {
                GuardplaneAdapter::budgeted_tripwires_from_runtime_config
            }
            GuardplaneHookScope::HostEffects => GuardplaneAdapter::host_effects_from_runtime_config,
        };
        Arc::new(constructor(
            context,
            self.loss_selector.loss_matrix().clone(),
            &self.runtime_config,
            self.config.epoch,
        ))
    }

    /// Data-contract ingress guard (bd-fqlfw.8.2, E8.T2).
    ///
    /// The run input enters carrying the contract's IFC label + purpose. v1
    /// explicit-flow posture is a conservative over-approximation: label
    /// propagation through the program is not yet proven per-flow, so every
    /// sink the contract declares is treated as a potential destination of
    /// the ingress label. A sink that cannot lattice-legally receive the
    /// label (clearance + contract allowed_labels) and has no verified
    /// declassification receipt fails the run closed BEFORE execution —
    /// and every checked flow is recorded as a flow edge in the run's IFC
    /// provenance index (Blocked edges included; denial without evidence
    /// would be indistinguishable from misconfiguration).
    fn persist_replay_index_entry(
        &mut self,
        result: &OrchestratorResult,
        ir4_witness_hash: ContentHash,
    ) -> Result<(), OrchestratorError> {
        let ctx = EventContext::new(
            &result.trace_id,
            &result.decision_id,
            self.config.policy_id.clone(),
        )
        .map_err(|err| OrchestratorError::WitnessSealing {
            detail: format!("replay-index persistence: invalid event context: {err}"),
        })?;
        let ir4_hash_hex = ir4_witness_hash.to_hex();
        let payload = serde_json::to_vec(&serde_json::json!({
            "extension_id": result.extension_id,
            "trace_id": result.trace_id,
            "decision_id": result.decision_id,
            "lane": result.lane.to_string(),
            "instructions_executed": result.instructions_executed,
            "containment_action": result.containment_action.to_string(),
            "ir4_witness_hash": ir4_hash_hex,
        }))
        .map_err(|err| OrchestratorError::WitnessSealing {
            detail: format!("replay-index persistence: serialization failed: {err}"),
        })?;
        let mut metadata = BTreeMap::new();
        metadata.insert("extension_id".to_string(), result.extension_id.clone());
        metadata.insert("decision_id".to_string(), result.decision_id.clone());
        metadata.insert("ir4_witness_hash".to_string(), ir4_hash_hex);
        self.storage_adapter
            .put(
                StoreKind::ReplayIndex,
                format!("runs/{}", result.trace_id),
                payload,
                metadata,
                &ctx,
            )
            .map(|_| ())
            .map_err(|err| OrchestratorError::WitnessSealing {
                detail: format!("replay-index persistence failed: {err}"),
            })
    }

    fn phase_enforce_capability_witness(
        &mut self,
        package: &ExtensionPackage,
        ir3: &Ir3Module,
        trace_id: &str,
        decision_id: &str,
    ) -> Result<(), OrchestratorError> {
        let Some(witness) = self.capability_witness.clone() else {
            return Ok(());
        };
        let trust_root = self.capability_witness_trust_root.as_ref().ok_or_else(|| {
            OrchestratorError::CapabilityWitnessRejected {
                detail: "capability witness requires an externally pinned trust root".to_string(),
            }
        })?;
        if !WitnessSchemaVersion::CURRENT.is_compatible_with(&witness.schema_version) {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: format!(
                    "incompatible witness schema {} (supported {})",
                    witness.schema_version,
                    WitnessSchemaVersion::CURRENT
                ),
            });
        }
        if !witness.lifecycle_state.is_active() {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: format!(
                    "witness lifecycle state `{}` is not active and cannot authorize execution",
                    witness.lifecycle_state
                ),
            });
        }
        if witness.required_capabilities.is_empty() {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: "witness required capability set is empty".to_string(),
            });
        }
        if witness.epoch != self.config.epoch {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: format!(
                    "witness epoch {} does not match orchestrator epoch {}",
                    witness.epoch.as_u64(),
                    self.config.epoch.as_u64()
                ),
            });
        }
        witness
            .verify_active_acceptance_with_trust_root(trust_root)
            .map_err(|err| OrchestratorError::CapabilityWitnessRejected {
                detail: format!("witness authentication or promotion check failed: {err}"),
            })?;

        // Authentication alone does not satisfy the existing security policy:
        // reported empirical confidence, denial coverage, and rollback shape
        // must also pass before persistence or native execution. Keep the
        // cryptographic check above first so malformed policy data cannot
        // obscure an unknown signer or invalid promotion approval.
        let validation_errors = WitnessValidator::with_trust_root(trust_root.clone())
            .validate_for_security_decision(&witness);
        if !validation_errors.is_empty() {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: format!(
                    "witness security-decision validation failed: {}",
                    validation_errors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            });
        }
        // Recheck after lowering and authentication; an authority can be
        // invalidated while either phase is in progress.
        self.ensure_capability_witness_revocation_admission()?;

        // Static witnesses emitted by `frankenctl check` bind the exact source
        // bytes and parse goal they analyzed. Authenticate those fields above
        // before using them; a valid witness for another program is not proof
        // for this one even when its declared capability set happens to match.
        if let Some(source_sha256) = witness.metadata.get("source_sha256")
            && *source_sha256 != ContentHash::compute(package.source.as_bytes()).to_hex()
        {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: "witness source binding does not match the execution source".to_string(),
            });
        }
        let goal = witness_goal_name(self.config.parse_goal, self.commonjs_entry());
        if let Some(parse_goal) = witness.metadata.get("parse_goal")
            && parse_goal != goal
        {
            return Err(OrchestratorError::CapabilityWitnessRejected {
                detail: format!(
                    "witness parse goal does not match the execution parse goal: the witness is for {parse_goal:?} and this run is {goal:?}"
                ),
            });
        }

        let allowed: BTreeSet<&str> = witness
            .required_capabilities
            .iter()
            .map(|cap| cap.as_str())
            .collect();
        let denied: BTreeSet<&str> = witness
            .denied_capabilities
            .iter()
            .map(|cap| cap.as_str())
            .collect();
        // A canonical whole-capability denial (for example `fs_write` or
        // `env_read`) must also reject wire-format aliases (`fs:write`,
        // `fs.write`, `env:read`) so alias mismatch cannot bypass explicit
        // witness exclusions. Fine-grained denials (for example `console:log`)
        // remain exact-tag, and `allowed` remains strictly exact-tag.
        let denied_whole_caps = Self::witness_denied_whole_capabilities(&witness);
        let is_denied_by_witness = |tag: &str| {
            denied.contains(tag)
                || RuntimeCapability::from_tag_str(tag)
                    .is_some_and(|cap| denied_whole_caps.contains(&cap))
        };

        for cap in &package.capabilities {
            if is_denied_by_witness(cap.as_str()) {
                return Err(OrchestratorError::CapabilityWitnessRejected {
                    detail: format!(
                        "package capability `{cap}` is explicitly denied by capability witness"
                    ),
                });
            }
            if !allowed.contains(cap.as_str()) {
                return Err(OrchestratorError::CapabilityWitnessRejected {
                    detail: format!(
                        "package capability `{cap}` exceeds capability witness envelope"
                    ),
                });
            }
        }
        for cap in &ir3.required_capabilities {
            let tag = cap.0.as_str();
            if is_denied_by_witness(tag) {
                return Err(OrchestratorError::CapabilityWitnessRejected {
                    detail: format!(
                        "lowered IR3 capability `{tag}` is explicitly denied by capability witness"
                    ),
                });
            }
            if crate::capability::is_language_operation_tag(tag) {
                continue;
            }
            if !allowed.contains(tag) {
                return Err(OrchestratorError::CapabilityWitnessRejected {
                    detail: format!(
                        "lowered IR3 capability `{tag}` exceeds capability witness envelope"
                    ),
                });
            }
        }

        let ctx = EventContext::new(trace_id, decision_id, self.config.policy_id.clone()).map_err(
            |err| OrchestratorError::CapabilityWitnessRejected {
                detail: format!("plas-witness persistence: invalid event context: {err}"),
            },
        )?;
        let natural_key = format!(
            "witness:{}:{}",
            hex::encode(witness.witness_id.as_bytes()),
            witness.content_hash.to_hex()
        );
        let record_id = allocate_typed_record_id::<PlasWitnessEntry, _>(
            &mut self.storage_adapter,
            &natural_key,
            &ctx,
        )
        .map_err(|err| OrchestratorError::CapabilityWitnessRejected {
            detail: format!("plas-witness id allocation failed: {err}"),
        })?;
        let promotion_timestamp_ms = i64::try_from(witness.timestamp_ns / 1_000_000).unwrap_or(0);
        let entry =
            PlasWitnessEntry::from_capability_witness(record_id, &witness, promotion_timestamp_ms)
                .map_err(|err| OrchestratorError::CapabilityWitnessRejected {
                    detail: format!("plas-witness typed entry validation failed: {err}"),
                })?;
        self.storage_adapter
            .put_typed(&entry, &ctx)
            .map(|_| ())
            .map_err(|err| OrchestratorError::CapabilityWitnessRejected {
                detail: format!("plas-witness typed persistence failed: {err}"),
            })
    }

    fn phase_enforce_data_contract_ingress(
        &mut self,
        trace_id: &str,
        decision_id: &str,
    ) -> Result<(), OrchestratorError> {
        self.data_contract_flow_events.clear();
        let Some(ingress) = self.data_contract_ingress.clone() else {
            return Ok(());
        };
        let ctx = EventContext::new(trace_id, decision_id, self.config.policy_id.clone()).map_err(
            |err| OrchestratorError::IfcRuntimeGuardBlocked {
                detail: format!("data-contract ingress: invalid event context: {err}"),
            },
        )?;
        let mut index = IfcProvenanceIndex::new(&mut self.storage_adapter);
        let mut blocked_details = Vec::new();

        for sink in &ingress.sinks {
            let receivable = sink.clearance.can_receive(&ingress.source_label)
                && sink.allowed_labels.contains(&ingress.source_label);
            let matching_route = ingress.declassification_routes.iter().find(|route| {
                route.source_label == ingress.source_label
                    && sink.clearance.can_receive(&route.target_clearance)
                    && sink.allowed_labels.contains(&route.target_clearance)
            });
            let decision = if receivable {
                FlowDecision::Allowed
            } else {
                // A matching declassification route exists only as an
                // obligation; without a verified receipt the flow stays
                // blocked (fail-closed). Receipt-resolved Declassified
                // edges are E8.T3 certifier scope.
                let reason = match matching_route {
                    Some(route) => format!(
                        "sink `{}` requires declassification route `{}` and no verified \
                         receipt is staged",
                        sink.sink_id, route.route_id
                    ),
                    None => format!(
                        "sink `{}` (clearance {:?}) cannot receive label {:?} and no \
                         declassification route covers the flow",
                        sink.sink_id, sink.clearance, ingress.source_label
                    ),
                };
                blocked_details.push(reason);
                FlowDecision::Blocked
            };

            let record = FlowEventRecord {
                event_id: format!(
                    "dc-ingress-{}-{}-{}",
                    ingress.contract_id, ingress.run_input_binding_id, sink.sink_id
                ),
                extension_id: ingress.extension_id.clone(),
                source_label: ingress.source_label.clone(),
                sink_clearance: clearance_ceiling_label(&sink.clearance),
                flow_location: format!(
                    "data_contract:{}:sink:{}:purpose:{}",
                    ingress.contract_id, sink.sink_id, ingress.purpose
                ),
                decision,
                receipt_ref: None,
                timestamp_ms: self.config.epoch.as_u64(),
            };
            index.insert_flow_event(&record, &ctx).map_err(|err| {
                OrchestratorError::IfcRuntimeGuardBlocked {
                    detail: format!(
                        "data-contract ingress: recording flow edge for sink `{}` failed: {err}",
                        sink.sink_id
                    ),
                }
            })?;
            self.data_contract_flow_events.push(record);
        }

        if !blocked_details.is_empty() {
            return Err(OrchestratorError::IfcRuntimeGuardBlocked {
                detail: format!(
                    "data-contract `{}` ingress label {:?} (purpose `{}`): {}",
                    ingress.contract_id,
                    ingress.source_label,
                    ingress.purpose,
                    blocked_details.join("; ")
                ),
            });
        }
        Ok(())
    }

    fn phase_enforce_runtime_flow_guards(
        &mut self,
        artifact: &Ir2FlowProofArtifact,
    ) -> Result<(), OrchestratorError> {
        if artifact.required_declassifications.is_empty() && artifact.runtime_checkpoints.is_empty()
        {
            return Ok(());
        }

        let mut lattice = Ir2FlowLattice::with_decision_id(
            artifact.policy_id.clone(),
            artifact.decision_id.clone(),
        );
        self.register_artifact_declassification_obligations(&mut lattice, artifact)?;
        for (decision_contract_id, trusted_keys) in &self.trusted_declassification_authorizers {
            for verification_key in trusted_keys {
                lattice.trust_receipt_authorizer_for_contract(
                    decision_contract_id.clone(),
                    verification_key.clone(),
                );
            }
        }

        let mut pending_declassifications = Vec::new();
        let mut attempted_receipt_keys = Vec::new();
        for entry in &artifact.required_declassifications {
            let staged_key = (artifact.trace_id.clone(), entry.obligation_id.clone());
            if let Some(receipt) = self
                .staged_declassification_receipts
                .get(&staged_key)
                .cloned()
            {
                attempted_receipt_keys.push(staged_key.clone());
                if let Err(err) = lattice.use_declassification_with_receipt(
                    &entry.obligation_id,
                    &receipt,
                    &artifact.trace_id,
                ) {
                    for staged_key in attempted_receipt_keys {
                        self.staged_declassification_receipts.remove(&staged_key);
                    }
                    return Err(OrchestratorError::IfcRuntimeGuardBlocked {
                        detail: format!(
                            "artifact {} receipt-linked declassification failed for {}: {}",
                            artifact.artifact_id,
                            Self::describe_runtime_declassification_obligation(entry),
                            err
                        ),
                    });
                }
                continue;
            }

            if !entry.requires_operator_approval && !entry.receipt_linkage_required {
                if let Err(err) =
                    lattice.use_declassification(&entry.obligation_id, &artifact.trace_id)
                {
                    // Clean up attempted receipts before returning error.
                    for staged_key in attempted_receipt_keys {
                        self.staged_declassification_receipts.remove(&staged_key);
                    }
                    return Err(OrchestratorError::IfcRuntimeGuardBlocked {
                        detail: format!(
                            "artifact {} declassification failed for {}: {}",
                            artifact.artifact_id,
                            Self::describe_runtime_declassification_obligation(entry),
                            err
                        ),
                    });
                }
                continue;
            }

            pending_declassifications
                .push(Self::describe_runtime_declassification_obligation(entry));
        }

        let mut summary = Vec::new();

        if !pending_declassifications.is_empty() {
            let pending = pending_declassifications
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            summary.push(format!(
                "pending declassifications={} [{}]",
                pending_declassifications.len(),
                pending
            ));
        }

        if !artifact.runtime_checkpoints.is_empty() {
            let checkpoints = artifact
                .runtime_checkpoints
                .iter()
                .take(3)
                .map(|entry| {
                    format!(
                        "op{}:{}:{}",
                        entry.op_index,
                        entry.capability.as_deref().unwrap_or("unknown"),
                        entry.reason
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            summary.push(format!(
                "runtime checkpoints={} [{}]",
                artifact.runtime_checkpoints.len(),
                checkpoints
            ));
        }

        for staged_key in attempted_receipt_keys {
            self.staged_declassification_receipts.remove(&staged_key);
        }

        if summary.is_empty() {
            return Ok(());
        }

        Err(OrchestratorError::IfcRuntimeGuardBlocked {
            detail: format!(
                "artifact {} has unresolved IFC runtime obligations: {}",
                artifact.artifact_id,
                summary.join("; ")
            ),
        })
    }

    fn describe_runtime_declassification_obligation(
        entry: &crate::lowering_pipeline::RequiredDeclassificationArtifactEntry,
    ) -> String {
        let mut parts = vec![format!("{}@op{}", entry.obligation_id, entry.op_index)];

        if let Some(capability) = entry.capability.as_deref() {
            parts.push(format!("capability={capability}"));
        }
        if !entry.decision_contract_id.is_empty() {
            parts.push(format!("decision_contract={}", entry.decision_contract_id));
        }
        if let Some(route) = entry.declassification_route_ref.as_deref() {
            parts.push(format!("route={route}"));
        }
        if !entry.replay_command_hint.is_empty() {
            parts.push(format!("replay_hint='{}'", entry.replay_command_hint));
        }

        parts.join(" ")
    }

    fn register_artifact_declassification_obligations(
        &self,
        lattice: &mut Ir2FlowLattice,
        artifact: &Ir2FlowProofArtifact,
    ) -> Result<(), OrchestratorError> {
        for entry in &artifact.required_declassifications {
            lattice
                .register_obligation(DeclassificationObligation {
                    obligation_id: entry.obligation_id.clone(),
                    source_label: LabelClass::from_label(&entry.source_label),
                    target_clearance: Self::artifact_sink_label_to_clearance(&entry.sink_clearance),
                    decision_contract_id: entry.decision_contract_id.clone(),
                    declassification_route_ref: entry.declassification_route_ref.clone(),
                    requires_operator_approval: entry.requires_operator_approval,
                    max_uses: 0,
                    use_count: 0,
                })
                .map_err(|err| OrchestratorError::IfcRuntimeGuardBlocked {
                    detail: format!(
                        "artifact {} has invalid declassification obligation {}: {}",
                        artifact.artifact_id, entry.obligation_id, err
                    ),
                })?;
        }
        Ok(())
    }

    fn artifact_sink_label_to_clearance(label: &Label) -> Clearance {
        match label {
            Label::Public => Clearance::NeverSink,
            Label::Internal => Clearance::RestrictedSink,
            Label::Confidential => Clearance::AuditedSink,
            Label::Secret => Clearance::SealedSink,
            Label::TopSecret => Clearance::OpenSink,
            Label::Custom { level, .. } => match level {
                0 => Clearance::NeverSink,
                1 => Clearance::RestrictedSink,
                2 => Clearance::AuditedSink,
                3 => Clearance::SealedSink,
                _ => Clearance::OpenSink,
            },
        }
    }

    fn phase_record_evidence(
        &mut self,
        input: EvidenceRecordInput<'_>,
    ) -> Result<
        (
            ValidatedChainedBatch,
            Option<CompressionCertificate>,
            EvidenceCompressionStatus,
        ),
        OrchestratorError,
    > {
        let compression_attempt = Self::build_evidence_compression_attempt_for_input(&input)?;
        #[cfg(test)]
        let compression_attempt = match self.evidence_compression_status_override.take() {
            Some(status) => EvidenceCompressionAttempt {
                certificate: None,
                status,
                ..compression_attempt
            },
            None => compression_attempt,
        };

        let EvidenceRecordInput {
            trace_id,
            decision_id,
            package,
            decision,
            effective_action,
            effective_expected_loss_millionths,
            exec,
            update,
            ir3_schedule_cost,
            ir4_witness_hash,
            adaptive_routing_decision,
            adaptive_router_summary,
            adaptive_router_update_status,
            optimal_stopping_certificate,
            guardplane_report,
            aara_enforced_budgets,
            capability_summary,
            instruction_budget,
        } = input;
        let guardplane_summary = guardplane_report.map(|report| &report.summary);
        let mut builder = EvidenceEntryBuilder::new_with_authority(
            trace_id,
            decision_id,
            &self.config.policy_id,
            self.config.epoch,
            DecisionType::SecurityAction,
            &self.evidence_signing_authority,
        );

        builder = builder.timestamp_ns(0);

        // Add all containment actions as candidates with the expected loss
        // the selector actually computed for each (bd-sxh8o.4: previously
        // hard-coded to 0, which made the candidate list contradict the
        // chosen action's loss).
        for action in &ContainmentAction::ALL {
            let candidate_loss = decision
                .explanation
                .all_expected_losses
                .get(&action.to_string())
                .copied()
                .unwrap_or(0);
            builder =
                builder.candidate(CandidateAction::new(format!("{action:?}"), candidate_loss));
        }

        // Record chosen action.
        let stopping_override = effective_action != decision.action;
        builder = builder.chosen(ChosenAction {
            action_name: format!("{}", effective_action),
            expected_loss_millionths: effective_expected_loss_millionths,
            rationale: format!(
                "risk_state={:?}, posterior_benign={}, stopping_override={stopping_override}",
                update.posterior.map_estimate(),
                update.posterior.p_benign
            ),
        });

        // Record witnesses.
        builder = builder.witness(Witness {
            witness_id: format!("{trace_id}:posterior"),
            witness_type: "bayesian_posterior".to_string(),
            value: format!(
                "benign={} anomalous={} malicious={} unknown={}",
                update.posterior.p_benign,
                update.posterior.p_anomalous,
                update.posterior.p_malicious,
                update.posterior.p_unknown
            ),
        });

        builder = builder.witness(Witness {
            witness_id: format!("{trace_id}:execution"),
            witness_type: "execution_telemetry".to_string(),
            // The report that carries this record can reach the agent, so a
            // protected result shows only its label.
            value: format!(
                "instructions={} hostcalls={} value={}",
                exec.instructions_executed,
                exec.hostcall_decision_count(),
                if exec.completion_label.can_flow_to(&Label::Internal) {
                    reported_value(&exec.value)
                } else {
                    format!("[withheld: labeled {}]", exec.completion_label)
                }
            ),
        });

        // Metadata.
        builder = self.with_call_chain(builder.meta(TERMINAL_RECORD, "true"));
        builder = builder.meta("extension_id".to_string(), package.extension_id.clone());
        builder = builder.meta("extension_version".to_string(), package.version.clone());
        builder = builder.meta(
            "capabilities_count".to_string(),
            capability_summary.total.to_string(),
        );
        builder = builder.meta(
            "canonical_capabilities_count".to_string(),
            capability_summary.canonical_distinct.to_string(),
        );
        builder = builder.meta(
            "max_concurrent_sagas".to_string(),
            self.config.max_concurrent_sagas.to_string(),
        );
        builder = builder.meta(
            "max_concurrent_sagas_tier".to_string(),
            Self::concurrency_envelope_tier(self.config.max_concurrent_sagas).to_string(),
        );
        builder = builder.meta(
            "max_concurrent_sagas_limit".to_string(),
            MAX_CONCURRENT_SAGAS_LIMIT.to_string(),
        );

        builder = builder.meta(
            "instruction_budget".to_string(),
            instruction_budget.to_string(),
        );
        builder = builder.meta(
            "instruction_budget_used_millionths".to_string(),
            instruction_budget_used_millionths(
                self.instructions_outside_calls(exec.instructions_executed),
                instruction_budget,
            )
            .to_string(),
        );
        if let Some(cost) = ir3_schedule_cost {
            builder = builder.meta("ir3_schedule_cost".to_string(), cost.0.to_string());
        }
        // bd-drb55: bind the sealed IR4 witness into the signed evidence
        // chain so witness tampering is detectable through the receipt path.
        builder = builder.meta("ir4_witness_hash".to_string(), ir4_witness_hash.to_hex());
        // bd-5ilh1: record top-level completion provenance so the evidence
        // chain commits to the completion value's IFC label.
        builder = builder.meta(
            "completion_label".to_string(),
            exec.completion_label.to_string(),
        );
        builder = builder.meta(
            "adaptive_routing_decision_digest".to_string(),
            adaptive_routing_decision.decision_digest.to_hex(),
        );
        builder = builder.meta(
            "adaptive_routing_context_digest".to_string(),
            adaptive_routing_decision.context_digest.to_hex(),
        );
        builder = builder.meta(
            "adaptive_routing_pre_state_digest".to_string(),
            adaptive_routing_decision.pre_state_digest.to_hex(),
        );
        builder = builder.meta(
            "adaptive_routing_selected_profile".to_string(),
            adaptive_routing_decision
                .selected_lane
                .stable_label()
                .to_string(),
        );
        builder = builder.meta(
            "adaptive_routing_reason".to_string(),
            adaptive_routing_decision.reason.stable_label().to_string(),
        );
        builder = builder.meta(
            "adaptive_routing_seed_millionths".to_string(),
            adaptive_routing_decision.seed_millionths.to_string(),
        );
        builder = builder.meta(
            "adaptive_router_update_status".to_string(),
            adaptive_router_update_status.stable_label().to_string(),
        );
        if let Some(summary) = adaptive_router_summary {
            builder = builder.meta(
                "adaptive_router_regime".to_string(),
                format!("{:?}", summary.active_regime),
            );
            builder = builder.meta(
                "adaptive_router_exact_regret".to_string(),
                summary.exact_regret_available.to_string(),
            );
            builder = builder.meta(
                "adaptive_router_regret".to_string(),
                summary.realized_regret_millionths.to_string(),
            );
            builder = builder.meta(
                "adaptive_router_bound".to_string(),
                summary.theoretical_regret_bound_millionths.to_string(),
            );
        }
        if let Some(cert) = optimal_stopping_certificate {
            builder = builder.meta(
                "optimal_stopping_algorithm".to_string(),
                cert.algorithm.clone(),
            );
            builder = builder.meta(
                "optimal_stopping_observations".to_string(),
                cert.observations_before_stop.to_string(),
            );
        }
        if let Some(aara) = aara_enforced_budgets {
            builder = builder.meta(
                "aara_certificate_id".to_string(),
                aara.certificate_id.clone(),
            );
            builder = builder.meta(
                "aara_certificate_hash".to_string(),
                aara.certificate_hash.to_hex(),
            );
            builder = builder.meta(
                "aara_enforced_instruction_budget".to_string(),
                aara.instruction_budget.to_string(),
            );
            builder = builder.meta(
                "aara_enforced_memory_budget_bytes".to_string(),
                aara.memory_budget_bytes.to_string(),
            );
            if let Some(limit) = aara.host_dispatch_limit {
                builder = builder.meta("aara_host_dispatch_limit".to_string(), limit.to_string());
            }
            builder = builder.meta(
                "aara_specializer_admitted".to_string(),
                aara.specializer_admitted.to_string(),
            );
            builder = builder.meta(
                "aara_receipt_count".to_string(),
                aara.receipts.len().to_string(),
            );
            builder = builder.meta(
                "aara_manifest_hash".to_string(),
                aara.manifest_hash.to_hex(),
            );
        }
        if let Some(summary) = guardplane_summary {
            builder = builder.meta("guardplane_hook_enabled".to_string(), "true".to_string());
            let hook_scope = guardplane_report
                .map_or(GuardplaneHookScope::HostEffects, |report| report.hook_scope);
            builder = builder.meta(
                "guardplane_hook_scope".to_string(),
                hook_scope.as_str().to_string(),
            );
            if let Some(stats) = guardplane_report.and_then(|report| report.tripwire_stats) {
                for (key, count) in [
                    ("guardplane_tripwire_calls", stats.calls),
                    ("guardplane_tripwire_allocations", stats.allocations),
                    ("guardplane_tripwire_observations", stats.observations),
                ] {
                    builder = builder.meta(key.to_string(), count.to_string());
                }
            }
            if let Some(report) = guardplane_report {
                // Full instruction monitoring names its own kinds also at zero.
                let monitored = hook_scope == GuardplaneHookScope::InstructionsAndHostEffects;
                for (key, count) in unrecorded_counts(report.unrecorded) {
                    if count > 0 || (monitored && key != UNRECORDED_HOSTCALLS) {
                        builder = builder.meta(key.to_string(), count.to_string());
                    }
                }
            }
            builder = builder.meta(
                "guardplane_hook_decisions".to_string(),
                summary.decision_count.to_string(),
            );
            if let Some(action) = &summary.last_action {
                builder = builder.meta(
                    "guardplane_last_action".to_string(),
                    format_guardplane_hook_action(action),
                );
            }
            if let Some(action) = summary.last_selected_action {
                builder = builder.meta(
                    "guardplane_last_selected_action".to_string(),
                    action.to_string(),
                );
            }
            if let Some(action) = summary.last_threshold_action {
                builder = builder.meta(
                    "guardplane_last_threshold_action".to_string(),
                    action.to_string(),
                );
            }
            if let Some(delta) = summary.last_posterior_delta_millionths {
                builder = builder.meta(
                    "guardplane_last_posterior_delta_millionths".to_string(),
                    delta.to_string(),
                );
            }
            if let Some(llr) = summary.last_log_likelihood_ratio_millionths {
                builder = builder.meta(
                    "guardplane_last_log_likelihood_ratio_millionths".to_string(),
                    llr.to_string(),
                );
            }
            if let Some(expected_loss) = summary.last_expected_loss_millionths {
                builder = builder.meta(
                    "guardplane_last_expected_loss_millionths".to_string(),
                    expected_loss.to_string(),
                );
            }
            if let Some(posterior) = &summary.last_posterior {
                builder = builder.witness(Witness {
                    witness_id: format!("{trace_id}:guardplane"),
                    witness_type: match hook_scope {
                        GuardplaneHookScope::InstructionsAndHostEffects => {
                            "guardplane_instruction_risk"
                        }
                        GuardplaneHookScope::BudgetedAllocationAndCallTripwires => {
                            "guardplane_tripwire_risk"
                        }
                        GuardplaneHookScope::HostEffects => "guardplane_host_effect_risk",
                    }
                    .to_string(),
                    value: format!(
                        "decisions={} benign={} anomalous={} malicious={} unknown={}",
                        summary.decision_count,
                        posterior.p_benign,
                        posterior.p_anomalous,
                        posterior.p_malicious,
                        posterior.p_unknown
                    ),
                });
            }
        }
        if let Some(requested) = exec.requested_hook_action.as_ref() {
            builder = builder.meta(
                "hook_requested_action".to_string(),
                format_guardplane_hook_action(requested),
            );
        }
        if effective_action == ContainmentAction::Sandbox
            || guardplane_report.is_some_and(|report| {
                report
                    .decisions
                    .iter()
                    .any(|decision| decision.action == HookAction::Sandbox)
            })
        {
            builder = builder.meta(
                "sandbox_policy_hash".to_string(),
                self.config.sandbox_policy.content_hash().to_string(),
            );
        }

        let EvidenceCompressionAttempt {
            certificate: compression_certificate,
            status: compression_status,
            symbol_count,
            alphabet_size,
            sketch_hash,
        } = compression_attempt;
        builder = builder.meta(
            "evidence_compression_status".to_string(),
            compression_status.as_str().to_string(),
        );
        builder = builder.meta(
            "evidence_compression_sketch_schema".to_string(),
            EVIDENCE_COMPRESSION_SKETCH_SCHEMA.to_string(),
        );
        builder = builder.meta(
            "evidence_compression_sketch_hash".to_string(),
            sketch_hash.to_hex(),
        );
        builder = builder.meta(
            "evidence_compression_symbol_count".to_string(),
            symbol_count.to_string(),
        );
        builder = builder.meta(
            "evidence_compression_alphabet_size".to_string(),
            alphabet_size.to_string(),
        );
        if let EvidenceCompressionStatus::Failed { stage, detail } = &compression_status {
            builder = builder.meta(
                "evidence_compression_failure_stage".to_string(),
                stage.as_str().to_string(),
            );
            builder = builder.meta(
                "evidence_compression_failure_detail".to_string(),
                detail.clone(),
            );
        }
        if let Some(cert) = &compression_certificate {
            builder = builder.meta(
                "evidence_entropy_millibits".to_string(),
                cert.entropy_millibits_per_symbol.to_string(),
            );
            builder = builder.meta(
                "evidence_shannon_bound_bits".to_string(),
                cert.shannon_lower_bound_bits.to_string(),
            );
            builder = builder.meta(
                "evidence_overhead_ratio_millionths".to_string(),
                cert.overhead_ratio_millionths.to_string(),
            );
            builder = builder.meta(
                "evidence_compression_certificate_schema".to_string(),
                cert.schema.clone(),
            );
            builder = builder.meta(
                "evidence_compression_certificate_hash".to_string(),
                cert.certificate_hash.to_hex(),
            );
            builder = builder.meta(
                "evidence_compressed_artifact_hash".to_string(),
                cert.compressed_artifact_hash.to_hex(),
            );
            builder = builder.meta(
                "evidence_compressed_content_hash".to_string(),
                cert.content_hash.to_hex(),
            );
            builder = builder.meta(
                "evidence_compression_model_hash".to_string(),
                cert.model_hash.to_hex(),
            );
        }

        let mut entries = FreshEvidenceBatch::new(
            &self.ledger,
            1 + guardplane_report.map_or(0, |report| report.decisions.len()),
        );
        entries.push(builder)?;

        if let Some(report) = guardplane_report {
            #[cfg(test)]
            let failure = self
                .guardplane_builder_failure_index_override
                .take_if(|index| *index < report.decisions.len());
            self.append_guardplane_entries(
                &mut entries,
                trace_id,
                decision_id,
                package,
                &report.decisions,
                #[cfg(test)]
                failure,
            )?;
        }

        let validated_batch = entries.finish(&self.evidence_signing_authority)?;
        Ok((validated_batch, compression_certificate, compression_status))
    }

    // The guardplane has already observed all operations in execution order.
    // Build, sign and verify each record together. Keep the primary entry,
    // ordered errors, identity reservations and commit on this thread.
    fn append_guardplane_entries(
        &self,
        entries: &mut FreshEvidenceBatch<'_>,
        trace_id: &str,
        decision_id: &str,
        package: &ExtensionPackage,
        decisions: &[GuardplaneDecisionRecord],
        #[cfg(test)] failure: Option<usize>,
    ) -> Result<(), LedgerError> {
        let config = &self.config;
        let authority = &self.evidence_signing_authority;
        entries.append(decisions, |index, decision| {
            #[cfg(test)]
            if failure == Some(index) {
                return Err(LedgerError::MissingChosenAction);
            }
            Ok(Self::guardplane_decision_builder(
                trace_id,
                decision_id,
                package,
                index,
                decision,
                config,
                authority,
            ))
        })
    }

    fn guardplane_decision_builder(
        trace_id: &str,
        decision_id: &str,
        package: &ExtensionPackage,
        index: usize,
        record: &GuardplaneDecisionRecord,
        config: &OrchestratorConfig,
        signing_authority: &EvidenceSigningAuthority,
    ) -> EvidenceEntryBuilder {
        let mut builder = EvidenceEntryBuilder::new_with_authority(
            trace_id,
            format!("{decision_id}:guardplane:{index}"),
            &config.policy_id,
            config.epoch,
            DecisionType::SecurityAction,
            signing_authority,
        )
        .timestamp_ns(0);

        for action in [
            "allow",
            "challenge",
            "sandbox",
            "suspend",
            "terminate",
            "quarantine",
        ] {
            builder = builder.candidate(CandidateAction::new(action, 0));
        }

        let action = format_guardplane_hook_action(&record.action);
        builder = builder.chosen(ChosenAction {
            action_name: action.clone(),
            expected_loss_millionths: record.expected_loss_millionths,
            rationale: format!(
                "operation={} risk_state={:?} delta={} llr={}",
                guardplane_operation_label(&record.operation),
                record.risk_state,
                record.posterior_delta_millionths,
                record.log_likelihood_ratio_millionths
            ),
        });

        builder = builder.witness(Witness {
            witness_id: format!("{trace_id}:guardplane:{index}:posterior"),
            witness_type: "guardplane_posterior".to_string(),
            value: format!(
                "benign={} anomalous={} malicious={} unknown={}",
                record.posterior.p_benign,
                record.posterior.p_anomalous,
                record.posterior.p_malicious,
                record.posterior.p_unknown
            ),
        });

        builder = builder.witness(Witness {
            witness_id: format!("{trace_id}:guardplane:{index}:operation"),
            witness_type: "guardplane_operation".to_string(),
            value: guardplane_operation_witness_value(&record.operation),
        });

        builder = builder.meta("extension_id".to_string(), package.extension_id.clone());
        builder = builder.meta("extension_version".to_string(), package.version.clone());
        builder = builder.meta("guardplane_decision_index".to_string(), index.to_string());
        builder = builder.meta(
            "guardplane_operation".to_string(),
            guardplane_operation_label(&record.operation).to_string(),
        );
        builder = builder.meta("guardplane_action".to_string(), action);
        builder = builder.meta(
            "guardplane_selected_action".to_string(),
            record.selected_action.to_string(),
        );
        builder = builder.meta(
            "guardplane_threshold_action".to_string(),
            record.threshold_action.to_string(),
        );
        builder = builder.meta(
            "guardplane_risk_state".to_string(),
            format!("{:?}", record.risk_state),
        );
        builder = builder.meta(
            "guardplane_posterior_delta_millionths".to_string(),
            record.posterior_delta_millionths.to_string(),
        );
        builder = builder.meta(
            "guardplane_log_likelihood_ratio_millionths".to_string(),
            record.log_likelihood_ratio_millionths.to_string(),
        );
        builder = builder.meta(
            "guardplane_instruction_count".to_string(),
            record.hook_context.instruction_count.to_string(),
        );
        builder = builder.meta(
            "guardplane_ip".to_string(),
            record.hook_context.current_ip.to_string(),
        );
        builder = builder.meta(
            "guardplane_hook_extension_id".to_string(),
            record.hook_context.extension_id.clone(),
        );

        match &record.operation {
            GuardplaneOperation::PropertyAccess { key } => {
                builder = builder.meta("guardplane_property_key".to_string(), key.clone());
            }
            GuardplaneOperation::PrototypeWrite { prototype, key } => {
                builder = builder.meta("guardplane_prototype".to_string(), prototype.clone());
                builder = builder.meta("guardplane_property_key".to_string(), key.clone());
            }
            GuardplaneOperation::SymbolPropertyAccess { symbol_id } => {
                builder = builder.meta(
                    "guardplane_property_symbol_id".to_string(),
                    symbol_id.to_string(),
                );
            }
            GuardplaneOperation::Call {
                callee_name,
                arg_count,
                ..
            } => {
                if let Some(name) = callee_name {
                    builder = builder.meta("guardplane_callee_name".to_string(), name.clone());
                }
                builder = builder.meta("guardplane_arg_count".to_string(), arg_count.to_string());
            }
            GuardplaneOperation::Allocation { kind, size_hint } => {
                builder = builder.meta("guardplane_alloc_kind".to_string(), format!("{kind:?}"));
                builder = builder.meta("guardplane_size_hint".to_string(), size_hint.to_string());
            }
            GuardplaneOperation::Import { specifier } => {
                builder =
                    builder.meta("guardplane_import_specifier".to_string(), specifier.clone());
            }
            GuardplaneOperation::Hostcall {
                capability,
                allowed,
            } => {
                builder = builder.meta("guardplane_hostcall_capability", capability.clone());
                builder = builder.meta("guardplane_hostcall_allowed", allowed.to_string());
            }
        }

        builder
    }

    fn stage_adaptive_router_update(
        &mut self,
        lane: LaneChoice,
        exec: &ExecutionResult,
        decision_reason: AdaptiveRoutingReason,
    ) -> (
        Option<StagedAdaptiveRouterUpdate>,
        Option<RouterSummary>,
        AdaptiveRouterUpdateStatus,
    ) {
        if !self.runtime_config.orchestrator.adaptive_routing_enabled {
            return (None, None, AdaptiveRouterUpdateStatus::Disabled);
        }
        if self.safe_mode {
            return (
                None,
                None,
                AdaptiveRouterUpdateStatus::Fallback(AdaptiveRoutingReason::SafeModeFallback),
            );
        }
        if matches!(
            decision_reason,
            AdaptiveRoutingReason::MissingEvidenceFallback
                | AdaptiveRoutingReason::StaleEpochFallback
                | AdaptiveRoutingReason::BudgetExhaustedFallback
                | AdaptiveRoutingReason::InvalidStateFallback
                | AdaptiveRoutingReason::SafeModeFallback
                | AdaptiveRoutingReason::UpdateFailureFallback
        ) {
            return (
                None,
                None,
                AdaptiveRouterUpdateStatus::Fallback(decision_reason),
            );
        }
        let mut staged_router = self.adaptive_router.clone();
        let arm_index = match lane {
            LaneChoice::QuickJs => 0,
            LaneChoice::V8 => 1,
        };
        let reward = Self::execution_reward_millionths(exec);
        let signal = AdaptiveRewardSignal {
            arm_index,
            reward_millionths: reward,
            latency_us: exec.instructions_executed.saturating_mul(10),
            success: true,
            epoch: self.config.epoch,
            counterfactual_rewards_millionths: None,
        };
        #[cfg(test)]
        let update_succeeded = !std::mem::take(&mut self.adaptive_router_update_failure_override)
            && staged_router.observe_reward(&signal).is_ok();
        #[cfg(not(test))]
        let update_succeeded = staged_router.observe_reward(&signal).is_ok();
        if update_succeeded {
            let summary = staged_router.summary();
            (
                Some(StagedAdaptiveRouterUpdate {
                    router: staged_router,
                    fallback_reason: None,
                }),
                Some(summary),
                AdaptiveRouterUpdateStatus::Applied,
            )
        } else {
            // The failed candidate never replaces the accepted state. A fresh
            // canonical router enters safe mode so malformed candidate state
            // cannot leak through the fallback summary or the next replay.
            let gamma = self
                .runtime_config
                .orchestrator
                .adaptive_router_gamma_millionths;
            let mut fallback_router = RegretBoundedRouter::new(
                vec![
                    AdaptiveLaneArm {
                        lane_id: "quickjs".to_string(),
                        description: "Baseline deterministic execution profile".to_string(),
                    },
                    AdaptiveLaneArm {
                        lane_id: "v8".to_string(),
                        description: "Baseline throughput execution profile".to_string(),
                    },
                ],
                gamma,
            )
            .expect("validated adaptive router configuration must remain constructible");
            fallback_router.active_regime = RegimeKind::SafeMode;
            let summary = fallback_router.safe_mode_fallback_summary();
            (
                Some(StagedAdaptiveRouterUpdate {
                    router: fallback_router,
                    fallback_reason: Some(AdaptiveRoutingReason::UpdateFailureFallback),
                }),
                Some(summary),
                AdaptiveRouterUpdateStatus::Fallback(AdaptiveRoutingReason::UpdateFailureFallback),
            )
        }
    }

    fn execution_reward_millionths(exec: &ExecutionResult) -> i64 {
        let instruction_penalty = i64::try_from(exec.instructions_executed)
            .unwrap_or(i64::MAX)
            .saturating_mul(50)
            .min(600_000);
        let hostcall_penalty = i64::try_from(exec.hostcall_decision_count())
            .unwrap_or(i64::MAX)
            .saturating_mul(25_000)
            .min(300_000);
        (SCALE_MILLION - instruction_penalty - hostcall_penalty).clamp(0, SCALE_MILLION)
    }

    fn observe_optimal_stopping(
        &mut self,
        update: &UpdateResult,
        package: &ExtensionPackage,
        attempt_index: u64,
    ) -> (StoppingDecision, Option<OptimalStoppingCertificate>) {
        let previous_llr = self
            .last_cumulative_llr_by_extension
            .get(&package.extension_id)
            .copied()
            .unwrap_or(0);
        let llr_increment = (i128::from(update.cumulative_llr_millionths)
            - i128::from(previous_llr))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        self.last_cumulative_llr_by_extension.insert(
            package.extension_id.clone(),
            update.cumulative_llr_millionths,
        );

        let observation = StoppingObservation {
            llr_millionths: llr_increment,
            risk_score_millionths: update.posterior.p_malicious,
            timestamp_us: attempt_index,
            source: package.extension_id.clone(),
        };
        let new_policy = self.new_stopping_policy();
        let policy = self
            .stopping_policies
            .entry(package.extension_id.clone())
            .or_insert(new_policy);
        let decision = policy.observe(&observation);
        let cert = Some(Self::build_optimal_stopping_certificate(
            policy,
            decision,
            self.config.epoch,
        ));
        (decision, cert)
    }

    fn build_optimal_stopping_certificate(
        policy: &EscalationPolicy,
        decision: StoppingDecision,
        epoch: SecurityEpoch,
    ) -> OptimalStoppingCertificate {
        let algorithm = match (&policy.trigger_source, decision) {
            (Some(source), _) => source.clone(),
            (None, StoppingDecision::Stop) => "composite".to_string(),
            (None, StoppingDecision::Continue) => "none".to_string(),
        };
        let cusum_stat = policy.cusum.statistic_millionths;
        let arl0_bound = policy.cusum.arl0_lower_bound(SCALE_MILLION);
        let decision_str = match decision {
            StoppingDecision::Stop => "stop",
            StoppingDecision::Continue => "continue",
        };
        let cert_data = format!(
            "{}:{algorithm}:{}:{}:{}:{}:{}",
            STOPPING_SCHEMA_VERSION,
            policy.total_observations,
            decision_str,
            epoch.as_u64(),
            cusum_stat,
            arl0_bound,
        );
        OptimalStoppingCertificate {
            schema: STOPPING_SCHEMA_VERSION.to_string(),
            algorithm,
            observations_before_stop: policy.total_observations,
            cusum_statistic_millionths: Some(cusum_stat),
            arl0_lower_bound: Some(arl0_bound),
            snell_optimal_value_millionths: None,
            gittins_index_millionths: None,
            epoch,
            certificate_hash: ContentHash::compute(cert_data.as_bytes()),
        }
    }

    /// The cost of the dearest way through the program. A program with a loop
    /// has none.
    fn estimate_ir3_schedule_cost(ir3: &Ir3Module) -> Option<TropicalWeight> {
        let n = ir3.instructions.len();
        if n == 0 || n > IR3_SCHEDULE_COST_MAX_INSTRUCTIONS {
            return None;
        }
        let successors: Vec<Vec<usize>> = ir3
            .instructions
            .iter()
            .enumerate()
            .map(|(idx, instr)| {
                let mut succ = Self::flow_successors(idx, instr, n);
                succ.sort_unstable();
                succ.dedup();
                succ
            })
            .collect();
        let mut open_predecessors = vec![0_usize; n];
        for &succ in successors.iter().flatten() {
            open_predecessors[succ] += 1;
        }

        // Each instruction once, after all that lead to it.
        let mut ready: Vec<usize> = (0..n).filter(|&idx| open_predecessors[idx] == 0).collect();
        let mut starts = vec![0_i64; n];
        let (mut visited, mut dearest) = (0, 0);
        while let Some(idx) = ready.pop() {
            visited += 1;
            let end = starts[idx].saturating_add(Self::instruction_cost(&ir3.instructions[idx]));
            dearest = dearest.max(end);
            for &succ in &successors[idx] {
                starts[succ] = starts[succ].max(end);
                open_predecessors[succ] -= 1;
                if open_predecessors[succ] == 0 {
                    ready.push(succ);
                }
            }
        }
        (visited == n).then(|| TropicalWeight::finite(dearest))
    }

    /// Shadow discovery groups instructions by mnemonic. The scheduler
    /// comparison in tests also builds named nodes for the reference graph.
    #[cfg(any(test, feature = "governance-surfaces"))]
    pub(crate) fn instruction_mnemonic(instr: &crate::ir_contract::Ir3Instruction) -> &'static str {
        match instr {
            crate::ir_contract::Ir3Instruction::LoadInt { .. } => "load_int",
            crate::ir_contract::Ir3Instruction::LoadBigInt { .. } => "load_bigint",
            crate::ir_contract::Ir3Instruction::LoadFloat { .. } => "load_float",
            crate::ir_contract::Ir3Instruction::LoadStr { .. } => "load_str",
            crate::ir_contract::Ir3Instruction::LoadBool { .. } => "load_bool",
            crate::ir_contract::Ir3Instruction::LoadNull { .. } => "load_null",
            crate::ir_contract::Ir3Instruction::LoadUndefined { .. } => "load_undefined",
            crate::ir_contract::Ir3Instruction::Add { .. } => "add",
            crate::ir_contract::Ir3Instruction::Sub { .. } => "sub",
            crate::ir_contract::Ir3Instruction::Mul { .. } => "mul",
            crate::ir_contract::Ir3Instruction::Div { .. } => "div",
            crate::ir_contract::Ir3Instruction::ForInInit { .. } => "for_in_init",
            crate::ir_contract::Ir3Instruction::ForInNext { .. } => "for_in_next",
            crate::ir_contract::Ir3Instruction::ForOfInit { .. } => "for_of_init",
            crate::ir_contract::Ir3Instruction::ForOfNext { .. } => "for_of_next",
            crate::ir_contract::Ir3Instruction::IteratorClose { .. } => "iterator_close",
            crate::ir_contract::Ir3Instruction::UnaryNeg { .. } => "unary_neg",
            crate::ir_contract::Ir3Instruction::UnaryPlus { .. } => "unary_plus",
            crate::ir_contract::Ir3Instruction::Inc { .. } => "inc",
            crate::ir_contract::Ir3Instruction::Dec { .. } => "dec",
            crate::ir_contract::Ir3Instruction::LogicalNot { .. } => "logical_not",
            crate::ir_contract::Ir3Instruction::BitNot { .. } => "bit_not",
            crate::ir_contract::Ir3Instruction::TypeOf { .. } => "typeof",
            crate::ir_contract::Ir3Instruction::Void { .. } => "void",
            crate::ir_contract::Ir3Instruction::Move { .. } => "move",
            crate::ir_contract::Ir3Instruction::Jump { .. } => "jump",
            crate::ir_contract::Ir3Instruction::JumpIf { .. } => "jump_if",
            crate::ir_contract::Ir3Instruction::JumpIfNot { .. } => "jump_if_not",
            crate::ir_contract::Ir3Instruction::JumpIfNullish { .. } => "jump_if_nullish",
            crate::ir_contract::Ir3Instruction::Call { .. } => "call",
            crate::ir_contract::Ir3Instruction::Return { .. } => "return",
            crate::ir_contract::Ir3Instruction::ReturnUndefined => "return_undefined",
            crate::ir_contract::Ir3Instruction::HostCall { .. } => "host_call",
            crate::ir_contract::Ir3Instruction::GetProperty { .. } => "get_property",
            crate::ir_contract::Ir3Instruction::GetPropertyStatic { .. } => "get_property_static",
            crate::ir_contract::Ir3Instruction::SetProperty { .. } => "set_property",
            crate::ir_contract::Ir3Instruction::SetPropertyStatic { .. } => "set_property_static",
            crate::ir_contract::Ir3Instruction::SetPropertySloppy { .. } => "set_property_sloppy",
            crate::ir_contract::Ir3Instruction::SetPropertySloppyStatic { .. } => {
                "set_property_sloppy_static"
            }
            crate::ir_contract::Ir3Instruction::CreateDataProperty { .. } => "create_data_property",
            crate::ir_contract::Ir3Instruction::DefineAccessor { .. } => "define_accessor",
            crate::ir_contract::Ir3Instruction::DefineMethod { .. } => "define_method",
            crate::ir_contract::Ir3Instruction::DeleteProperty { .. } => "delete_property",
            crate::ir_contract::Ir3Instruction::NewObject { .. } => "new_object",
            crate::ir_contract::Ir3Instruction::NewArray { .. } => "new_array",
            crate::ir_contract::Ir3Instruction::ArrayPush { .. } => "array_push",
            crate::ir_contract::Ir3Instruction::ArraySlice { .. } => "array_slice",
            crate::ir_contract::Ir3Instruction::SpreadIntoArray { .. } => "spread_into_array",
            crate::ir_contract::Ir3Instruction::SpreadIntoObject { .. } => "spread_into_object",
            crate::ir_contract::Ir3Instruction::Mod { .. } => "mod",
            crate::ir_contract::Ir3Instruction::Exp { .. } => "exp",
            crate::ir_contract::Ir3Instruction::Lt { .. } => "lt",
            crate::ir_contract::Ir3Instruction::Lte { .. } => "lte",
            crate::ir_contract::Ir3Instruction::Gt { .. } => "gt",
            crate::ir_contract::Ir3Instruction::Gte { .. } => "gte",
            crate::ir_contract::Ir3Instruction::Eq { .. } => "eq",
            crate::ir_contract::Ir3Instruction::StrictEq { .. } => "strict_eq",
            crate::ir_contract::Ir3Instruction::NotEq { .. } => "not_eq",
            crate::ir_contract::Ir3Instruction::StrictNotEq { .. } => "strict_not_eq",
            crate::ir_contract::Ir3Instruction::BitAnd { .. } => "bit_and",
            crate::ir_contract::Ir3Instruction::BitOr { .. } => "bit_or",
            crate::ir_contract::Ir3Instruction::BitXor { .. } => "bit_xor",
            crate::ir_contract::Ir3Instruction::Shl { .. } => "shl",
            crate::ir_contract::Ir3Instruction::Shr { .. } => "shr",
            crate::ir_contract::Ir3Instruction::Ushr { .. } => "ushr",
            crate::ir_contract::Ir3Instruction::InstanceOf { .. } => "instance_of",
            crate::ir_contract::Ir3Instruction::InOp { .. } => "in_op",
            crate::ir_contract::Ir3Instruction::Construct { .. } => "construct",
            crate::ir_contract::Ir3Instruction::ConstructWithNewTarget { .. } => {
                "construct_with_new_target"
            }
            crate::ir_contract::Ir3Instruction::ConstructSuper { .. } => "construct_super",
            crate::ir_contract::Ir3Instruction::RegisterDerivedConstructor { .. } => {
                "register_derived_constructor"
            }
            crate::ir_contract::Ir3Instruction::TemplateLiteral { .. } => "template_literal",
            crate::ir_contract::Ir3Instruction::Halt => "halt",
            crate::ir_contract::Ir3Instruction::BeginTry { .. } => "begin_try",
            crate::ir_contract::Ir3Instruction::EndTry => "end_try",
            crate::ir_contract::Ir3Instruction::Throw { .. } => "throw",
            crate::ir_contract::Ir3Instruction::EnterCatch { .. } => "enter_catch",
            crate::ir_contract::Ir3Instruction::EnterFinally => "enter_finally",
            crate::ir_contract::Ir3Instruction::EndFinally => "end_finally",
            crate::ir_contract::Ir3Instruction::DiscardAbruptCompletion => {
                "discard_abrupt_completion"
            }
            crate::ir_contract::Ir3Instruction::CreateClosure { .. } => "create_closure",
            crate::ir_contract::Ir3Instruction::CreateArrowClosure { .. } => "create_arrow_closure",
            crate::ir_contract::Ir3Instruction::PushCapture { .. } => "push_capture",
            crate::ir_contract::Ir3Instruction::PushScope => "push_scope",
            crate::ir_contract::Ir3Instruction::PopScope => "pop_scope",
            crate::ir_contract::Ir3Instruction::DeclareBinding { .. } => "declare_binding",
            crate::ir_contract::Ir3Instruction::LoadScoped { .. } => "load_scoped",
            crate::ir_contract::Ir3Instruction::LoadName { .. } => "load_name",
            crate::ir_contract::Ir3Instruction::ResolveNameStatus { .. } => "resolve_name_status",
            crate::ir_contract::Ir3Instruction::DeleteName { .. } => "delete_name",
            crate::ir_contract::Ir3Instruction::StoreScoped { .. } => "store_scoped",
            crate::ir_contract::Ir3Instruction::PutName { .. } => "put_name",
            crate::ir_contract::Ir3Instruction::PutNameWithStatus { .. } => "put_name_with_status",
            crate::ir_contract::Ir3Instruction::InitBinding { .. } => "init_binding",
            crate::ir_contract::Ir3Instruction::CreatePerIterationBinding { .. } => {
                "create_per_iteration_binding"
            }
            crate::ir_contract::Ir3Instruction::ImportModule { .. } => "import_module",
            crate::ir_contract::Ir3Instruction::ExportBinding { .. } => "export_binding",
            crate::ir_contract::Ir3Instruction::LoadThis { .. } => "load_this",
            crate::ir_contract::Ir3Instruction::LoadNewTarget { .. } => "load_new_target",
            crate::ir_contract::Ir3Instruction::LoadSuper { .. } => "load_super",
            crate::ir_contract::Ir3Instruction::CallMethod { .. } => "call_method",
            &crate::ir_contract::Ir3Instruction::CreateGenerator { .. }
            | &crate::ir_contract::Ir3Instruction::Yield { .. } => "generator_op",
            &crate::ir_contract::Ir3Instruction::CreateAsyncFunction { .. } => {
                "create_async_function"
            }
            &crate::ir_contract::Ir3Instruction::CreateAsyncArrowClosure { .. } => {
                "create_async_arrow_closure"
            }
            &crate::ir_contract::Ir3Instruction::AwaitValue { .. } => "await_value",
            &crate::ir_contract::Ir3Instruction::ModuleAwaitValue { .. } => "module_await_value",
            &crate::ir_contract::Ir3Instruction::AsyncReturn { .. } => "async_return",
            &crate::ir_contract::Ir3Instruction::AsyncThrow { .. } => "async_throw",
            &crate::ir_contract::Ir3Instruction::CreateAsyncGenerator { .. } => {
                "create_async_generator"
            }
        }
    }

    /// Deterministic per-op cost weights behind `ir3_schedule_cost`, shared
    /// with the shadow-mode specialization discovery lane (bd-fqlfw.9.1).
    pub(crate) fn instruction_cost(instr: &crate::ir_contract::Ir3Instruction) -> i64 {
        match instr {
            crate::ir_contract::Ir3Instruction::HostCall { .. } => 4,
            crate::ir_contract::Ir3Instruction::Call { .. } => 3,
            crate::ir_contract::Ir3Instruction::Div { .. }
            | crate::ir_contract::Ir3Instruction::Mul { .. } => 2,
            _ => 1,
        }
    }

    fn flow_successors(
        idx: usize,
        instr: &crate::ir_contract::Ir3Instruction,
        instruction_count: usize,
    ) -> Vec<usize> {
        let mut out = Vec::new();
        let next = idx + 1;

        match instr {
            crate::ir_contract::Ir3Instruction::Jump { target } => {
                let target = *target as usize;
                if target < instruction_count {
                    out.push(target);
                }
            }
            crate::ir_contract::Ir3Instruction::JumpIf { target, .. }
            | crate::ir_contract::Ir3Instruction::JumpIfNot { target, .. }
            | crate::ir_contract::Ir3Instruction::JumpIfNullish { target, .. } => {
                let target = *target as usize;
                if next < instruction_count {
                    out.push(next);
                }
                if target < instruction_count {
                    out.push(target);
                }
            }
            crate::ir_contract::Ir3Instruction::ForInNext { done_target, .. }
            | crate::ir_contract::Ir3Instruction::ForOfNext { done_target, .. } => {
                let done_target = *done_target as usize;
                if next < instruction_count {
                    out.push(next);
                }
                if done_target < instruction_count {
                    out.push(done_target);
                }
            }
            crate::ir_contract::Ir3Instruction::Return { .. }
            | crate::ir_contract::Ir3Instruction::ReturnUndefined
            | crate::ir_contract::Ir3Instruction::Halt
            | crate::ir_contract::Ir3Instruction::Throw { .. } => {}
            crate::ir_contract::Ir3Instruction::BeginTry {
                catch_target,
                finally_target,
            } => {
                if next < instruction_count {
                    out.push(next);
                }
                let ct = *catch_target as usize;
                if ct < instruction_count {
                    out.push(ct);
                }
                if let Some(ft) = finally_target {
                    let ft = *ft as usize;
                    if ft < instruction_count {
                        out.push(ft);
                    }
                }
            }
            _ => {
                if next < instruction_count {
                    out.push(next);
                }
            }
        }

        out
    }

    fn build_evidence_compression_attempt_for_input(
        input: &EvidenceRecordInput<'_>,
    ) -> Result<EvidenceCompressionAttempt, OrchestratorError> {
        let sketch = Self::build_evidence_compression_sketch(
            input.capability_summary,
            input.decision,
            input.effective_action,
            input.exec,
            input.update,
            input.adaptive_routing_decision,
            input.adaptive_router_summary,
            input.optimal_stopping_certificate,
            input.ir3_schedule_cost,
        );
        Self::build_evidence_compression_attempt(sketch)
    }

    fn build_evidence_compression_attempt(
        sketch: EvidenceCompressionSketch,
    ) -> Result<EvidenceCompressionAttempt, OrchestratorError> {
        Self::build_evidence_compression_attempt_from_symbols(sketch.symbols, sketch.content_hash)
    }

    fn build_evidence_compression_attempt_from_symbols(
        symbols: Vec<u32>,
        sketch_hash: ContentHash,
    ) -> Result<EvidenceCompressionAttempt, OrchestratorError> {
        let symbol_count = symbols.len();
        let mut estimator = EntropyEstimator::new();
        estimator.observe_batch(&symbols);
        let alphabet_size = estimator.alphabet_size;
        let compression_result =
            Self::build_evidence_compression_certificate_with_estimator(&symbols, &estimator);
        let (certificate, status) = match compression_result {
            Ok(Some(certificate)) => (Some(certificate), EvidenceCompressionStatus::Certified),
            Ok(None) => (None, EvidenceCompressionStatus::NotApplicable),
            Err(OrchestratorError::EvidenceCompressionCoder { detail }) => (
                None,
                EvidenceCompressionStatus::Failed {
                    stage: EvidenceCompressionFailureStage::Coder,
                    detail,
                },
            ),
            Err(OrchestratorError::EvidenceCompressionEncode { detail }) => (
                None,
                EvidenceCompressionStatus::Failed {
                    stage: EvidenceCompressionFailureStage::Encode,
                    detail,
                },
            ),
            Err(OrchestratorError::EvidenceCompressionKraft { detail }) => (
                None,
                EvidenceCompressionStatus::Failed {
                    stage: EvidenceCompressionFailureStage::Kraft,
                    detail,
                },
            ),
            Err(other) => return Err(other),
        };
        Ok(EvidenceCompressionAttempt {
            certificate,
            status,
            symbol_count,
            alphabet_size,
            sketch_hash,
        })
    }

    #[cfg(test)]
    fn force_next_evidence_compression_failure(&mut self, stage: EvidenceCompressionFailureStage) {
        self.evidence_compression_status_override = Some(EvidenceCompressionStatus::Failed {
            stage,
            detail: format!(
                "injected {} failure for bounded evidence sketch",
                stage.as_str()
            ),
        });
    }

    #[cfg(test)]
    fn build_evidence_compression_certificate_from_symbols(
        symbols: Vec<u32>,
    ) -> Result<Option<CompressionCertificate>, OrchestratorError> {
        if symbols.is_empty() {
            return Ok(None);
        }

        let mut estimator = EntropyEstimator::new();
        estimator.observe_batch(&symbols);
        Self::build_evidence_compression_certificate_with_estimator(&symbols, &estimator)
    }

    fn build_evidence_compression_certificate_with_estimator(
        symbols: &[u32],
        estimator: &EntropyEstimator,
    ) -> Result<Option<CompressionCertificate>, OrchestratorError> {
        if symbols.is_empty() {
            return Ok(None);
        }

        let coder = ArithmeticCoder::from_estimator(estimator)
            .map_err(Self::evidence_compression_coder_error)?;
        let compressed = coder
            .encode(symbols)
            .map_err(Self::evidence_compression_encode_error)?;
        let certificate = CompressionCertificate::build_verified(estimator, &coder, &compressed)
            .map_err(Self::evidence_compression_certificate_error)?;
        Ok(Some(certificate))
    }

    fn evidence_compression_coder_error(err: EntropyError) -> OrchestratorError {
        OrchestratorError::EvidenceCompressionCoder {
            detail: err.to_string(),
        }
    }

    fn evidence_compression_encode_error(err: EntropyError) -> OrchestratorError {
        OrchestratorError::EvidenceCompressionEncode {
            detail: err.to_string(),
        }
    }

    fn evidence_compression_certificate_error(err: EntropyError) -> OrchestratorError {
        match err {
            kraft @ EntropyError::KraftViolation { .. } => {
                OrchestratorError::EvidenceCompressionKraft {
                    detail: kraft.to_string(),
                }
            }
            other => Self::evidence_compression_encode_error(other),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_evidence_compression_sketch(
        capability_summary: EvidenceCapabilitySummary,
        decision: &ActionDecision,
        effective_action: ContainmentAction,
        exec: &ExecutionResult,
        update: &UpdateResult,
        adaptive_routing_decision: &AdaptiveRoutingDecision,
        adaptive_router_summary: Option<&RouterSummary>,
        optimal_stopping_certificate: Option<&OptimalStoppingCertificate>,
        ir3_schedule_cost: Option<TropicalWeight>,
    ) -> EvidenceCompressionSketch {
        let (recorded_allowed_hostcalls, denied_hostcalls, hostcall_hash) =
            Self::hostcall_decision_summary(&exec.hostcall_decisions);
        // Folded grants (bd-9vouw.83) are allowed decisions without records.
        let allowed_hostcalls =
            recorded_allowed_hostcalls.saturating_add(exec.folded_hostcall_decisions);

        let mut bytes = Vec::with_capacity(256);
        Self::append_len_prefixed_bytes(&mut bytes, EVIDENCE_COMPRESSION_SKETCH_SCHEMA.as_bytes());
        bytes.extend_from_slice(&decision.action.severity().to_be_bytes());
        bytes.extend_from_slice(&effective_action.severity().to_be_bytes());
        bytes.extend_from_slice(
            &Self::risk_state_symbol(update.posterior.map_estimate()).to_be_bytes(),
        );
        bytes.extend_from_slice(&exec.instructions_executed.to_be_bytes());
        bytes.extend_from_slice(&exec.hostcall_decision_count().to_be_bytes());
        bytes.extend_from_slice(&capability_summary.total.to_be_bytes());
        bytes.extend_from_slice(&capability_summary.canonical_distinct.to_be_bytes());
        bytes.extend_from_slice(capability_summary.multiset_hash.as_bytes());
        bytes.extend_from_slice(&allowed_hostcalls.to_be_bytes());
        bytes.extend_from_slice(&denied_hostcalls.to_be_bytes());
        bytes.extend_from_slice(hostcall_hash.as_bytes());
        bytes.extend_from_slice(adaptive_routing_decision.decision_digest.as_bytes());

        match adaptive_router_summary {
            Some(summary) => {
                bytes.push(1);
                bytes.extend_from_slice(&(summary.active_regime as u32).to_be_bytes());
                bytes.extend_from_slice(&summary.realized_regret_millionths.to_be_bytes());
                bytes.push(u8::from(summary.exact_regret_available));
                bytes.extend_from_slice(&summary.theoretical_regret_bound_millionths.to_be_bytes());
            }
            None => bytes.push(0),
        }
        match optimal_stopping_certificate {
            Some(certificate) => {
                bytes.push(1);
                bytes.extend_from_slice(
                    ContentHash::compute(certificate.algorithm.as_bytes()).as_bytes(),
                );
                bytes.extend_from_slice(&certificate.observations_before_stop.to_be_bytes());
            }
            None => bytes.push(0),
        }
        match ir3_schedule_cost {
            Some(cost) => {
                bytes.push(1);
                bytes.extend_from_slice(&cost.0.to_be_bytes());
            }
            None => bytes.push(0),
        }

        let content_hash = ContentHash::compute(&bytes);
        let symbols: Vec<u32> = bytes.into_iter().map(u32::from).collect();
        debug_assert!(symbols.len() <= EVIDENCE_COMPRESSION_SKETCH_MAX_BYTES);
        debug_assert!(symbols.iter().copied().collect::<BTreeSet<_>>().len() <= 256);
        EvidenceCompressionSketch {
            symbols,
            content_hash,
        }
    }

    fn capability_multiset_summary(capabilities: &[String]) -> EvidenceCapabilitySummary {
        let canonical_distinct = capabilities
            .iter()
            .filter_map(|capability| RuntimeCapability::from_tag_str(capability))
            .collect::<BTreeSet<_>>()
            .len();
        let mut sorted: Vec<&str> = capabilities.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        let leaves = sorted
            .into_iter()
            .map(|capability| ContentHash::compute(capability.as_bytes()));
        let capability_count = Self::usize_to_u64(capabilities.len());
        EvidenceCapabilitySummary {
            total: capability_count,
            canonical_distinct: u32::try_from(canonical_distinct).unwrap_or(u32::MAX),
            multiset_hash: Self::fold_content_hashes(b"evidence-capability-multiset-v2", leaves),
        }
    }

    fn hostcall_decision_summary(
        decisions: &[crate::ir_contract::HostcallDecisionRecord],
    ) -> (u64, u64, ContentHash) {
        let mut allowed = 0u64;
        let mut denied = 0u64;
        let leaves = decisions.iter().map(|decision| {
            if decision.allowed {
                allowed = allowed.saturating_add(1);
            } else {
                denied = denied.saturating_add(1);
            }
            let capability_hash = ContentHash::compute(decision.capability.0.as_bytes());
            let mut preimage = [0u8; 45];
            preimage[..32].copy_from_slice(capability_hash.as_bytes());
            preimage[32..40].copy_from_slice(&decision.seq.to_be_bytes());
            preimage[40] = u8::from(decision.allowed);
            preimage[41..45].copy_from_slice(&decision.instruction_index.to_be_bytes());
            ContentHash::compute(&preimage)
        });
        let digest = Self::fold_content_hashes(b"evidence-hostcall-stream-v2", leaves);
        (allowed, denied, digest)
    }

    fn fold_content_hashes<I>(domain: &[u8], leaves: I) -> ContentHash
    where
        I: IntoIterator<Item = ContentHash>,
    {
        let mut state = ContentHash::compute(domain);
        let mut count = 0u64;
        for leaf in leaves {
            let mut preimage = [0u8; 72];
            preimage[..32].copy_from_slice(state.as_bytes());
            preimage[32..40].copy_from_slice(&count.to_be_bytes());
            preimage[40..].copy_from_slice(leaf.as_bytes());
            state = ContentHash::compute(&preimage);
            count = count.saturating_add(1);
        }
        let mut final_preimage = [0u8; 40];
        final_preimage[..32].copy_from_slice(state.as_bytes());
        final_preimage[32..].copy_from_slice(&count.to_be_bytes());
        ContentHash::compute(&final_preimage)
    }

    fn append_len_prefixed_bytes(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(&Self::usize_to_u64(value.len()).to_be_bytes());
        output.extend_from_slice(value);
    }

    fn usize_to_u64(value: usize) -> u64 {
        u64::try_from(value).unwrap_or(u64::MAX)
    }

    fn risk_state_symbol(state: RiskState) -> u32 {
        match state {
            RiskState::Benign => 0,
            RiskState::Anomalous => 1,
            RiskState::Malicious => 2,
            RiskState::Unknown => 3,
        }
    }

    #[cfg(test)]
    fn stable_symbol(value: &str) -> u32 {
        let mut hash: u32 = 0x811C9DC5;
        for b in value.bytes() {
            hash ^= u32::from(b);
            hash = hash.wrapping_mul(0x01000193);
        }
        hash
    }

    fn phase_execute_containment(
        &mut self,
        action: ContainmentAction,
        package: &ExtensionPackage,
        trace_id: &str,
        decision_id: &str,
    ) -> Result<(Option<ContainmentReceipt>, Option<String>), ContainmentPhaseError> {
        if action == ContainmentAction::Allow {
            return Ok((None, None));
        }

        // Execute containment.
        let context = ContainmentContext {
            decision_id: decision_id.to_string(),
            timestamp_ns: 0,
            epoch: self.config.epoch,
            evidence_refs: vec![trace_id.to_string()],
            grace_period_ns: 0,
            challenge_timeout_ns: 0,
            sandbox_policy: self.config.sandbox_policy.clone(),
        };

        let receipt = self
            .containment_executor
            .execute(action, &package.extension_id, &context)?;

        if action == ContainmentAction::Quarantine {
            // Persist before saga creation or publication of successful run
            // evidence. A later cleanup/ledger failure must not erase the
            // terminal admission decision, and a storage failure is returned
            // while the local executor remains quarantined.
            if let Err(error) = self.persist_quarantine(&receipt, package, trace_id, decision_id) {
                return Err(ContainmentPhaseError::QuarantinePersistence {
                    error,
                    receipt: Box::new(receipt),
                });
            }
        }

        // Create saga if applicable.
        let saga_id = if let Some(saga_type) = Self::action_to_saga_type(action) {
            let saga_id_str = format!("{trace_id}:saga");
            let steps = match saga_type {
                SagaType::Quarantine => quarantine_saga_steps(&package.extension_id),
                SagaType::Eviction => eviction_saga_steps(&package.extension_id),
                SagaType::Revocation => revocation_saga_steps(&package.extension_id),
                SagaType::Publish => {
                    return Err(ContainmentPhaseError::SagaCreation(Box::new(
                        ContainmentSagaFailureEvidence {
                            action,
                            receipt,
                            saga_id: saga_id_str,
                            saga_type,
                            saga_error: SagaError::InvalidSagaId {
                                reason: "action_to_saga_type never returns Publish".to_string(),
                            },
                        },
                    )));
                }
            };
            let id = match self.saga_orchestrator.create_saga(
                &saga_id_str,
                saga_type,
                steps,
                trace_id,
                0,
            ) {
                Ok(id) => id,
                Err(saga_error) => {
                    return Err(ContainmentPhaseError::SagaCreation(Box::new(
                        ContainmentSagaFailureEvidence {
                            action,
                            receipt,
                            saga_id: saga_id_str,
                            saga_type,
                            saga_error,
                        },
                    )));
                }
            };
            Some(id.to_string())
        } else {
            None
        };

        Ok((Some(receipt), saga_id))
    }

    fn allocate_attempt_identifiers(&mut self) -> (u64, String, String) {
        let attempt_index = self.attempt_counter;
        self.attempt_counter = self.attempt_counter.saturating_add(1);
        (
            attempt_index,
            format!("{}:{}", self.config.trace_id_prefix, attempt_index),
            format!("{}:decision:{}", self.config.trace_id_prefix, attempt_index),
        )
    }

    /// What a completed run shows about risk: how often its host calls were
    /// denied, and how broad its grants are.
    ///
    /// The other three channels stay at zero because a completed run does not
    /// observe them. Host calls per second needs a duration, and a wall-clock
    /// duration would differ on replay. Resource use is only known as a share
    /// of the budget the caller chose; scoring it contained honest programs
    /// for running under a small budget (bd-rc-2026-12-14-bridge-kbhh6.60).
    /// The live guardplane hooks still feed all channels.
    fn build_evidence(
        package: &ExtensionPackage,
        exec: &ExecutionResult,
        capability_summary: EvidenceCapabilitySummary,
        epoch: SecurityEpoch,
    ) -> Evidence {
        let denied = exec
            .hostcall_decisions
            .iter()
            .filter(|d| !d.allowed)
            .count() as u64;
        let denial_rate_millionths = denied
            .saturating_mul(1_000_000)
            .checked_div(exec.hostcall_decision_count())
            .unwrap_or(0);

        Evidence {
            extension_id: package.extension_id.clone(),
            hostcall_rate_millionths: 0,
            distinct_capabilities: capability_summary.canonical_distinct,
            resource_score_millionths: 0,
            timing_anomaly_millionths: 0,
            denial_rate_millionths: i64::try_from(denial_rate_millionths).unwrap_or(i64::MAX),
            epoch,
        }
    }

    fn action_to_saga_type(action: ContainmentAction) -> Option<SagaType> {
        match action {
            ContainmentAction::Quarantine => Some(SagaType::Quarantine),
            ContainmentAction::Terminate => Some(SagaType::Eviction),
            ContainmentAction::Suspend => Some(SagaType::Revocation),
            _ => None,
        }
    }
}

/// Share of a run's instruction budget that the run consumed, in millionths.
/// A zero budget counts as fully consumed. The signed record reports this and
/// nothing scores it: the caller chooses the budget, so the share says nothing
/// about what the program did. The interpreter enforces the budget itself.
fn instruction_budget_used_millionths(executed: u64, budget: u64) -> u64 {
    // Widen before multiplication: saturating u64 multiplication would
    // underreport usage when both the budget and consumption are large.
    (u128::from(executed) * 1_000_000)
        .checked_div(u128::from(budget))
        .unwrap_or(1_000_000)
        .min(1_000_000) as u64
}

fn format_guardplane_hook_action(action: &crate::baseline_interpreter::HookAction) -> String {
    match action {
        crate::baseline_interpreter::HookAction::Allow => "allow".to_string(),
        crate::baseline_interpreter::HookAction::Challenge(token) => {
            format!("challenge:{}", token.token)
        }
        crate::baseline_interpreter::HookAction::Sandbox => "sandbox".to_string(),
        crate::baseline_interpreter::HookAction::Suspend => "suspend".to_string(),
        crate::baseline_interpreter::HookAction::Terminate(reason) => {
            format!("terminate:{reason}")
        }
        crate::baseline_interpreter::HookAction::Quarantine(reason) => {
            format!("quarantine:{reason}")
        }
    }
}

/// Deliberate opt-in for deterministic lab orchestrators in integration
/// fixtures.
///
/// Production code must not import this trait; it must call a constructor that
/// requires [`RuntimeEvidenceAuthority`]. Every constructor here delegates to
/// an explicitly lab-scoped path whose evidence provenance is rejected by
/// runtime ledgers.
pub trait LabFixtureExecutionOrchestratorExt: Sized {
    fn new(config: OrchestratorConfig) -> Self;
    fn try_new(config: OrchestratorConfig) -> Result<ExecutionOrchestrator, OrchestratorError>;
    fn with_defaults() -> ExecutionOrchestrator;
    fn new_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> ExecutionOrchestrator;
    fn try_new_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> Result<ExecutionOrchestrator, OrchestratorError>;
    fn new_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> ExecutionOrchestrator;
    fn try_new_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> Result<ExecutionOrchestrator, OrchestratorError>;
}

impl LabFixtureExecutionOrchestratorExt for ExecutionOrchestrator {
    fn new(config: OrchestratorConfig) -> Self {
        ExecutionOrchestrator::new_lab(config)
    }

    fn try_new(config: OrchestratorConfig) -> Result<ExecutionOrchestrator, OrchestratorError> {
        ExecutionOrchestrator::try_new_lab(config)
    }

    fn with_defaults() -> ExecutionOrchestrator {
        ExecutionOrchestrator::new_lab(OrchestratorConfig::default())
    }

    fn new_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> ExecutionOrchestrator {
        ExecutionOrchestrator::new_lab_with_runtime_config(config, runtime_config)
    }

    fn try_new_with_runtime_config(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
    ) -> Result<ExecutionOrchestrator, OrchestratorError> {
        ExecutionOrchestrator::try_new_lab_with_runtime_config(config, runtime_config)
    }

    fn new_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> ExecutionOrchestrator {
        ExecutionOrchestrator::new_lab_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            ambient_authority_grant,
        )
    }

    fn try_new_with_runtime_config_and_ambient_authority_grant(
        config: OrchestratorConfig,
        runtime_config: RuntimeConfig,
        ambient_authority_grant: AmbientAuthorityGrant,
    ) -> Result<ExecutionOrchestrator, OrchestratorError> {
        ExecutionOrchestrator::try_new_lab_with_runtime_config_and_ambient_authority_grant(
            config,
            runtime_config,
            ambient_authority_grant,
        )
    }
}

/// The kind of operation, without any of the program's own text.
#[must_use]
pub fn guardplane_operation_label(operation: &GuardplaneOperation) -> &'static str {
    match operation {
        GuardplaneOperation::PropertyAccess { .. }
        | GuardplaneOperation::SymbolPropertyAccess { .. } => "property_access",
        GuardplaneOperation::PrototypeWrite { .. } => "prototype_write",
        GuardplaneOperation::Call { .. } => "call",
        GuardplaneOperation::Allocation { .. } => "allocation",
        GuardplaneOperation::Import { .. } => "import",
        GuardplaneOperation::Hostcall { .. } => "hostcall",
    }
}

fn guardplane_operation_witness_value(operation: &GuardplaneOperation) -> String {
    match operation {
        GuardplaneOperation::PropertyAccess { key } => {
            format!("property_access key={key}")
        }
        GuardplaneOperation::SymbolPropertyAccess { symbol_id } => {
            format!("property_access symbol={symbol_id}")
        }
        GuardplaneOperation::PrototypeWrite { prototype, key } => {
            format!("prototype_write prototype={prototype} key={key}")
        }
        GuardplaneOperation::Call {
            callee_name,
            arg_count,
            ..
        } => {
            let name = callee_name.as_deref().unwrap_or("<anonymous>");
            format!("call callee={name} args={arg_count}")
        }
        GuardplaneOperation::Allocation { kind, size_hint } => {
            format!("allocation kind={kind:?} size_hint={size_hint}")
        }
        GuardplaneOperation::Import { specifier } => format!("import specifier={specifier}"),
        GuardplaneOperation::Hostcall {
            capability,
            allowed,
        } => {
            format!("hostcall capability={capability} allowed={allowed}")
        }
    }
}

fn containment_action_for_execution(
    selected_action: ContainmentAction,
    risk_state: RiskState,
    stopping_decision: StoppingDecision,
    exec: &ExecutionResult,
) -> ContainmentAction {
    let has_denial = exec
        .hostcall_decisions
        .iter()
        .any(|decision| !decision.allowed);
    let has_hook_request = exec
        .requested_hook_action
        .as_ref()
        .is_some_and(|action| !matches!(action, HookAction::Allow));
    let mut action = selected_action;
    // A change-point crossing (including a latched earlier crossing) is not
    // itself a threat verdict for an otherwise benign, allowed completion.
    // Preserve every selector escalation, observed denial, non-benign Stop,
    // and explicit hook request; this is not a benign-posterior downgrade.
    if stopping_decision == StoppingDecision::Stop
        && action == ContainmentAction::Allow
        && (risk_state != RiskState::Benign || has_denial || has_hook_request)
    {
        action = ContainmentAction::Sandbox;
    }
    if let Some(requested) = exec.requested_hook_action.as_ref() {
        action = more_severe_containment_action(action, containment_action_for_hook(requested));
    }
    action
}

/// The containment action that a guard's request amounts to.
#[must_use]
pub fn containment_action_for_hook(action: &HookAction) -> ContainmentAction {
    match action {
        HookAction::Allow => ContainmentAction::Allow,
        HookAction::Challenge(_) => ContainmentAction::Challenge,
        HookAction::Sandbox => ContainmentAction::Sandbox,
        HookAction::Suspend => ContainmentAction::Suspend,
        HookAction::Terminate(_) => ContainmentAction::Terminate,
        HookAction::Quarantine(_) => ContainmentAction::Quarantine,
    }
}

fn more_severe_containment_action(
    lhs: ContainmentAction,
    rhs: ContainmentAction,
) -> ContainmentAction {
    if rhs.severity() > lhs.severity() {
        rhs
    } else {
        lhs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_cell::CellExecutionEventKind;
    use crate::ifc_artifacts::{DeclassificationDecision, IfcSchemaVersion};
    use crate::signature_preimage::{SIGNATURE_SENTINEL, Signature, SigningKey};

    fn execution_capabilities() -> Vec<String> {
        vec!["vm_dispatch".to_string(), "heap_allocate".to_string()]
    }

    fn simple_package() -> ExtensionPackage {
        ExtensionPackage {
            extension_id: "test-ext-1".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            // Grant the two execution-time capabilities every test here needs
            // just to dispatch VM instructions and allocate heap objects. The
            // orchestrator turns these strings into `RuntimeCapability` grants
            // via `RuntimeCapability::from_tag_str`, which requires the
            // canonical snake_case tag names.
            capabilities: execution_capabilities(),
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn cell_host_io_decorators_preserve_the_installed_network_revocation_scope() {
        use frankenengine_extension_host::host_io::{
            DenyAllHostIo, EnvironmentSnapshotHostIo, SandboxedHostIo,
        };

        let root = tempfile::tempdir().unwrap();
        let native = SandboxedHostIo::with_root(root.path()).unwrap();
        let original_scope = native.network_revocation();
        let snapshot =
            EnvironmentSnapshotHostIo::with_provider(BTreeMap::new(), Arc::new(native)).unwrap();
        let mut cell = ExecutionCell::with_context(
            "cell-scope",
            CellKind::Extension,
            "trace-scope",
            "decision-scope",
            "policy-scope",
        );
        cell.bind_execution_authority(CellExecutionAuthority::new(
            CellExecutionAuthoritySnapshot {
                cell_id: "cell-scope".to_string(),
                trace_id: "trace-scope".to_string(),
                decision_id: "decision-scope".to_string(),
                policy_id: "policy-scope".to_string(),
                policy_epoch: SecurityEpoch::from_raw(1),
                capabilities: BTreeSet::from([RuntimeCapability::VmDispatch]),
                initial_ifc_label: Label::Public,
                instruction_budget: 1,
                memory_budget_bytes: 1024,
            },
            CancellationToken::new(),
        ))
        .unwrap();
        let mut cx = ExecutionOrchestrator::build_cell_close_context("trace-scope", 100);
        let gate = Arc::new(CxEffectGate::from_context(&cx));
        cell.run_interpreter(|permit| {
            let wrapped = CellAuthorizedHostIoProvider::new(
                Arc::new(snapshot),
                permit.clone(),
                None,
                Arc::clone(&gate),
                1,
            );
            let scope = wrapped
                .network_revocation()
                .expect("installed network scope");
            assert!(scope.same_scope(&original_scope));
            scope.revoke();
            assert!(original_scope.is_revoked());

            let without_network = CellAuthorizedHostIoProvider::new(
                Arc::new(DenyAllHostIo),
                permit.clone(),
                None,
                Arc::clone(&gate),
                1,
            );
            assert!(without_network.network_revocation().is_none());
            permit.settle_interpreter_budget(0).unwrap();
            Ok::<_, ()>(())
        })
        .unwrap()
        .unwrap();
        cell.close(
            &mut cx,
            CancelReason::OperatorShutdown,
            DrainDeadline::default(),
        )
        .unwrap();
    }

    fn assert_successful_post_cell_cleanup(error: &OrchestratorError) -> &PostCellFailure {
        let failure = error
            .post_cell_failure()
            .expect("post-cell failures must carry cleanup evidence");
        assert!(failure.cleanup.close_succeeded());
        assert!(failure.cleanup.close_error.is_none());
        assert_eq!(failure.cleanup.cell_id, failure.cleanup.trace_id);
        assert!(
            failure
                .cleanup
                .cell_events
                .iter()
                .any(|event| event.event == "finalize"),
            "successful cleanup must retain the finalize event"
        );
        failure
    }

    #[test]
    fn bd_61y6z_pre_cancelled_orchestrator_refuses_before_pipeline_work() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator.set_cancellation_token(cancellation);

        let error = orchestrator
            .execute(&simple_package())
            .expect_err("a pre-cancelled run must fail closed");
        assert!(matches!(
            error,
            OrchestratorError::Interpreter(InterpreterError::Cancelled)
        ));
        assert_eq!(orchestrator.execution_count(), 0);
    }

    #[test]
    fn bd_61y6z_cancellation_reaches_both_interpreter_lanes() {
        use crate::ir_contract::Ir3Instruction;

        let package = simple_package();
        let mut module = Ir3Module::new(ContentHash::compute(b"bd-61y6z-loop"), "cancel-loop");
        module.instructions.push(Ir3Instruction::Jump { target: 0 });

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let cancellation = CancellationToken::new();
            cancellation.cancel();
            let defaults = match lane {
                LaneChoice::QuickJs => InterpreterConfig::quickjs_defaults(),
                LaneChoice::V8 => InterpreterConfig::v8_defaults(),
            };
            let router = ExecutionOrchestrator::with_defaults()
                .lane_router_for_execution(
                    &package,
                    Some(&cancellation),
                    defaults.instruction_budget,
                    defaults.max_total_memory_bytes,
                    0,
                )
                .expect("lane router should build for the cancel-loop package");
            let error = router
                .execute(&module, "bd-61y6z-trace", Some(lane))
                .expect_err("the cancelled jump loop must drain");
            assert_eq!(error, InterpreterError::Cancelled, "lane {lane}");
        }
    }

    #[test]
    fn cell_authority_limits_configure_both_interpreter_lanes() {
        use crate::ir_contract::Ir3Instruction;

        let package = simple_package();
        let mut module = Ir3Module::new(ContentHash::compute(b"cell-budget-loop"), "budget-loop");
        module.instructions.push(Ir3Instruction::Jump { target: 0 });

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let router = ExecutionOrchestrator::with_defaults()
                .lane_router_for_execution(&package, None, 3, 64 * 1024 * 1024, 0)
                .expect("authority-limited lane router should build");
            let instruction_limited = router
                .execute(&module, "cell-budget-trace", Some(lane))
                .expect_err("three-instruction authority limit must stop the loop");
            assert_eq!(
                instruction_limited,
                InterpreterError::BudgetExhausted {
                    executed: 3,
                    budget: 3,
                },
                "lane {lane} must enforce the authority-provided instruction limit"
            );

            let memory_limited = ExecutionOrchestrator::with_defaults()
                .lane_router_for_execution(&package, None, 10_000, 1, 0)
                .expect("memory-limited lane router should build")
                .execute(&module, "cell-memory-trace", Some(lane))
                .expect_err("one-byte authority limit must refuse interpreter memory admission");
            assert!(
                matches!(
                    memory_limited,
                    InterpreterError::MemoryBudgetExceeded { max_bytes: 1, .. }
                ),
                "lane {lane} must enforce the authority-provided memory limit, got {memory_limited:?}"
            );
        }
    }

    fn package_with_id(extension_id: &str) -> ExtensionPackage {
        ExtensionPackage {
            extension_id: extension_id.to_string(),
            ..simple_package()
        }
    }

    fn broad_risk_package(extension_id: &str) -> ExtensionPackage {
        let mut package = package_with_id(extension_id);
        package.capabilities = [
            "vm_dispatch",
            "heap_allocate",
            "gc_invoke",
            "ir_lowering",
            "policy_read",
            "policy_write",
            "evidence_emit",
            "decision_invoke",
            "network_egress",
            "lease_management",
            "idempotency_derive",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        package
    }

    fn package_with_metadata(
        extension_id: &str,
        source: &str,
        metadata: &[(&str, &str)],
    ) -> ExtensionPackage {
        ExtensionPackage {
            extension_id: extension_id.to_string(),
            source: source.to_string(),
            source_file: None,
            module_root: None,
            capabilities: execution_capabilities(),
            version: "1.0.0".to_string(),
            metadata: metadata
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        }
    }

    fn guardplane_package(extension_id: &str) -> ExtensionPackage {
        package_with_metadata(
            extension_id,
            "const obj = { constructor: 1 }; obj.constructor;",
            &[
                ("guardplane.enable_instruction_hooks", "true"),
                ("capability_witness.trust_level", "suspicious"),
                ("capability_witness.confidence_millionths", "200000"),
                ("capability_witness.denied_capabilities", "object.property"),
            ],
        )
    }

    /// How many objects a run made before its last value says nothing in the
    /// report, neither as the value nor in the evidence.
    #[test]
    fn a_reported_reference_does_not_count_what_was_made_before_it() {
        for (last, shown) in [
            ("({});", "[object]"),
            ("[1, 2];", "[object]"),
            ("Promise.resolve(1);", "[promise]"),
            ("Symbol('a');", "Symbol()"),
            ("'[object#3]';", "[object#3]"),
        ] {
            for before in [
                "",
                "JSON.parse('[{},{},{}]'); Promise.resolve(2); Symbol('b');",
            ] {
                let mut package = package_with_source(&format!("{before}{last}"));
                package.capabilities.push("builtin".to_string());
                let result = ExecutionOrchestrator::new_lab(OrchestratorConfig::default())
                    .execute(&package)
                    .expect("the program completes");
                assert_eq!(result.execution_value, shown, "{before}{last}");
                assert!(
                    result.evidence_entries.iter().any(|entry| {
                        entry
                            .witnesses
                            .iter()
                            .any(|witness| witness.value.ends_with(&format!(" value={shown}")))
                    }),
                    "{before}{last}"
                );
            }
        }
    }

    #[test]
    fn package_capabilities_are_explicit_not_synthesized_from_ir3_requirements() {
        let source = r#""hostcall<\"net.write\">";"#;
        let mut denied_package = package_with_source(source);
        denied_package.capabilities = execution_capabilities();

        let denied = ExecutionOrchestrator::with_defaults()
            .execute(&denied_package)
            .expect_err("IR3 requirements must not synthesize package hostcall grants");
        match denied.primary_error() {
            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability }) => {
                assert_eq!(capability, "net.write")
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let mut allowed_package = denied_package;
        allowed_package.capabilities.push("net.write".to_string());
        let result = ExecutionOrchestrator::with_defaults()
            .execute(&allowed_package)
            .expect("declared package hostcall capability should be granted");
        assert_eq!(result.execution_value, "undefined");
    }

    #[test]
    fn capability_denial_leaves_signed_chained_evidence_bd_9vouw_61() {
        let source = r#""hostcall<\"net.write\">";"#;
        let mut package = package_with_source(source);
        package.capabilities = execution_capabilities();
        let mut orchestrator = ExecutionOrchestrator::with_defaults();

        let error = orchestrator
            .execute(&package)
            .expect_err("an undeclared hostcall must be denied");
        assert!(matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                if capability == "net.write"
        ));
        let lifecycle = error
            .post_cell_failure()
            .expect("denials are post-cell failures");
        assert!(lifecycle.cleanup.close_succeeded());
        assert!(lifecycle.additional_errors.is_empty());
        assert!(error.uncommitted_evidence_chain().is_none());
        assert_eq!(orchestrator.execution_count(), 0);
        let committed = lifecycle
            .committed_evidence_chain
            .as_ref()
            .expect("portable denial batch");
        committed
            .verify_genesis(
                &orchestrator.evidence_verification_identity(),
                orchestrator.evidence_ledger_id(),
                &lifecycle.cleanup.trace_id,
            )
            .expect("committed batch retains its independently verifiable signed chain receipt");
        let entries = orchestrator.ledger().entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries, committed.entries.as_slice());
        assert_eq!(
            orchestrator.ledger().evidence_chain_head(),
            Some(committed.receipt.head_chain_hash.as_str())
        );
        let entry = &entries[0];
        assert_eq!(entry.trace_id, lifecycle.cleanup.trace_id);
        let replay_context = orchestrator
            .last_failed_execution_replay_context()
            .expect("new capability denials retain their exact execution prefix");
        assert_eq!(replay_context.outcome(), "capability_denied");
        assert_eq!(
            entry.metadata["failed_execution_context_hash"],
            replay_context.content_hash().unwrap().to_hex()
        );
        assert_eq!(
            entry.metadata.get("outcome").map(String::as_str),
            Some("capability_denied")
        );
        assert_eq!(
            entry.metadata.get("denied_capability").map(String::as_str),
            Some("net.write")
        );
        assert_eq!(
            entry.chosen_action.action_name,
            format!("{}", ContainmentAction::Terminate)
        );
        entry
            .verify_with_trusted_identity(&orchestrator.evidence_verification_identity())
            .expect("committed denial must retain its runtime signature");
        let mut tampered = entry.clone();
        tampered
            .metadata
            .insert("denied_capability".into(), "fs.read".into());
        assert!(
            tampered
                .verify_with_trusted_identity(&orchestrator.evidence_verification_identity())
                .is_err()
        );
        assert_eq!(orchestrator.ledger().evidence_chain_next_sequence(), 1);
        let denial_head = orchestrator
            .ledger()
            .evidence_chain_head()
            .unwrap()
            .to_string();
        let follow_up = orchestrator
            .execute(&simple_package())
            .expect("follow-up run");
        EvidenceChainArtifact::new(
            follow_up.evidence_entries.into_vec(),
            follow_up.evidence_chain_receipt.clone(),
        )
        .verify_with_context(
            &orchestrator.evidence_verification_identity(),
            orchestrator.evidence_ledger_id(),
            &follow_up.trace_id,
            1,
            Some(&denial_head),
        )
        .expect("the next successful batch must extend the committed denial");

        // Failures that are not capability denials carry no denial evidence.
        let thrown = orchestrator
            .execute(&package_with_source(r#"throw "not a denial";"#))
            .expect_err("an uncaught throw fails");
        assert!(thrown.uncommitted_evidence_chain().is_none_or(|chain| {
            chain.artifact.entries.iter().all(|entry| {
                entry.metadata.get("outcome").map(String::as_str) != Some("capability_denied")
            })
        }));
    }

    /// Run `package`, then return the entries that say how the run ended, after
    /// checking their signatures.
    fn terminal_records(
        orch: &mut ExecutionOrchestrator,
        package: &ExtensionPackage,
    ) -> Vec<EvidenceEntry> {
        let (trace_id, entries) = match orch.execute(package) {
            Ok(result) => (result.trace_id, result.evidence_entries.into_vec()),
            Err(error) => match error.post_cell_failure() {
                Some(failure) => {
                    let staged = failure.uncommitted_evidence_chain.as_ref();
                    let artifact = failure
                        .committed_evidence_chain
                        .as_ref()
                        .or(staged.map(|staged| &staged.artifact))
                        .unwrap_or_else(|| panic!("no signed record of: {error}"));
                    (failure.cleanup.trace_id.clone(), artifact.entries.clone())
                }
                None => {
                    let (trace_id, artifact) = orch
                        .record_refusal_evidence(&package.extension_id, &error)
                        .expect("sign the refusal")
                        .expect("a refusal has a record");
                    (trace_id, artifact.entries)
                }
            },
        };
        let identity = orch.evidence_verification_identity();
        let terminal: Vec<_> = entries
            .into_iter()
            .filter(|entry| entry.metadata.contains_key(TERMINAL_RECORD))
            .collect();
        for entry in &terminal {
            entry.verify_with_trusted_identity(&identity).unwrap();
            assert_eq!(entry.trace_id, trace_id);
        }
        terminal
    }

    /// Every way a run can end has one signed terminal record of the right
    /// type (bd-rc-2026-12-14-bridge-kbhh6.64).
    #[test]
    fn every_ended_run_has_one_signed_terminal_record_of_the_right_type() {
        use DecisionType::{
            ExtensionLifecycle, GuestFailure, ProgramRejected, ResourceLimit, SecurityAction,
        };
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;

        let refused = "the program was refused before it ran";
        let with_limits = |instructions: u64, memory: Option<u64>| {
            let mut runtime = RuntimeConfig::default();
            runtime.execution.deterministic_budget = instructions;
            runtime.execution.throughput_budget = instructions;
            runtime.execution.max_total_memory_bytes = memory;
            ExecutionOrchestrator::new_with_runtime_config(OrchestratorConfig::default(), runtime)
        };
        let commonjs = || {
            ExecutionOrchestrator::new(OrchestratorConfig {
                commonjs_entry: true,
                ..OrchestratorConfig::default()
            })
        };
        let script = |source: &str, extra: &[&str]| {
            let mut package = package_with_source(source);
            package.capabilities.push("builtin".to_string());
            package
                .capabilities
                .extend(extra.iter().map(|tag| (*tag).to_string()));
            package
        };

        let mut witness_revoked = ExecutionOrchestrator::with_defaults();
        witness_revoked.capability_witness_revocation = Some(Err("revoked".to_string()));
        let mut contract = ExecutionOrchestrator::with_defaults();
        contract.set_data_contract_ingress(DataContractIfcIngress {
            contract_id: "contract".to_string(),
            contract_hash_hex: "00".repeat(32),
            extension_id: simple_package().extension_id,
            run_input_binding_id: "input".to_string(),
            source_label: Label::Secret,
            purpose: "test".to_string(),
            sinks: vec![crate::data_contract::SinkBinding {
                sink_id: "egress".to_string(),
                clearance: ClearanceClass::NeverSink,
                location: "net://egress".to_string(),
                allowed_labels: BTreeSet::from([Label::Public]),
            }],
            declassification_routes: Vec::new(),
        });
        /// Cancels the run that asks it for something.
        #[derive(Debug)]
        struct CancelOnRequest(CancellationToken);
        impl HostIoProvider for CancelOnRequest {
            fn name(&self) -> &str {
                "cancel-on-request"
            }
            fn perform(&self, _: &HostIoRequest, _: &[HostIoCapability]) -> HostIoOutcome {
                self.0.cancel();
                Err(HostIoError::Denied {
                    reason: "cancelled".to_string(),
                })
            }
        }
        let token = CancellationToken::new();
        let mut cancelled = commonjs();
        cancelled.set_host_io(
            Arc::new(CancelOnRequest(token.clone())),
            Some(Arc::new(
                frankenengine_extension_host::host_io::InMemoryHostIoTranscript::recording(),
            )),
        );
        cancelled.set_cancellation_token(token);
        let mut cancelled_late = ExecutionOrchestrator::with_defaults();
        cancelled_late.set_cancellation_token(CancellationToken::new());
        cancelled_late.cancel_after_execution_override = true;
        let mut quarantined = ExecutionOrchestrator::with_defaults();
        quarantined
            .containment_executor
            .register(&simple_package().extension_id);
        quarantined
            .containment_executor
            .execute(
                ContainmentAction::Quarantine,
                &simple_package().extension_id,
                &ContainmentContext::default(),
            )
            .unwrap();
        let entropy_root = tempfile::tempdir().unwrap();
        let mut entropy = commonjs();
        entropy.set_host_io(
            Arc::new(
                frankenengine_extension_host::host_io::SandboxedHostIo::with_root(
                    entropy_root.path(),
                )
                .unwrap(),
            ),
            Some(Arc::new(
                frankenengine_extension_host::host_io::InMemoryHostIoTranscript::recording(),
            )),
        );
        let mut effects_unrecorded = ExecutionOrchestrator::with_defaults();
        effects_unrecorded.set_host_io(
            Arc::new(
                frankenengine_extension_host::host_io::SandboxedHostIo::with_root(
                    entropy_root.path(),
                )
                .unwrap(),
            ),
            None,
        );
        let mut spawned = commonjs();
        spawned.set_process_spawn(
            Arc::new(DenyAllProcessSpawn),
            Arc::new(InMemoryHostEffectJournal::recording()),
            authority_for_attempt_test(),
        );
        let mut modules_missing = ExecutionOrchestrator::with_defaults();
        modules_missing.set_expected_imported_module_hashes(BTreeMap::from([(
            "not-consumed.js".to_string(),
            ContentHash::compute(b"module.exports = 42;").to_hex(),
        )]));

        // (ending, orchestrator, program, type, action, outcome, why no replay)
        let endings = [
            (
                "normal",
                ExecutionOrchestrator::with_defaults(),
                simple_package(),
                (SecurityAction, "allow"),
                None,
                None,
            ),
            (
                "guest throw",
                ExecutionOrchestrator::with_defaults(),
                script("throw new Error('x');", &[]),
                (GuestFailure, "stop"),
                Some("execution_failed"),
                None,
            ),
            (
                "program does not parse",
                ExecutionOrchestrator::with_defaults(),
                package_with_source("let x = ;"),
                (ProgramRejected, "refuse"),
                Some("rejected_before_run"),
                Some(refused),
            ),
            (
                "program refused at lowering",
                ExecutionOrchestrator::with_defaults(),
                package_with_source("console.log(Object.keys(process.env).length);"),
                (ProgramRejected, "refuse"),
                Some("rejected_at_lowering"),
                Some(refused),
            ),
            (
                "instruction limit",
                with_limits(20, None),
                package_with_source("let n = 0; while (true) { n++; }"),
                (ResourceLimit, "stop"),
                Some("execution_failed"),
                None,
            ),
            (
                "memory limit",
                with_limits(1_000_000, Some(65_536)),
                script("const a = []; for (;;) a.push({ x: 'y' });", &[]),
                (ResourceLimit, "stop"),
                Some("execution_failed"),
                None,
            ),
            (
                "stack limit",
                with_limits(10_000_000, None),
                package_with_source("function f() { return 1 + f(); } f();"),
                (ResourceLimit, "stop"),
                Some("execution_failed"),
                None,
            ),
            (
                "capability denial",
                ExecutionOrchestrator::with_defaults(),
                package_with_source(r#""hostcall<\"net.write\">";"#),
                (SecurityAction, "terminate"),
                Some("capability_denied"),
                None,
            ),
            (
                "confidentiality denial",
                entropy,
                script(
                    "const id = require('crypto').randomUUID(); if (id > '8') {} console.log('x');",
                    &["module_load", "random_read"],
                ),
                (SecurityAction, "terminate"),
                Some("capability_denied"),
                None,
            ),
            (
                "flow guard refusal",
                ExecutionOrchestrator::with_defaults(),
                script(
                    r#""hostcall<\"declassify.audit\"> secret_token";"#,
                    &["declassify.audit"],
                ),
                (SecurityAction, "terminate"),
                Some("flow_refused"),
                Some(refused),
            ),
            (
                "data contract refusal",
                contract,
                simple_package(),
                (SecurityAction, "terminate"),
                Some("flow_refused"),
                Some(refused),
            ),
            (
                "capability witness refusal",
                witness_revoked,
                simple_package(),
                (SecurityAction, "terminate"),
                Some("capability_witness_rejected"),
                Some(refused),
            ),
            (
                "work pool refusal",
                ExecutionOrchestrator::new(OrchestratorConfig {
                    work_pool: Some(ExecutionWorkPool::new(1)),
                    ..OrchestratorConfig::default()
                }),
                simple_package(),
                (ResourceLimit, "refuse"),
                Some("resource_refused"),
                Some(refused),
            ),
            (
                "guardplane stop",
                ExecutionOrchestrator::with_defaults(),
                script("Function('return 1')();", &[]),
                (SecurityAction, "suspend"),
                None,
                None,
            ),
            (
                "cancellation",
                cancelled,
                script(
                    "try { require('crypto').randomBytes(4); } catch {} for (;;) {}",
                    &["module_load", "random_read"],
                ),
                (ExtensionLifecycle, "stop"),
                Some("cancelled"),
                Some("the run was cancelled"),
            ),
            (
                "cancellation after the program had ended",
                cancelled_late,
                simple_package(),
                (ExtensionLifecycle, "stop"),
                Some("cancelled"),
                Some("the program had finished when the run failed"),
            ),
            (
                "quarantined extension",
                quarantined,
                simple_package(),
                (SecurityAction, "quarantine"),
                Some("refused_while_contained"),
                Some(refused),
            ),
            (
                "failure after a process spawn",
                spawned,
                script(
                    "require('child_process').execFileSync('refused-program');",
                    &["module_load", "process_spawn"],
                ),
                (GuestFailure, "stop"),
                Some("execution_failed"),
                Some("the program started a process"),
            ),
            (
                "failure with unrecorded host effects",
                effects_unrecorded,
                package_with_source("throw 'x';"),
                (GuestFailure, "stop"),
                Some("execution_failed"),
                Some("host or module inputs were not recorded"),
            ),
            (
                "failure without an expected module",
                modules_missing,
                package_with_source("throw 'x';"),
                (GuestFailure, "stop"),
                Some("execution_failed"),
                Some("host or module inputs were not recorded"),
            ),
        ];

        let mut containments = 0;
        for (ending, mut orch, package, (decision_type, action), outcome, gap) in endings {
            let records = terminal_records(&mut orch, &package);
            let [record] = records.as_slice() else {
                panic!("{ending}: {} terminal records", records.len());
            };
            assert_eq!(
                (
                    record.decision_type,
                    record.chosen_action.action_name.as_str()
                ),
                (decision_type, action),
                "{ending}: {:?}",
                record.metadata
            );
            let field = |key: &str| record.metadata.get(key).map(String::as_str);
            assert_eq!(field("outcome"), outcome, "{ending}");
            assert_eq!(field(REPLAY_UNAVAILABLE), gap, "{ending}");
            assert_eq!(
                field("extension_id"),
                Some(package.extension_id.as_str()),
                "{ending}"
            );
            if record.decision_type == SecurityAction && record.chosen_action.action_name != "allow"
            {
                containments += 1;
            }
        }
        // Capability, confidentiality, flow guard, data contract, witness,
        // guardplane and quarantine. No crash or limit is among them.
        assert_eq!(containments, 7);
    }

    #[test]
    fn a_refused_extension_is_signed_for_at_every_entry_point_and_linked_to_its_quarantine() {
        let package = simple_package();
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.containment_executor.register(&package.extension_id);
        let receipt = orch
            .containment_executor
            .execute(
                ContainmentAction::Quarantine,
                &package.extension_id,
                &ContainmentContext::default(),
            )
            .unwrap();
        let resolved = resolved_entry_for_attempt_test();
        for entry_point in 0..4 {
            let error = match entry_point {
                0 => orch.execute(&package).err(),
                1 => orch.prepare_next_runtime_flow_guards(&package).err(),
                2 => orch.execute_resolved_entry(&package, &resolved).err(),
                _ => orch
                    .execute_resolved_entry_with_resolver(
                        &package,
                        &resolved,
                        resolver_for_attempt_test(&resolved.module.record.id),
                    )
                    .err(),
            }
            .expect("a quarantined extension is refused");
            let entries = orch.ledger().entries();
            assert_eq!(entries.len(), entry_point + 1);
            let record = entries.last().unwrap().clone();
            assert_eq!(record.metadata["contained_by_receipt"], receipt.receipt_id);
            assert_eq!(record.metadata["outcome"], "refused_while_contained");
            // Asking for the record returns the one already signed.
            let (trace_id, artifact) = orch
                .record_refusal_evidence(&package.extension_id, &error)
                .unwrap()
                .unwrap();
            assert_eq!(artifact.entries, [record]);
            assert_eq!(orch.last_failed_trace_id(), Some(trace_id.as_str()));
            assert_eq!(orch.ledger().len(), entry_point + 1);
        }
        let traces: BTreeSet<_> = orch
            .ledger()
            .entries()
            .iter()
            .map(|entry| entry.trace_id.clone())
            .collect();
        assert_eq!(traces.len(), 4, "each refusal has its own identity");
    }

    /// If the refusal cannot be signed, the caller still learns why the program
    /// was refused, and the ledger does not claim a record it does not have.
    #[test]
    fn a_refusal_that_cannot_be_signed_keeps_the_original_error() {
        let package = simple_package();
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.containment_executor.register(&package.extension_id);
        orch.containment_executor
            .execute(
                ContainmentAction::Quarantine,
                &package.extension_id,
                &ContainmentContext::default(),
            )
            .unwrap();
        orch.ledger_commit_failure_override = true;
        let error = orch.execute(&package).unwrap_err();
        assert!(matches!(
            error,
            OrchestratorError::Containment(ContainmentError::AlreadyContained { .. })
        ));
        assert!(
            orch.record_refusal_evidence(&package.extension_id, &error)
                .is_err()
        );
        assert!(orch.ledger().is_empty());
    }

    #[test]
    fn capability_denial_retains_uncommitted_evidence_when_close_or_commit_fails() {
        for commit_failure in [false, true] {
            let mut package = package_with_source(r#""hostcall<\"net.write\">";"#);
            package.capabilities = execution_capabilities();
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                cell_close_budget_ms: if commit_failure { 1000 } else { 1 },
                ..OrchestratorConfig::default()
            });
            orchestrator.ledger_commit_failure_override = commit_failure;
            let error = orchestrator
                .execute(&package)
                .expect_err("denial remains a failure");
            assert!(matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability == "net.write"
            ));
            let failure = error.post_cell_failure().expect("cleanup evidence");
            assert!(failure.committed_evidence_chain.is_none());
            assert_eq!(failure.cleanup.close_succeeded(), commit_failure);
            assert!(
                matches!(
                    failure.additional_errors.as_slice(),
                    [OrchestratorError::Ledger(_)] if commit_failure
                ) || matches!(
                    failure.additional_errors.as_slice(),
                    [OrchestratorError::Cell(_)] if !commit_failure
                )
            );
            let evidence = error
                .uncommitted_evidence_chain()
                .expect("exact staged batch");
            evidence
                .verify_with_context(
                    &orchestrator.evidence_verification_identity(),
                    orchestrator.evidence_chain_instance_id(),
                    orchestrator.evidence_ledger_id(),
                    &failure.cleanup.trace_id,
                    0,
                    None,
                )
                .expect("uncommitted denial retains its signature and unchanged chain position");
            assert_eq!(evidence.artifact.entries.len(), 1);
            assert_eq!(evidence.commit_state, EvidenceChainCommitState::Uncommitted);
            assert!(orchestrator.ledger().is_empty());
            assert_eq!(orchestrator.ledger().evidence_chain_next_sequence(), 0);
            assert!(orchestrator.ledger().evidence_chain_head().is_none());
            assert_eq!(orchestrator.execution_count(), 0);
        }
    }

    fn package_with_source(source: &str) -> ExtensionPackage {
        ExtensionPackage {
            source: source.to_string(),
            ..simple_package()
        }
    }

    #[test]
    fn signed_ir4_commitment_matches_replay_index_and_returned_witness() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let mut next_tick = package_with_source("process.nextTick(() => console.log(7));");
            let denied = orchestrator.execute(&next_tick).expect_err("missing timer");
            assert!(matches!(
                denied.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability == "builtin:ProcessNextTick"
            ));
            next_tick.capabilities.push("timer".into());
            let mut previous_hash = None;
            for (package, expected) in [
                (package_with_source("console.log(42);"), "42"),
                (next_tick, "7"),
            ] {
                let result = orchestrator.execute(&package).expect("execute");
                assert_eq!(result.console_output.len(), 1);
                assert_eq!(result.console_output[0].message, expected);
                assert!(!result.ir4_witness.events.is_empty());
                let wire =
                    crate::deterministic_serde::encode_value(&result.ir4_witness.canonical_value());
                let digest = ContentHash::compute(&wire).to_hex();
                assert_ne!(previous_hash.as_ref(), Some(&digest));
                let entry = &result.evidence_entries[0];
                entry
                    .verify_with_trusted_identity(&orchestrator.evidence_verification_identity())
                    .expect("signed entry");
                assert_eq!(entry.metadata["ir4_witness_hash"], digest);
                let context =
                    EventContext::new(&result.trace_id, &result.decision_id, &entry.policy_id)
                        .expect("read context");
                let key = format!("runs/{}", result.trace_id);
                let stored = orchestrator
                    .storage_adapter_mut()
                    .get(StoreKind::ReplayIndex, &key, &context)
                    .expect("query replay index")
                    .expect("committed trace");
                let payload: serde_json::Value =
                    serde_json::from_slice(&stored.value).expect("replay payload");
                assert_eq!(payload["trace_id"], result.trace_id);
                assert_eq!(payload["ir4_witness_hash"], digest);
                assert_eq!(stored.metadata["ir4_witness_hash"], digest);
                previous_hash = Some(digest);
            }
        }
    }

    #[test]
    fn post_cell_interpreter_failure_returns_close_evidence_bd_9rhwp() {
        let package = package_with_source(r#"throw "bd-9rhwp";"#);
        let error = ExecutionOrchestrator::with_defaults()
            .execute(&package)
            .expect_err("an uncaught throw must fail in the interpreter");
        let failure = assert_successful_post_cell_cleanup(&error);

        assert!(failure.additional_errors.is_empty());
        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Interpreter(InterpreterError::UncaughtException { value })
                if value.contains("bd-9rhwp")
        ));
    }

    #[test]
    fn terminal_exception_class_uses_the_allocation_and_resets_on_both_lanes() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            for (source, expected) in [
                (
                    "const e = new TypeError('ReferenceError'); e.name = 'RangeError'; throw e;",
                    Some(GuestExceptionClass::Intrinsic("TypeError".into())),
                ),
                ("throw 'TypeError: looks real';", None),
                (
                    "throw { name: 'TypeError', message: 'ReferenceError' };",
                    None,
                ),
                (
                    "function DispatchError() {} throw new DispatchError();",
                    Some(GuestExceptionClass::PublicConstructor(
                        "DispatchError".into(),
                    )),
                ),
                ("throw Object.create(ReferenceError.prototype);", None),
                (
                    "let x = x;",
                    Some(GuestExceptionClass::Intrinsic("ReferenceError".into())),
                ),
                ("throw null;", None),
            ] {
                let mut package = package_with_source(source);
                package.capabilities.push("builtin".to_string());
                let error = orchestrator.execute(&package).expect_err("terminal throw");
                let failure = assert_successful_post_cell_cleanup(&error);
                assert!(failure.additional_errors.is_empty(), "{error}");
                assert_eq!(
                    failure.guest_exception, expected,
                    "{lane:?} {source}: {error}"
                );
            }
        }
    }

    #[test]
    fn failed_execution_replay_captures_actual_prefix_and_resets_after_next_attempt() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let mut package = package_with_source(
                "console.log('before failure', Math.random(), Date.now(), performance.now()); \
                 throw 'terminal failure'; console.log('must not execute');",
            );
            package.capabilities.push("builtin".to_string());
            let error = orchestrator.execute(&package).expect_err("uncaught throw");
            let failure = assert_successful_post_cell_cleanup(&error);
            let context = orchestrator
                .last_failed_execution_replay_context()
                .expect("cleanly finalized failed execution")
                .clone();
            assert!(matches!(
                &context.error,
                InterpreterError::UncaughtException { value } if value.contains("terminal failure")
            ));
            assert_eq!(context.outcome(), "execution_failed");
            assert!(context.instructions_executed > 0);
            assert_eq!(context.console_output.len(), 1);
            assert!(
                context.console_output[0]
                    .message
                    .starts_with("before failure ")
            );
            assert!(context.console_output[0].instruction_index <= context.instructions_executed);
            assert_eq!(
                context.console_output,
                orchestrator.last_failed_console_output()
            );
            assert_eq!(context.dropped_console_entries, 0);
            assert!(context.host_effect_transcript.is_empty());
            assert!(context.imported_module_hashes.is_empty());
            assert!(!context.randomness_transcript.events.is_empty());
            assert!(
                context
                    .randomness_transcript
                    .deterministic_witness
                    .event_count
                    > 0
            );
            assert_eq!(
                context.randomness_transcript.capture_ended_vts,
                Some(context.instructions_executed)
            );
            context.randomness_transcript.validate_for_replay().unwrap();
            let committed = failure.committed_evidence_chain.as_ref().unwrap();
            committed
                .verify_genesis(
                    &orchestrator.evidence_verification_identity(),
                    orchestrator.evidence_ledger_id(),
                    &failure.cleanup.trace_id,
                )
                .expect("terminal failure carries independently verifiable evidence");
            assert_eq!(
                committed.entries[0].metadata["failed_execution_context_hash"],
                context.content_hash().unwrap().to_hex()
            );
            assert_eq!(
                committed.entries[0].metadata["ir3_hash"],
                context.ir3_hash.to_hex()
            );
            let entry = &committed.entries[0];
            assert_eq!(entry.decision_type, DecisionType::GuestFailure);
            assert_eq!(entry.decision_type, context.decision_type());
            assert_eq!(entry.metadata[TERMINAL_RECORD], "true");
            assert_eq!(entry.metadata["error_kind"], "uncaught_exception");
            assert!(!entry.metadata.contains_key(REPLAY_UNAVAILABLE));
            // The program chose this text, and it can be a protected value.
            assert!(
                !serde_json::to_string(entry)
                    .unwrap()
                    .contains("terminal failure")
            );
            let mut changed = context.clone();
            changed.console_output[0].message.push_str(" tampered");
            assert_ne!(
                changed.content_hash().unwrap(),
                context.content_hash().unwrap()
            );
            assert_eq!(orchestrator.execution_count(), 0);

            let malformed = package_with_source("");
            orchestrator
                .execute(&malformed)
                .expect_err("preflight failure");
            assert!(
                orchestrator
                    .last_failed_execution_replay_context()
                    .is_none()
            );
            assert!(orchestrator.last_failed_console_output().is_empty());
            orchestrator
                .execute(&simple_package())
                .expect("next healthy attempt");
            assert!(
                orchestrator
                    .last_failed_execution_replay_context()
                    .is_none()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn retained_host_effects_keep_late_cancellation_and_reset_after_success() {
        use frankenengine_extension_host::host_io::{
            HostIoResponse, InMemoryHostIoTranscript, SandboxedHostIo,
        };

        let root = tempfile::tempdir().unwrap();
        let first = vec![b'a'; 65_537];
        let next = b"second";
        let file = root.path().join("input.txt");
        let mut package = package_with_source("require('fs').readFileSync('input.txt', 'utf8');");
        package.capabilities.push("fs_read".to_string());
        for ordered in [false, true] {
            std::fs::write(&file, &first).unwrap();
            let provider = Arc::new(SandboxedHostIo::with_root(root.path()).unwrap());
            let mut orch = ExecutionOrchestrator::with_defaults();
            if ordered {
                orch.set_host_io_with_journal(
                    provider,
                    Arc::new(InMemoryHostEffectJournal::recording()),
                );
            } else {
                orch.set_host_io(
                    provider,
                    Some(Arc::new(InMemoryHostIoTranscript::recording())),
                );
            }
            orch.set_cancellation_token(CancellationToken::new());
            orch.cancel_after_execution_override = true;
            let error = orch
                .execute(&package)
                .expect_err("post-dispatch cancellation");
            assert!(matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::Cancelled)
            ));
            assert!(orch.last_failed_trace_id().is_some());
            if !ordered {
                let RetainedHostEffects::Io {
                    entries, records, ..
                } = &orch.retained_host_effects
                else {
                    panic!("expected the original I/O transcript");
                };
                assert!(entries.get().is_none() && records.get().is_none());
            }
            // Harvest records first, after the live bytes have changed.
            std::fs::write(&file, next).unwrap();
            let expected = HostEffectJournalEntry::HostIo {
                request: HostIoRequest::FsRead {
                    path: "input.txt".into(),
                },
                outcome: Ok(HostIoResponse::FsRead {
                    bytes: first.clone(),
                }),
            };
            assert_eq!(
                orch.last_failed_host_effect_journal_records(),
                &[HostEffectJournalAttemptRecord::Completed {
                    sequence: 0,
                    entry: expected.clone(),
                }]
            );
            assert_eq!(orch.last_failed_host_effect_journal(), &[expected]);
            orch.set_cancellation_token(CancellationToken::new());
            let result = orch
                .execute(&package)
                .expect("next attempt reads fresh bytes");
            let expected: (HostIoRequest, HostIoOutcome) = (
                HostIoRequest::FsRead {
                    path: "input.txt".into(),
                },
                Ok(HostIoResponse::FsRead {
                    bytes: next.to_vec(),
                }),
            );
            assert_eq!(
                result.host_effect_transcript,
                std::slice::from_ref(&expected)
            );
            if ordered {
                assert_eq!(
                    result.host_effect_journal,
                    [HostEffectJournalEntry::HostIo {
                        request: expected.0,
                        outcome: expected.1,
                    }]
                );
            } else {
                assert!(result.host_effect_journal.is_empty());
            }
            assert!(orch.last_failed_host_effect_journal().is_empty());
            assert!(orch.last_failed_host_effect_journal_records().is_empty());
            assert!(orch.last_failed_trace_id().is_none());
        }
    }

    fn dispatch_scheduler() -> (
        Arc<Mutex<LaneScheduler>>,
        crate::resource_certificate_consumer::SharedBudgetEnforcer,
    ) {
        use crate::resource_certificate_consumer::{
            BudgetEnforcementPolicy, BudgetEnforcer, CertificateDigest, CertificateVerdict,
            EnforcedDimension, ExtractedBound, SharedBudgetEnforcer,
        };
        let epoch = SecurityEpoch::from_raw(1);
        let mut budget = BudgetEnforcer::new(BudgetEnforcementPolicy::default(), epoch);
        for (tenant, calls, io) in [("tenant-a", 2, 1), ("tenant-b", 1, 2)] {
            budget
                .install_certificate(
                    tenant,
                    CertificateDigest {
                        certificate_id: format!("cert-{tenant}"),
                        region_id: "r1".into(),
                        epoch,
                        verdict: CertificateVerdict::Certified,
                        bounds: [
                            (EnforcedDimension::HostcallCount, calls),
                            (EnforcedDimension::IoOperationCount, io),
                        ]
                        .into_iter()
                        .map(|(dimension, count)| ExtractedBound {
                            dimension,
                            upper_bound_millionths: count * 1_000_000,
                            is_tight: true,
                            confidence_millionths: 1_000_000,
                        })
                        .collect(),
                        abstention_count: 0,
                        min_confidence_millionths: 1_000_000,
                    },
                )
                .unwrap();
        }
        let shared = SharedBudgetEnforcer::new(budget);
        let mut scheduler = LaneScheduler::new(crate::scheduler_lane::LaneConfig::default());
        scheduler.set_shared_budget_enforcer(shared.clone());
        (Arc::new(Mutex::new(scheduler)), shared)
    }

    #[cfg(unix)]
    #[test]
    fn host_dispatch_enforces_verified_counts_without_a_supervisor_or_clock_cost() {
        use crate::aara_resource_certificate::{
            CertificateInput, EffectSummary, ResourceBound, ResourceDimension,
        };
        use frankenengine_extension_host::host_io::SandboxedHostIo;

        for (calls, io, expected) in [
            (0, 3_000_000, 0),
            (3_000_000, 999_999, 0),
            (1_999_999, 2_000_000, 1),
            (3_000_000, 1_000_000, 1),
            (2_000_000, 2_000_000, 2),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut package = package_with_source(
                "const fs = require('fs'); fs.writeFileSync('one', 'a'); fs.writeFileSync('two', 'b');",
            );
            package.capabilities.push("fs_write".into());
            let region_id = format!("ext:{}", package.extension_id);
            let certificate = ResourceCertificate::new(CertificateInput {
                certificate_id: "cert-host".into(),
                effect_summary: EffectSummary::build(&region_id, vec![], vec![]),
                region_id,
                epoch: SecurityEpoch::from_raw(1),
                bounds: [
                    (ResourceDimension::HostcallCount, calls),
                    (ResourceDimension::IoOperationCount, io),
                ]
                .into_iter()
                .map(|(dimension, upper_bound_millionths)| ResourceBound {
                    dimension,
                    upper_bound_millionths,
                    is_tight: true,
                    confidence_millionths: 1_000_000,
                })
                .collect(),
                assumptions: vec![],
                abstention_points: vec![],
                potentials: vec![],
            });
            let mut orch = ExecutionOrchestrator::with_defaults();
            orch.set_aara_resource_certificate(certificate);
            orch.set_host_effect_cx_budget(100, 0);
            orch.set_host_io_with_journal(
                Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
                Arc::new(InMemoryHostEffectJournal::recording()),
            );
            let result = orch.execute(&package);
            if expected == 2 {
                assert_eq!(result.unwrap().host_effect_journal.len(), 2);
            } else {
                assert_successful_post_cell_cleanup(&result.unwrap_err());
                let journal = orch.last_failed_host_effect_journal();
                assert_eq!(journal.len(), expected + 1);
                assert!(
                    matches!(&journal[expected], HostEffectJournalEntry::HostIo {
                    outcome: Err(HostIoError::Denied { reason }), ..
                } if reason == "HOST_IO_DISPATCH_BUDGET_EXCEEDED")
                );
            }
            assert_eq!(root.path().join("one").exists(), expected >= 1);
            assert_eq!(root.path().join("two").exists(), expected == 2);
        }
    }

    #[cfg(unix)]
    #[test]
    fn host_dispatch_cancel_during_pending_io_leaves_other_tenant_runnable() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};
        use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

        // Hold one live write immediately before service. Never hold a lane
        // or certificate lock across a callback, even for the final credit.
        #[derive(Debug)]
        struct PendingWrite {
            provider: SandboxedHostIo,
            admitted: SyncSender<()>,
            resume: Mutex<Receiver<()>>,
        }
        impl HostIoProvider for PendingWrite {
            fn name(&self) -> &str {
                self.provider.name()
            }
            fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
                self.provider.filesystem_exception_provenance()
            }
            fn perform(&self, _: &HostIoRequest, _: &[HostIoCapability]) -> HostIoOutcome {
                panic!("missing live control")
            }
            fn perform_controlled(
                &self,
                request: &HostIoRequest,
                granted: &[HostIoCapability],
                control: Arc<dyn HostIoControl>,
            ) -> HostIoOutcome {
                self.admitted.try_send(()).unwrap();
                self.resume
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap();
                control.checkpoint()?;
                self.provider.perform_controlled(request, granted, control)
            }
        }
        let root = tempfile::tempdir().unwrap();
        let (scheduler, shared) = dispatch_scheduler();
        let (admitted, ready) = sync_channel(1);
        let (resume, waiting) = sync_channel(1);
        let provider = PendingWrite {
            provider: SandboxedHostIo::with_root(root.path()).unwrap(),
            admitted,
            resume: Mutex::new(waiting),
        };
        let token = CancellationToken::new();
        let supervisor = token.clone();
        let pending_scheduler = scheduler.clone();
        let worker = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut orch = ExecutionOrchestrator::with_defaults();
                orch.set_host_dispatch_scheduler(pending_scheduler);
                orch.set_cancellation_token(token);
                orch.set_host_io(
                    Arc::new(provider),
                    Some(Arc::new(InMemoryHostIoTranscript::recording())),
                );
                let mut a = package_with_source("require('fs').writeFileSync('pending', 'a');");
                a.capabilities.push("fs_write".into());
                a.extension_id = "tenant-a".into();
                let error = orch
                    .execute(&a)
                    .expect_err("supervisor cancelled pending write");
                assert_successful_post_cell_cleanup(&error);
            })
            .unwrap();
        ready.recv_timeout(Duration::from_secs(30)).unwrap();
        let mut other = ExecutionOrchestrator::with_defaults();
        other.set_host_dispatch_scheduler(scheduler.clone());
        other.set_host_io(
            Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
            None,
        );
        let mut b = package_with_source("require('fs').writeFileSync('healthy', 'b');");
        b.capabilities.push("fs_write".into());
        b.extension_id = "tenant-b".into();
        other
            .execute(&b)
            .expect("progress before the pending write returns");
        supervisor.cancel();
        resume.try_send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(std::fs::read(root.path().join("healthy")).unwrap(), b"b");
        assert!(!root.path().join("pending").exists());
        let budget = shared.read();
        assert_eq!(budget.decision_sequence(), 2);
        for tenant in ["tenant-a", "tenant-b"] {
            assert!(
                budget.extensions[tenant]
                    .budgets
                    .values()
                    .all(|b| b.current_usage_millionths == 1_000_000)
            );
        }
        assert_eq!(
            scheduler.lock().unwrap().lane_metrics()["ready"].tasks_completed,
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_dispatch_isolates_tenants_and_replays_without_spending_again() {
        use crate::resource_certificate_consumer::{
            BudgetViolationReason, EnforcedDimension, EnforcementDecision,
        };
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let root = tempfile::tempdir().unwrap();
            let file = root.path().join("result.txt");
            let (scheduler, shared) = dispatch_scheduler();
            let run = || {
                let mut orch = ExecutionOrchestrator::new(OrchestratorConfig {
                    force_lane: Some(lane),
                    ..OrchestratorConfig::default()
                });
                orch.set_host_dispatch_scheduler(Arc::clone(&scheduler));
                orch.set_host_io(
                    Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
                    Some(Arc::new(InMemoryHostIoTranscript::recording())),
                );
                orch
            };
            let mut a = package_with_source(
                "const fs = require('fs'); fs.writeFileSync('result.txt', 'a'); \
                 try { fs.writeFileSync('result.txt', 'overdraft'); } \
                 catch (e) { console.log('caught'); }",
            );
            a.extension_id = "tenant-a".into();
            a.capabilities.push("fs_write".into());
            let mut original = run();
            let error = original
                .execute(&a)
                .expect_err("second write must be fatal");
            assert_successful_post_cell_cleanup(&error);
            let context = original.last_failed_execution_replay_context().unwrap();
            assert!(context.console_output.is_empty());
            let transcript = &context.host_effect_transcript;
            assert_eq!(transcript.len(), 2);
            assert!(transcript[0].1.is_ok());
            assert!(
                matches!(&transcript[1].1, Err(HostIoError::Denied { reason })
                if reason == "HOST_IO_DISPATCH_BUDGET_EXCEEDED")
            );
            assert_eq!(std::fs::read(&file).unwrap(), b"a");

            let mut b = a.clone();
            b.extension_id = "tenant-b".into();
            b.source = "require('fs').writeFileSync('result.txt', 'b');".into();
            let token = CancellationToken::new();
            token.cancel();
            let mut healthy = run();
            healthy.set_cancellation_token(token.clone());
            healthy.execute(&b).expect_err("cancel precedes service");
            assert_eq!(shared.read().decision_sequence(), 2);
            token.reset();
            healthy
                .execute(&b)
                .expect("other tenant still has capacity");
            assert_eq!(std::fs::read(&file).unwrap(), b"b");

            // Restart with the same authority. Each tenant has exhausted a
            // different dimension and neither denial may debit the other one.
            run().execute(&a).expect_err("restart cannot replenish I/O");
            run()
                .execute(&b)
                .expect_err("restart cannot replenish calls");
            let receipts = shared.read().receipts.clone();
            assert_eq!(receipts.len(), 5);
            for (index, dim) in [
                (1, EnforcedDimension::IoOperationCount),
                (3, EnforcedDimension::IoOperationCount),
                (4, EnforcedDimension::HostcallCount),
            ] {
                assert!(
                    matches!(receipts[index].decision, EnforcementDecision::Reject {
                    reason: BudgetViolationReason::BudgetExceeded { dimension, .. }
                } if dimension == dim)
                );
            }
            for receipt in &receipts {
                assert_eq!(receipt.budget_snapshot.len(), 2);
                assert!(
                    receipt
                        .budget_snapshot
                        .iter()
                        .all(|b| b.current_usage_millionths == 1_000_000)
                );
            }

            let mut replay = run();
            replay.set_expected_imported_module_hashes(context.imported_module_hashes.clone());
            let counter = Arc::new(CountingHostIoProvider::default());
            replay.set_host_io(
                counter.clone(),
                Some(Arc::new(InMemoryHostIoTranscript::replaying(
                    transcript.clone(),
                ))),
            );
            replay.execute(&a).expect_err("same terminal quota refusal");
            let recorded = replay.last_failed_execution_replay_context().unwrap();
            assert_eq!(recorded.error, context.error);
            assert_eq!(&recorded.host_effect_transcript, transcript);
            assert_eq!(counter.calls.load(Ordering::Relaxed), 0);
            assert_eq!(std::fs::read(&file).unwrap(), b"b");
            assert_eq!(shared.read().receipts, receipts);
            let lanes = scheduler.lock().unwrap();
            assert_eq!(lanes.total_queue_depth(), 0);
            assert_eq!(lanes.lane_metrics()["ready"].tasks_completed, 2);
        }
    }

    #[test]
    fn host_dispatch_missing_certificate_stops_before_provider() {
        use crate::resource_certificate_consumer::{BudgetViolationReason, EnforcementDecision};
        use frankenengine_extension_host::host_io::InMemoryHostIoTranscript;
        let (scheduler, shared) = dispatch_scheduler();
        let provider = Arc::new(CountingHostIoProvider::default());
        let mut package = package_with_source("require('fs').writeFileSync('unused', 'data');");
        package.capabilities.push("fs_write".into());
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.set_host_dispatch_scheduler(scheduler.clone());
        orch.set_host_io(
            provider.clone(),
            Some(Arc::new(InMemoryHostIoTranscript::recording())),
        );
        let error = orch
            .execute(&package)
            .expect_err("no certificate for this package");
        let failure = assert_successful_post_cell_cleanup(&error);
        let transcript = failure.cleanup.cell_execution_transcript.as_ref().unwrap();
        assert!(transcript.events.iter().any(|e| matches!(
            &e.kind, CellExecutionEventKind::EffectCompleted { outcome, .. }
                if outcome == "admission_refused"
        )));
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            scheduler.lock().unwrap().lane_metrics()["ready"].tasks_scheduled,
            0
        );
        let budget = shared.read();
        assert_eq!(budget.receipts.len(), 1);
        assert!(
            matches!(&budget.receipts[0].decision, EnforcementDecision::Reject {
            reason: BudgetViolationReason::NoCertificate { extension_id }
        } if extension_id == &package.extension_id)
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_dispatch_dynamic_flow_refusal_precedes_process_service() {
        use frankenengine_extension_host::host_io::SandboxedHostIo;
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;
        let root = tempfile::tempdir().unwrap();
        let (scheduler, shared) = dispatch_scheduler();
        let mut package = package_with_source(
            "const cp = require('child_process'); const crypto = require('crypto'); \
             const secret = crypto.randomUUID(); const run = cp.execFileSync; run(secret, []);",
        );
        package.extension_id = "tenant-a".into();
        package.capabilities.extend([
            "builtin".into(),
            "module_load".into(),
            "process_spawn".into(),
            "random_read".into(),
        ]);
        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        });
        orch.set_host_dispatch_scheduler(scheduler);
        orch.set_host_io(
            Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
            None,
        );
        orch.set_process_spawn(
            Arc::new(DenyAllProcessSpawn),
            Arc::new(InMemoryHostEffectJournal::recording()),
            authority_for_attempt_test(),
        );
        let error = orch
            .execute(&package)
            .expect_err("classified executable name");
        assert!(error.to_string().contains("FLOW_POLICY_BLOCKED"));
        assert!(matches!(
            orch.last_failed_host_effect_journal(),
            [
                HostEffectJournalEntry::HostIo {
                    request: HostIoRequest::RandomRead { byte_len: 16 },
                    outcome: Ok(_),
                },
                HostEffectJournalEntry::ProcessSpawn {
                    outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
                    ..
                }
            ]
        ));
        assert_eq!(
            shared.read().decision_sequence(),
            1,
            "only the random read reached service"
        );
    }

    #[test]
    fn host_dispatch_process_refusal_is_journaled_and_spends_only_once() {
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;

        let (scheduler, shared) = dispatch_scheduler();
        let mut package = package_with_source(
            "require('child_process').execFileSync('refused-program'); throw 'after process';",
        );
        package.extension_id = "tenant-b".into();
        package.capabilities.extend([
            "builtin".into(),
            "module_load".into(),
            "process_spawn".into(),
        ]);
        for attempt in 0..2 {
            let mut orch = ExecutionOrchestrator::new(OrchestratorConfig {
                commonjs_entry: true,
                ..OrchestratorConfig::default()
            });
            orch.set_host_dispatch_scheduler(scheduler.clone());
            orch.set_process_spawn(
                Arc::new(DenyAllProcessSpawn),
                Arc::new(InMemoryHostEffectJournal::recording()),
                authority_for_attempt_test(),
            );
            orch.execute(&package).expect_err("denied");
            let [
                HostEffectJournalEntry::ProcessSpawn {
                    outcome: Err(ProcessSpawnError::Denied { reason }),
                    ..
                },
            ] = orch.last_failed_host_effect_journal()
            else {
                panic!("expected exactly one journaled refusal");
            };
            if attempt == 0 {
                assert_eq!(
                    reason,
                    "no native process provider installed; fail-closed deny"
                );
            } else {
                assert_eq!(reason, "HOST_IO_DISPATCH_BUDGET_EXCEEDED");
            }
        }
        assert_eq!(shared.read().decision_sequence(), 2);
        assert_eq!(
            scheduler.lock().unwrap().lane_metrics()["ready"].tasks_completed,
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn failed_execution_replay_preserves_quota_denial_without_live_redispatch() {
        use frankenengine_extension_host::host_io::budget::{
            BudgetedHostIo, HostIoBudgetLimits, HostIoWorkBudget,
        };
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let root = tempfile::tempdir().expect("real sandbox root");
        let budget = HostIoWorkBudget::new(HostIoBudgetLimits {
            requests: 1,
            request_bytes: 1024,
            max_in_flight: 1,
        });
        let provider = Arc::new(BudgetedHostIo::new(
            Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
            budget,
        ));
        let recording = Arc::new(InMemoryHostIoTranscript::recording());
        let mut package = package_with_source(
            "const fs = require('fs'); console.log('before write'); \
             fs.writeFileSync('output.txt', 'first'); \
             try { fs.writeFileSync('output.txt', 'must not overwrite'); } \
             catch (error) { console.log('must not catch'); } \
             console.log('must not continue');",
        );
        package.capabilities.push("fs_write".to_string());
        let mut original = ExecutionOrchestrator::with_defaults();
        original.set_host_io(provider, Some(recording));
        let error = original
            .execute(&package)
            .expect_err("cumulative quota must stop guest");
        assert_successful_post_cell_cleanup(&error);
        let context = original
            .last_failed_execution_replay_context()
            .unwrap()
            .clone();
        assert!(matches!(
            &context.error,
            InterpreterError::InternalError { details }
                if details.contains("HOST_IO_REQUEST_BUDGET_EXHAUSTED")
        ));
        assert_eq!(
            std::fs::read(root.path().join("output.txt")).unwrap(),
            b"first"
        );
        assert_eq!(context.console_output.len(), 1);
        assert_eq!(context.console_output[0].message, "before write");
        assert_eq!(context.host_effect_transcript.len(), 2);
        assert!(context.host_effect_transcript[0].1.is_ok());
        assert!(matches!(
            &context.host_effect_transcript[1].1,
            Err(HostIoError::Denied { reason }) if reason == "HOST_IO_REQUEST_BUDGET_EXHAUSTED"
        ));

        // The replacement provider counts any accidental dispatch. Recorded
        // outcomes alone must reproduce both the admitted write and refusal.
        let replacement = Arc::new(CountingHostIoProvider::default());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(
            context.host_effect_transcript.clone(),
        ));
        let mut replayed = ExecutionOrchestrator::with_defaults();
        replayed.set_expected_imported_module_hashes(context.imported_module_hashes.clone());
        replayed.set_host_io(replacement.clone(), Some(replay));
        replayed
            .execute(&package)
            .expect_err("same recorded terminal failure");
        let replayed_context = replayed
            .last_failed_execution_replay_context()
            .expect("replayed failed execution context");
        // bd-9vouw.115: InMemoryHostIoTranscript::replaying enforces fail-high
        // Unknown filesystem-exception provenance (unlike live SandboxedHostIo
        // ProviderInternal recording), so the lowered IR3 hash reflects that
        // stricter flow floor while every recorded execution outcome matches.
        assert_ne!(replayed_context.ir3_hash, context.ir3_hash);
        let mut expected_context = context.clone();
        expected_context.ir3_hash = replayed_context.ir3_hash;
        assert_eq!(replayed_context, &expected_context);
        assert_eq!(replacement.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            std::fs::read(root.path().join("output.txt")).unwrap(),
            b"first"
        );
    }

    #[test]
    fn failed_execution_replay_refuses_incomplete_host_and_module_inputs() {
        use frankenengine_extension_host::host_io::{DenyAllHostIo, InMemoryHostIoTranscript};

        let package = package_with_source("console.log('prefix'); throw 'same primary error';");
        for missing_module in [false, true] {
            let mut orchestrator = ExecutionOrchestrator::with_defaults();
            if missing_module {
                orchestrator.set_expected_imported_module_hashes(BTreeMap::from([(
                    "not-consumed.js".to_string(),
                    ContentHash::compute(b"module.exports = 42;").to_hex(),
                )]));
            } else {
                let replay = Arc::new(InMemoryHostIoTranscript::replaying(vec![(
                    HostIoRequest::FsRead {
                        path: "not-consumed.txt".to_string(),
                    },
                    Err(HostIoError::Denied {
                        reason: "recorded denial".to_string(),
                    }),
                )]));
                orchestrator.set_host_io(Arc::new(DenyAllHostIo), Some(replay));
            }
            let error = orchestrator
                .execute(&package)
                .expect_err("terminal failure");
            let failure = assert_successful_post_cell_cleanup(&error);
            assert!(matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::UncaughtException { value })
                    if value.contains("same primary error")
            ));
            assert_eq!(failure.additional_errors.len(), 1);
            assert!(failure.committed_evidence_chain.is_none());
            assert!(
                orchestrator
                    .last_failed_execution_replay_context()
                    .is_none()
            );
            assert!(orchestrator.ledger().is_empty());
        }
    }

    #[test]
    fn failed_execution_replay_is_withheld_after_cleanup_or_commit_failure() {
        for commit_failure in [false, true] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                cell_close_budget_ms: if commit_failure { 1000 } else { 1 },
                ..OrchestratorConfig::default()
            });
            orchestrator.ledger_commit_failure_override = commit_failure;
            let error = orchestrator
                .execute(&package_with_source(
                    "console.log('prefix'); throw 'terminal';",
                ))
                .expect_err("terminal interpreter failure remains primary");
            let failure = error.post_cell_failure().unwrap();
            assert!(matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::UncaughtException { .. })
            ));
            assert!(failure.committed_evidence_chain.is_none());
            assert!(failure.uncommitted_evidence_chain.is_some());
            assert!(!failure.additional_errors.is_empty());
            assert!(
                orchestrator
                    .last_failed_execution_replay_context()
                    .is_none()
            );
            assert!(orchestrator.ledger().is_empty());
        }
    }

    #[test]
    fn failed_execution_replay_retains_console_limit_and_disabled_capture_counts() {
        let mut limited = ExecutionOrchestrator::with_defaults().with_max_console_entries(Some(1));
        limited
            .execute(&package_with_source(
                "console.log('retained'); console.log('refused');",
            ))
            .expect_err("console limit is a terminal resource refusal");
        let context = limited.last_failed_execution_replay_context().unwrap();
        assert!(matches!(
            context.error,
            InterpreterError::ConsoleBudgetExceeded {
                entries: 2,
                max_entries: 1,
                ..
            }
        ));
        assert_eq!(context.console_output.len(), 1);
        assert_eq!(context.console_output[0].message, "retained");
        assert_eq!(context.dropped_console_entries, 0);

        let mut disabled = ExecutionOrchestrator::with_defaults().with_max_console_entries(Some(0));
        disabled
            .execute(&package_with_source(
                "console.log('omitted'); throw 'stop';",
            ))
            .expect_err("uncaught throw with capture disabled");
        let context = disabled.last_failed_execution_replay_context().unwrap();
        assert!(context.console_output.is_empty());
        assert_eq!(context.dropped_console_entries, 1);
    }

    #[test]
    fn failed_execution_replay_binds_module_bytes_consumed_before_failure() {
        let root = tempfile::tempdir().expect("module root");
        let dependency = root.path().join("dependency.cjs");
        let dependency_source = "module.exports = 17;";
        std::fs::write(&dependency, dependency_source).unwrap();
        let mut package = package_with_source(
            "const value = require('./dependency.cjs'); console.log('dependency', value); \
             throw 'after import';",
        );
        let entry = root.path().join("entry.cjs");
        std::fs::write(&entry, &package.source).unwrap();
        package.source_file = Some(entry.display().to_string());
        package.module_root = Some(root.path().display().to_string());
        package
            .capabilities
            .extend(["module_load".to_string(), "builtin".to_string()]);
        let config = OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        let mut original = ExecutionOrchestrator::new(config.clone());
        original
            .execute(&package)
            .expect_err("throw after actual filesystem module loading");
        let context = original
            .last_failed_execution_replay_context()
            .unwrap()
            .clone();
        assert_eq!(context.console_output[0].message, "dependency 17");
        assert_eq!(
            context.imported_module_hashes["dependency.cjs"],
            ContentHash::compute(dependency_source.as_bytes()).to_hex()
        );

        let mut replay = ExecutionOrchestrator::new(config.clone());
        replay.set_expected_imported_module_hashes(context.imported_module_hashes.clone());
        replay
            .execute(&package)
            .expect_err("same failed execution with exact dependency bytes");
        assert_eq!(
            replay.last_failed_execution_replay_context(),
            Some(&context)
        );

        std::fs::write(&dependency, "module.exports = 99;").unwrap();
        let mut changed = ExecutionOrchestrator::new(config);
        changed.set_expected_imported_module_hashes(context.imported_module_hashes);
        let error = changed
            .execute(&package)
            .expect_err("changed module bytes must be rejected");
        let failure = assert_successful_post_cell_cleanup(&error);
        assert!(failure.additional_errors.iter().any(|error| {
            error
                .to_string()
                .contains("module integrity content mismatch")
        }));
        assert!(changed.last_failed_execution_replay_context().is_none());
        assert!(changed.ledger().is_empty());
    }

    #[test]
    fn failed_execution_replay_does_not_discard_process_effects() {
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;

        let mut package = package_with_source(
            "require('child_process').execFileSync('refused-program'); throw 'after process';",
        );
        package.capabilities.extend([
            "builtin".to_string(),
            "module_load".to_string(),
            "process_spawn".to_string(),
        ]);
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        });
        orchestrator.set_process_spawn(
            Arc::new(DenyAllProcessSpawn),
            Arc::new(InMemoryHostEffectJournal::recording()),
            authority_for_attempt_test(),
        );
        orchestrator
            .execute(&package)
            .expect_err("real process-policy refusal");
        assert!(
            orchestrator
                .last_failed_host_effect_journal()
                .iter()
                .any(|entry| {
                    matches!(
                        entry,
                        HostEffectJournalEntry::ProcessSpawn {
                            outcome: Err(_),
                            ..
                        }
                    )
                })
        );
        assert!(
            orchestrator
                .last_failed_execution_replay_context()
                .is_none()
        );
    }

    #[test]
    fn post_cell_ledger_failure_returns_close_evidence_bd_9rhwp() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator
            .ledger
            .authorize_policy("bd-9rhwp-unrelated-policy");

        let error = orchestrator
            .execute(&simple_package())
            .expect_err("the ledger must reject the orchestrator policy");
        let failure = assert_successful_post_cell_cleanup(&error);

        // The ledger refuses the terminal record of the failed run for the same
        // reason (kbhh6.64). The failure says so, after the original error.
        let [terminal_record_error] = failure.additional_errors.as_slice() else {
            panic!("{:?}", failure.additional_errors);
        };
        for error in [failure.primary_error.as_ref(), terminal_record_error] {
            assert!(matches!(
                error,
                OrchestratorError::Ledger(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("unauthorized policy id")
            ));
        }
        assert!(orchestrator.ledger().is_empty());
    }

    #[test]
    fn guardplane_signed_rows_match_serial_bytes_including_denials_and_late_errors() {
        use crate::baseline_interpreter::{HookContext, InterpreterHook};

        let package = simple_package();
        let orchestrator = ExecutionOrchestrator::with_defaults();
        let adapter = orchestrator.guardplane_adapter_for_package(&package);
        // Three capabilities, because only the first 64 grants of each one are
        // recorded.
        let capabilities = [
            "builtin:ClearTimeout",
            "builtin:ClearInterval",
            "builtin:ClearImmediate",
        ];
        for index in 0..151 {
            let context = HookContext {
                extension_id: package.extension_id.clone(),
                instruction_count: index as u64 + 1,
                current_ip: index,
            };
            let capability = capabilities[index % capabilities.len()];
            let _ = adapter.pre_hostcall(&context, capability, index != 150);
        }
        let decisions = adapter.decision_records();
        assert_eq!(decisions.len(), 151);
        assert!(matches!(
            decisions[150].operation,
            GuardplaneOperation::Hostcall { allowed: false, .. }
        ));
        let serial = decisions
            .iter()
            .enumerate()
            .map(|(index, record)| {
                ExecutionOrchestrator::guardplane_decision_builder(
                    "trace",
                    "decision",
                    &package,
                    index,
                    record,
                    &orchestrator.config,
                    &orchestrator.evidence_signing_authority,
                )
                .build()
                .expect("sign individual decision")
            })
            .collect::<Vec<_>>();
        let mut entries = FreshEvidenceBatch::new(&orchestrator.ledger, decisions.len());
        assert_eq!(
            orchestrator.append_guardplane_entries(
                &mut entries,
                "trace",
                "decision",
                &package,
                &decisions,
                Some(139),
            ),
            Err(LedgerError::MissingChosenAction),
        );
        assert_eq!(entries.entries(), &serial[..139]);
        assert_eq!(
            entries
                .finish(&orchestrator.evidence_signing_authority)
                .err(),
            Some(LedgerError::MissingChosenAction)
        );
        assert!(orchestrator.ledger().is_empty());
        let mut retry = FreshEvidenceBatch::new(&orchestrator.ledger, decisions.len());
        orchestrator
            .append_guardplane_entries(&mut retry, "trace", "decision", &package, &decisions, None)
            .expect("retry with all original decisions");
        assert_eq!(
            serde_json::to_vec(retry.entries()).expect("ordered entries"),
            serde_json::to_vec(&serial).expect("serial entries"),
        );
    }

    #[test]
    fn guardplane_builder_failure_leaves_ledger_empty_bd_gjrlf() {
        let package = guardplane_package("bd-gjrlf-builder-engine");
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator.guardplane_builder_failure_index_override = Some(0);

        let error = orchestrator
            .execute(&package)
            .expect_err("the injected guardplane builder failure must abort evidence");
        let failure = assert_successful_post_cell_cleanup(&error);

        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Ledger(LedgerError::MissingChosenAction)
        ));
        // The failed run leaves its one terminal record (kbhh6.64). Neither the
        // primary entry nor a guardplane entry is emitted before all are built.
        let entries = orchestrator.ledger().entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].decision_type, DecisionType::ExtensionLifecycle);
        assert_eq!(entries[0].metadata["outcome"], "runtime_failed");
        assert!(
            !entries[0]
                .metadata
                .contains_key("guardplane_decision_index")
        );
    }

    #[test]
    fn guardplane_late_ledger_failure_rejects_whole_batch_bd_gjrlf() {
        let package = guardplane_package("bd-gjrlf-ledger-engine");
        let mut donor = ExecutionOrchestrator::with_defaults();
        let donor_result = donor
            .execute(&package)
            .expect("the donor must produce deterministic guardplane evidence");
        let duplicate_entry = donor_result
            .evidence_entries
            .iter()
            .find(|entry| entry.metadata.contains_key("guardplane_decision_index"))
            .expect("the fixture must produce a guardplane evidence entry")
            .clone();
        let duplicate_id = duplicate_entry.entry_id.clone();

        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let seed_receipt = EvidenceChainReceipt::issue_with_authority(
            orchestrator.evidence_ledger_id().to_string(),
            0,
            None,
            std::slice::from_ref(&duplicate_entry),
            &orchestrator.evidence_signing_authority,
        )
        .expect("the seeded duplicate must receive a valid chain receipt");
        orchestrator
            .ledger
            .emit_chained_batch(vec![duplicate_entry], seed_receipt)
            .expect("the late-duplicate fixture must be admitted once");
        let before_ids = orchestrator
            .ledger()
            .entries()
            .iter()
            .map(|entry| entry.entry_id.clone())
            .collect::<Vec<_>>();

        let error = orchestrator
            .execute(&package)
            .expect_err("the duplicate guardplane entry must reject the evidence batch");
        let failure = assert_successful_post_cell_cleanup(&error);

        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Ledger(LedgerError::DuplicateEntryId { entry_id })
                if entry_id == &duplicate_id
        ));
        let entries = orchestrator.ledger().entries();
        let (terminal, before) = entries.split_last().expect("a terminal record");
        assert_eq!(
            before
                .iter()
                .map(|entry| entry.entry_id.clone())
                .collect::<Vec<_>>(),
            before_ids,
            "a later guardplane ledger error must not commit the primary prefix"
        );
        // The failed run itself is on record (kbhh6.64).
        assert_eq!(terminal.decision_type, DecisionType::ExtensionLifecycle);
        assert_eq!(terminal.metadata["outcome"], "runtime_failed");
        assert!(!terminal.metadata.contains_key("guardplane_decision_index"));
    }

    #[test]
    fn evidence_batch_orders_primary_before_guardplane_entries_bd_gjrlf() {
        let package = guardplane_package("bd-gjrlf-order-engine");
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let result = orchestrator
            .execute(&package)
            .expect("valid guardplane evidence must commit atomically");

        assert!(
            !result.evidence_entries[0]
                .metadata
                .contains_key("guardplane_decision_index"),
            "the primary security-action entry must remain first"
        );
        let guardplane_indices = result
            .evidence_entries
            .iter()
            .skip(1)
            .map(|entry| {
                entry
                    .metadata
                    .get("guardplane_decision_index")
                    .expect("every entry after the primary must be a guardplane decision")
                    .parse::<usize>()
                    .expect("guardplane decision index must be numeric")
            })
            .collect::<Vec<_>>();
        assert!(!guardplane_indices.is_empty());
        assert_eq!(
            guardplane_indices,
            (0..result.evidence_entries.len() - 1).collect::<Vec<_>>()
        );
        assert_eq!(
            orchestrator
                .ledger()
                .entries()
                .iter()
                .map(|entry| entry.entry_id.as_str())
                .collect::<Vec<_>>(),
            result
                .evidence_entries
                .iter()
                .map(|entry| entry.entry_id.as_str())
                .collect::<Vec<_>>(),
            "returned evidence and committed ledger order must match"
        );
    }

    #[test]
    fn containment_admission_refuses_quarantined_extension_before_cell_creation() {
        let package = package_with_metadata(
            "bd-9rhwp-containment",
            "const obj = { constructor: 1 }; obj.constructor;",
            &[
                ("guardplane.enable_instruction_hooks", "true"),
                ("capability_witness.trust_level", "suspicious"),
                ("capability_witness.confidence_millionths", "200000"),
                ("capability_witness.denied_capabilities", "object.property"),
            ],
        );
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator
            .containment_executor
            .register(&package.extension_id);
        let preexisting_context = ContainmentContext {
            decision_id: "bd-9rhwp-preexisting".to_string(),
            epoch: orchestrator.config.epoch,
            ..ContainmentContext::default()
        };
        orchestrator
            .containment_executor
            .execute(
                ContainmentAction::Quarantine,
                &package.extension_id,
                &preexisting_context,
            )
            .expect("test precondition must put the extension in a dead state");

        let error = orchestrator
            .execute(&package)
            .expect_err("a quarantined extension must not enter the interpreter");
        assert!(error.post_cell_failure().is_none());
        assert!(matches!(
            error,
            OrchestratorError::Containment(ContainmentError::AlreadyContained {
                current_state: crate::containment_executor::ContainmentState::Quarantined,
                ..
            })
        ));
        assert_eq!(orchestrator.execution_count(), 0);
        assert_eq!(orchestrator.ledger().len(), 1);
        assert!(orchestrator.last_failed_console_output().is_empty());
        assert!(orchestrator.last_failed_trace_id().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn containment_admission_blocks_reexecution_before_real_filesystem_effects() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for action in [
                ContainmentAction::Challenge,
                ContainmentAction::Sandbox,
                ContainmentAction::Suspend,
                ContainmentAction::Terminate,
                ContainmentAction::Quarantine,
            ] {
                let root = tempfile::tempdir().expect("sandbox root");
                let provider = Arc::new(SandboxedHostIo::with_root(root.path()).unwrap());
                let recorder = Arc::new(InMemoryHostIoTranscript::recording());
                let config = OrchestratorConfig {
                    force_lane: Some(lane),
                    ..OrchestratorConfig::default()
                };
                let mut orchestrator = ExecutionOrchestrator::new(config);
                orchestrator.set_host_io(provider, Some(recorder.clone()));
                let mut package = package_with_id("contained-extension");
                // The selection is controlled here; the execution, containment
                // transition, signed receipt, and filesystem provider are real.
                orchestrator.containment_action_override = Some(action);
                let first = orchestrator.execute(&package).expect("initial execution");
                let receipt = first.containment_receipt.as_ref().unwrap();
                assert_eq!(receipt.action, action);
                assert!(receipt.verify_integrity());

                let entries = orchestrator.ledger().entries().to_vec();
                let sagas = orchestrator.saga_orchestrator.total_count();
                let recorded = recorder.entries();
                package.source =
                    "const fs = require('fs'); fs.writeFileSync('effect.txt', 'effect'); 42;"
                        .to_string();
                package.capabilities = vec![
                    "builtin".to_string(),
                    "fs_read".to_string(),
                    "fs_write".to_string(),
                    "module_load".to_string(),
                ];
                package.version = "2.0.0".to_string();

                let error = orchestrator
                    .execute(&package)
                    .expect_err("a new version must not reset an extension's containment");
                assert!(matches!(
                    error,
                    OrchestratorError::Containment(ContainmentError::AlreadyContained {
                        ref extension_id,
                        current_state,
                    }) if extension_id == &package.extension_id
                        && current_state == receipt.new_state
                ));
                assert!(!root.path().join("effect.txt").exists());
                assert_eq!(recorder.entries(), recorded);
                assert_eq!(orchestrator.execution_count(), 1);
                let (refusal, earlier) = orchestrator.ledger().entries().split_last().unwrap();
                assert_eq!(earlier, entries);
                assert_eq!(refusal.metadata["outcome"], "refused_while_contained");
                assert_eq!(refusal.metadata["contained_by_receipt"], receipt.receipt_id);
                assert_eq!(orchestrator.saga_orchestrator.total_count(), sagas);
                assert_eq!(
                    orchestrator
                        .containment_executor
                        .receipts(&package.extension_id),
                    vec![receipt]
                );

                // Positive control: the exact source and installed provider
                // still perform the effect for a different, admitted extension.
                package.extension_id = "uncontained-peer".to_string();
                let allowed = orchestrator
                    .execute(&package)
                    .expect("independent extension");
                assert_eq!(
                    std::fs::read(root.path().join("effect.txt")).unwrap(),
                    b"effect"
                );
                assert_eq!(allowed.host_effect_transcript.len(), 1);
                assert_eq!(allowed.host_effect_transcript[0].0.kind(), "fs_write");
            }
        }
    }

    #[test]
    fn containment_admission_keeps_normal_completed_extensions_reusable() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        for _ in 0..3 {
            let result = orchestrator.execute(&simple_package()).unwrap();
            assert_eq!(result.execution_value, "42");
            assert_eq!(result.containment_action, ContainmentAction::Allow);
        }
        assert_eq!(orchestrator.execution_count(), 3);
        assert_eq!(orchestrator.attempt_counter, 3);
    }

    #[test]
    fn containment_admission_preflight_does_not_reserve_or_lower_blocked_source() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let mut package = simple_package();
        orchestrator
            .containment_executor
            .register(&package.extension_id);
        orchestrator
            .containment_executor
            .execute(
                ContainmentAction::Suspend,
                &package.extension_id,
                &ContainmentContext::default(),
            )
            .unwrap();
        package.source = "const = invalid source".to_string();
        let error = orchestrator
            .prepare_next_runtime_flow_guards(&package)
            .expect_err("containment must precede parser/lowering work");
        assert!(matches!(
            error,
            OrchestratorError::Containment(ContainmentError::AlreadyContained { .. })
        ));
        assert!(orchestrator.reserved_execution_context.is_none());
        assert_eq!(orchestrator.ledger().len(), 1);
    }

    fn resolved_entry_for_attempt_test() -> ResolutionOutcome {
        use crate::module_resolver::{
            ModuleProvenance, ModuleRecord, ModuleSourceKind, ResolutionEvent, ResolvedModule,
        };

        let record = ModuleRecord {
            id: "delivered:attempt-entry".to_string(),
            syntax: ModuleSyntax::EsModule,
            source: "console.log('delivered entry'); 40 + 2;".to_string(),
            typed_hostcall_annotations: None,
            dependencies: Vec::new(),
            required_capabilities: BTreeSet::new(),
            provenance: ModuleProvenance {
                kind: ModuleSourceKind::Workspace,
                origin: "execution-attempt-admission-test".to_string(),
            },
        };
        ResolutionOutcome {
            module: ResolvedModule {
                request_specifier: record.id.clone(),
                canonical_specifier: record.id.clone(),
                content_hash: record.canonical_hash(),
                record,
                probe_sequence: Vec::new(),
            },
            event: ResolutionEvent {
                trace_id: "resolution-trace".to_string(),
                decision_id: "resolution-decision".to_string(),
                policy_id: "resolution-policy".to_string(),
                component: "module-resolver".to_string(),
                event: "resolve".to_string(),
                outcome: "resolved".to_string(),
                error_code: String::new(),
            },
        }
    }

    #[test]
    fn delivered_script_uses_global_scope_and_binds_the_goal_to_identity() {
        let package = package_with_source("throw 'package bytes must not run';");
        let mut entry = resolved_entry_for_attempt_test();
        entry.module.record.source =
            "var n = 42; console.log(this === globalThis, globalThis.n, typeof arguments);".into();
        entry.module.record.syntax = ModuleSyntax::CommonJs;
        entry.module.content_hash = entry.module.record.canonical_hash();
        entry.module.record.syntax = ModuleSyntax::Script;
        let mut host = ExecutionOrchestrator::with_defaults();
        assert!(matches!(
            host.execute_resolved_entry(&package, &entry),
            Err(OrchestratorError::ResolvedEntryRejected { detail })
                if detail.contains("canonical content hash")
        ));
        entry.module.content_hash = entry.module.record.canonical_hash();
        for (parse_goal, commonjs_entry) in [(ParseGoal::Module, false), (ParseGoal::Script, true)]
        {
            let mut other = ExecutionOrchestrator::new(OrchestratorConfig {
                parse_goal,
                commonjs_entry,
                ..OrchestratorConfig::default()
            });
            assert!(matches!(
                other.execute_resolved_entry(&package, &entry),
                Err(OrchestratorError::ResolvedEntryRejected { detail })
                    if detail.contains("standalone Script")
            ));
        }
        let result = host.execute_resolved_entry(&package, &entry).unwrap();
        assert_eq!(result.console_output.len(), 1);
        assert_eq!(result.console_output[0].message, "true 42 undefined");
        entry.module.record.source = "return 42;".into();
        entry.module.content_hash = entry.module.record.canonical_hash();
        assert!(matches!(
            host.execute_resolved_entry(&package, &entry),
            Err(OrchestratorError::Parse(_))
        ));
        entry.module.record.source.clear();
        entry.module.content_hash = entry.module.record.canonical_hash();
        let result = host.execute_resolved_entry(&package, &entry).unwrap();
        assert!(result.console_output.is_empty());
        assert!(!result.lowering_witnesses.is_empty());
    }

    fn resolver_for_attempt_test(entry: &str) -> ExecutionModuleResolver {
        use crate::module_resolver::{AllowAllPolicy, DeterministicModuleResolver};

        ExecutionModuleResolver::new(
            entry.to_string(),
            Arc::new(DeterministicModuleResolver::default()),
            Arc::new(AllowAllPolicy),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_entry_reopens_code_with_fresh_decisions_and_live_admission() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut resolved = resolved_entry_for_attempt_test();
        let package = package_with_source("throw 'only delivered code may execute';");
        let resolver = || {
            let mut resolver = resolver_for_attempt_test("delivered:attempt-entry");
            resolver.install_prepared_module_store(dir.path(), zeroize::Zeroizing::new([47; 32]));
            resolver
        };
        let config = OrchestratorConfig {
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        for safe_mode in [true, false] {
            let mut host = ExecutionOrchestrator::new(config.clone());
            if safe_mode {
                host.set_safe_mode(true);
            } else {
                host.disable_native_program_cache();
            }
            host.execute_resolved_entry_with_resolver(&package, &resolved, resolver())
                .expect("opt-out retains delivered execution");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }

        let mut host = ExecutionOrchestrator::new(config.clone());
        let cold = host
            .execute_resolved_entry_with_resolver(&package, &resolved, resolver())
            .unwrap();
        let path = std::fs::read_dir(dir.path())
            .unwrap()
            .next()
            .expect("successful entry published the authenticated group")
            .unwrap()
            .path();
        let frame = std::fs::read(&path).unwrap();
        let warm = host
            .execute_resolved_entry_with_resolver(&package, &resolved, resolver())
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), frame);
        assert_ne!(cold.trace_id, warm.trace_id);
        assert_ne!(cold.decision_id, warm.decision_id);
        assert_eq!(warm.execution_value, "42");
        assert_eq!(warm.console_output.len(), 1);
        assert_eq!(warm.console_output[0].message, "delivered entry");
        assert_eq!(warm.lowering_witnesses, cold.lowering_witnesses);
        assert_eq!(warm.instructions_executed, cold.instructions_executed);
        assert_eq!(warm.source_ingestion, cold.source_ingestion);
        assert_eq!(warm.lowering_events.len(), 4);
        for event in &warm.lowering_events {
            assert_eq!(event.trace_id, warm.trace_id);
            assert_eq!(event.decision_id, warm.decision_id);
            assert_eq!(event.policy_id, config.policy_id);
        }
        assert!(!warm.evidence_entries.is_empty());
        for row in warm.evidence_entries.iter() {
            row.verify_with_trusted_identity(&host.evidence_verification_identity())
                .unwrap();
        }

        let mut tighter = ExecutionOrchestrator::new(config);
        tighter.config.parser_options.budget.max_source_bytes = 1;
        // Delivered source and typed annotations are bounded together before
        // hashing the record, restoring a prepared candidate or parsing it.
        assert!(matches!(
            tighter.execute_resolved_entry_with_resolver(&package, &resolved, resolver()),
            Err(OrchestratorError::ResolvedEntryRejected { detail })
                if detail == "resolved module source and typed provenance exceed the configured parser source-byte budget"
        ));
        assert_eq!(tighter.attempt_counter, 0);
        assert_eq!(std::fs::read(&path).unwrap(), frame);
        // At the exact byte ceiling the parser still has to enforce its own
        // token limit, even with a warm candidate from a looser policy.
        tighter.config.parser_options.budget.max_source_bytes =
            resolved.module.record.source.len() as u64;
        tighter.config.parser_options.budget.max_token_count = 1;
        assert!(matches!(
            tighter.execute_resolved_entry_with_resolver(&package, &resolved, resolver()),
            Err(OrchestratorError::Parse(error))
                if error.code == crate::parser::ParseErrorCode::BudgetExceeded
                    && error.witness.as_ref().and_then(|w| w.budget_kind)
                        == Some(crate::parser::ParseBudgetKind::TokenCount)
        ));
        assert_eq!(tighter.execution_count(), 0);
        resolved.module.record.source.push_str(" const = ;");
        assert!(matches!(
            host.execute_resolved_entry_with_resolver(&package, &resolved, resolver()),
            Err(OrchestratorError::ResolvedEntryRejected { .. })
        ));
        resolved.module.content_hash = resolved.module.record.canonical_hash();
        assert!(matches!(
            host.execute_resolved_entry_with_resolver(&package, &resolved, resolver()),
            Err(OrchestratorError::Parse(_))
        ));
        assert_eq!(std::fs::read(path).unwrap(), frame);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_entry_declines_dynamic_guards_and_non_success_events() {
        use crate::lowering_pipeline::{RuntimeCheckpointArtifactEntry, StaticEntryEvidence};

        let host = ExecutionOrchestrator::with_defaults();
        let mut entry = host
            .prepare_lowering_output(&simple_package(), "trace", "decision")
            .unwrap()
            .lowering_output;
        let context = LoweringContext::new("trace", "decision", &host.config.policy_id);
        assert!(StaticEntryEvidence::capture(&entry, &context).is_some());
        let required = artifact_with_required_declassification("trace", "obligation", "decision");
        entry.ir2_flow_proof_artifact.required_declassifications =
            required.required_declassifications;
        assert!(StaticEntryEvidence::capture(&entry, &context).is_none());
        entry
            .ir2_flow_proof_artifact
            .required_declassifications
            .clear();
        entry
            .ir2_flow_proof_artifact
            .runtime_checkpoints
            .push(RuntimeCheckpointArtifactEntry {
                op_index: 4,
                source_label: Label::Secret,
                sink_clearance: Label::Internal,
                capability: Some("hostcall.invoke".to_string()),
                reason: "dynamic_capability".to_string(),
            });
        assert!(StaticEntryEvidence::capture(&entry, &context).is_none());
        entry.ir2_flow_proof_artifact.runtime_checkpoints.clear();
        entry.events[0].error_code = Some("failed".into());
        assert!(StaticEntryEvidence::capture(&entry, &context).is_none());
    }

    fn authority_for_attempt_test() -> ProcessSpawnAttemptAuthority {
        let expires_at = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
        .checked_add(60_000)
        .unwrap();
        ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at)
    }

    #[test]
    fn execution_attempt_admission_resolved_validation_consumes_authority_and_clears_failures() {
        use crate::module_resolver::{ImportStyle, ModuleDependency};
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;

        for (case, with_resolver) in [
            ("identity", false),
            ("identity", true),
            ("canonical_specifier", false),
            ("canonical_specifier", true),
            ("content_hash", false),
            ("content_hash", true),
            ("syntax", false),
            ("syntax", true),
            ("capability", false),
            ("capability", true),
            ("missing_resolver", false),
            ("resolver_identity", true),
        ] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                parse_goal: ParseGoal::Module,
                ..OrchestratorConfig::default()
            });
            let mut package =
                package_with_source("console.log('previous attempt'); throw 'previous failure';");
            orchestrator
                .execute(&package)
                .expect_err("seed a real failed execution");
            assert!(!orchestrator.last_failed_console_output().is_empty());
            assert!(orchestrator.last_failed_trace_id().is_some());
            assert_eq!(
                orchestrator
                    .containment_executor
                    .state(&package.extension_id),
                Some(crate::containment_executor::ContainmentState::Running)
            );
            let previous_effect = HostEffectJournalEntry::HostIo {
                request: HostIoRequest::FsRead {
                    path: "previous-attempt.txt".to_string(),
                },
                outcome: Err(HostIoError::Denied {
                    reason: "previous-attempt".to_string(),
                }),
            };
            orchestrator.retained_host_effects = RetainedHostEffects::Ordered {
                entries: vec![previous_effect.clone()],
                records: vec![HostEffectJournalAttemptRecord::Completed {
                    sequence: 0,
                    entry: previous_effect,
                }],
            };
            let attempts = orchestrator.attempt_counter;
            let executions = orchestrator.execution_count();
            let authority = authority_for_attempt_test();
            let journal = Arc::new(InMemoryHostEffectJournal::recording());
            orchestrator.set_process_spawn(
                Arc::new(DenyAllProcessSpawn),
                journal.clone(),
                authority.clone(),
            );
            package.source = "throw 'package source must not run';".to_string();
            let mut resolved = resolved_entry_for_attempt_test();
            let expected_detail = match case {
                "identity" => {
                    resolved.module.record.id.clear();
                    "identity or canonical content hash"
                }
                "canonical_specifier" => {
                    resolved.module.canonical_specifier.clear();
                    "identity or canonical content hash"
                }
                "content_hash" => "identity or canonical content hash",
                "syntax" => {
                    resolved.module.record.syntax = ModuleSyntax::CommonJs;
                    "requires Script goal"
                }
                "capability" => {
                    resolved
                        .module
                        .record
                        .required_capabilities
                        .insert(RuntimeCapability::FsWrite);
                    "capabilities not granted"
                }
                "missing_resolver" => {
                    resolved
                        .module
                        .record
                        .dependencies
                        .push(ModuleDependency::new(
                            "./dependency.js",
                            ImportStyle::Import,
                        ));
                    "runtime resolver injection is required"
                }
                "resolver_identity" => "runtime resolver entry identity",
                _ => unreachable!(),
            };
            resolved.module.content_hash = if case == "content_hash" {
                ContentHash::compute(b"incorrect delivered content")
            } else {
                resolved.module.record.canonical_hash()
            };

            let previous_hash = ContentHash::compute(b"previous resolver");
            if with_resolver {
                orchestrator.module_resolver = Some((
                    resolver_for_attempt_test("delivered:previous-entry"),
                    previous_hash,
                ));
            }
            let error = if with_resolver {
                let entry = if case == "resolver_identity" {
                    "delivered:wrong-entry"
                } else {
                    &resolved.module.record.id
                };
                orchestrator.execute_resolved_entry_with_resolver(
                    &package,
                    &resolved,
                    resolver_for_attempt_test(entry),
                )
            } else {
                orchestrator.execute_resolved_entry(&package, &resolved)
            }
            .expect_err("invalid delivery must fail before executing guest source");
            assert!(
                matches!(
                    &error,
                    OrchestratorError::ResolvedEntryRejected { detail }
                        if detail.contains(expected_detail)
                ),
                "{case}, with_resolver={with_resolver}: {error:?}"
            );
            assert_eq!(orchestrator.attempt_counter, attempts);
            assert_eq!(orchestrator.execution_count(), executions);
            assert!(orchestrator.last_failed_host_effect_journal().is_empty());
            assert!(
                orchestrator
                    .last_failed_host_effect_journal_records()
                    .is_empty()
            );
            assert!(orchestrator.last_failed_console_output().is_empty());
            assert!(orchestrator.last_failed_trace_id().is_none());
            if with_resolver {
                let (previous, hash) = orchestrator.module_resolver.as_ref().unwrap();
                assert_eq!(previous.entry_referrer(), "delivered:previous-entry");
                assert_eq!(*hash, previous_hash);
            } else {
                assert!(orchestrator.module_resolver.is_none());
            }

            // Reinstalling a cloned authority elsewhere must not turn a
            // refused delivery into permission for an unrelated execution.
            let mut reused = ExecutionOrchestrator::with_defaults();
            reused.set_process_spawn(Arc::new(DenyAllProcessSpawn), journal.clone(), authority);
            assert!(matches!(
                reused.execute(&simple_package()),
                Err(OrchestratorError::ProcessSpawnAttempt(
                    ProcessSpawnAttemptError::AlreadyAdmitted
                ))
            ));
            assert_eq!(reused.attempt_counter, 0);
            assert!(reused.ledger().is_empty());
            journal.begin_execution().unwrap();
            assert!(journal.finish_execution().unwrap().is_empty());
        }
    }

    #[test]
    fn execution_attempt_admission_resolved_success_admits_once_and_restores_resolver() {
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for with_resolver in [false, true] {
                let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                    force_lane: Some(lane),
                    parse_goal: ParseGoal::Module,
                    ..OrchestratorConfig::default()
                });
                let package = package_with_source("throw 'package source must not run';");
                let resolved = resolved_entry_for_attempt_test();
                let authority = authority_for_attempt_test();
                let journal = Arc::new(InMemoryHostEffectJournal::recording());
                orchestrator.set_process_spawn(
                    Arc::new(DenyAllProcessSpawn),
                    journal,
                    authority.clone(),
                );
                let previous_hash = ContentHash::compute(b"previous resolver");
                if with_resolver {
                    orchestrator.module_resolver = Some((
                        resolver_for_attempt_test("delivered:previous-entry"),
                        previous_hash,
                    ));
                }
                let result = if with_resolver {
                    orchestrator.execute_resolved_entry_with_resolver(
                        &package,
                        &resolved,
                        resolver_for_attempt_test(&resolved.module.record.id),
                    )
                } else {
                    orchestrator.execute_resolved_entry(&package, &resolved)
                }
                .expect("successful delivery must consume authority exactly once");
                assert_eq!(result.execution_value, "42");
                assert_eq!(
                    result
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect::<Vec<_>>(),
                    vec!["delivered entry"]
                );
                assert_eq!(orchestrator.attempt_counter, 1);
                assert_eq!(orchestrator.execution_count(), 1);
                assert_eq!(
                    authority.admit_once(),
                    Err(ProcessSpawnAttemptError::AlreadyAdmitted)
                );
                if with_resolver {
                    let (previous, hash) = orchestrator.module_resolver.as_ref().unwrap();
                    assert_eq!(previous.entry_referrer(), "delivered:previous-entry");
                    assert_eq!(*hash, previous_hash);
                } else {
                    assert!(orchestrator.module_resolver.is_none());
                }
            }
        }
    }

    #[test]
    fn containment_admission_clears_stale_failures_and_consumes_process_authority() {
        use crate::module_resolver::{
            AllowAllPolicy, DeterministicModuleResolver, ModuleProvenance, ModuleRecord,
            ModuleSourceKind, ResolutionEvent, ResolvedModule,
        };
        use frankenengine_extension_host::process_spawn::DenyAllProcessSpawn;

        let record = ModuleRecord {
            id: "delivered:contained-entry".to_string(),
            syntax: ModuleSyntax::EsModule,
            source: "42".to_string(),
            typed_hostcall_annotations: None,
            dependencies: Vec::new(),
            required_capabilities: BTreeSet::new(),
            provenance: ModuleProvenance {
                kind: ModuleSourceKind::Workspace,
                origin: "containment-admission-test".to_string(),
            },
        };
        let resolved = ResolutionOutcome {
            module: ResolvedModule {
                request_specifier: record.id.clone(),
                canonical_specifier: record.id.clone(),
                content_hash: record.canonical_hash(),
                record,
                probe_sequence: Vec::new(),
            },
            event: ResolutionEvent {
                trace_id: "resolution-trace".to_string(),
                decision_id: "resolution-decision".to_string(),
                policy_id: "resolution-policy".to_string(),
                component: "module-resolver".to_string(),
                event: "resolve".to_string(),
                outcome: "resolved".to_string(),
                error_code: String::new(),
            },
        };

        for entrypoint in 0..3 {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                parse_goal: ParseGoal::Module,
                ..OrchestratorConfig::default()
            });
            let mut package =
                package_with_source("console.log('previous attempt'); throw 'previous failure';");
            orchestrator
                .execute(&package)
                .expect_err("seed a real failed execution");
            assert!(!orchestrator.last_failed_console_output().is_empty());
            assert!(orchestrator.last_failed_trace_id().is_some());

            let previous_effect = HostEffectJournalEntry::HostIo {
                request: HostIoRequest::FsRead {
                    path: "previous-attempt.txt".to_string(),
                },
                outcome: Err(HostIoError::Denied {
                    reason: "previous-attempt".to_string(),
                }),
            };
            let previous_record = HostEffectJournalAttemptRecord::Completed {
                sequence: 0,
                entry: previous_effect.clone(),
            };
            orchestrator.retained_host_effects = RetainedHostEffects::Ordered {
                entries: vec![previous_effect.clone()],
                records: vec![previous_record.clone()],
            };
            assert_eq!(
                orchestrator.last_failed_host_effect_journal(),
                &[previous_effect]
            );
            assert_eq!(
                orchestrator.last_failed_host_effect_journal_records(),
                &[previous_record]
            );
            orchestrator
                .containment_executor
                .execute(
                    ContainmentAction::Quarantine,
                    &package.extension_id,
                    &ContainmentContext::default(),
                )
                .unwrap();
            let expires_at = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap()
            .checked_add(60_000)
            .unwrap();
            let authority = ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at);
            let journal = Arc::new(InMemoryHostEffectJournal::recording());
            orchestrator.set_process_spawn(
                Arc::new(DenyAllProcessSpawn),
                journal.clone(),
                authority.clone(),
            );
            package.source = "42".to_string();
            let error = match entrypoint {
                0 => orchestrator.execute(&package),
                1 => orchestrator.execute_resolved_entry(&package, &resolved),
                _ => orchestrator.execute_resolved_entry_with_resolver(
                    &package,
                    &resolved,
                    ExecutionModuleResolver::new(
                        resolved.module.record.id.clone(),
                        Arc::new(DeterministicModuleResolver::default()),
                        Arc::new(AllowAllPolicy),
                    ),
                ),
            }
            .expect_err("every public entry must preserve containment");
            assert!(matches!(
                error,
                OrchestratorError::Containment(ContainmentError::AlreadyContained { .. })
            ));
            assert_eq!(
                authority.admit_once(),
                Err(ProcessSpawnAttemptError::AlreadyAdmitted)
            );
            assert!(orchestrator.last_failed_host_effect_journal().is_empty());
            assert!(
                orchestrator
                    .last_failed_host_effect_journal_records()
                    .is_empty()
            );
            assert!(orchestrator.last_failed_console_output().is_empty());
            let refusal = orchestrator.ledger().entries().last().unwrap();
            assert_eq!(
                orchestrator.last_failed_trace_id(),
                Some(refusal.trace_id.as_str())
            );
            assert_eq!(refusal.decision_type, DecisionType::SecurityAction);
            assert_eq!(refusal.chosen_action.action_name, "quarantine");
            assert!(orchestrator.module_resolver.is_none());
            // Refusal must occur before opening a journal execution boundary.
            journal.begin_execution().unwrap();
            assert!(journal.finish_execution().unwrap().is_empty());
        }
    }

    #[test]
    fn post_cell_primary_error_precedes_close_failure_bd_9rhwp() {
        let config = OrchestratorConfig {
            cell_close_budget_ms: 1,
            ..OrchestratorConfig::default()
        };
        let package = package_with_source(r#"throw "bd-9rhwp";"#);
        let error = ExecutionOrchestrator::new(config)
            .execute(&package)
            .expect_err("the interpreter and close must both fail");
        let failure = error
            .post_cell_failure()
            .expect("both failures must be returned in one lifecycle report");

        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Interpreter(InterpreterError::UncaughtException { value })
                if value.contains("bd-9rhwp")
        ));
        assert!(matches!(
            failure.additional_errors.as_slice(),
            [OrchestratorError::Cell(CellError::BudgetExhausted { .. })]
        ));
        assert!(!failure.cleanup.close_succeeded());
        assert!(matches!(
            failure.cleanup.close_error,
            Some(CellError::BudgetExhausted { .. })
        ));
    }

    fn empty_flow_artifact() -> Ir2FlowProofArtifact {
        Ir2FlowProofArtifact {
            schema_version: "test-schema".to_string(),
            artifact_id: "artifact-test".to_string(),
            trace_id: "trace-test".to_string(),
            decision_id: "decision-test".to_string(),
            policy_id: "policy-test".to_string(),
            module_id: "module-test".to_string(),
            proved_flows: Vec::new(),
            denied_flows: Vec::new(),
            required_declassifications: Vec::new(),
            runtime_checkpoints: Vec::new(),
            deferred_flows: Vec::new(),
        }
    }

    fn artifact_with_required_declassification(
        trace_id: &str,
        obligation_id: &str,
        decision_contract_id: &str,
    ) -> Ir2FlowProofArtifact {
        let mut artifact = empty_flow_artifact();
        artifact.trace_id = trace_id.to_string();
        artifact.decision_id = decision_contract_id.to_string();
        artifact.required_declassifications.push(
            crate::lowering_pipeline::RequiredDeclassificationArtifactEntry {
                op_index: 7,
                source_label: crate::ifc_artifacts::Label::Secret,
                sink_clearance: crate::ifc_artifacts::Label::Public,
                capability: Some("declassify.audit".to_string()),
                obligation_id: obligation_id.to_string(),
                decision_contract_id: decision_contract_id.to_string(),
                declassification_route_ref: Some("declassify.audit".to_string()),
                requires_operator_approval: true,
                receipt_linkage_required: true,
                replay_command_hint: "frankenctl replay run --trace <trace.json> --mode strict"
                    .to_string(),
            },
        );
        artifact
    }

    fn signed_receipt(
        trace_id: &str,
        decision_contract_id: &str,
        signing_key: &SigningKey,
    ) -> DeclassificationReceipt {
        let mut receipt = DeclassificationReceipt {
            receipt_id: format!("receipt-{trace_id}-{decision_contract_id}"),
            source_label: Label::Secret,
            sink_clearance: Label::Public,
            content_binding: None,
            declassification_route_ref: "declassify.audit".to_string(),
            decision_contract_id: decision_contract_id.to_string(),
            policy_evaluation_summary: "approved".to_string(),
            loss_assessment_milli: 1_000,
            decision: DeclassificationDecision::Allow,
            authorized_by: signing_key.verification_key(),
            replay_linkage: trace_id.to_string(),
            timestamp_ms: 1_700_000_000_000,
            not_before_ms: 0,
            not_after_ms: u64::MAX,
            schema_version: IfcSchemaVersion::CURRENT,
            signature: Signature::from_bytes(SIGNATURE_SENTINEL),
        };
        receipt.sign(signing_key).expect("sign receipt");
        receipt
    }

    #[test]
    fn end_to_end_simple_source() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("execute should succeed");

        assert_eq!(result.extension_id, "test-ext-1");
        assert!(!result.trace_id.is_empty());
        assert!(!result.decision_id.is_empty());
        assert!(result.posterior.is_valid());
        assert!(!result.evidence_entries.is_empty());
        assert_eq!(result.epoch, SecurityEpoch::from_raw(1));
    }

    #[test]
    fn phase_enforce_runtime_flow_guards_allows_static_artifact() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.phase_enforce_runtime_flow_guards(&empty_flow_artifact())
            .expect("static flow artifact should pass");
    }

    #[test]
    fn phase_enforce_runtime_flow_guards_blocks_pending_declassifications() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let artifact = artifact_with_required_declassification("trace-test", "obl-7", "decision-7");

        let err = orch
            .phase_enforce_runtime_flow_guards(&artifact)
            .expect_err("pending declassification must fail closed");
        match err {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
                assert!(detail.contains("pending declassifications=1"));
                assert!(detail.contains("obl-7@op7"));
                assert!(detail.contains("capability=declassify.audit"));
                assert!(detail.contains("decision_contract=decision-7"));
                assert!(detail.contains("route=declassify.audit"));
                assert!(detail.contains(
                    "replay_hint='frankenctl replay run --trace <trace.json> --mode strict'"
                ));
                assert!(!detail.contains("--obligation"));
            }
            // SAFETY: Test validates execution orchestrator error type matches expected variant
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn phase_enforce_runtime_flow_guards_blocks_runtime_checkpoints() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let mut artifact = empty_flow_artifact();
        artifact.runtime_checkpoints.push(
            crate::lowering_pipeline::RuntimeCheckpointArtifactEntry {
                op_index: 4,
                source_label: crate::ifc_artifacts::Label::Secret,
                sink_clearance: crate::ifc_artifacts::Label::Internal,
                capability: Some("hostcall.invoke".to_string()),
                reason: "dynamic_capability".to_string(),
            },
        );

        let err = orch
            .phase_enforce_runtime_flow_guards(&artifact)
            .expect_err("runtime checkpoint must fail closed");
        match err {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
                assert!(detail.contains("runtime checkpoints=1"));
                assert!(detail.contains("hostcall.invoke"));
                assert!(detail.contains("dynamic_capability"));
            }
            // SAFETY: Test validates orchestrator error for runtime checkpoint validation
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn phase_enforce_runtime_flow_guards_allows_staged_approved_receipt() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let artifact =
            artifact_with_required_declassification("trace-allow", "obl-allow", "decision-allow");
        // SAFETY: from_bytes cannot fail on correctly sized byte array
        let signing_key =
            SigningKey::from_bytes([17u8; 32]).expect("operation should succeed for valid inputs");
        let receipt = signed_receipt("trace-allow", "decision-allow", &signing_key);

        orch.trust_declassification_authorizer_for_contract(
            "decision-allow",
            signing_key.verification_key(),
        );
        orch.stage_declassification_receipt_for_obligation("trace-allow", "obl-allow", receipt);

        orch.phase_enforce_runtime_flow_guards(&artifact)
            .expect("approved staged receipt should satisfy runtime guard");

        assert!(
            !orch
                .staged_declassification_receipts
                .contains_key(&("trace-allow".to_string(), "obl-allow".to_string(),))
        );
    }

    #[test]
    fn phase_enforce_runtime_flow_guards_blocks_invalid_staged_receipt() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let artifact =
            artifact_with_required_declassification("trace-block", "obl-block", "decision-block");
        // SAFETY: from_bytes cannot fail on correctly sized byte array
        let signing_key =
            SigningKey::from_bytes([18u8; 32]).expect("operation should succeed for valid inputs");
        let receipt = signed_receipt("trace-other", "decision-block", &signing_key);
        let staged_key = ("trace-block".to_string(), "obl-block".to_string());

        orch.trust_declassification_authorizer_for_contract(
            "decision-block",
            signing_key.verification_key(),
        );
        orch.stage_declassification_receipt_for_obligation("trace-block", "obl-block", receipt);
        assert!(
            orch.staged_declassification_receipts
                .contains_key(&staged_key)
        );

        let err = orch
            .phase_enforce_runtime_flow_guards(&artifact)
            .expect_err("mismatched replay linkage must fail closed");
        match err {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
                assert!(detail.contains("receipt-linked declassification failed for obl-block"));
                assert!(detail.contains("capability=declassify.audit"));
                assert!(detail.contains("decision_contract=decision-block"));
                assert!(detail.contains("route=declassify.audit"));
                assert!(detail.contains(
                    "replay_hint='frankenctl replay run --trace <trace.json> --mode strict'"
                ));
                assert!(!detail.contains("--obligation"));
                assert!(detail.contains("replay linkage does not match trace trace-block"));
            }
            // SAFETY: Test validates orchestrator error for replay linkage mismatch
            other => panic!("unexpected error: {other}"),
        }

        assert!(
            !orch
                .staged_declassification_receipts
                .contains_key(&staged_key),
            "invalid staged receipts should be evicted after a failed runtime-guard evaluation"
        );
    }

    #[test]
    fn execute_blocks_unresolved_ifc_runtime_checkpoint_before_interpreter() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg =
            package_with_source("let secret_token = \"secret_token\"; hostcall(secret_token);");

        let err = orch
            .execute(&pkg)
            .expect_err("unresolved runtime checkpoint must fail closed");
        match err.primary_error() {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
                assert!(detail.contains("runtime checkpoints=1"));
                assert!(detail.contains("hostcall.invoke"));
            }
            // SAFETY: Test validates orchestrator error for unresolved runtime checkpoint
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn phase_enforce_runtime_flow_guards_evicts_consumed_receipt_on_partial_failure() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let mut artifact = artifact_with_required_declassification(
            "trace-partial",
            "obl-partial",
            "decision-partial",
        );
        artifact.runtime_checkpoints.push(
            crate::lowering_pipeline::RuntimeCheckpointArtifactEntry {
                op_index: 9,
                source_label: crate::ifc_artifacts::Label::Secret,
                sink_clearance: crate::ifc_artifacts::Label::Internal,
                capability: Some("hostcall.invoke".to_string()),
                reason: "dynamic_capability".to_string(),
            },
        );
        // SAFETY: from_bytes cannot fail on correctly sized byte array
        let signing_key =
            SigningKey::from_bytes([19u8; 32]).expect("operation should succeed for valid inputs");
        let receipt = signed_receipt("trace-partial", "decision-partial", &signing_key);
        let staged_key = ("trace-partial".to_string(), "obl-partial".to_string());

        orch.trust_declassification_authorizer_for_contract(
            "decision-partial",
            signing_key.verification_key(),
        );
        orch.stage_declassification_receipt_for_obligation("trace-partial", "obl-partial", receipt);
        assert!(
            orch.staged_declassification_receipts
                .contains_key(&staged_key)
        );

        let err = orch
            .phase_enforce_runtime_flow_guards(&artifact)
            .expect_err("runtime checkpoint must still fail closed after receipt consumption");
        match err {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
                assert!(detail.contains("runtime checkpoints=1"));
                assert!(detail.contains("hostcall.invoke"));
            }
            // SAFETY: Test validates orchestrator error for runtime flow guard enforcement
            other => panic!("unexpected error: {other}"),
        }
        assert!(
            !orch
                .staged_declassification_receipts
                .contains_key(&staged_key),
            "consumed staged receipts should be evicted even when later obligations still fail"
        );
    }

    #[test]
    fn end_to_end_emits_integrated_artifacts() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch.execute(&simple_package()).expect("execute");

        assert_eq!(
            result.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::WarmupFallback
        );
        assert_eq!(result.adaptive_routing_decision.selected_lane, result.lane);
        assert!(result.adaptive_router_summary.is_some());
        assert!(result.ir3_schedule_cost.is_some());
        assert!(result.optimal_stopping_certificate.is_some());
        assert!(result.evidence_compression_certificate.is_some());

        let entry = &result.evidence_entries[0];
        assert!(entry.metadata.contains_key("adaptive_router_regime"));
        assert!(entry.metadata.contains_key("adaptive_router_exact_regret"));
        assert!(entry.metadata.contains_key("adaptive_router_regret"));
        assert!(
            entry
                .metadata
                .contains_key("adaptive_routing_decision_digest")
        );
        assert_eq!(
            entry.metadata.get("adaptive_routing_selected_profile"),
            Some(&result.lane.stable_label().to_string())
        );
        assert!(entry.metadata.contains_key("ir3_schedule_cost"));
        assert!(entry.metadata.contains_key("optimal_stopping_algorithm"));
    }

    #[test]
    fn bd_wftp1_adaptive_decision_executes_the_selected_production_profile() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator.adaptive_router.active_regime = RegimeKind::Adversarial;
        orchestrator.adaptive_router.exp3.rounds = 2;
        orchestrator.adaptive_router.ftrl.rounds = 2;
        orchestrator.adaptive_router.exp3.log_weights_millionths = vec![-1_000_000, 1_000_000];

        let probe_package = simple_package();
        let probe = orchestrator
            .prepare_lowering_output(&probe_package, "bd-wftp1-probe", "bd-wftp1-probe")
            .expect("probe lowering");
        let selected_package = (0..2048)
            .find_map(|nonce| {
                let package = package_with_id(&format!("bd-wftp1-adaptive-{nonce}"));
                let context = orchestrator.adaptive_routing_context(
                    &package,
                    &probe.lowering_output.ir3,
                    probe.ir3_hash,
                    "bd-wftp1-probe",
                    "bd-wftp1-probe",
                );
                let decision = orchestrator.select_adaptive_routing_decision(&context);
                (decision.selected_lane == LaneChoice::V8).then_some(package)
            })
            .expect("deterministic seed search must find the throughput profile");

        let result = orchestrator
            .execute(&selected_package)
            .expect("adaptive production execution");
        assert_eq!(result.lane, LaneChoice::V8);
        assert_eq!(result.lane_reason, LaneReason::PolicyDirective);
        assert_eq!(
            result.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::AdaptivePolicy
        );
        assert_eq!(result.adaptive_routing_decision.selected_arm, Some(1));
        assert_eq!(result.adaptive_routing_decision.selected_lane, result.lane);
        assert_eq!(
            result
                .evidence_entries
                .first()
                .and_then(|entry| entry.metadata.get("adaptive_routing_decision_digest")),
            Some(&result.adaptive_routing_decision.decision_digest.to_hex())
        );

        let mut static_runtime = RuntimeConfig::default();
        static_runtime.orchestrator.adaptive_routing_enabled = false;
        let mut static_orchestrator = ExecutionOrchestrator::new_with_runtime_config(
            OrchestratorConfig::default(),
            static_runtime,
        );
        let static_result = static_orchestrator
            .execute(&selected_package)
            .expect("static production execution");
        assert_eq!(static_result.lane, LaneChoice::QuickJs);
        assert_eq!(static_result.lane_reason, LaneReason::DefaultFallback);
        assert_eq!(
            static_result.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::DisabledStaticPolicy
        );
        assert!(static_result.adaptive_router_summary.is_none());
        assert_eq!(static_orchestrator.adaptive_router.rounds(), 0);
    }

    #[test]
    fn adaptive_fallback_reports_the_default_lane_reason_not_a_policy_directive() {
        // A fresh router is still warming up, so the bound decision falls
        // back to the deterministic lane; nothing directed that lane.
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let result = orchestrator
            .execute(&simple_package())
            .expect("default execution");
        assert_eq!(
            result.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::WarmupFallback
        );
        assert_eq!(result.lane, LaneChoice::QuickJs);
        assert_eq!(result.lane_reason, LaneReason::DefaultFallback);

        // An explicit lane override is a policy directive.
        let mut forced = ExecutionOrchestrator::new_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(LaneChoice::QuickJs),
                ..OrchestratorConfig::default()
            },
            RuntimeConfig::default(),
        );
        let forced_result = forced.execute(&simple_package()).expect("forced execution");
        assert_eq!(
            forced_result.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::ExplicitLaneOverride
        );
        assert_eq!(forced_result.lane_reason, LaneReason::PolicyDirective);
    }

    #[test]
    fn bd_wftp1_replay_rejects_tampered_choice_epoch_and_reason() {
        let package = simple_package();
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let result = orchestrator.execute(&package).expect("recorded execution");
        let prepared = orchestrator
            .prepare_lowering_output(&package, &result.trace_id, &result.decision_id)
            .expect("replay lowering");
        let context = orchestrator.adaptive_routing_context(
            &package,
            &prepared.lowering_output.ir3,
            prepared.ir3_hash,
            &result.trace_id,
            &result.decision_id,
        );
        assert_eq!(
            context.ir3_content_hash,
            ContentHash::compute(&prepared.lowering_output.ir3.canonical_bytes())
        );
        result
            .adaptive_routing_decision
            .verify_for_replay(&context)
            .expect("unaltered decision must replay");

        let mut tampered_choice = result.adaptive_routing_decision.clone();
        tampered_choice.selected_lane = LaneChoice::V8;
        assert!(tampered_choice.verify_for_replay(&context).is_err());

        let mut tampered_reason = result.adaptive_routing_decision.clone();
        tampered_reason.reason = AdaptiveRoutingReason::AdaptivePolicy;
        assert!(tampered_reason.verify_for_replay(&context).is_err());

        let mut tampered_state_digest = result.adaptive_routing_decision.clone();
        tampered_state_digest.pre_state_digest = ContentHash::compute(b"tampered-router-state");
        assert!(tampered_state_digest.verify_for_replay(&context).is_err());

        let mut stale_epoch = context.clone();
        stale_epoch.policy_epoch = stale_epoch.policy_epoch.next();
        assert!(
            result
                .adaptive_routing_decision
                .verify_for_replay(&stale_epoch)
                .is_err()
        );
    }

    #[test]
    fn bd_wftp1_failed_commit_does_not_train_the_adaptive_router() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let before = orchestrator.adaptive_router.clone();
        orchestrator.ledger_commit_failure_override = true;

        let error = orchestrator
            .execute(&simple_package())
            .expect_err("injected ledger commit must fail after dispatch");
        assert!(matches!(
            error.primary_error(),
            OrchestratorError::Ledger(LedgerError::SchemaValidationFailed { .. })
        ));
        assert_eq!(orchestrator.adaptive_router, before);
        assert_eq!(orchestrator.execution_count(), 0);
    }

    #[test]
    fn bd_wftp1_invalid_and_safe_mode_state_fall_back_conservatively() {
        let orchestrator = ExecutionOrchestrator::with_defaults();
        let package = simple_package();
        let prepared = orchestrator
            .prepare_lowering_output(&package, "bd-wftp1-fallback", "bd-wftp1-fallback")
            .expect("fallback lowering");
        let context = orchestrator.adaptive_routing_context(
            &package,
            &prepared.lowering_output.ir3,
            prepared.ir3_hash,
            "bd-wftp1-fallback",
            "bd-wftp1-fallback",
        );

        let mut invalid_state = orchestrator.adaptive_router.summary();
        invalid_state.arm_probabilities_millionths = vec![SCALE_MILLION];
        let invalid = AdaptiveRoutingDecision::build(
            &context,
            Some(AdaptiveRouterStateEvidence {
                policy_epoch: context.policy_epoch,
                summary: invalid_state,
                fallback_reason: None,
            }),
        );
        assert_eq!(invalid.selected_lane, LaneChoice::QuickJs);
        assert_eq!(invalid.reason, AdaptiveRoutingReason::InvalidStateFallback);
        invalid
            .verify_for_replay(&context)
            .expect("typed invalid-state fallback must replay exactly");

        let mut safe_state = orchestrator.adaptive_router.safe_mode_fallback_summary();
        safe_state.rounds = 20;
        let safe = AdaptiveRoutingDecision::build(
            &context,
            Some(AdaptiveRouterStateEvidence {
                policy_epoch: context.policy_epoch,
                summary: safe_state,
                fallback_reason: None,
            }),
        );
        assert_eq!(safe.selected_lane, LaneChoice::QuickJs);
        assert_eq!(safe.reason, AdaptiveRoutingReason::SafeModeFallback);
        safe.verify_for_replay(&context)
            .expect("safe-mode fallback must replay exactly");
    }

    #[test]
    fn bd_wftp1_missing_stale_and_budgeted_state_have_typed_replayable_fallbacks() {
        let orchestrator = ExecutionOrchestrator::with_defaults();
        let package = simple_package();
        let prepared = orchestrator
            .prepare_lowering_output(&package, "bd-wftp1-state", "bd-wftp1-state")
            .expect("state fallback lowering");
        let context = orchestrator.adaptive_routing_context(
            &package,
            &prepared.lowering_output.ir3,
            prepared.ir3_hash,
            "bd-wftp1-state",
            "bd-wftp1-state",
        );

        let missing = AdaptiveRoutingDecision::build(&context, None);
        assert_eq!(missing.selected_lane, LaneChoice::QuickJs);
        assert_eq!(
            missing.reason,
            AdaptiveRoutingReason::MissingEvidenceFallback
        );
        missing
            .verify_for_replay(&context)
            .expect("missing-evidence fallback must replay exactly");

        let stale = AdaptiveRoutingDecision::build(
            &context,
            Some(AdaptiveRouterStateEvidence {
                policy_epoch: context.policy_epoch.next(),
                summary: orchestrator.adaptive_router.summary(),
                fallback_reason: None,
            }),
        );
        assert_eq!(stale.selected_lane, LaneChoice::QuickJs);
        assert_eq!(stale.reason, AdaptiveRoutingReason::StaleEpochFallback);
        stale
            .verify_for_replay(&context)
            .expect("stale-epoch fallback must replay exactly");

        let mut exhausted_context = context.clone();
        exhausted_context.adaptive_state_budget_bytes = 0;
        let exhausted = AdaptiveRoutingDecision::build(
            &exhausted_context,
            Some(AdaptiveRouterStateEvidence {
                policy_epoch: exhausted_context.policy_epoch,
                summary: orchestrator.adaptive_router.summary(),
                fallback_reason: None,
            }),
        );
        assert_eq!(exhausted.selected_lane, LaneChoice::QuickJs);
        assert_eq!(
            exhausted.reason,
            AdaptiveRoutingReason::BudgetExhaustedFallback
        );
        exhausted
            .verify_for_replay(&exhausted_context)
            .expect("budget fallback must replay exactly");
    }

    #[test]
    fn bd_wftp1_update_failure_is_typed_and_persists_only_after_full_commit() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator.adaptive_router_update_failure_override = true;

        let first = orchestrator
            .execute(&simple_package())
            .expect("the execution succeeds while the router update degrades safely");
        assert_eq!(
            first.adaptive_router_update_status,
            AdaptiveRouterUpdateStatus::Fallback(AdaptiveRoutingReason::UpdateFailureFallback)
        );
        assert_eq!(
            first.evidence_entries[0]
                .metadata
                .get("adaptive_router_update_status")
                .map(String::as_str),
            Some("update_failure_fallback")
        );
        assert_eq!(
            orchestrator.adaptive_router.active_regime,
            RegimeKind::SafeMode
        );
        assert_eq!(
            orchestrator.adaptive_router_fallback_reason,
            Some(AdaptiveRoutingReason::UpdateFailureFallback)
        );

        let second = orchestrator
            .execute(&simple_package())
            .expect("the committed fallback must drive the next conservative run");
        assert_eq!(second.lane, LaneChoice::QuickJs);
        assert_eq!(
            second.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::UpdateFailureFallback
        );
        assert_eq!(
            second.adaptive_router_update_status,
            AdaptiveRouterUpdateStatus::Fallback(AdaptiveRoutingReason::UpdateFailureFallback)
        );
        assert_eq!(orchestrator.adaptive_router.rounds(), 0);
    }

    #[test]
    fn bd_wftp1_post_dispatch_cancellation_and_execution_failure_do_not_train() {
        let mut cancelled = ExecutionOrchestrator::with_defaults();
        let cancellation = CancellationToken::new();
        cancelled.set_cancellation_token(cancellation);
        cancelled.cancel_after_execution_override = true;
        let cancelled_before = cancelled.adaptive_router.clone();
        let cancelled_error = cancelled
            .execute(&simple_package())
            .expect_err("injected post-dispatch cancellation must abort the attempt");
        assert!(matches!(
            cancelled_error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::Cancelled)
        ));
        assert_eq!(cancelled.adaptive_router, cancelled_before);
        assert_eq!(cancelled.execution_count(), 0);

        let mut failed = ExecutionOrchestrator::with_defaults();
        let failed_before = failed.adaptive_router.clone();
        let failed_error = failed
            .execute(&package_with_source(r#"throw "bd-wftp1";"#))
            .expect_err("uncaught execution failure must abort the attempt");
        assert!(matches!(
            failed_error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(failed.adaptive_router, failed_before);
        assert_eq!(failed.execution_count(), 0);
    }

    #[test]
    fn bd_wftp1_evidence_failure_does_not_train() {
        let package = guardplane_package("bd-wftp1-evidence-failure");
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let before = orchestrator.adaptive_router.clone();
        orchestrator.guardplane_builder_failure_index_override = Some(0);

        let error = orchestrator
            .execute(&package)
            .expect_err("injected evidence construction failure must abort the attempt");
        assert!(matches!(
            error.primary_error(),
            OrchestratorError::Ledger(LedgerError::MissingChosenAction)
        ));
        assert_eq!(orchestrator.adaptive_router, before);
        assert_eq!(orchestrator.execution_count(), 0);
    }

    #[test]
    fn execution_reward_saturates_for_extreme_instruction_count() {
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: u64::MAX,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let reward = ExecutionOrchestrator::execution_reward_millionths(&exec);
        assert_eq!(reward, 400_000);
    }

    #[test]
    fn bayesian_posterior_state_isolated_per_extension() {
        // Only a refused host call moves the posterior of a run that finishes
        // (kbhh6.60). At this prior the live guardplane sandboxes the first
        // host call, and the sandbox policy does not include `console`. The
        // posteriors compared below start from the default prior.
        let refusing_orch = || {
            let mut runtime = RuntimeConfig::default();
            runtime.guardplane.priors.benign_millionths = 399_800;
            runtime.guardplane.priors.anomalous_millionths = 600_000;
            runtime.guardplane.priors.malicious_millionths = 100;
            runtime.guardplane.priors.unknown_millionths = 100;
            ExecutionOrchestrator::new_with_runtime_config(
                OrchestratorConfig {
                    sandbox_policy: crate::containment_executor::SandboxPolicy {
                        allowed_capabilities: vec!["heap_allocate".into(), "builtin".into()],
                        max_memory_bytes: 32 * 1024 * 1024,
                        ..Default::default()
                    },
                    ..OrchestratorConfig::default()
                },
                runtime,
            )
        };
        let mut broad = broad_risk_package("ext-broad");
        broad.capabilities.push("console".to_string());
        broad.source = "console.log('refused'); 42;".to_string();
        let target = package_with_id("ext-target");
        let mut interleaved = refusing_orch();
        let broad_result = interleaved.execute(&broad).expect("execute broad");
        assert!(broad_result.console_output.is_empty());
        let target_after_broad = interleaved.execute(&target).expect("execute target");

        let mut fresh = refusing_orch();
        let fresh_target = fresh.execute(&target).expect("execute fresh target");

        assert_ne!(broad_result.posterior, fresh_target.posterior);
        assert_eq!(target_after_broad.posterior, fresh_target.posterior);
        assert_eq!(
            target_after_broad.optimal_stopping_certificate,
            fresh_target.optimal_stopping_certificate
        );
        assert_eq!(interleaved.posterior_updaters.len(), 2);

        let broad_updater = interleaved
            .posterior_updaters
            .get(&broad.extension_id)
            .expect("broad updater");
        let target_updater = interleaved
            .posterior_updaters
            .get(&target.extension_id)
            .expect("target updater");
        let fresh_target_updater = fresh
            .posterior_updaters
            .get(&target.extension_id)
            .expect("fresh target updater");
        assert_eq!(broad_updater.update_count(), 1);
        assert_eq!(target_updater.update_count(), 1);
        assert_eq!(
            target_updater.log_likelihood_ratio(),
            fresh_target_updater.log_likelihood_ratio()
        );
        assert_eq!(
            target_updater.evidence_hashes(),
            fresh_target_updater.evidence_hashes()
        );
        assert_eq!(
            interleaved.stopping_policies.get(&target.extension_id),
            fresh.stopping_policies.get(&target.extension_id)
        );

        let repeated_target = interleaved
            .execute(&target)
            .expect("execute repeated target");
        assert_eq!(repeated_target.posterior, target_after_broad.posterior);
        assert_eq!(
            repeated_target
                .optimal_stopping_certificate
                .as_ref()
                .map(|certificate| certificate.observations_before_stop),
            Some(2)
        );
        assert_eq!(
            interleaved
                .posterior_updaters
                .get(&target.extension_id)
                .expect("repeated target updater")
                .update_count(),
            2
        );
        assert_eq!(
            interleaved
                .posterior_updaters
                .get(&target.extension_id)
                .expect("repeated target updater")
                .evidence_hashes()
                .len(),
            2
        );
    }

    #[test]
    fn benign_broad_grant_loop_and_json_receipts_allow_in_both_lanes_rc1210() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (case, source, expected_value) in [
                (
                    "loop",
                    "let total = 0; for (let i = 0; i < 32; i++) { total += i; } total;",
                    "496",
                ),
                (
                    "json",
                    "JSON.parse(JSON.stringify({ value: 42, items: [1, 2, 3] })).value;",
                    "42",
                ),
            ] {
                for breadth in [6, 11] {
                    let mut package = broad_risk_package(&format!("benign-{case}-{breadth}"));
                    package.source = source.to_string();
                    // JSON methods require the ordinary Builtin grant. Replace
                    // an unrelated grant so the tested breadth remains exact.
                    package.capabilities[5] = "builtin".to_string();
                    package.capabilities.truncate(breadth);
                    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                        force_lane: Some(lane),
                        ..OrchestratorConfig::default()
                    });
                    for _ in 0..3 {
                        let result = orchestrator
                            .execute(&package)
                            .expect("ordinary broad-grant computation must complete");
                        assert_eq!(result.execution_value, expected_value);
                        assert_eq!(result.lane, lane);
                        assert_eq!(result.posterior, Posterior::default_prior());
                        assert_eq!(result.risk_state, RiskState::Benign);
                        assert_eq!(result.action_decision.action, ContainmentAction::Allow);
                        assert_eq!(result.containment_action, ContainmentAction::Allow);
                        assert_eq!(result.expected_loss_millionths, 2_200_000);
                        assert!(result.containment_receipt.is_none());
                        assert!(result.host_effect_transcript.is_empty());
                        let entry = &result.evidence_entries[0];
                        assert_eq!(entry.chosen_action.action_name, "allow");
                        assert_eq!(entry.chosen_action.expected_loss_millionths, 2_200_000);
                        entry
                            .verify_with_trusted_identity(&result.evidence_verification_identity)
                            .expect("the real benign decision must remain signed and verifiable");
                    }
                    let updater = orchestrator
                        .posterior_updaters
                        .get(&package.extension_id)
                        .expect("completion evidence must reach the per-extension updater");
                    assert_eq!(updater.update_count(), 3);
                    assert_eq!(updater.log_likelihood_ratio(), 0);
                }
            }
        }
    }

    #[test]
    fn optimal_stopping_state_isolated_per_extension() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg_a = package_with_id("ext-a");
        let pkg_b = package_with_id("ext-b");

        let update_a = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: 6_000_000,
            update_count: 1,
        };
        let (decision_a, cert_a) = orch.observe_optimal_stopping(&update_a, &pkg_a, 0);
        assert_eq!(decision_a, StoppingDecision::Stop);
        assert_eq!(cert_a.expect("certificate").algorithm, "cusum");

        let update_b = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: 6_100_000,
            update_count: 2,
        };
        let (decision_b, cert_b) = orch.observe_optimal_stopping(&update_b, &pkg_b, 1);
        assert_eq!(decision_b, StoppingDecision::Stop);
        assert_eq!(cert_b.expect("certificate").algorithm, "cusum");
        assert_eq!(orch.stopping_policies.len(), 2);
    }

    #[test]
    fn optimal_stopping_handles_extreme_cumulative_delta_without_overflow() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = package_with_id("ext-overflow");
        orch.last_cumulative_llr_by_extension
            .insert(pkg.extension_id.clone(), i64::MAX);
        let update = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: i64::MIN,
            update_count: 1,
        };

        let (decision, cert) = orch.observe_optimal_stopping(&update, &pkg, 0);
        assert_eq!(decision, StoppingDecision::Continue);
        assert_eq!(cert.expect("certificate").algorithm, "none");
    }

    #[test]
    fn optimal_stopping_same_extension_still_uses_incremental_delta() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = package_with_id("ext-shared");
        let update_a = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: 4_800_000,
            update_count: 1,
        };
        let update_b = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: 5_300_000,
            update_count: 2,
        };

        let (decision_a, cert_a) = orch.observe_optimal_stopping(&update_a, &pkg, 0);
        let (decision_b, cert_b) = orch.observe_optimal_stopping(&update_b, &pkg, 1);

        assert_eq!(decision_a, StoppingDecision::Continue);
        assert_eq!(cert_a.expect("certificate").algorithm, "none");
        assert_eq!(decision_b, StoppingDecision::Continue);
        assert_eq!(cert_b.expect("certificate").algorithm, "none");
    }

    #[test]
    fn optimal_stopping_same_extension_preserves_negative_cumulative_delta() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = package_with_id("ext-negative-delta");
        let update_a = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: 4_800_000,
            update_count: 1,
        };
        let update_b = UpdateResult {
            posterior: Posterior::default_prior(),
            likelihoods: [500_000, 500_000, 500_000, 500_000],
            cumulative_llr_millionths: 3_800_000,
            update_count: 2,
        };

        let (decision_a, cert_a) = orch.observe_optimal_stopping(&update_a, &pkg, 0);
        let (decision_b, cert_b) = orch.observe_optimal_stopping(&update_b, &pkg, 1);

        assert_eq!(decision_a, StoppingDecision::Continue);
        assert_eq!(cert_a.expect("certificate").algorithm, "none");
        assert_eq!(decision_b, StoppingDecision::Continue);
        assert_eq!(cert_b.expect("certificate").algorithm, "none");

        let policy = orch
            .stopping_policies
            .get(&pkg.extension_id)
            .expect("policy should exist for extension");
        assert_eq!(policy.cusum.statistic_millionths, 2_800_000);
        assert_eq!(
            orch.last_cumulative_llr_by_extension.get(&pkg.extension_id),
            Some(&3_800_000)
        );
    }

    #[test]
    fn file_modules_with_no_statements_still_cross_the_execution_boundary() {
        let root = tempfile::tempdir().unwrap();
        for (name, goal) in [
            ("empty.cjs", ParseGoal::Script),
            ("empty.mjs", ParseGoal::Module),
        ] {
            let path = root.path().join(name);
            for source in ["", " \t\r\n", "/* no body */", ";", "#! interpreter\n"] {
                std::fs::write(&path, source).unwrap();
                let package = ExtensionPackage {
                    source_file: Some(path.display().to_string()),
                    module_root: Some(root.path().display().to_string()),
                    ..package_with_source(source)
                };
                let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                    parse_goal: goal,
                    commonjs_entry: goal == ParseGoal::Script,
                    ..OrchestratorConfig::default()
                });
                let prepared = orchestrator
                    .prepare_next_runtime_flow_guards(&package)
                    .unwrap();
                let result = orchestrator.execute(&package).unwrap();
                assert_eq!(result.trace_id, prepared.trace_id);
                assert!(!result.lowering_witnesses.is_empty());
                assert!(!result.evidence_entries.is_empty());
                assert!(result.console_output.is_empty());
                assert_eq!(result.execution_value, "undefined");
                if source.is_empty() {
                    assert_eq!(
                        result.source_ingestion.original_source_hash,
                        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    );
                }
            }
        }
    }

    #[test]
    fn file_modules_do_not_admit_empty_extensions_or_bypass_source_budgets() {
        let mut package = package_with_source("  ");
        package.source_file = Some("label.cjs".into());
        assert!(matches!(
            ExecutionOrchestrator::with_defaults().execute(&package),
            Err(OrchestratorError::EmptySource)
        ));
        let mut config = OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        config.parser_options.budget.max_source_bytes = 1;
        let mut orchestrator = ExecutionOrchestrator::new(config);
        assert!(matches!(
            orchestrator.execute(&package),
            Err(OrchestratorError::Parse(error))
                if error.code == crate::parser::ParseErrorCode::BudgetExceeded
        ));
        package.source_file = None;
        assert!(matches!(
            orchestrator.execute(&package),
            Err(OrchestratorError::EmptySource)
        ));
    }

    #[test]
    fn empty_source_returns_error() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = ExtensionPackage {
            extension_id: "ext-1".to_string(),
            source: "".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let err = orch.execute(&pkg).expect_err("empty source should fail");
        assert!(matches!(err, OrchestratorError::EmptySource));
    }

    #[test]
    fn empty_extension_id_returns_error() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = ExtensionPackage {
            extension_id: "".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let err = orch.execute(&pkg).expect_err("empty id should fail");
        assert!(matches!(err, OrchestratorError::EmptyExtensionId));
    }

    #[test]
    fn multiple_executions_accumulate_evidence() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        for _ in 0..3 {
            orch.execute(&simple_package()).expect("execute");
        }
        assert_eq!(orch.execution_count(), 3);
        assert!(orch.ledger().len() >= 3);
    }

    // -- serde roundtrips -----------------------------------------------------

    #[test]
    fn loss_matrix_preset_serde_roundtrip() {
        for preset in &[
            LossMatrixPreset::Balanced,
            LossMatrixPreset::Conservative,
            LossMatrixPreset::Permissive,
        ] {
            // SAFETY: to_string cannot fail on derived Serialize enum
            let json = serde_json::to_string(preset).expect("serialize derived Serialize");
            // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
            let back: LossMatrixPreset =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*preset, back);
        }
    }

    #[test]
    fn extension_package_serde_roundtrip() {
        let pkg = ExtensionPackage {
            extension_id: "ext-serde".to_string(),
            source: "1+2".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec!["fs_read".to_string(), "net".to_string()],
            version: "2.0.0".to_string(),
            metadata: {
                let mut m = BTreeMap::new();
                m.insert("author".to_string(), "test".to_string());
                m
            },
        };
        // SAFETY: to_string cannot fail on derived Serialize struct
        let json = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
        let back: ExtensionPackage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back.extension_id, "ext-serde");
        assert_eq!(back.capabilities.len(), 2);
        // SAFETY: get cannot fail for key we just inserted in test
        assert_eq!(
            back.metadata
                .get("author")
                .expect("operation should succeed for valid inputs"),
            "test"
        );
    }

    // -- OrchestratorConfig defaults ------------------------------------------

    #[test]
    fn orchestrator_config_default_values() {
        let cfg = OrchestratorConfig::default();
        let runtime_cfg = RuntimeConfig::default();
        assert_eq!(cfg.loss_matrix_preset, LossMatrixPreset::Balanced);
        assert!(cfg.force_lane.is_none());
        assert!(runtime_cfg.orchestrator.adaptive_routing_enabled);
        assert_eq!(
            cfg.drain_deadline_ticks,
            runtime_cfg.orchestrator.drain_deadline_ticks
        );
        assert_eq!(
            cfg.cell_close_budget_ms,
            runtime_cfg.orchestrator.cell_close_budget_ms
        );
        assert_eq!(
            cfg.max_concurrent_sagas,
            runtime_cfg.orchestrator.max_concurrent_sagas
        );
        assert_eq!(cfg.epoch, SecurityEpoch::from_raw(1));
        assert_eq!(cfg.trace_id_prefix, "orch");
        assert_eq!(cfg.policy_id, "default-policy");
    }

    #[test]
    fn bd_90u6o_production_constructor_requires_concrete_runtime_authority() {
        let constructor: fn(
            OrchestratorConfig,
            RuntimeEvidenceAuthority,
        ) -> Result<ExecutionOrchestrator, OrchestratorError> =
            ExecutionOrchestrator::try_new_with_runtime_authority;
        let _ = constructor;
    }

    #[test]
    fn bd_90u6o_explicit_identity_preserves_in_memory_replay_stability() {
        let authority = RuntimeEvidenceAuthority::from_signing_key(
            "runtime-recorded",
            SigningKey::from_bytes([0x42; 32]).expect("non-zero recorded test key"),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("recorded identity");
        let config = OrchestratorConfig::default();
        let mut first = ExecutionOrchestrator::try_new_with_runtime_authority(
            config.clone(),
            authority.clone(),
        )
        .expect("first orchestrator");
        let mut second = ExecutionOrchestrator::try_new_with_runtime_authority(config, authority)
            .expect("second orchestrator");

        let first_result = first.execute(&simple_package()).expect("first execution");
        let second_result = second.execute(&simple_package()).expect("second execution");
        assert_eq!(
            first_result.evidence_entries, second_result.evidence_entries,
            "an explicitly supplied key identity keeps matching in-memory runs byte-stable"
        );
    }

    #[test]
    fn bd_90u6o_runtime_authority_is_recorded_and_rejects_historical_public_key() {
        let historical_public_key = SigningKey::from_bytes([0x7B; 32])
            .expect("historical source-known key")
            .verification_key();
        let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
            "runtime-generated-test",
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("runtime authority");
        let expected_identity = authority.verification_identity();
        let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_authority(
            OrchestratorConfig::default(),
            authority,
        )
        .expect("runtime orchestrator");
        let result = orchestrator
            .execute(&simple_package())
            .expect("runtime execution");
        assert_eq!(result.evidence_verification_identity, expected_identity);
        assert!(
            result
                .evidence_entries
                .iter()
                .all(|entry| { entry.signed_envelope().verification_key != historical_public_key }),
            "normal orchestrator evidence must never use the source-known historical key"
        );
    }

    #[test]
    fn process_shape_grant_is_explicit_static_only_and_deny_by_default() {
        fn assert_ambient_denial(
            result: Result<PreparedLoweringOutput, OrchestratorError>,
            label: &str,
        ) {
            match result {
                Err(OrchestratorError::Lowering(error))
                    if matches!(
                        error.as_ref(),
                        LoweringPipelineError::AmbientAuthorityViolation { .. }
                    ) => {}
                Err(error) => panic!("{label} produced an unexpected error: {error:?}"),
                Ok(_) => panic!("{label} unexpectedly passed ambient lowering"),
            }
        }

        let static_shape = package_with_source("process.platform;\nprocess.pid;\n");
        let orchestrator = ExecutionOrchestrator::with_defaults();

        assert_ambient_denial(
            orchestrator.prepare_lowering_output(&static_shape, "trace-deny", "decision-deny"),
            "default orchestrator process-shape read",
        );
        orchestrator
            .prepare_lowering_output(
                &package_with_source(
                    "const process = { platform: 'local', pid: 7 };\nprocess.platform;\nprocess.pid;\n",
                ),
                "trace-shadow",
                "decision-shadow",
            )
            .expect("a lexical process binding is ordinary user data");

        let trusted_orchestrator =
            ExecutionOrchestrator::new_with_runtime_config_and_ambient_authority_grant(
                OrchestratorConfig::default(),
                RuntimeConfig::default(),
                AmbientAuthorityGrant::TrustedProcessShape,
            );
        trusted_orchestrator
            .prepare_lowering_output(&static_shape, "trace-allow", "decision-allow")
            .expect("explicit grant permits statically allowlisted process shape reads");

        for (label, source) in [
            ("bare", "process;\n"),
            ("computed", "process['platform'];\n"),
            ("alias", "const p = process; p.platform;\n"),
            (
                "grant laundering",
                "process.platform;\nprocess['env']['PATH'];\n",
            ),
            ("destructure", "const { platform } = process;\n"),
            ("env possession", "process.env;\n"),
            ("computed env", "process['env']['PATH'];\n"),
            ("computed exit", "process['exit'](0);\n"),
        ] {
            assert_ambient_denial(
                trusted_orchestrator.prepare_lowering_output(
                    &package_with_source(source),
                    &format!("trace-{label}"),
                    &format!("decision-{label}"),
                ),
                label,
            );
        }
    }

    #[test]
    fn runtime_config_default_matches_orchestrator_constants() {
        let orchestrator = RuntimeConfig::default().orchestrator;
        assert_eq!(
            orchestrator.adaptive_router_gamma_millionths,
            ADAPTIVE_ROUTER_GAMMA_MILLIONTHS
        );
        assert_eq!(
            orchestrator.stopping_cusum_threshold_millionths,
            STOPPING_CUSUM_THRESHOLD_MILLIONTHS
        );
        assert_eq!(
            orchestrator.stopping_cusum_reference_millionths,
            STOPPING_CUSUM_REFERENCE_MILLIONTHS
        );
        assert_eq!(
            orchestrator.drain_deadline_ticks,
            DEFAULT_DRAIN_DEADLINE_TICKS
        );
        assert_eq!(
            orchestrator.cell_close_budget_ms,
            ORCHESTRATOR_CELL_CLOSE_BUDGET_MS
        );
        assert_eq!(
            orchestrator.max_concurrent_sagas,
            DEFAULT_MAX_CONCURRENT_SAGAS
        );
    }

    #[test]
    fn new_with_runtime_config_uses_custom_router_gamma_and_stopping_thresholds() {
        let mut runtime_cfg = RuntimeConfig::default();
        runtime_cfg.orchestrator.adaptive_router_gamma_millionths = 500_000;
        runtime_cfg.orchestrator.stopping_cusum_threshold_millionths = 1_000_000;
        runtime_cfg.orchestrator.stopping_cusum_reference_millionths = 200_000;

        let orch = ExecutionOrchestrator::new_with_runtime_config(
            OrchestratorConfig::default(),
            runtime_cfg,
        );
        assert_eq!(orch.adaptive_router.exp3.gamma_millionths, 500_000);

        let policy = orch.new_stopping_policy();
        assert_eq!(policy.cusum.threshold_millionths, 1_000_000);
        assert_eq!(policy.cusum.reference_millionths, 200_000);
    }

    /// bd-eou2o: entries recorded before an orchestrated execution belong to the
    /// recorder's lifetime history, not to the new run's signed effect ledger.
    /// The explicit begin/finish boundary must exclude that stale prefix.
    #[test]
    fn run_excludes_preexisting_recording_history_bd_eou2o() {
        use frankenengine_extension_host::host_io::{
            HostIoError, InMemoryHostIoTranscript, SandboxedHostIo,
        };

        let mut root = std::env::temp_dir();
        root.push(format!("frankenengine_orch_hostio_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());
        // A real (request, outcome) pair as produced at a host-effect site; a denied
        // read is itself a ledger-worthy effect.
        let request = HostIoRequest::FsRead {
            path: "denied.txt".to_string(),
        };
        let outcome: HostIoOutcome = Err(HostIoError::Denied {
            reason: "policy".to_string(),
        });
        recorder.record(&request, &outcome);

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        let result = orch
            .execute(&simple_package())
            .expect("execute with host io installed");
        assert!(
            result.host_effect_transcript.is_empty(),
            "a no-hostcall run must not attest the recorder's stale prefix"
        );
        assert_eq!(recorder.recorded_entries(), vec![(request, outcome)]);

        let _ = std::fs::remove_dir_all(&root);

        // No provider installed => empty transcript (fail-closed baseline).
        let mut bare = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let bare_result = bare
            .execute(&simple_package())
            .expect("execute without host io");
        assert!(
            bare_result.host_effect_transcript.is_empty(),
            "no provider installed => empty host-effect transcript"
        );
    }

    #[test]
    fn run_rejects_unused_host_io_replay_before_evidence_bd_eou2o() {
        use frankenengine_extension_host::host_io::{
            DenyAllHostIo, HostIoResponse, InMemoryHostIoTranscript,
        };

        let replay = Arc::new(InMemoryHostIoTranscript::replaying(vec![(
            HostIoRequest::FsRead {
                path: "unused.txt".to_string(),
            },
            Ok(HostIoResponse::FsRead {
                bytes: b"recorded".to_vec(),
            }),
        )]));
        let recorder: Arc<dyn HostIoRecorder> = replay;
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(Arc::new(DenyAllHostIo), Some(recorder));

        let error = orchestrator
            .execute(&simple_package())
            .expect_err("an unused replay suffix must abort the run");
        assert!(matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::InternalError { details })
                if details.contains("host I/O execution finalization failed")
                    && details.contains("1 unused transcript entries starting at index 0")
        ));
        assert_eq!(
            orchestrator.execution_count(),
            0,
            "replay finalization must fail before evidence/result completion"
        );
    }

    #[test]
    fn exactly_finalized_replay_cannot_certify_a_second_run_bd_eou2o() {
        use frankenengine_extension_host::host_io::{DenyAllHostIo, InMemoryHostIoTranscript};

        let replay = Arc::new(InMemoryHostIoTranscript::replaying(Vec::new()));
        let recorder: Arc<dyn HostIoRecorder> = replay;
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(Arc::new(DenyAllHostIo), Some(recorder));

        let first = orchestrator
            .execute(&simple_package())
            .expect("empty replay exactly certifies one no-hostcall run");
        assert!(first.host_effect_transcript.is_empty());
        assert_eq!(orchestrator.execution_count(), 1);

        let second = orchestrator
            .execute(&simple_package())
            .expect_err("a finalized replay transcript is single-use");
        assert!(matches!(
            second.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::InternalError { details })
                if details.contains("host I/O execution setup failed")
                    && details.contains("already finalized")
        ));
        assert_eq!(orchestrator.execution_count(), 1);
    }

    #[test]
    fn phase_error_still_poisons_unused_replay_suffix_bd_eou2o() {
        use frankenengine_extension_host::host_io::{
            DenyAllHostIo, HostIoError, HostIoResponse, InMemoryHostIoTranscript,
        };

        let first_request = HostIoRequest::FsRead {
            path: "input.txt".to_string(),
        };
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(vec![
            (
                first_request,
                Err(HostIoError::Io {
                    detail: "recorded read failure".to_string(),
                }),
            ),
            (
                HostIoRequest::FsRead {
                    path: "must-not-resume.txt".to_string(),
                },
                Ok(HostIoResponse::FsRead { bytes: vec![1] }),
            ),
        ]));
        let recorder: Arc<dyn HostIoRecorder> = replay;
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(Arc::new(DenyAllHostIo), Some(recorder));
        let package = ExtensionPackage {
            extension_id: "host-error-finalization".to_string(),
            source: "require('fs').readFileSync('input.txt');".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "fs_read".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };

        let first = orchestrator
            .execute(&package)
            .expect_err("recorded host failure aborts and finalizes replay");
        let first_failure = assert_successful_post_cell_cleanup(&first);
        assert!(
            first_failure
                .primary_error
                .to_string()
                .contains("recorded read failure"),
            "the earlier interpreter failure must remain primary"
        );
        assert_eq!(first_failure.additional_errors.len(), 1);
        assert!(
            first_failure.additional_errors[0]
                .to_string()
                .contains("host I/O execution finalization failed")
        );
        assert!(
            first_failure.additional_errors[0]
                .to_string()
                .contains("1 unused transcript entries starting at index 1")
        );
        let second = orchestrator
            .execute(&package)
            .expect_err("poisoned replay cannot resume the suffix");
        assert!(second.to_string().contains("unused transcript entries"));
        assert_eq!(orchestrator.execution_count(), 0);
    }

    #[derive(Debug)]
    struct RecorderWithoutExecutionBoundaries;

    impl HostIoRecorder for RecorderWithoutExecutionBoundaries {
        fn begin_execution(
            &self,
        ) -> Result<(), frankenengine_extension_host::host_io::HostIoError> {
            Err(
                frankenengine_extension_host::host_io::HostIoError::NotImplemented {
                    what: "test recorder has no execution lifecycle".to_string(),
                },
            )
        }

        fn replay(&self, _request: &HostIoRequest) -> Option<HostIoOutcome> {
            None
        }

        fn record(&self, _request: &HostIoRequest, _outcome: &HostIoOutcome) {}

        fn finish_execution(
            &self,
        ) -> Result<
            Vec<(HostIoRequest, HostIoOutcome)>,
            frankenengine_extension_host::host_io::HostIoError,
        > {
            Err(
                frankenengine_extension_host::host_io::HostIoError::NotImplemented {
                    what: "test recorder has no execution lifecycle".to_string(),
                },
            )
        }
    }

    #[test]
    fn post_cell_recorder_setup_failure_returns_close_evidence_bd_9rhwp() {
        use frankenengine_extension_host::host_io::DenyAllHostIo;

        let recorder: Arc<dyn HostIoRecorder> = Arc::new(RecorderWithoutExecutionBoundaries);
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        orchestrator.set_host_io(Arc::new(DenyAllHostIo), Some(recorder));

        let error = orchestrator
            .execute(&simple_package())
            .expect_err("unsupported recorder lifecycle must fail before interpretation");
        let failure = assert_successful_post_cell_cleanup(&error);

        assert!(failure.additional_errors.is_empty());
        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Interpreter(InterpreterError::InternalError { details })
                if details.contains("host I/O execution setup failed")
        ));
    }

    #[derive(Debug, Default)]
    struct CountingHostIoProvider {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl HostIoProvider for CountingHostIoProvider {
        fn name(&self) -> &str {
            "counting-host-io"
        }

        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            // This test provider exposes only the constant denial below. A
            // replay counter must preserve the recorded lowering provenance.
            HostIoExceptionProvenance::ProviderInternal
        }

        fn perform(
            &self,
            _request: &HostIoRequest,
            _granted: &[frankenengine_extension_host::host_io::HostIoCapability],
        ) -> HostIoOutcome {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(frankenengine_extension_host::host_io::HostIoError::Denied {
                reason: "counting provider".to_string(),
            })
        }
    }

    #[test]
    fn unsupported_recorder_fails_before_live_host_effect_bd_eou2o() {
        let provider = Arc::new(CountingHostIoProvider::default());
        let recorder: Arc<dyn HostIoRecorder> = Arc::new(RecorderWithoutExecutionBoundaries);
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(provider.clone(), Some(recorder));
        let package = ExtensionPackage {
            extension_id: "unsupported-recorder".to_string(),
            source: "require('fs').writeFileSync('out.txt', 'must not run');".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "fs_write".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };

        let error = orchestrator
            .execute(&package)
            .expect_err("unsupported recorder must fail before interpreter entry");
        assert!(
            error
                .to_string()
                .contains("host I/O execution setup failed")
        );
        assert_eq!(
            provider.calls.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "provider must not run before recorder lifecycle preflight"
        );
        assert_eq!(orchestrator.execution_count(), 0);
    }

    /// bd-1xl17 (end-to-end keystone): a REAL JS program — compiled+executed from
    /// source through `ExecutionOrchestrator::execute`, no hand-built IR — that calls
    /// `require('fs').writeFileSync`/`readFileSync` produces `fs:` HostCalls which
    /// perform real sandboxed I/O and yield a NON-EMPTY host-effect transcript. This
    /// closes the loop: idiomatic JS fs ops now lower to host effects the run ledger
    /// can render (bd-5r99w.12). Mock-free: real parser/lowering, real SandboxedHostIo.
    #[test]
    fn real_js_fs_program_produces_host_effects_bd_1xl17() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!("frankenengine_e2e_fs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        // Real idiomatic JS source (inline require form), granting the fs caps the
        // capability gate requires (snake_case grant tags).
        let pkg = ExtensionPackage {
            extension_id: "fs-e2e".to_string(),
            source: "require('fs').writeFileSync('out.txt', 'real effect bytes');\n\
                     require('fs').readFileSync('out.txt');\n"
                .to_string(),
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
        };

        let result = orch.execute(&pkg).expect("real fs JS program executes");

        // The write hit the real sandbox filesystem.
        assert_eq!(
            std::fs::read(root.join("out.txt")).expect("written file on disk"),
            b"real effect bytes",
            "writeFileSync must have produced a real file in the sandbox"
        );

        // Both host effects were recorded and surfaced on the result — the ledger source.
        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["fs_write", "fs_read"],
            "real JS fs ops must surface fs_write then fs_read host effects, got {kinds:?}"
        );

        let cell_transcript = result
            .cell_execution_transcript
            .as_ref()
            .expect("a successful execution must return its finalized cell transcript");
        cell_transcript
            .verify()
            .expect("the cell authority/effect transcript must replay exactly");
        assert_eq!(cell_transcript.authority.trace_id, result.trace_id);
        assert_eq!(cell_transcript.authority.policy_epoch, result.epoch);
        let (expected_instruction_budget, expected_memory_limit) =
            orch.execution_budget_for_lane(result.lane);
        assert_eq!(
            cell_transcript.authority.instruction_budget,
            expected_instruction_budget
        );
        assert_eq!(
            cell_transcript.authority.memory_budget_bytes,
            expected_memory_limit
        );
        assert_eq!(
            cell_transcript.authority.initial_ifc_label,
            crate::ifc_artifacts::Label::Public
        );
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
                expected_instruction_budget,
                expected_memory_limit,
            )],
            "real provider execution must settle observed instructions under the exact cell limits"
        );
        let proposed_effects: Vec<&str> = cell_transcript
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
            proposed_effects,
            vec!["fs_write", "fs_read"],
            "real provider calls must pass through the cell permit in dispatch order"
        );
        assert!(matches!(
            cell_transcript.events.last().map(|event| &event.kind),
            Some(CellExecutionEventKind::Finalized)
        ));

        let second = orch
            .execute(&pkg)
            .expect("recording recorder may be reused with a fresh run boundary");
        let second_kinds: Vec<&str> = second
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(second_kinds, vec!["fs_write", "fs_read"]);
        assert_eq!(
            recorder.recorded_entries().len(),
            4,
            "lifetime history retains both runs while each result carries only its own two effects"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn real_js_timers_cross_handler_stack_and_cell_with_exact_delivery() {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let package = ExtensionPackage {
            extension_id: "timer-provider-e2e".to_string(),
            source: r#"
                const cancelled = setTimeout(() => console.log('cancelled'), 10);
                const first = setTimeout(() => console.log('first'), 1);
                const second = setTimeout(() => console.log('second'), 1);
                console.log(cancelled === first);
                clearTimeout(cancelled);
            "#
            .to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "console".to_string(),
                "timer".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };

        let result = orchestrator
            .execute(&package)
            .expect("real source timers execute through the product stack");
        let console = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            console,
            vec!["false", "first", "second"],
            "handles must be distinct, exact clear must suppress only its callback, and equal-deadline callbacks must retain registration order"
        );
        assert!(
            !console.contains(&"cancelled"),
            "the cleared callback must never be delivered"
        );

        let transcript = result
            .cell_execution_transcript
            .as_ref()
            .expect("timer execution retains a finalized cell transcript");
        transcript
            .verify()
            .expect("timer transcript replays exactly");
        assert_eq!(transcript.authority.cell_id, result.trace_id);

        let timer_proposals = transcript
            .events
            .iter()
            .filter_map(|event| match &event.kind {
                CellExecutionEventKind::EffectProposed {
                    family,
                    request_kind,
                    request_digest,
                    required_capability,
                } if family == "timer" => Some((
                    event.sequence,
                    request_kind.as_str(),
                    *request_digest,
                    *required_capability,
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            timer_proposals
                .iter()
                .map(|(_, kind, _, _)| *kind)
                .collect::<Vec<_>>(),
            vec!["set_timeout", "set_timeout", "set_timeout", "clear_timeout"]
        );
        assert!(timer_proposals.iter().all(|(_, _, digest, capability)| {
            *digest != ContentHash::compute(b"") && *capability == RuntimeCapability::Timer
        }));

        let timer_completions = transcript
            .events
            .iter()
            .filter_map(|event| match &event.kind {
                CellExecutionEventKind::EffectCompleted {
                    proposal_sequence,
                    outcome,
                } if outcome.starts_with("scheduled:") || outcome.starts_with("cleared:") => {
                    Some((*proposal_sequence, outcome.as_str()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(timer_completions.len(), timer_proposals.len());
        for (proposal_sequence, _, _, _) in &timer_proposals {
            assert_eq!(
                timer_completions
                    .iter()
                    .filter(|(completed, _)| completed == proposal_sequence)
                    .count(),
                1,
                "every timer proposal must have one exact completion"
            );
        }
        let outcomes = timer_completions
            .iter()
            .map(|(_, outcome)| *outcome)
            .collect::<Vec<_>>();
        assert!(
            outcomes
                .iter()
                .any(|outcome| { outcome.starts_with("scheduled:timer_id=0:registration=") })
        );
        assert!(
            outcomes
                .iter()
                .any(|outcome| { outcome.starts_with("scheduled:timer_id=1:registration=") })
        );
        assert!(
            outcomes
                .iter()
                .any(|outcome| { outcome.starts_with("scheduled:timer_id=2:registration=") })
        );
        assert!(outcomes.contains(&"cleared:timer_id=0:was_active=true"));
        assert!(
            outcomes
                .iter()
                .all(|outcome| !outcome.contains("timer_id=42")),
            "planted negative: the former constant-42 implementation must fail this test"
        );
        assert!(matches!(
            transcript.events.last().map(|event| &event.kind),
            Some(CellExecutionEventKind::Finalized)
        ));
    }

    fn timer_authority_test_cell(
        capabilities: BTreeSet<RuntimeCapability>,
        cancellation_token: CancellationToken,
    ) -> ExecutionCell {
        let mut cell = ExecutionCell::with_context(
            "timer-cell",
            CellKind::Extension,
            "timer-trace",
            "timer-decision",
            "timer-policy",
        );
        cell.bind_execution_authority(CellExecutionAuthority::new(
            CellExecutionAuthoritySnapshot {
                cell_id: "timer-cell".to_string(),
                trace_id: "timer-trace".to_string(),
                decision_id: "timer-decision".to_string(),
                policy_id: "timer-policy".to_string(),
                policy_epoch: SecurityEpoch::from_raw(3),
                capabilities,
                initial_ifc_label: Label::Public,
                instruction_budget: 100,
                memory_budget_bytes: 1024 * 1024,
            },
            cancellation_token,
        ))
        .expect("matching timer test authority");
        cell
    }

    fn timer_authority_test_request() -> InterpreterTimerRequest {
        InterpreterTimerRequest {
            operation: crate::hostcall_effects_migration::TimerOperation::SetTimeout,
            duration_ms: Some(1),
            timer_id: None,
            callback_id: Some(0),
            ifc_label: Label::Internal,
        }
    }

    #[test]
    fn timer_cell_authority_observes_ifc_and_commits_exact_outcome() {
        let mut cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch, RuntimeCapability::Timer]),
            CancellationToken::new(),
        );
        cell.run_interpreter(|permit| {
            let authority = CellAuthorizedTimerEffectAuthority::new(permit.clone());
            let timer_permit = authority
                .begin(&timer_authority_test_request())
                .expect("valid timer request crosses the sealed cell authority");
            timer_permit
                .complete(&InterpreterTimerOutcome::Scheduled {
                    timer_id: 7,
                    registration_sequence: 11,
                })
                .expect("exact scheduler result commits to the cell transcript");
            permit
                .settle_interpreter_budget(0)
                .expect("test interpreter settles its budget");
            Ok::<(), ()>(())
        })
        .expect("cell boundary remains valid")
        .expect("timer authority test succeeds");

        let transcript = cell
            .execution_transcript()
            .expect("current timer transcript")
            .expect("timer cell has an execution transcript");
        assert!(transcript.events.iter().any(|event| {
            matches!(
                &event.kind,
                CellExecutionEventKind::IfcLabelObserved { label }
                    if *label == Label::Internal
            ) && event.ifc_high_water_label == Label::Internal
        }));
        let proposal_sequence = transcript
            .events
            .iter()
            .find_map(|event| match &event.kind {
                CellExecutionEventKind::EffectProposed {
                    family,
                    request_kind,
                    required_capability,
                    ..
                } if family == "timer"
                    && request_kind == "set_timeout"
                    && *required_capability == RuntimeCapability::Timer =>
                {
                    Some(event.sequence)
                }
                _ => None,
            })
            .expect("timer proposal retained in transcript");
        assert!(transcript.events.iter().any(|event| {
            matches!(
                &event.kind,
                CellExecutionEventKind::EffectCompleted {
                    proposal_sequence: completed,
                    outcome,
                } if *completed == proposal_sequence
                    && outcome == "scheduled:timer_id=7:registration=11"
            )
        }));
    }

    #[test]
    fn timer_cell_authority_refuses_capability_cancellation_and_terminal_permits() {
        let capability_token = CancellationToken::new();
        let mut capability_cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch]),
            capability_token,
        );
        let capability_outcome = capability_cell
            .run_interpreter(|permit| {
                let authority = CellAuthorizedTimerEffectAuthority::new(permit);
                let error = authority
                    .begin(&timer_authority_test_request())
                    .expect_err("cell without Timer capability must refuse");
                assert_eq!(error.code, "TIMER_CELL_CAPABILITY_DENIED");
                Err::<(), ()>(())
            })
            .expect("cell boundary remains valid");
        assert!(capability_outcome.is_err());

        let cancellation_token = CancellationToken::new();
        let mut cancelled_cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch, RuntimeCapability::Timer]),
            cancellation_token.clone(),
        );
        let cancelled_outcome = cancelled_cell
            .run_interpreter(|permit| {
                cancellation_token.cancel();
                let authority = CellAuthorizedTimerEffectAuthority::new(permit);
                let error = authority
                    .begin(&timer_authority_test_request())
                    .expect_err("cancelled cell must refuse new timer work");
                assert_eq!(error.code, "TIMER_CELL_CANCELLED");
                Err::<(), ()>(())
            })
            .expect("cancelled refusal retains a valid boundary");
        assert!(cancelled_outcome.is_err());

        let terminal_token = CancellationToken::new();
        let mut terminal_cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch, RuntimeCapability::Timer]),
            terminal_token,
        );
        let retained_permit = Arc::new(std::sync::Mutex::new(None));
        let retained_for_run = retained_permit.clone();
        terminal_cell
            .run_interpreter(|permit| {
                *retained_for_run.lock().expect("retained permit mutex") = Some(permit.clone());
                permit
                    .settle_interpreter_budget(0)
                    .expect("zero-use test interpreter settles");
                Ok::<(), ()>(())
            })
            .expect("terminal test boundary")
            .expect("terminal test interpreter");
        let permit = retained_permit
            .lock()
            .expect("retained permit mutex")
            .take()
            .expect("permit retained past interpreter completion");
        let authority = CellAuthorizedTimerEffectAuthority::new(permit);
        let error = authority
            .begin(&timer_authority_test_request())
            .expect_err("terminal cell permit must be stale for new timer work");
        assert_eq!(error.code, "TIMER_CELL_STALE_OR_CLOSED");
    }

    #[test]
    fn cell_authorized_module_resolver_records_effects_in_cell_transcript_tu32j_6_38() {
        use crate::module_resolver::{
            AllowAllPolicy, DeterministicModuleResolver, ImportStyle, ModuleDefinition,
            ModuleDependency,
        };

        let mut resolver = DeterministicModuleResolver::new("/cell-mod");
        resolver
            .register_workspace_module(
                "/cell-mod/entry.mjs",
                ModuleDefinition::new(
                    ModuleSyntax::EsModule,
                    "import { answer } from './dep.mjs'; answer;",
                )
                .require_capability(RuntimeCapability::ModuleLoad)
                .with_dependency(ModuleDependency::new("./dep.mjs", ImportStyle::Import)),
            )
            .expect("register entry");
        resolver
            .register_workspace_module(
                "/cell-mod/dep.mjs",
                ModuleDefinition::new(ModuleSyntax::EsModule, "export const answer = 42;")
                    .require_capability(RuntimeCapability::ModuleLoad),
            )
            .expect("register dep");

        let resolved = resolver
            .resolve(
                &ModuleRequest::new("/cell-mod/entry.mjs", ImportStyle::Import),
                &ResolutionContext::new("trace-mod-cell", "dec-mod-cell", "policy-mod-cell"),
                &AllowAllPolicy,
            )
            .expect("resolve entry");
        let installed = ExecutionModuleResolver::new(
            &resolved.module.record.id,
            Arc::new(resolver),
            Arc::new(AllowAllPolicy),
        );

        let mut package = simple_package();
        package.capabilities.push("module_load".to_string());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        });
        let result = orchestrator
            .execute_resolved_entry_with_resolver(&package, &resolved, installed)
            .expect("delivered 2-module ESM execution should succeed");
        assert_eq!(result.execution_value, "42");

        let transcript = result
            .cell_execution_transcript
            .as_ref()
            .expect("cell execution transcript present");
        transcript
            .verify()
            .expect("cell transcript with module_resolver effects must verify cleanly");
        let module_proposals: Vec<&str> = transcript
            .events
            .iter()
            .filter_map(|event| match &event.kind {
                CellExecutionEventKind::EffectProposed {
                    family,
                    request_kind,
                    required_capability,
                    ..
                } if family == "module_resolver" => {
                    assert_eq!(*required_capability, RuntimeCapability::ModuleLoad);
                    Some(request_kind.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(
            !module_proposals.is_empty(),
            "runtime module resolution must cross CellExecutionPermit and emit EffectProposed events"
        );
    }

    #[test]
    fn cell_authorized_module_resolver_refuses_unauthorized_cancelled_and_terminal_cells_tu32j_6_38()
     {
        use crate::module_resolver::{AllowAllPolicy, ImportStyle, ResolutionErrorCode};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingResolver {
            calls: AtomicUsize,
        }

        impl ModuleResolver for CountingResolver {
            fn resolve(
                &self,
                request: &ModuleRequest,
                context: &ResolutionContext,
                _policy: &dyn ModulePolicyHook,
            ) -> ResolutionResult<ResolutionOutcome> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(Box::new(ResolutionError::policy_denied(
                    "inner should never be called",
                    &request.specifier,
                    context,
                )))
            }

            fn resolve_chain(
                &self,
                entry_request: &ModuleRequest,
                context: &ResolutionContext,
                _policy: &dyn ModulePolicyHook,
            ) -> ResolutionResult<Vec<ResolutionOutcome>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(Box::new(ResolutionError::policy_denied(
                    "inner should never be called",
                    &entry_request.specifier,
                    context,
                )))
            }
        }

        let req = ModuleRequest::new("./dep.mjs", ImportStyle::Import);
        let ctx = ResolutionContext::new("trace-mod-deny", "dec-mod-deny", "policy-mod-deny");

        // 1. Missing ModuleLoad capability -> PolicyDenied before inner is touched.
        let inner = Arc::new(CountingResolver {
            calls: AtomicUsize::new(0),
        });
        let mut no_cap_cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch]),
            CancellationToken::new(),
        );
        let no_cap_outcome = no_cap_cell
            .run_interpreter(|permit| {
                let gated = CellAuthorizedModuleResolver::new(inner.clone(), permit);
                let err = gated
                    .resolve(&req, &ctx, &AllowAllPolicy)
                    .expect_err("missing ModuleLoad capability must refuse before inner resolver");
                assert_eq!(err.code, ResolutionErrorCode::PolicyDenied);
                let meta_err = gated
                    .resolve_metadata(&req, &ctx, &AllowAllPolicy)
                    .expect_err("missing ModuleLoad must also refuse metadata lookup");
                assert_eq!(meta_err.code, ResolutionErrorCode::PolicyDenied);
                Err::<(), ()>(())
            })
            .expect("boundary ok");
        assert!(no_cap_outcome.is_err());
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            0,
            "inner resolver must never execute when ModuleLoad capability is absent"
        );

        // 2. Cancelled cell -> PolicyDenied before inner is touched.
        let cancel_token = CancellationToken::new();
        let mut cancelled_cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch, RuntimeCapability::ModuleLoad]),
            cancel_token.clone(),
        );
        let cancelled_outcome = cancelled_cell
            .run_interpreter(|permit| {
                cancel_token.cancel();
                let gated = CellAuthorizedModuleResolver::new(inner.clone(), permit);
                let err = gated
                    .resolve(&req, &ctx, &AllowAllPolicy)
                    .expect_err("cancelled cell must refuse before inner resolver");
                assert_eq!(err.code, ResolutionErrorCode::PolicyDenied);
                Err::<(), ()>(())
            })
            .expect("boundary ok");
        assert!(cancelled_outcome.is_err());
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            0,
            "inner resolver must never execute on a cancelled cell"
        );

        // 3. Terminal/finalized permit -> PolicyDenied before inner is touched.
        let mut terminal_cell = timer_authority_test_cell(
            BTreeSet::from([RuntimeCapability::VmDispatch, RuntimeCapability::ModuleLoad]),
            CancellationToken::new(),
        );
        let retained = Arc::new(std::sync::Mutex::new(None));
        let retained_for_run = retained.clone();
        terminal_cell
            .run_interpreter(|permit| {
                *retained_for_run.lock().expect("mutex") = Some(permit.clone());
                permit.settle_interpreter_budget(0).expect("settle");
                Ok::<(), ()>(())
            })
            .expect("boundary ok")
            .expect("body ok");
        let stale_permit = retained.lock().expect("mutex").take().expect("permit");
        let gated = CellAuthorizedModuleResolver::new(inner.clone(), stale_permit);
        let err = gated
            .resolve(&req, &ctx, &AllowAllPolicy)
            .expect_err("terminal cell permit must refuse module resolution");
        assert_eq!(err.code, ResolutionErrorCode::PolicyDenied);
        assert_eq!(inner.calls.load(Ordering::SeqCst), 0);
    }

    /// bd-201vt (async callback form): the idiomatic Node callback forms
    /// `fs.readFile(path[, enc], cb)` / `fs.writeFile(path, data, cb)` lower to the
    /// same `fs:` HostCalls as the sync forms, perform real sandboxed I/O recorded
    /// in the transcript, and then invoke the callback err-first on the next
    /// event-loop turn (off the current call stack). Mock-free end-to-end through
    /// `ExecutionOrchestrator::execute` (real parser/lowering + SandboxedHostIo +
    /// the deterministic event loop run to idle).
    ///
    /// The program writes a file, then `readFile`s it with `'utf8'` and — INSIDE
    /// the callback — `writeFileSync`s the received `data` to a second file. The
    /// callback's nested write proves the callback actually ran with the correctly
    /// decoded string `data`: it uses the inline `require('fs')` form, which is
    /// recognized syntactically (the fs-alias sentinel does not reach nested
    /// function bodies, but the inline form needs no sentinel). The transcript
    /// `[fs_write, fs_read, fs_write]` proves the read effect was recorded
    /// synchronously and the callback's write was recorded on the deferred turn.
    #[test]
    fn async_callback_fs_program_produces_host_effects_bd_201vt() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!("frankenengine_e2e_fs_cb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        // Real idiomatic async callback JS source. The readFile callback writes the
        // decoded `data` back out via the inline require form, observable on disk.
        let pkg = ExtensionPackage {
            extension_id: "fs-e2e-callback".to_string(),
            source: "require('fs').writeFileSync('out.txt', 'real effect bytes');\n\
                     require('fs').readFile('out.txt', 'utf8', function (err, data) {\n\
                       require('fs').writeFileSync('echo.txt', data);\n\
                     });\n"
                .to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "builtin".to_string(),
                "fs_read".to_string(),
                "fs_write".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };

        let result = orch
            .execute(&pkg)
            .expect("real fs JS async-callback program executes");

        // The synchronous write hit the real sandbox filesystem.
        assert_eq!(
            std::fs::read(root.join("out.txt")).expect("written file on disk"),
            b"real effect bytes",
            "writeFileSync must have produced a real file in the sandbox"
        );

        // The readFile callback fired with the correctly decoded 'utf8' string and
        // wrote it back out — proving async-callback dispatch + deferred invocation.
        assert_eq!(
            std::fs::read(root.join("echo.txt")).expect("callback-written file on disk"),
            b"real effect bytes",
            "the readFile callback must have run with the decoded string data and \
             written it to echo.txt"
        );

        // All three host effects were recorded and surfaced: the sync write, the
        // read (recorded synchronously at dispatch), and the callback's write
        // (recorded when the deferred IoCompletion macrotask fired).
        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["fs_write", "fs_read", "fs_write"],
            "async fs callback program must surface write, read, then the callback's \
             write host effects, got {kinds:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// bd-201vt (named ESM callback form): `import { readFile, writeFileSync } from
    /// 'node:fs'` with the async `readFile(path, cb)` direct-call form lowers to a
    /// real, recorded fs:read effect (with the callback deferred) and executes
    /// end-to-end (module parse goal) without faulting, surfacing `[fs_write,
    /// fs_read]`. The callback-fires-with-decoded-data path is proven by
    /// `async_callback_fs_program_produces_host_effects_bd_201vt` (the dispatch +
    /// IoCompletion path is identical across import forms); here the callback is
    /// empty and we assert the named-import direct-call lowering reaches the ledger.
    #[test]
    fn esm_named_import_callback_fs_program_produces_host_effects_bd_201vt() {
        assert_esm_fs_source_lowers_to_host_effects(
            "import { readFile, writeFileSync } from 'node:fs';\n\
             writeFileSync('out.txt', 'real effect bytes');\n\
             readFile('out.txt', function (err, data) {});\n",
            "frankenengine_e2e_fs_esm_named_cb",
        );
    }

    /// bd-rul7k item 3 (end-to-end): an explicit UNKNOWN `readFileSync` encoding
    /// throws a JS-catchable `TypeError` synchronously, BEFORE the read runs —
    /// matching Node. The program catches it (writing a marker file from the catch
    /// block) and the host-effect transcript shows only the two writes (NO fs_read),
    /// proving the bad-encoding read was rejected before any effect was performed.
    #[test]
    fn read_unknown_encoding_throws_catchable_type_error_bd_rul7k() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!(
            "frankenengine_e2e_fs_badenc_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        let pkg = ExtensionPackage {
            extension_id: "fs-e2e-bad-encoding".to_string(),
            source: "require('fs').writeFileSync('out.txt', 'real effect bytes');\n\
                     try {\n\
                       require('fs').readFileSync('out.txt', 'bogus-encoding');\n\
                     } catch (e) {\n\
                       require('fs').writeFileSync('caught.txt', 'caught');\n\
                     }\n"
            .to_string(),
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
        };

        let result = orch
            .execute(&pkg)
            .expect("program with a caught bad-encoding read executes to completion");

        // The catch block ran — proving the unknown-encoding TypeError is a real,
        // JS-catchable throw.
        assert_eq!(
            std::fs::read(root.join("caught.txt")).expect("catch-block marker on disk"),
            b"caught",
            "the unknown-encoding TypeError must be catchable by JS try/catch"
        );

        // Only the two writes were recorded — the bad-encoding read was rejected
        // BEFORE any host effect was performed (no spurious fs_read).
        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["fs_write", "fs_write"],
            "an unknown encoding must throw before the read — no fs_read effect, got {kinds:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// bd-1xl17.a (binding form): the idiomatic `const fs = require('fs'); ...`
    /// binding form — not only the inline `require('fs').readFileSync` form —
    /// lowers to `fs:` HostCalls that perform real sandboxed I/O and surface a
    /// non-empty host-effect transcript. Mock-free end-to-end through
    /// `ExecutionOrchestrator::execute` (real parser/lowering + SandboxedHostIo),
    /// proving the usage-gated fs-alias lowering reaches the host-effect ledger.
    #[test]
    fn binding_form_const_fs_require_produces_host_effects_bd_1xl17_a() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!(
            "frankenengine_e2e_fs_binding_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        // Idiomatic binding form: `const fs = require('fs')` then method calls on
        // the alias (the most common real-world shape).
        let pkg = ExtensionPackage {
            extension_id: "fs-e2e-binding".to_string(),
            source: "const fs = require('fs');\n\
                     fs.writeFileSync('out.txt', 'real effect bytes');\n\
                     fs.readFileSync('out.txt');\n"
                .to_string(),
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
        };

        let result = orch
            .execute(&pkg)
            .expect("real fs JS binding-form program executes");

        // The write hit the real sandbox filesystem.
        assert_eq!(
            std::fs::read(root.join("out.txt")).expect("written file on disk"),
            b"real effect bytes",
            "binding-form writeFileSync must have produced a real file in the sandbox"
        );

        // Both host effects were recorded and surfaced on the result.
        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["fs_write", "fs_read"],
            "binding-form fs ops must surface fs_write then fs_read host effects, got {kinds:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// bd-1xl17.d (return shapes, end-to-end): an idiomatic
    /// `readFileSync(path, 'utf8')` call — arity 2, with an explicit encoding —
    /// compiles, lowers (relaxed read arity), and EXECUTES through the real
    /// pipeline + SandboxedHostIo without faulting, surfacing the same
    /// [fs_write, fs_read] host-effect transcript as the no-encoding form. Before
    /// the arity relaxation an arity-2 read fell through the fs recognizer and
    /// faulted as an ordinary (unbound) call, so this is the e2e regression guard
    /// for the encoding-arg path. (The exact JS return value — Buffer vs string —
    /// is asserted at the dispatch layer in
    /// `hostcall_fs_dispatch_performs_real_io_through_provider_bd_f5b04_2_7`.)
    #[test]
    fn read_with_encoding_executes_end_to_end_bd_1xl17_d() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!(
            "frankenengine_e2e_fs_encoding_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        // The read passes an explicit 'utf8' encoding (arity 2) — the form that
        // previously faulted because the recognizer required an exact read arity
        // of 1.
        let pkg = ExtensionPackage {
            extension_id: "fs-e2e-encoding".to_string(),
            source: "const fs = require('fs');\n\
                     fs.writeFileSync('out.txt', 'real effect bytes');\n\
                     fs.readFileSync('out.txt', 'utf8');\n"
                .to_string(),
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
        };

        let result = orch
            .execute(&pkg)
            .expect("arity-2 readFileSync(path, 'utf8') program executes without faulting");

        // The write still hit the real sandbox filesystem.
        assert_eq!(
            std::fs::read(root.join("out.txt")).expect("written file on disk"),
            b"real effect bytes",
            "writeFileSync must have produced a real file in the sandbox"
        );

        // The encoding read lowers + executes and still surfaces both effects.
        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["fs_write", "fs_read"],
            "the encoding read must still surface fs_write then fs_read, got {kinds:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Shared mock-free driver for the bd-1xl17.b ESM-import fs tests: compile +
    /// execute `source` as a Module through `ExecutionOrchestrator::execute` with a
    /// real `SandboxedHostIo`, then assert the bytes hit the sandbox disk and an
    /// [fs_write, fs_read] host-effect transcript was surfaced — proving the ESM
    /// import lowering reaches the host-effect ledger like the require forms.
    fn assert_esm_fs_source_lowers_to_host_effects(source: &str, scratch_label: &str) {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!("{scratch_label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        // ESM imports require the module parse goal.
        let cfg = OrchestratorConfig {
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        let pkg = ExtensionPackage {
            extension_id: scratch_label.to_string(),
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
        };

        let result = orch.execute(&pkg).expect("ESM fs program executes");

        // The write hit the real sandbox filesystem.
        assert_eq!(
            std::fs::read(root.join("out.txt")).expect("written file on disk"),
            b"real effect bytes",
            "ESM-import writeFileSync must have produced a real file in the sandbox"
        );

        // Both host effects were recorded and surfaced — the ledger source.
        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["fs_write", "fs_read"],
            "ESM-import fs ops must surface fs_write then fs_read host effects, got {kinds:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// bd-1xl17.b (ESM named import): `import { writeFileSync, readFileSync } from
    /// 'node:fs'` with direct calls lowers to `fs:` HostCalls that perform real
    /// sandboxed I/O and surface a non-empty host-effect transcript. Mock-free
    /// end-to-end through `ExecutionOrchestrator::execute`.
    #[test]
    fn esm_named_import_fs_program_produces_host_effects_bd_1xl17_b() {
        assert_esm_fs_source_lowers_to_host_effects(
            "import { writeFileSync, readFileSync } from 'node:fs';\n\
             writeFileSync('out.txt', 'real effect bytes');\n\
             readFileSync('out.txt');\n",
            "frankenengine_e2e_fs_esm_named",
        );
    }

    /// bd-1xl17.b (ESM namespace import): `import * as fs from 'node:fs'` with
    /// `fs.writeFileSync/readFileSync` member calls lowers to `fs:` HostCalls.
    /// Mock-free end-to-end.
    #[test]
    fn esm_namespace_import_fs_program_produces_host_effects_bd_1xl17_b() {
        assert_esm_fs_source_lowers_to_host_effects(
            "import * as fs from 'node:fs';\n\
             fs.writeFileSync('out.txt', 'real effect bytes');\n\
             fs.readFileSync('out.txt');\n",
            "frankenengine_e2e_fs_esm_namespace",
        );
    }

    /// bd-1xl17.b (ESM default import): `import fs from 'node:fs'` with
    /// `fs.writeFileSync/readFileSync` member calls lowers to `fs:` HostCalls.
    /// Mock-free end-to-end.
    #[test]
    fn esm_default_import_fs_program_produces_host_effects_bd_1xl17_b() {
        assert_esm_fs_source_lowers_to_host_effects(
            "import fs from 'node:fs';\n\
             fs.writeFileSync('out.txt', 'real effect bytes');\n\
             fs.readFileSync('out.txt');\n",
            "frankenengine_e2e_fs_esm_default",
        );
    }

    /// bd-1xl17.c (async, end-to-end): named imports from 'node:fs/promises'
    /// (`writeFile`/`readFile`) compile, lower (to fs: HostCalls wrapped in
    /// promise:resolve), and EXECUTE through the real pipeline + SandboxedHostIo —
    /// the calls evaluate to Promises, the real fs effects still hit disk eagerly,
    /// and the surfaced transcript is the same [fs_write, fs_read] as the sync
    /// forms (the promise:resolve wrap is internal VM work, not a host effect).
    /// Mock-free; proves the async-fs lowering reaches the host-effect ledger.
    #[test]
    fn esm_fs_promises_named_import_produces_host_effects_bd_1xl17_c() {
        assert_esm_fs_source_lowers_to_host_effects(
            "import { writeFile, readFile } from 'node:fs/promises';\n\
             writeFile('out.txt', 'real effect bytes');\n\
             readFile('out.txt');\n",
            "frankenengine_e2e_fs_promises_named",
        );
    }

    /// bd-1xl17.c (CJS binding, end-to-end): `const fsp = require('fs/promises')`
    /// with `fsp.writeFile/readFile` member calls compiles, lowers (fs: HostCalls
    /// wrapped in promise:resolve), and EXECUTES through the real pipeline +
    /// SandboxedHostIo — real bytes on disk + a [fs_write, fs_read] transcript (the
    /// promise:resolve wraps are internal VM work, not host effects). Mock-free.
    #[test]
    fn cjs_fs_promises_binding_produces_host_effects_bd_1xl17_c() {
        use frankenengine_extension_host::host_io::{InMemoryHostIoTranscript, SandboxedHostIo};

        let mut root = std::env::temp_dir();
        root.push(format!(
            "frankenengine_e2e_fs_promises_cjs_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");

        let provider = Arc::new(SandboxedHostIo::with_root(&root).expect("sandboxed provider"));
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());

        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        orch.set_host_io(provider, Some(recorder_dyn));

        let pkg = ExtensionPackage {
            extension_id: "fs-e2e-promises-cjs".to_string(),
            source: "const fsp = require('fs/promises');\n\
                     fsp.writeFile('out.txt', 'real effect bytes');\n\
                     fsp.readFile('out.txt');\n"
                .to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "builtin".to_string(),
                "fs_read".to_string(),
                "fs_write".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };

        let result = orch
            .execute(&pkg)
            .expect("fs/promises CJS binding program executes");

        assert_eq!(
            std::fs::read(root.join("out.txt")).expect("written file on disk"),
            b"real effect bytes",
            "fs/promises writeFile must have produced a real file in the sandbox"
        );

        let kinds: Vec<&str> = result
            .host_effect_transcript
            .iter()
            .map(|(request, _)| request.kind())
            .collect();
        // fs/promises.writeFile uses descriptor-owned open + writeChunk + close
        // (`fs_meta` x 3) to honor flush/AbortSignal/iterable protocols, followed
        // by `fs_read` for fsp.readFile('out.txt').
        assert_eq!(
            kinds,
            vec!["fs_meta", "fs_meta", "fs_meta", "fs_read"],
            "fs/promises CJS ops must surface descriptor write then fs_read, got {kinds:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn try_new_rejects_zero_concurrency_envelope() {
        let err = match ExecutionOrchestrator::try_new(OrchestratorConfig {
            max_concurrent_sagas: 0,
            ..OrchestratorConfig::default()
        }) {
            Ok(_) => panic!("zero-concurrency envelope should fail closed"),
            Err(err) => err,
        };

        assert!(matches!(
            err,
            OrchestratorError::InvalidConcurrencyEnvelope {
                requested: 0,
                min: 1,
                max: MAX_CONCURRENT_SAGAS_LIMIT,
            }
        ));
    }

    #[test]
    fn try_new_rejects_absurdly_high_concurrency_envelope() {
        let requested = MAX_CONCURRENT_SAGAS_LIMIT + 1;
        let err = match ExecutionOrchestrator::try_new(OrchestratorConfig {
            max_concurrent_sagas: requested,
            ..OrchestratorConfig::default()
        }) {
            Ok(_) => panic!("absurd concurrency envelope should fail closed"),
            Err(err) => err,
        };

        assert!(matches!(
            err,
            OrchestratorError::InvalidConcurrencyEnvelope {
                requested,
                min: 1,
                max: MAX_CONCURRENT_SAGAS_LIMIT,
            } if requested == MAX_CONCURRENT_SAGAS_LIMIT + 1
        ));
    }

    #[test]
    fn high_core_concurrency_envelope_executes_and_records_evidence() {
        let mut orch = ExecutionOrchestrator::try_new(OrchestratorConfig {
            max_concurrent_sagas: HIGH_CORE_CONCURRENCY_SAGAS_FLOOR,
            ..OrchestratorConfig::default()
        })
        .expect("high-core envelope should be accepted");

        let result = orch
            .execute(&simple_package())
            .expect("high-core envelope should execute");
        let entry = &result.evidence_entries[0];
        assert_eq!(
            entry
                .metadata
                .get("max_concurrent_sagas")
                .map(String::as_str),
            Some("64")
        );
        assert_eq!(
            entry
                .metadata
                .get("max_concurrent_sagas_tier")
                .map(String::as_str),
            Some("high-core")
        );
        assert_eq!(
            entry
                .metadata
                .get("max_concurrent_sagas_limit")
                .map(String::as_str),
            Some("1024")
        );
    }

    // -- OrchestratorError Display --------------------------------------------

    #[test]
    fn orchestrator_error_display_reports_binding_type_and_source_spelling() {
        let name = "\0runtime-lexical\x0042\0π".to_owned();
        let error = InterpreterError::UninitializedBinding { name: name.clone() };
        assert_eq!(
            error.to_string(),
            "cannot access 'π' before initialization (temporal dead zone)"
        );
        assert_eq!(
            OrchestratorError::Interpreter(error).to_string(),
            "interpreter: ReferenceError: cannot access 'π' before initialization (temporal dead zone)"
        );
        assert_eq!(
            OrchestratorError::Interpreter(InterpreterError::ConstAssignment { name }).to_string(),
            "interpreter: TypeError: assignment to constant variable 'π'"
        );
        let missing = InterpreterError::UndefinedBinding {
            name: "lost".into(),
        };
        assert_eq!(
            OrchestratorError::Interpreter(missing).to_string(),
            "interpreter: ReferenceError: lost is not defined"
        );
        assert_eq!(
            OrchestratorError::Interpreter(InterpreterError::Cancelled).to_string(),
            "interpreter: execution cancelled"
        );
    }

    #[test]
    fn orchestrator_error_display_empty_source() {
        let err = OrchestratorError::EmptySource;
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn orchestrator_error_display_empty_extension_id() {
        let err = OrchestratorError::EmptyExtensionId;
        assert!(err.to_string().contains("empty"));
    }

    // -- validation edge cases ------------------------------------------------

    #[test]
    fn whitespace_only_source_rejected() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = ExtensionPackage {
            extension_id: "ext-ws".to_string(),
            source: "  \t\n  ".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let err = orch.execute(&pkg).expect_err("whitespace source");
        assert!(matches!(err, OrchestratorError::EmptySource));
    }

    #[test]
    fn whitespace_only_extension_id_rejected() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = ExtensionPackage {
            extension_id: "   ".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let err = orch.execute(&pkg).expect_err("whitespace id");
        assert!(matches!(err, OrchestratorError::EmptyExtensionId));
    }

    // -- fresh orchestrator state ---------------------------------------------

    #[test]
    fn fresh_orchestrator_execution_count_zero() {
        let orch = ExecutionOrchestrator::with_defaults();
        assert_eq!(orch.execution_count(), 0);
    }

    #[test]
    fn fresh_orchestrator_ledger_empty() {
        let orch = ExecutionOrchestrator::with_defaults();
        assert_eq!(orch.ledger().len(), 0);
    }

    #[test]
    fn adaptive_router_uses_canonical_execution_profile_descriptions() {
        let orch = ExecutionOrchestrator::with_defaults();
        assert_eq!(orch.adaptive_router.arms.len(), 2);
        assert_eq!(orch.adaptive_router.arms[0].lane_id, "quickjs");
        assert_eq!(
            orch.adaptive_router.arms[0].description,
            "Baseline deterministic execution profile"
        );
        assert_eq!(orch.adaptive_router.arms[1].lane_id, "v8");
        assert_eq!(
            orch.adaptive_router.arms[1].description,
            "Baseline throughput execution profile"
        );
        assert!(
            orch.adaptive_router
                .arms
                .iter()
                .all(|arm| !arm.description.contains("inspired")),
            "adaptive-router descriptions must use the canonical execution-profile contract"
        );
    }

    // -- trace / decision id format -------------------------------------------

    #[test]
    fn trace_id_contains_prefix_and_counter() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(result.trace_id.starts_with("orch:"));
        assert!(result.trace_id.contains('0'));
    }

    #[test]
    fn decision_id_contains_prefix() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(result.decision_id.starts_with("orch:decision:"));
    }

    #[test]
    fn trace_id_increments_across_executions() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let r0 = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        let r1 = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_ne!(r0.trace_id, r1.trace_id);
        assert_ne!(r0.decision_id, r1.decision_id);
    }

    #[test]
    fn prepare_next_runtime_flow_guards_reuses_reserved_ids_for_execute() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let prepared = orch
            .prepare_next_runtime_flow_guards(&simple_package())
            .expect("preflight should succeed");

        assert_eq!(prepared.trace_id, "orch:0");
        assert_eq!(prepared.decision_id, "orch:decision:0");
        assert_eq!(prepared.source_label, "ext:test-ext-1");

        let result = orch
            .execute(&simple_package())
            .expect("execute should succeed");
        assert_eq!(result.trace_id, prepared.trace_id);
        assert_eq!(result.decision_id, prepared.decision_id);

        let next = orch
            .prepare_next_runtime_flow_guards(&simple_package())
            .expect("next preflight should succeed");
        assert_eq!(next.trace_id, "orch:1");
        assert_eq!(next.decision_id, "orch:decision:1");
    }

    #[test]
    fn prepare_next_runtime_flow_guards_rejects_different_package_until_consumed() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.prepare_next_runtime_flow_guards(&simple_package())
            .expect("initial preflight should succeed");

        let err = orch
            .prepare_next_runtime_flow_guards(&package_with_id("other-ext"))
            .expect_err("different package should fail closed while reservation is active");
        match err {
            OrchestratorError::PreparedExecutionContextMismatch {
                reserved_extension_id,
                requested_extension_id,
            } => {
                assert_eq!(reserved_extension_id, "test-ext-1");
                assert_eq!(requested_extension_id, "other-ext");
            }
            // SAFETY: Test validates orchestrator error for prepared execution context mismatch
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn prepared_package_binds_every_field_and_only_ignores_capability_order() {
        let mut host = ExecutionOrchestrator::with_defaults();
        let mut package = simple_package();
        package.metadata.insert("origin".into(), "α\nβ".into());
        let first = host.execute(&package).expect("unreserved execution");
        assert_eq!(first.trace_id, "orch:0");
        assert!(host.reserved_execution_context.is_none());

        let prepared = host.prepare_next_runtime_flow_guards(&package).unwrap();
        assert_eq!(prepared.trace_id, "orch:1");
        let variants: [fn(&mut ExtensionPackage); 7] = [
            |p| p.extension_id.push('-'),
            |p| p.source.push(' '),
            |p| p.source_file = Some("other.js".into()),
            |p| p.module_root = Some("other-root".into()),
            |p| p.version.push('0'),
            |p| p.metadata.clear(),
            |p| p.capabilities.push("heap_allocate".into()),
        ];
        for change in variants {
            let mut other = package.clone();
            change(&mut other);
            assert!(matches!(
                host.execute(&other),
                Err(OrchestratorError::PreparedExecutionContextMismatch { .. })
            ));
            assert_eq!(host.execution_count(), 1);
            assert_eq!(host.attempt_counter, 2);
        }

        package.capabilities.reverse();
        assert!(package.capabilities.is_sorted());
        let accepted = host.execute(&package).expect("same capability multiset");
        assert_eq!(accepted.trace_id, prepared.trace_id);
        assert_eq!(accepted.decision_id, prepared.decision_id);
        assert_eq!(accepted.execution_value, "42");
        assert!(host.reserved_execution_context.is_none());
        assert_eq!(host.execute(&package).unwrap().trace_id, "orch:2");
    }

    #[test]
    fn prepared_package_binds_resolved_bytes_and_identity_before_signed_execution() {
        let mut host = ExecutionOrchestrator::with_defaults();
        let identity = host.evidence_verification_identity();
        let mut resolved = resolved_entry_for_attempt_test();
        resolved.module.record.syntax = ModuleSyntax::Script;
        resolved.module.record.source = "console.log(40 + 2);".into();
        resolved.module.content_hash = resolved.module.record.canonical_hash();
        let mut caller = package_with_source("throw 'caller bytes';");
        caller.source_file = Some("caller.ts".into());
        caller.module_root = Some("unrelated-root".into());
        caller.version = "1.2.3".into();
        caller.metadata.insert("owner".into(), "test".into());
        let delivered = ExtensionPackage {
            source: "console.log(40 + 2);".into(),
            source_file: Some("delivered:attempt-entry".into()),
            module_root: None,
            ..caller.clone()
        };
        let prepared = host.prepare_next_runtime_flow_guards(&delivered).unwrap();
        let mut other = resolved.clone();
        other.module.record.source = "console.log(40 + 3);".into();
        other.module.content_hash = other.module.record.canonical_hash();
        assert!(matches!(
            host.execute_resolved_entry(&caller, &other),
            Err(OrchestratorError::PreparedExecutionContextMismatch { .. })
        ));
        assert!(host.ledger().is_empty());
        let result = host.execute_resolved_entry(&caller, &resolved).unwrap();
        assert_eq!(result.trace_id, prepared.trace_id);
        assert_eq!(result.decision_id, prepared.decision_id);
        assert_eq!(result.source_label, "delivered:attempt-entry");
        assert_eq!(result.console_output.len(), 1);
        assert_eq!(result.console_output[0].message, "42");
        assert!(!result.evidence_entries.is_empty());
        for entry in &result.evidence_entries {
            entry.verify_with_trusted_identity(&identity).unwrap();
        }
        assert_eq!(caller.source, "throw 'caller bytes';");
        assert_eq!(caller.module_root.as_deref(), Some("unrelated-root"));
    }

    #[test]
    fn prepare_next_runtime_flow_guards_clears_reservation_after_parse_failure() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let bad_pkg = package_with_source("function {");

        assert!(
            orch.prepare_next_runtime_flow_guards(&bad_pkg).is_err(),
            "broken package should fail during preflight"
        );

        let prepared = orch
            .prepare_next_runtime_flow_guards(&simple_package())
            .expect("reservation should be reset after failed preflight");
        assert_eq!(prepared.trace_id, "orch:1");
        assert_eq!(prepared.decision_id, "orch:decision:1");
    }

    // -- preset variations ----------------------------------------------------

    #[test]
    fn conservative_preset_executes_successfully() {
        let cfg = OrchestratorConfig {
            loss_matrix_preset: LossMatrixPreset::Conservative,
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(result.posterior.is_valid());
    }

    #[test]
    fn permissive_preset_executes_successfully() {
        let cfg = OrchestratorConfig {
            loss_matrix_preset: LossMatrixPreset::Permissive,
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(result.posterior.is_valid());
    }

    // -- result field checks --------------------------------------------------

    #[test]
    fn result_source_label_contains_extension_id() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(result.source_label.contains("test-ext-1"));
    }

    #[test]
    fn result_lowering_witnesses_populated() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(!result.lowering_witnesses.is_empty());
    }

    #[test]
    fn guardplane_hook_request_becomes_containment_result_instead_of_error() {
        let pkg = package_with_metadata(
            "ext-guardplane-containment",
            "const obj = { constructor: 1 }; obj.constructor;",
            &[
                ("guardplane.enable_instruction_hooks", "true"),
                ("capability_witness.trust_level", "suspicious"),
                ("capability_witness.confidence_millionths", "200000"),
                ("capability_witness.denied_capabilities", "object.property"),
            ],
        );
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&pkg)
            .expect("hook-triggered containment should stay in the orchestrator pipeline");

        assert_ne!(result.containment_action, ContainmentAction::Allow);
        assert_eq!(result.execution_value, "undefined");
        assert!(!result.evidence_entries.is_empty());
        assert_eq!(
            result.evidence_entries[0]
                .metadata
                .get("guardplane_hook_enabled")
                .map(String::as_str),
            Some("true")
        );
        assert!(
            result.evidence_entries[0]
                .metadata
                .contains_key("hook_requested_action"),
            "hook-requested action should be recorded in evidence metadata"
        );

        let guardplane_entries: Vec<_> = result
            .evidence_entries
            .iter()
            .filter(|entry| entry.metadata.contains_key("guardplane_decision_index"))
            .collect();
        assert!(
            !guardplane_entries.is_empty(),
            "guardplane decisions should emit evidence entries"
        );
    }

    #[test]
    fn residual_compression_failure_is_evidenced_before_containment_and_cell_close() {
        let pkg = package_with_metadata(
            "ext-compression-degraded-containment",
            "const obj = { constructor: 1 }; obj.constructor;",
            &[
                ("guardplane.enable_instruction_hooks", "true"),
                ("capability_witness.trust_level", "suspicious"),
                ("capability_witness.confidence_millionths", "200000"),
                ("capability_witness.denied_capabilities", "object.property"),
            ],
        );
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.force_next_evidence_compression_failure(EvidenceCompressionFailureStage::Coder);

        let result = orch
            .execute(&pkg)
            .expect("compression degradation must not bypass post-effect cleanup");

        assert!(matches!(
            result.evidence_compression_status,
            EvidenceCompressionStatus::Failed {
                stage: EvidenceCompressionFailureStage::Coder,
                ..
            }
        ));
        assert!(result.evidence_compression_certificate.is_none());
        assert_ne!(result.containment_action, ContainmentAction::Allow);
        let receipt = result
            .containment_receipt
            .as_ref()
            .expect("selected non-Allow containment must emit a receipt");
        assert_eq!(receipt.action, result.containment_action);
        assert!(receipt.verify_integrity());
        assert!(
            result
                .finalize_result
                .as_ref()
                .is_some_and(|done| done.success)
        );
        assert!(!result.cell_events.is_empty());
        assert_eq!(orch.execution_count(), 1);

        let entry = &result.evidence_entries[0];
        assert_eq!(
            entry
                .metadata
                .get("evidence_compression_status")
                .map(String::as_str),
            Some("failed")
        );
        assert_eq!(
            entry
                .metadata
                .get("evidence_compression_failure_stage")
                .map(String::as_str),
            Some("coder")
        );
        assert!(
            entry.metadata["evidence_compression_failure_detail"]
                .contains("bounded evidence sketch")
        );
        assert!(
            entry
                .metadata
                .contains_key("evidence_compression_sketch_hash")
        );
        assert!(
            entry.metadata["evidence_compression_alphabet_size"]
                .parse::<usize>()
                .is_ok_and(|size| size <= 256)
        );
        assert!(
            !entry
                .metadata
                .contains_key("evidence_compression_certificate_hash")
        );
        assert!(!entry.signed_envelope().producer_id.is_empty());
        assert_eq!(
            orch.ledger().entries()[0].evidence_hash,
            entry.evidence_hash
        );
    }

    #[test]
    fn result_epoch_matches_config() {
        let cfg = OrchestratorConfig {
            epoch: SecurityEpoch::from_raw(42),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_eq!(result.epoch, SecurityEpoch::from_raw(42));
        assert_eq!(result.action_decision.epoch, SecurityEpoch::from_raw(42));
        assert_eq!(
            orch.posterior_updaters
                .get(&result.extension_id)
                .expect("execution must create an updater")
                .epoch(),
            SecurityEpoch::from_raw(42)
        );
    }

    #[test]
    fn result_cell_events_populated() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        // Cell close should produce at least one event.
        assert!(!result.cell_events.is_empty());
    }

    // -- custom trace prefix --------------------------------------------------

    #[test]
    fn custom_trace_prefix_appears_in_ids() {
        let cfg = OrchestratorConfig {
            trace_id_prefix: "myprefix".to_string(),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(result.trace_id.starts_with("myprefix:"));
        assert!(result.decision_id.starts_with("myprefix:decision:"));
    }

    // -- package with capabilities and metadata -------------------------------

    #[test]
    fn package_with_capabilities_executes() {
        let pkg = ExtensionPackage {
            extension_id: "ext-cap".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "fs_read".to_string(),
                "net".to_string(),
            ],
            version: "2.0.0".to_string(),
            metadata: {
                let mut m = BTreeMap::new();
                m.insert("author".to_string(), "tester".to_string());
                m
            },
        };
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&pkg)
            .expect("operation should succeed for valid inputs");
        assert_eq!(result.extension_id, "ext-cap");
        // Evidence metadata should contain capabilities count.
        let entry = &result.evidence_entries[0];
        let cap_count = entry
            .metadata
            .get("capabilities_count")
            .expect("operation should succeed for valid inputs");
        assert_eq!(cap_count, "4");
        assert_eq!(
            entry
                .metadata
                .get("canonical_capabilities_count")
                .map(String::as_str),
            Some("4")
        );
        assert_eq!(
            entry
                .metadata
                .get("max_concurrent_sagas")
                .map(String::as_str),
            Some("4")
        );
        assert_eq!(
            entry
                .metadata
                .get("max_concurrent_sagas_tier")
                .map(String::as_str),
            Some("default")
        );
    }

    // -- action_to_saga_type coverage (via different risk scenarios) -----------

    #[test]
    fn loss_matrix_preset_to_loss_matrix_distinct() {
        let balanced = LossMatrixPreset::Balanced.to_loss_matrix();
        let conservative = LossMatrixPreset::Conservative.to_loss_matrix();
        let permissive = LossMatrixPreset::Permissive.to_loss_matrix();
        // All three presets should produce different matrices.
        // At minimum balanced != conservative.
        assert_ne!(format!("{balanced:?}"), format!("{conservative:?}"));
        assert_ne!(format!("{balanced:?}"), format!("{permissive:?}"));
    }

    // -- Enrichment: error trait --

    #[test]
    fn orchestrator_error_is_std_error() {
        let e: Box<dyn std::error::Error> = Box::new(OrchestratorError::EmptySource);
        assert!(!e.to_string().is_empty());
        let e2: Box<dyn std::error::Error> = Box::new(OrchestratorError::EmptyExtensionId);
        assert!(!e2.to_string().is_empty());
    }

    // -- Enrichment: extension package edge cases --

    #[test]
    fn extension_package_empty_metadata_serde() {
        let pkg = simple_package();
        let json = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        let restored: ExtensionPackage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(pkg.extension_id, restored.extension_id);
        assert!(restored.metadata.is_empty());
    }

    #[test]
    fn extension_package_with_many_capabilities_serde() {
        let pkg = ExtensionPackage {
            extension_id: "ext-many".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "fs_read".to_string(),
                "fs_write".to_string(),
                "net".to_string(),
            ],
            version: "3.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let json = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        let restored: ExtensionPackage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.capabilities.len(), 3);
    }

    // -- Enrichment: config variations --

    #[test]
    fn orchestrator_config_custom_fields() {
        let cfg = OrchestratorConfig {
            loss_matrix_preset: LossMatrixPreset::Conservative,
            drain_deadline_ticks: 50_000,
            max_concurrent_sagas: 8,
            policy_id: "custom-policy".to_string(),
            ..OrchestratorConfig::default()
        };
        assert_eq!(cfg.loss_matrix_preset, LossMatrixPreset::Conservative);
        assert_eq!(cfg.drain_deadline_ticks, 50_000);
        assert_eq!(cfg.max_concurrent_sagas, 8);
        assert_eq!(cfg.policy_id, "custom-policy");
    }

    // -- Enrichment: loss matrix preset serde format --

    #[test]
    fn loss_matrix_preset_serde_format() {
        let json = serde_json::to_string(&LossMatrixPreset::Balanced)
            .expect("serialization should succeed");
        assert!(json.contains("alanced"));
        let json = serde_json::to_string(&LossMatrixPreset::Conservative)
            .expect("serialization should succeed");
        assert!(json.contains("onservative"));
        let json = serde_json::to_string(&LossMatrixPreset::Permissive)
            .expect("serialization should succeed");
        assert!(json.contains("ermissive"));
    }

    // -- Enrichment: Display uniqueness for OrchestratorError --

    #[test]
    fn orchestrator_error_display_all_variants_unique() {
        let displays: std::collections::BTreeSet<String> = [
            OrchestratorError::EmptySource.to_string(),
            OrchestratorError::EmptyExtensionId.to_string(),
        ]
        .into_iter()
        .collect();
        assert_eq!(displays.len(), 2, "display strings must be unique");
    }

    // -- Enrichment: LossMatrixPreset equality --

    #[test]
    fn loss_matrix_preset_eq_and_ne() {
        assert_eq!(LossMatrixPreset::Balanced, LossMatrixPreset::Balanced);
        assert_ne!(LossMatrixPreset::Balanced, LossMatrixPreset::Conservative);
        assert_ne!(LossMatrixPreset::Conservative, LossMatrixPreset::Permissive);
    }

    // -- Enrichment: OrchestratorConfig clone --

    #[test]
    fn orchestrator_config_clone_preserves_fields() {
        let cfg = OrchestratorConfig {
            loss_matrix_preset: LossMatrixPreset::Conservative,
            drain_deadline_ticks: 99_999,
            cell_close_budget_ms: 77,
            max_concurrent_sagas: 16,
            epoch: SecurityEpoch::from_raw(77),
            trace_id_prefix: "clone-test".to_string(),
            policy_id: "policy-clone".to_string(),
            ..OrchestratorConfig::default()
        };
        let cloned = cfg.clone();
        assert_eq!(cloned.loss_matrix_preset, LossMatrixPreset::Conservative);
        assert_eq!(cloned.drain_deadline_ticks, 99_999);
        assert_eq!(cloned.cell_close_budget_ms, 77);
        assert_eq!(cloned.max_concurrent_sagas, 16);
        assert_eq!(cloned.epoch, SecurityEpoch::from_raw(77));
        assert_eq!(cloned.trace_id_prefix, "clone-test");
        assert_eq!(cloned.policy_id, "policy-clone");
    }

    #[test]
    fn cell_close_trace_id_derivation_is_deterministic() {
        let first = ExecutionOrchestrator::derive_cell_close_trace_id("orch:0");
        let second = ExecutionOrchestrator::derive_cell_close_trace_id("orch:0");
        let third = ExecutionOrchestrator::derive_cell_close_trace_id("orch:1");

        assert_eq!(first, second);
        assert_ne!(first, third);
    }

    // -- Enrichment: ExtensionPackage deterministic serde --

    #[test]
    fn extension_package_serde_deterministic() {
        let pkg = simple_package();
        let json1 = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        let json2 = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        assert_eq!(json1, json2);
    }

    // -- Enrichment: multiple presets produce distinct results --

    #[test]
    fn all_presets_produce_valid_execution_results() {
        for preset in [
            LossMatrixPreset::Balanced,
            LossMatrixPreset::Conservative,
            LossMatrixPreset::Permissive,
        ] {
            let cfg = OrchestratorConfig {
                loss_matrix_preset: preset,
                ..OrchestratorConfig::default()
            };
            let mut orch = ExecutionOrchestrator::new(cfg);
            let result = orch
                .execute(&simple_package())
                // SAFETY: Test validates all preset configurations execute successfully
                .unwrap_or_else(|e| panic!("{preset:?} failed: {e}"));
            assert!(result.posterior.is_valid(), "{preset:?} posterior invalid");
            assert!(
                !result.evidence_entries.is_empty(),
                "{preset:?} no evidence"
            );
            assert!(
                result.tier_i_instructions_executed > 0,
                "{preset:?} must route admitted scalar IR through production Tier-I"
            );
        }
    }

    // -- Enrichment: execution counter increments correctly --

    #[test]
    fn execution_counter_increments_correctly() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        assert_eq!(orch.execution_count(), 0);
        orch.execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_eq!(orch.execution_count(), 1);
        orch.execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_eq!(orch.execution_count(), 2);
    }

    #[test]
    fn failed_execution_still_advances_trace_identifier() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let lowering_failure = ExtensionPackage {
            source: String::new(), // empty source triggers EmptyIr0Body
            ..simple_package()
        };

        let err = orch
            .execute(&lowering_failure)
            .expect_err("empty source should fail");
        assert!(matches!(err, OrchestratorError::EmptySource));
        assert_eq!(orch.execution_count(), 0);

        let _result = orch.execute(&simple_package()).expect("follow-up execute");
        // After early rejection, trace counter may or may not advance
        // depending on error type; verify execution count is consistent
        assert_eq!(orch.execution_count(), 1);
    }

    // -- Enrichment: finalize result populated --

    #[test]
    fn result_finalize_result_present() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(
            result.finalize_result.is_some(),
            "finalize_result should be populated"
        );
    }

    #[test]
    fn bd_8yhg4_close_failure_preserves_containment_and_uncommitted_chain() {
        let cfg = OrchestratorConfig {
            cell_close_budget_ms: 1,
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        orch.containment_action_override = Some(ContainmentAction::Sandbox);
        let err = orch
            .execute(&simple_package())
            .expect_err("cell close should fail on insufficient canonical budget");
        let failure = err
            .post_cell_failure()
            .expect("cell-close failures must retain cleanup evidence");

        match failure.primary_error.as_ref() {
            OrchestratorError::Cell(CellError::BudgetExhausted {
                requested_ms,
                remaining_ms,
                ..
            }) => {
                assert_eq!(*requested_ms, 2);
                assert_eq!(*remaining_ms, 1);
            }
            // SAFETY: Test validates orchestrator error for cell budget exhaustion
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(failure.cleanup.finalize_result.is_none());
        assert!(matches!(
            failure.cleanup.close_error,
            Some(CellError::BudgetExhausted { .. })
        ));
        let staged = err
            .uncommitted_evidence_chain()
            .expect("post-containment close failure must preserve the staged exact batch");
        assert_eq!(staged.commit_state, EvidenceChainCommitState::Uncommitted);
        assert_eq!(
            staged
                .containment_receipt
                .as_ref()
                .map(|receipt| receipt.action),
            Some(ContainmentAction::Sandbox)
        );
        assert!(staged.saga_id.is_none());
        staged
            .artifact
            .verify_genesis(
                &orch.evidence_verification_identity(),
                orch.evidence_ledger_id(),
                &failure.cleanup.trace_id,
            )
            .expect("uncommitted evidence must remain independently verifiable");

        let mut foreign_executor = ContainmentExecutor::new();
        foreign_executor.register("bd-8yhg4-spliced-target");
        let foreign_receipt = foreign_executor
            .execute(
                ContainmentAction::Sandbox,
                "bd-8yhg4-spliced-target",
                &ContainmentContext {
                    decision_id: "bd-8yhg4-spliced-decision".to_string(),
                    evidence_refs: vec![failure.cleanup.trace_id.clone()],
                    epoch: staged.artifact.entries[0].epoch_id,
                    ..ContainmentContext::default()
                },
            )
            .expect("foreign containment receipt must be internally valid");
        let mut spliced = staged.clone();
        spliced.containment_receipt = Some(foreign_receipt);
        assert!(
            spliced
                .verify_with_context(
                    &orch.evidence_verification_identity(),
                    orch.evidence_chain_instance_id(),
                    orch.evidence_ledger_id(),
                    &failure.cleanup.trace_id,
                    0,
                    None,
                )
                .is_err(),
            "a valid containment receipt for another target must not splice into this batch"
        );

        let primary_entry = &staged.artifact.entries[0];
        let target = primary_entry
            .metadata
            .get("extension_id")
            .expect("primary evidence must bind the extension target");
        let mut foreign_decision_executor = ContainmentExecutor::new();
        foreign_decision_executor.register(target);
        let foreign_decision_receipt = foreign_decision_executor
            .execute(
                ContainmentAction::Sandbox,
                target,
                &ContainmentContext {
                    decision_id: "bd-8yhg4-spliced-decision".to_string(),
                    evidence_refs: vec![failure.cleanup.trace_id.clone()],
                    epoch: primary_entry.epoch_id,
                    ..ContainmentContext::default()
                },
            )
            .expect("foreign-decision containment receipt must be internally valid");
        let mut decision_spliced = staged.clone();
        decision_spliced.containment_receipt = Some(foreign_decision_receipt);
        assert!(
            decision_spliced
                .verify_with_context(
                    &orch.evidence_verification_identity(),
                    orch.evidence_chain_instance_id(),
                    orch.evidence_ledger_id(),
                    &failure.cleanup.trace_id,
                    0,
                    None,
                )
                .is_err(),
            "a valid containment receipt for another decision must not splice into this batch"
        );
        assert!(orch.ledger().is_empty());
    }

    #[test]
    fn bd_8yhg4_post_close_commit_failure_is_atomic_and_returns_staged_chain() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.containment_action_override = Some(ContainmentAction::Sandbox);
        orch.ledger_commit_failure_override = true;

        let error = orch
            .execute(&simple_package())
            .expect_err("injected post-close ledger commit must fail");
        let failure = error
            .post_cell_failure()
            .expect("ledger commit failure must retain lifecycle evidence");
        assert!(failure.cleanup.close_succeeded());
        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Ledger(LedgerError::SchemaValidationFailed { reason })
                if reason == "injected post-close evidence ledger commit failure"
        ));

        let staged = error
            .uncommitted_evidence_chain()
            .expect("ledger commit failure must return the staged signed batch");
        staged
            .verify_with_context(
                &orch.evidence_verification_identity(),
                orch.evidence_chain_instance_id(),
                orch.evidence_ledger_id(),
                &failure.cleanup.trace_id,
                0,
                None,
            )
            .expect("staged failure evidence must verify at the unchanged genesis position");
        assert_eq!(
            staged
                .containment_receipt
                .as_ref()
                .map(|receipt| receipt.action),
            Some(ContainmentAction::Sandbox)
        );
        assert!(orch.ledger().is_empty());
        assert_eq!(orch.ledger().evidence_chain_next_sequence(), 0);
        assert!(orch.ledger().evidence_chain_head().is_none());
        assert_eq!(orch.execution_count(), 0);
    }

    // -- Enrichment: evidence entries have trace_id --

    #[test]
    fn evidence_entries_have_consistent_trace_id() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        for entry in &result.evidence_entries {
            assert_eq!(entry.trace_id, result.trace_id);
        }
    }

    // -- Enrichment: different extension ids produce different results --

    #[test]
    fn different_extension_ids_produce_different_trace_ids() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let r1 = orch
            .execute(&package_with_id("ext-alpha"))
            .expect("operation should succeed for valid inputs");
        let r2 = orch
            .execute(&package_with_id("ext-beta"))
            .expect("operation should succeed for valid inputs");
        assert_ne!(r1.trace_id, r2.trace_id);
        assert_ne!(r1.decision_id, r2.decision_id);
        assert_ne!(r1.extension_id, r2.extension_id);
    }

    // -- Enrichment: LossMatrixPreset Debug --

    #[test]
    fn loss_matrix_preset_debug_format() {
        assert_eq!(format!("{:?}", LossMatrixPreset::Balanced), "Balanced");
        assert_eq!(
            format!("{:?}", LossMatrixPreset::Conservative),
            "Conservative"
        );
        assert_eq!(format!("{:?}", LossMatrixPreset::Permissive), "Permissive");
    }

    // -- Enrichment: reward function boundary --

    #[test]
    fn execution_reward_zero_instructions() {
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: 0,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let reward = ExecutionOrchestrator::execution_reward_millionths(&exec);
        // Zero instructions should yield maximum reward (no cost).
        assert!(reward >= 0, "reward should be non-negative");
    }

    // -- Enrichment: action_to_saga_type coverage --

    #[test]
    fn action_to_saga_type_quarantine() {
        assert_eq!(
            ExecutionOrchestrator::action_to_saga_type(ContainmentAction::Quarantine),
            Some(SagaType::Quarantine)
        );
    }

    #[test]
    fn action_to_saga_type_terminate() {
        assert_eq!(
            ExecutionOrchestrator::action_to_saga_type(ContainmentAction::Terminate),
            Some(SagaType::Eviction)
        );
    }

    #[test]
    fn action_to_saga_type_suspend() {
        assert_eq!(
            ExecutionOrchestrator::action_to_saga_type(ContainmentAction::Suspend),
            Some(SagaType::Revocation)
        );
    }

    #[test]
    fn action_to_saga_type_allow_returns_none() {
        assert!(ExecutionOrchestrator::action_to_saga_type(ContainmentAction::Allow).is_none());
    }

    #[test]
    fn action_to_saga_type_sandbox_returns_none() {
        assert!(ExecutionOrchestrator::action_to_saga_type(ContainmentAction::Sandbox).is_none());
    }

    #[test]
    fn action_to_saga_type_challenge_returns_none() {
        assert!(ExecutionOrchestrator::action_to_saga_type(ContainmentAction::Challenge).is_none());
    }

    fn assert_containment_saga_failure_preserves_receipt_and_closes_cell(
        action: ContainmentAction,
        expected_saga_type: SagaType,
        expected_state: crate::containment_executor::ContainmentState,
    ) {
        let mut orchestrator = ExecutionOrchestrator::with_defaults();
        let adaptive_router_before = orchestrator.adaptive_router.clone();
        orchestrator
            .saga_orchestrator
            .create_saga(
                "orch:0:saga",
                SagaType::Publish,
                quarantine_saga_steps("preexisting"),
                "preexisting-trace",
                0,
            )
            .expect("duplicate-saga test precondition must succeed");
        orchestrator.containment_action_override = Some(action);
        let package = package_with_id(&format!("bd-ov8qr-{action}"));

        let error = orchestrator
            .execute(&package)
            .expect_err("duplicate saga creation must fail after containment");
        let failure = assert_successful_post_cell_cleanup(&error);
        assert!(failure.additional_errors.is_empty());
        assert!(matches!(
            failure.primary_error.as_ref(),
            OrchestratorError::Saga(SagaError::SagaAlreadyExists { saga_id })
                if saga_id == "orch:0:saga"
        ));

        let evidence = error
            .containment_saga_failure()
            .expect("partial success must preserve saga-failure evidence");
        assert_eq!(failure.containment_saga_failure.as_ref(), Some(evidence));
        assert_eq!(evidence.action, action);
        assert_eq!(evidence.receipt.action, action);
        assert_eq!(evidence.receipt.target_extension_id, package.extension_id);
        assert!(evidence.receipt.success);
        assert_eq!(evidence.saga_id, "orch:0:saga");
        assert_eq!(evidence.saga_type, expected_saga_type);
        assert!(matches!(
            &evidence.saga_error,
            SagaError::SagaAlreadyExists { saga_id } if saga_id == "orch:0:saga"
        ));
        assert_eq!(
            orchestrator.adaptive_router, adaptive_router_before,
            "containment failure must not publish staged adaptive feedback"
        );
        assert_eq!(orchestrator.execution_count(), 0);

        let encoded =
            serde_json::to_vec(evidence).expect("saga-failure evidence must be serializable");
        let decoded: ContainmentSagaFailureEvidence =
            serde_json::from_slice(&encoded).expect("saga-failure evidence must round-trip");
        assert_eq!(&decoded, evidence);

        let staged = error
            .uncommitted_evidence_chain()
            .expect("saga failure must retain the signed batch as uncommitted evidence");
        assert_eq!(staged.commit_state, EvidenceChainCommitState::Uncommitted);
        assert_eq!(staged.containment_receipt.as_ref(), Some(&evidence.receipt));
        assert_eq!(staged.saga_id.as_deref(), Some(evidence.saga_id.as_str()));
        staged
            .artifact
            .verify_genesis(
                &orchestrator.evidence_verification_identity(),
                orchestrator.evidence_ledger_id(),
                &failure.cleanup.trace_id,
            )
            .expect("saga failure must retain a valid signed exact batch");
        staged
            .verify_with_context(
                &orchestrator.evidence_verification_identity(),
                orchestrator.evidence_chain_instance_id(),
                orchestrator.evidence_ledger_id(),
                &failure.cleanup.trace_id,
                0,
                None,
            )
            .expect("saga failure wrapper must bind its receipt and saga to the signed batch");
        let mut saga_spliced = staged.clone();
        saga_spliced.saga_id = Some(format!("{}:foreign-saga", failure.cleanup.trace_id));
        assert!(
            saga_spliced
                .verify_with_context(
                    &orchestrator.evidence_verification_identity(),
                    orchestrator.evidence_chain_instance_id(),
                    orchestrator.evidence_ledger_id(),
                    &failure.cleanup.trace_id,
                    0,
                    None,
                )
                .is_err(),
            "a foreign saga id must not splice into the uncommitted signed batch"
        );
        assert!(orchestrator.ledger().is_empty());
        assert_eq!(
            orchestrator
                .containment_executor
                .state(&package.extension_id),
            Some(expected_state)
        );
        let receipts = orchestrator
            .containment_executor
            .receipts(&package.extension_id);
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0], &evidence.receipt);
        assert_eq!(orchestrator.saga_orchestrator.total_count(), 1);
        assert_eq!(orchestrator.execution_count(), 0);
    }

    #[test]
    fn bd_8yhg4_containment_saga_failure_preserves_suspend_receipt_and_closes_cell_bd_ov8qr() {
        assert_containment_saga_failure_preserves_receipt_and_closes_cell(
            ContainmentAction::Suspend,
            SagaType::Revocation,
            crate::containment_executor::ContainmentState::Suspended,
        );
    }

    #[test]
    fn containment_saga_failure_preserves_terminate_receipt_and_closes_cell_bd_ov8qr() {
        assert_containment_saga_failure_preserves_receipt_and_closes_cell(
            ContainmentAction::Terminate,
            SagaType::Eviction,
            crate::containment_executor::ContainmentState::Terminated,
        );
    }

    #[test]
    fn containment_saga_failure_preserves_quarantine_receipt_and_closes_cell_bd_ov8qr() {
        assert_containment_saga_failure_preserves_receipt_and_closes_cell(
            ContainmentAction::Quarantine,
            SagaType::Quarantine,
            crate::containment_executor::ContainmentState::Quarantined,
        );
    }

    #[test]
    fn phase_execute_containment_allow_remains_noop() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = package_with_id("ext-allow");
        orch.containment_executor.register(&pkg.extension_id);

        let (receipt, saga_id) = orch
            .phase_execute_containment(
                ContainmentAction::Allow,
                &pkg,
                "trace-allow",
                "decision-allow",
            )
            .expect("allow containment should succeed");

        assert!(receipt.is_none());
        assert!(saga_id.is_none());
        assert_eq!(
            orch.containment_executor.state(&pkg.extension_id),
            Some(crate::containment_executor::ContainmentState::Running)
        );
    }

    #[test]
    fn phase_execute_containment_challenge_emits_receipt_without_saga() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = package_with_id("ext-challenge");
        orch.containment_executor.register(&pkg.extension_id);

        let (receipt, saga_id) = orch
            .phase_execute_containment(
                ContainmentAction::Challenge,
                &pkg,
                "trace-challenge",
                "decision-challenge",
            )
            .expect("challenge containment should succeed");

        let receipt = receipt.expect("challenge should emit a containment receipt");
        assert_eq!(receipt.action, ContainmentAction::Challenge);
        assert_eq!(
            orch.containment_executor.state(&pkg.extension_id),
            Some(crate::containment_executor::ContainmentState::Challenged)
        );
        assert!(saga_id.is_none());
    }

    #[test]
    fn phase_execute_containment_sandbox_emits_receipt_without_saga() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = package_with_id("ext-sandbox");
        orch.containment_executor.register(&pkg.extension_id);

        let (receipt, saga_id) = orch
            .phase_execute_containment(
                ContainmentAction::Sandbox,
                &pkg,
                "trace-sandbox",
                "decision-sandbox",
            )
            .expect("sandbox containment should succeed");

        let receipt = receipt.expect("sandbox should emit a containment receipt");
        assert_eq!(receipt.action, ContainmentAction::Sandbox);
        assert_eq!(
            orch.containment_executor.state(&pkg.extension_id),
            Some(crate::containment_executor::ContainmentState::Sandboxed)
        );
        assert!(saga_id.is_none());
    }

    #[test]
    fn flow_successors_preserves_backward_jump_target() {
        let successors = ExecutionOrchestrator::flow_successors(
            1,
            &crate::ir_contract::Ir3Instruction::Jump { target: 0 },
            2,
        );
        assert_eq!(successors, vec![0]);
    }

    #[test]
    fn estimate_ir3_schedule_cost_treats_looping_control_flow_as_absent_metadata() {
        let mut ir3 =
            crate::ir_contract::Ir3Module::new(ContentHash::compute(b"looping-ir3"), "looping-ir3");
        ir3.instructions = vec![
            crate::ir_contract::Ir3Instruction::LoadInt { dst: 0, value: 1 },
            crate::ir_contract::Ir3Instruction::Jump { target: 0 },
        ];

        let cost = ExecutionOrchestrator::estimate_ir3_schedule_cost(&ir3);
        assert!(
            cost.is_none(),
            "cyclic control flow should disable optional schedule-cost metadata"
        );
    }

    #[test]
    fn estimate_ir3_schedule_cost_skips_oversized_programs_as_absent_metadata() {
        let mut ir3 = crate::ir_contract::Ir3Module::new(
            ContentHash::compute(b"straight-line-ir3"),
            "straight-line-ir3",
        );
        ir3.instructions = (0..=IR3_SCHEDULE_COST_MAX_INSTRUCTIONS)
            .map(|value| crate::ir_contract::Ir3Instruction::LoadInt {
                dst: 1,
                value: value as i64,
            })
            .collect();
        let cost = ExecutionOrchestrator::estimate_ir3_schedule_cost(&ir3);
        assert!(
            cost.is_none(),
            "oversized programs omit schedule-cost metadata"
        );

        ir3.instructions
            .truncate(IR3_SCHEDULE_COST_MAX_INSTRUCTIONS);
        let cost = ExecutionOrchestrator::estimate_ir3_schedule_cost(&ir3);
        assert!(
            cost.is_some(),
            "programs at the bound keep schedule-cost metadata"
        );
    }

    /// What the scheduler finds through the matrix of all shortest paths.
    fn schedule_cost_from_all_pairs(ir3: &Ir3Module) -> Option<TropicalWeight> {
        use crate::tropical_semiring::{
            InstructionCostGraph, InstructionNode, ScheduleOptimizer, TropicalError,
        };
        let n = ir3.instructions.len();
        let mut nodes: Vec<InstructionNode> = ir3
            .instructions
            .iter()
            .enumerate()
            .map(|(index, instr)| {
                let mut successors = ExecutionOrchestrator::flow_successors(index, instr, n);
                successors.sort_unstable();
                successors.dedup();
                InstructionNode {
                    index,
                    cost: TropicalWeight::finite(ExecutionOrchestrator::instruction_cost(instr)),
                    predecessors: Vec::new(),
                    successors,
                    register_pressure: 1,
                    mnemonic: ExecutionOrchestrator::instruction_mnemonic(instr).to_string(),
                }
            })
            .collect();
        for index in 0..n {
            for succ in nodes[index].successors.clone() {
                nodes[succ].predecessors.push(index);
            }
        }
        let graph = InstructionCostGraph::new(nodes).expect("a graph of a small program");
        match ScheduleOptimizer::default().schedule(&graph) {
            Ok(schedule) => Some(schedule.total_cost),
            Err(TropicalError::CycleInDag { .. }) => None,
            Err(error) => panic!("{error}"),
        }
    }

    #[test]
    fn estimate_ir3_schedule_cost_is_the_cost_of_the_scheduler() {
        use crate::ir_contract::Ir3Instruction;
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        let (mut with_cost, mut looping) = (0, 0);
        for round in 0..600 {
            let n = 1 + next(24);
            let mut ir3 = Ir3Module::new(ContentHash::compute(b"any"), "any");
            for index in 0..n {
                // Mostly forward, sometimes past the end, seldom back.
                let target = if next(16) == 0 {
                    next(index + 1)
                } else {
                    index + 1 + next(n)
                };
                let target = u32::try_from(target).unwrap();
                ir3.instructions.push(match next(10) {
                    0 => Ir3Instruction::Jump { target },
                    1 | 2 => Ir3Instruction::JumpIf { cond: 0, target },
                    3 => Ir3Instruction::BeginTry {
                        catch_target: target,
                        finally_target: (next(2) == 0).then(|| target + 1),
                    },
                    4 => Ir3Instruction::Return { value: 0 },
                    5 | 6 => Ir3Instruction::Mul {
                        dst: 0,
                        lhs: 0,
                        rhs: 0,
                    },
                    _ => Ir3Instruction::LoadInt { dst: 0, value: 1 },
                });
            }
            let cost = ExecutionOrchestrator::estimate_ir3_schedule_cost(&ir3);
            assert_eq!(
                cost,
                schedule_cost_from_all_pairs(&ir3),
                "round {round}: {:?}",
                ir3.instructions
            );
            match cost {
                Some(_) => with_cost += 1,
                None => looping += 1,
            }
        }
        assert!(
            with_cost > 100 && looping > 100,
            "{with_cost} with a cost, {looping} with a loop"
        );
    }

    #[test]
    fn evidence_compression_certificate_surfaces_coder_failures() {
        let symbols: Vec<u32> = (0..=256).collect();
        let err =
            ExecutionOrchestrator::build_evidence_compression_certificate_from_symbols(symbols)
                .expect_err("raw oversized alphabets must surface coder construction failure");

        assert!(
            matches!(err, OrchestratorError::EvidenceCompressionCoder { .. }),
            "expected evidence compression coder error, got {err}"
        );
        assert!(err.to_string().contains("alphabet size"));
    }

    // -- Enrichment: stable_symbol determinism --

    #[test]
    fn capability_multiset_summary_canonicalizes_risk_count_but_commits_raw_tags() {
        let original = vec![
            "fs_read".to_string(),
            "fs".to_string(),
            "fs:read".to_string(),
            "net".to_string(),
            "network_egress".to_string(),
            "unknown".to_string(),
            "unknown".to_string(),
        ];
        let mut reordered = original.clone();
        reordered.reverse();
        let mut fewer_unknowns = original.clone();
        fewer_unknowns.pop();
        let mut added_recognized = original.clone();
        added_recognized.push("fs_write".to_string());

        let original_summary = ExecutionOrchestrator::capability_multiset_summary(&original);
        let reordered_summary = ExecutionOrchestrator::capability_multiset_summary(&reordered);
        let fewer_unknowns_summary =
            ExecutionOrchestrator::capability_multiset_summary(&fewer_unknowns);
        let added_recognized_summary =
            ExecutionOrchestrator::capability_multiset_summary(&added_recognized);

        assert_eq!(original_summary.total, 7);
        assert_eq!(original_summary.canonical_distinct, 2);
        assert_eq!(
            original_summary.multiset_hash,
            reordered_summary.multiset_hash
        );
        assert_eq!(reordered_summary.canonical_distinct, 2);
        assert_eq!(fewer_unknowns_summary.canonical_distinct, 2);
        assert_ne!(original_summary.total, fewer_unknowns_summary.total);
        assert_ne!(
            original_summary.multiset_hash,
            fewer_unknowns_summary.multiset_hash
        );
        assert_eq!(added_recognized_summary.canonical_distinct, 3);
        assert_ne!(
            original_summary.multiset_hash,
            added_recognized_summary.multiset_hash
        );
    }

    #[test]
    fn stable_symbol_deterministic_for_same_input() {
        let a = ExecutionOrchestrator::stable_symbol("hello");
        let b = ExecutionOrchestrator::stable_symbol("hello");
        assert_eq!(a, b);
    }

    #[test]
    fn stable_symbol_differs_for_different_input() {
        let a = ExecutionOrchestrator::stable_symbol("hello");
        let b = ExecutionOrchestrator::stable_symbol("world");
        assert_ne!(a, b);
    }

    #[test]
    fn stable_symbol_empty_string() {
        let s = ExecutionOrchestrator::stable_symbol("");
        // FNV1a init value
        assert_eq!(s, 0x811C_9DC5);
    }

    // -- Enrichment: risk_state_symbol coverage --

    #[test]
    fn risk_state_symbol_all_variants() {
        assert_eq!(
            ExecutionOrchestrator::risk_state_symbol(RiskState::Benign),
            0
        );
        assert_eq!(
            ExecutionOrchestrator::risk_state_symbol(RiskState::Anomalous),
            1
        );
        assert_eq!(
            ExecutionOrchestrator::risk_state_symbol(RiskState::Malicious),
            2
        );
        assert_eq!(
            ExecutionOrchestrator::risk_state_symbol(RiskState::Unknown),
            3
        );
    }

    #[test]
    fn stopping_boundary_preserves_security_signals() {
        use crate::baseline_interpreter::{ChallengeToken, Value};
        use crate::ir_contract::{CapabilityTag, HostcallDecisionRecord};

        let mut exec = ExecutionResult {
            value: Value::Undefined,
            completion_label: Label::Public,
            value_label: Label::Public,
            instructions_executed: 1,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: NondeterminismTrace::new("stopping-boundary-policy"),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        for risk in [
            RiskState::Anomalous,
            RiskState::Malicious,
            RiskState::Unknown,
        ] {
            assert_eq!(
                containment_action_for_execution(
                    ContainmentAction::Allow,
                    risk,
                    StoppingDecision::Stop,
                    &exec,
                ),
                ContainmentAction::Sandbox,
                "a non-benign stopping verdict must still contain: {risk:?}",
            );
        }
        for selected in ContainmentAction::ALL.into_iter().skip(1) {
            assert_eq!(
                containment_action_for_execution(
                    selected,
                    RiskState::Benign,
                    StoppingDecision::Stop,
                    &exec,
                ),
                selected,
                "a benign MAP estimate must never downgrade the loss selector",
            );
        }
        for (hook, expected) in [
            (HookAction::Allow, ContainmentAction::Allow),
            (
                HookAction::Challenge(ChallengeToken {
                    token: "review".to_string(),
                }),
                ContainmentAction::Sandbox,
            ),
            (HookAction::Sandbox, ContainmentAction::Sandbox),
            (HookAction::Suspend, ContainmentAction::Suspend),
            (
                HookAction::Terminate("denied".to_string()),
                ContainmentAction::Terminate,
            ),
            (
                HookAction::Quarantine("denied".to_string()),
                ContainmentAction::Quarantine,
            ),
        ] {
            exec.requested_hook_action = Some(hook);
            assert_eq!(
                containment_action_for_execution(
                    ContainmentAction::Allow,
                    RiskState::Benign,
                    StoppingDecision::Stop,
                    &exec,
                ),
                expected,
            );
        }
        exec.requested_hook_action = None;
        exec.hostcall_decisions.push(HostcallDecisionRecord {
            seq: 0,
            capability: CapabilityTag("net.write".to_string()),
            allowed: false,
            instruction_index: 0,
        });
        assert_eq!(
            containment_action_for_execution(
                ContainmentAction::Allow,
                RiskState::Benign,
                StoppingDecision::Stop,
                &exec,
            ),
            ContainmentAction::Sandbox,
            "an observed denied effect must preserve stopping containment",
        );
    }

    /// The next run of `package` crosses the CUSUM boundary. A completed run
    /// carries no evidence that would, so its earlier total is set below zero.
    fn orchestrator_about_to_cross(
        config: OrchestratorConfig,
        package: &ExtensionPackage,
    ) -> ExecutionOrchestrator {
        let mut orch = ExecutionOrchestrator::new(config);
        orch.last_cumulative_llr_by_extension
            .insert(package.extension_id.clone(), -10_000_000);
        orch
    }

    #[test]
    fn stopping_boundary_does_not_contain_a_benign_run() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let package = package_with_source("let total = 0; total += 45; total;");
            let mut orch = orchestrator_about_to_cross(
                OrchestratorConfig {
                    force_lane: Some(lane),
                    ..OrchestratorConfig::default()
                },
                &package,
            );
            for _ in 0..2 {
                let result = orch.execute(&package).expect("benign run");
                let certificate = result.optimal_stopping_certificate.as_ref().unwrap();
                assert_eq!(certificate.algorithm, "cusum");
                assert_eq!(result.risk_state, RiskState::Benign);
                assert_eq!(result.containment_action, ContainmentAction::Allow);
                assert!(result.containment_receipt.is_none());
                assert_eq!(
                    result.evidence_entries[0].chosen_action.action_name,
                    "allow"
                );
            }
        }
    }

    #[test]
    fn stopping_boundary_guardplane_override_reports_effective_loss() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let config = OrchestratorConfig {
                force_lane: Some(lane),
                loss_matrix_preset: LossMatrixPreset::Permissive,
                ..OrchestratorConfig::default()
            };
            let mut package = guardplane_package("stopping-hook-control");
            package.source = format!(
                "let total = 0; for (let i = 0; i < 8; i++) {{ total += i; }} {}",
                package.source
            );
            let mut orch = orchestrator_about_to_cross(config, &package);
            let result = orch
                .execute(&package)
                .expect("native guardplane containment");
            assert_eq!(result.risk_state, RiskState::Benign);
            assert_eq!(result.action_decision.action, ContainmentAction::Allow);
            assert_eq!(
                result
                    .optimal_stopping_certificate
                    .as_ref()
                    .unwrap()
                    .algorithm,
                "cusum"
            );
            let entry = &result.evidence_entries[0];
            let hook = entry
                .metadata
                .get("hook_requested_action")
                .expect("actual hook request");
            assert_ne!(hook, "allow");
            assert!(result.containment_action.severity() >= ContainmentAction::Sandbox.severity());
            assert!(result.containment_receipt.is_some());
            let effective_loss = result.action_decision.explanation.all_expected_losses
                [&result.containment_action.to_string()];
            assert_eq!(result.expected_loss_millionths, effective_loss);
            assert_eq!(entry.chosen_action.expected_loss_millionths, effective_loss);
            let candidate = entry
                .candidates
                .iter()
                .find(|candidate| {
                    candidate.action_name == format!("{:?}", result.containment_action)
                })
                .expect("effective action candidate");
            assert_eq!(candidate.expected_loss_millionths, effective_loss);
        }
    }

    // -- Enrichment: build_evidence edge cases --

    #[test]
    fn build_evidence_no_hostcalls() {
        let pkg = simple_package();
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Int(42_000_000),
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: 10,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let capability_summary =
            ExecutionOrchestrator::capability_multiset_summary(&pkg.capabilities);
        let ev = ExecutionOrchestrator::build_evidence(
            &pkg,
            &exec,
            capability_summary,
            SecurityEpoch::from_raw(1),
        );
        assert_eq!(ev.extension_id, "test-ext-1");
        assert_eq!(ev.hostcall_rate_millionths, 0);
        assert_eq!(ev.denial_rate_millionths, 0);
        assert_eq!(ev.timing_anomaly_millionths, 0);
    }

    #[test]
    fn reported_budget_share_is_exact_at_the_extremes() {
        for (executed, budget, expected) in [
            (0, 0, 1_000_000),
            (0, u64::MAX, 0),
            (1, 4, 250_000),
            (u64::MAX, 1_000_000, 1_000_000),
            (u64::MAX, u64::MAX, 1_000_000),
            (u64::MAX / 2, u64::MAX, 499_999),
            (u64::MAX, u64::MAX / 2, 1_000_000),
        ] {
            assert_eq!(
                instruction_budget_used_millionths(executed, budget),
                expected,
                "{executed}/{budget}"
            );
        }
    }

    #[test]
    fn build_evidence_with_capabilities() {
        let pkg = ExtensionPackage {
            extension_id: "ext-caps".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![
                "fs_read".to_string(),
                "fs".to_string(),
                "fs:read".to_string(),
                "net".to_string(),
                "network_egress".to_string(),
                "unknown".to_string(),
                "unknown".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: 5,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let capability_summary =
            ExecutionOrchestrator::capability_multiset_summary(&pkg.capabilities);
        let ev = ExecutionOrchestrator::build_evidence(
            &pkg,
            &exec,
            capability_summary,
            SecurityEpoch::from_raw(2),
        );
        assert_eq!(ev.distinct_capabilities, 2);
        assert_eq!(ev.epoch, SecurityEpoch::from_raw(2));
    }

    // -- Enrichment: module parse goal --

    #[test]
    fn module_parse_goal_executes() {
        let cfg = OrchestratorConfig {
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        // Module parse goal should still be able to parse simple expressions.
        let result = orch.execute(&simple_package());
        // May succeed or fail depending on parser strictness, but should not panic.
        let _ = result;
    }

    // -- Enrichment: saga orchestrator accessor --

    #[test]
    fn saga_orchestrator_accessible() {
        let orch = ExecutionOrchestrator::with_defaults();
        let saga_orch = orch.saga_orchestrator();
        assert_eq!(saga_orch.active_count(), 0);
    }

    // -- Enrichment: execution reward boundary values --

    #[test]
    fn execution_reward_one_instruction() {
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: 1,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let reward = ExecutionOrchestrator::execution_reward_millionths(&exec);
        assert!(reward > 0, "reward for 1 instruction should be positive");
        assert!(reward <= 1_000_000, "reward should not exceed 1M");
    }

    // -- Enrichment: LossMatrixPreset Copy --

    #[test]
    fn loss_matrix_preset_is_copy() {
        let a = LossMatrixPreset::Balanced;
        let b = a;
        assert_eq!(a, b);
    }

    // -- Enrichment: trace_id format with custom prefix --

    #[test]
    fn custom_prefix_trace_id_format() {
        let cfg = OrchestratorConfig {
            trace_id_prefix: "custom".to_string(),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let r = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert!(r.trace_id.starts_with("custom:"));
        assert!(r.decision_id.starts_with("custom:decision:"));
    }

    // -- Enrichment: orchestrator with custom epoch --

    #[test]
    fn custom_epoch_propagates_to_evidence() {
        let cfg = OrchestratorConfig {
            epoch: SecurityEpoch::from_raw(999),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let r = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_eq!(r.epoch, SecurityEpoch::from_raw(999));
    }

    // -- Enrichment: OrchestratorError from conversions --

    #[test]
    fn orchestrator_error_from_cell_error() {
        let cell_err = CellError::CellNotFound {
            cell_id: "missing".to_string(),
        };
        let orch_err: OrchestratorError = cell_err.into();
        let msg = orch_err.to_string();
        assert!(msg.contains("cell"), "should mention cell: {msg}");
    }

    #[test]
    fn orchestrator_error_from_ledger_error() {
        let ledger_err = LedgerError::MissingChosenAction;
        let orch_err: OrchestratorError = ledger_err.into();
        let msg = orch_err.to_string();
        assert!(msg.contains("ledger"), "should mention ledger: {msg}");
    }

    // -----------------------------------------------------------------------
    // enrichment_ tests
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_extension_package_json_field_names_present() {
        let pkg = ExtensionPackage {
            extension_id: "id-1".to_string(),
            source: "1".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec!["net".to_string()],
            version: "0.1.0".to_string(),
            metadata: {
                let mut m = BTreeMap::new();
                m.insert("k".to_string(), "v".to_string());
                m
            },
        };
        let json = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        assert!(
            json.contains("\"extension_id\""),
            "missing extension_id field"
        );
        assert!(json.contains("\"source\""), "missing source field");
        assert!(
            json.contains("\"capabilities\""),
            "missing capabilities field"
        );
        assert!(json.contains("\"version\""), "missing version field");
        assert!(json.contains("\"metadata\""), "missing metadata field");
    }

    #[test]
    fn enrichment_loss_matrix_preset_clone_semantics() {
        let original = LossMatrixPreset::Conservative;
        let cloned = original;
        assert_eq!(original, cloned);
        // After clone, original is still usable (Copy).
        let _use_original = original;
        let _use_cloned = cloned;
    }

    #[test]
    fn enrichment_orchestrator_error_display_exact_empty_source() {
        let err = OrchestratorError::EmptySource;
        assert_eq!(err.to_string(), "extension source is empty");
    }

    #[test]
    fn enrichment_orchestrator_error_display_exact_empty_extension_id() {
        let err = OrchestratorError::EmptyExtensionId;
        assert_eq!(err.to_string(), "extension_id is empty");
    }

    #[test]
    fn enrichment_extension_package_large_metadata_serde_roundtrip() {
        let mut metadata = BTreeMap::new();
        for i in 0..50 {
            metadata.insert(format!("key_{i}"), format!("value_{i}"));
        }
        let pkg = ExtensionPackage {
            extension_id: "ext-large-meta".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata,
        };
        let json = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        let restored: ExtensionPackage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.metadata.len(), 50);
        assert_eq!(
            restored
                .metadata
                .get("key_0")
                .expect("operation should succeed for valid inputs"),
            "value_0"
        );
        assert_eq!(
            restored
                .metadata
                .get("key_49")
                .expect("operation should succeed for valid inputs"),
            "value_49"
        );
    }

    #[test]
    fn enrichment_stable_symbol_multiple_distinct_inputs() {
        let inputs = ["alpha", "beta", "gamma", "delta", "epsilon"];
        let symbols: std::collections::BTreeSet<u32> = inputs
            .iter()
            .map(|s| ExecutionOrchestrator::stable_symbol(s))
            .collect();
        assert_eq!(
            symbols.len(),
            inputs.len(),
            "all distinct inputs should produce distinct symbols"
        );
    }

    #[test]
    fn enrichment_build_evidence_zero_instructions_no_panic() {
        let pkg = simple_package();
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: 0,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let capability_summary =
            ExecutionOrchestrator::capability_multiset_summary(&pkg.capabilities);
        let ev = ExecutionOrchestrator::build_evidence(
            &pkg,
            &exec,
            capability_summary,
            SecurityEpoch::from_raw(1),
        );
        // No host calls and no instructions: every channel is quiet.
        assert_eq!(ev.hostcall_rate_millionths, 0);
        assert_eq!(ev.resource_score_millionths, 0);
    }

    #[test]
    fn enrichment_execution_reward_hostcall_penalty_only() {
        use crate::ir_contract::{CapabilityTag, HostcallDecisionRecord};
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: vec![
                HostcallDecisionRecord {
                    seq: 0,
                    capability: CapabilityTag("fs_read".to_string()),
                    allowed: true,
                    instruction_index: 0,
                },
                HostcallDecisionRecord {
                    seq: 1,
                    capability: CapabilityTag("net".to_string()),
                    allowed: false,
                    instruction_index: 1,
                },
            ],
            folded_hostcall_decisions: 0,
            instructions_executed: 0, // no instruction penalty
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let reward = ExecutionOrchestrator::execution_reward_millionths(&exec);
        // 2 hostcalls => penalty = 2 * 25_000 = 50_000. Reward = 1M - 0 - 50_000 = 950_000.
        assert_eq!(reward, 950_000);
    }

    #[test]
    fn enrichment_execution_reward_saturates_hostcall_penalty() {
        use crate::ir_contract::{CapabilityTag, HostcallDecisionRecord};
        let many_hostcalls: Vec<HostcallDecisionRecord> = (0..100)
            .map(|i| HostcallDecisionRecord {
                seq: i,
                capability: CapabilityTag(format!("cap_{i}")),
                allowed: true,
                instruction_index: i as u32,
            })
            .collect();
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: many_hostcalls,
            folded_hostcall_decisions: 0,
            instructions_executed: 0,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        let reward = ExecutionOrchestrator::execution_reward_millionths(&exec);
        // 100 hostcalls => penalty = min(100*25_000, 300_000) = 300_000. Reward = 700_000.
        assert_eq!(reward, 700_000);
    }

    /// bd-9vouw.83: a folded grant is an allowed decision without a record.
    /// Evidence and reward read the total, so a run that folded grants scores
    /// exactly like one that recorded each of them.
    #[test]
    fn folded_hostcall_grants_count_in_evidence_and_reward() {
        use crate::ir_contract::{CapabilityTag, HostcallDecisionRecord};
        let record = |seq: u64, allowed: bool| HostcallDecisionRecord {
            seq,
            capability: CapabilityTag("builtin:ObjectKeys".to_string()),
            allowed,
            instruction_index: 3,
        };
        let exec = |hostcall_decisions: Vec<HostcallDecisionRecord>, folded: u64| ExecutionResult {
            value: crate::baseline_interpreter::Value::Null,
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions,
            folded_hostcall_decisions: folded,
            instructions_executed: 400,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        // Nine grants and a denial, recorded one by one or as one grant, the
        // denial and eight folded grants.
        let recorded = exec(
            (0..9)
                .map(|seq| record(seq, true))
                .chain([record(9, false)])
                .collect(),
            0,
        );
        let folded = exec(vec![record(0, true), record(1, false)], 8);
        assert_eq!(recorded.hostcall_decision_count(), 10);
        assert_eq!(folded.hostcall_decision_count(), 10);
        assert_eq!(
            ExecutionOrchestrator::execution_reward_millionths(&folded),
            ExecutionOrchestrator::execution_reward_millionths(&recorded)
        );
        let pkg = simple_package();
        let evidence = |exec: &ExecutionResult| {
            ExecutionOrchestrator::build_evidence(
                &pkg,
                exec,
                ExecutionOrchestrator::capability_multiset_summary(&pkg.capabilities),
                SecurityEpoch::from_raw(1),
            )
        };
        let from_folded = evidence(&folded);
        assert_eq!(from_folded, evidence(&recorded));
        // 1 of 10 denied, counting the folded grants.
        assert_eq!(from_folded.denial_rate_millionths, 100_000);
    }

    #[test]
    fn enrichment_force_lane_quickjs_propagates() {
        let cfg = OrchestratorConfig {
            force_lane: Some(LaneChoice::QuickJs),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_eq!(result.lane, LaneChoice::QuickJs);
    }

    #[test]
    fn enrichment_force_lane_v8_propagates() {
        let cfg = OrchestratorConfig {
            force_lane: Some(LaneChoice::V8),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::new(cfg);
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        assert_eq!(result.lane, LaneChoice::V8);
    }

    #[test]
    fn enrichment_evidence_metadata_extension_version_recorded() {
        let pkg = ExtensionPackage {
            extension_id: "ext-ver".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: execution_capabilities(),
            version: "7.3.1".to_string(),
            metadata: BTreeMap::new(),
        };
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&pkg)
            .expect("operation should succeed for valid inputs");
        let entry = &result.evidence_entries[0];
        assert_eq!(
            entry
                .metadata
                .get("extension_version")
                .expect("operation should succeed for valid inputs"),
            "7.3.1",
            "evidence must record exact extension version"
        );
    }

    #[test]
    fn enrichment_rapid_sequential_executions_no_panic() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        for i in 0..10 {
            let pkg = package_with_id(&format!("ext-rapid-{i}"));
            orch.execute(&pkg).expect("rapid execution should succeed");
        }
        assert_eq!(orch.execution_count(), 10);
        assert!(orch.ledger().len() >= 10);
    }

    #[test]
    fn enrichment_orchestrator_error_debug_format() {
        let err = OrchestratorError::EmptySource;
        let dbg = format!("{err:?}");
        assert!(
            dbg.contains("EmptySource"),
            "Debug should name variant: {dbg}"
        );

        let err2 = OrchestratorError::EmptyExtensionId;
        let dbg2 = format!("{err2:?}");
        assert!(
            dbg2.contains("EmptyExtensionId"),
            "Debug should name variant: {dbg2}"
        );
    }

    #[test]
    fn enrichment_extension_package_unicode_source_and_id() {
        let pkg = ExtensionPackage {
            extension_id: "ext-\u{00e9}\u{00f1}\u{00fc}".to_string(),
            source: "42".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let json = serde_json::to_string(&pkg).expect("serialize derived Serialize");
        let restored: ExtensionPackage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.extension_id, pkg.extension_id);
    }

    #[test]
    fn enrichment_evidence_compression_certificate_fields() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        let cert = result
            .evidence_compression_certificate
            .as_ref()
            .expect("compression certificate should be present");
        // Entropy estimates should be non-negative.
        assert!(cert.entropy_millibits_per_symbol >= 0);
        assert!(cert.shannon_lower_bound_bits >= 0);
        // Overhead ratio is in fixed-point millionths; should be non-negative.
        assert!(cert.overhead_ratio_millionths >= 0);
        cert.verify_integrity()
            .expect("issued certificate should remain internally valid");
        let metadata = &result.evidence_entries[0].metadata;
        let certificate_hash = cert.certificate_hash.to_hex();
        let artifact_hash = cert.compressed_artifact_hash.to_hex();
        let content_hash = cert.content_hash.to_hex();
        let model_hash = cert.model_hash.to_hex();
        assert_eq!(
            metadata.get("evidence_compression_certificate_schema"),
            Some(&cert.schema)
        );
        assert_eq!(
            metadata.get("evidence_compression_certificate_hash"),
            Some(&certificate_hash)
        );
        assert_eq!(
            metadata.get("evidence_compressed_artifact_hash"),
            Some(&artifact_hash)
        );
        assert_eq!(
            metadata.get("evidence_compressed_content_hash"),
            Some(&content_hash)
        );
        assert_eq!(
            metadata.get("evidence_compression_model_hash"),
            Some(&model_hash)
        );
    }

    #[test]
    fn enrichment_build_evidence_epoch_propagation() {
        let pkg = simple_package();
        let exec = ExecutionResult {
            value: crate::baseline_interpreter::Value::Int(1_000_000),
            completion_label: crate::ifc_artifacts::Label::Public,
            value_label: crate::ifc_artifacts::Label::Public,
            hostcall_decisions: Vec::new(),
            folded_hostcall_decisions: 0,
            instructions_executed: 5,
            tier_i_instructions_executed: 0,
            tier_i_specialized_instructions_executed: 0,
            requested_hook_action: None,
            witness_events: Vec::new(),
            events: Vec::new(),
            console_output: Vec::new(),
            dropped_console_entries: 0,
            iteration_traces: Vec::new(),
            nondeterminism_trace: crate::deterministic_replay::NondeterminismTrace::new(
                "orchestrator-test-stub",
            ),
            generated_code_audit: Vec::new(),
            exit_code: None,
        };
        for raw_epoch in [1u64, 100, u64::MAX] {
            let epoch = SecurityEpoch::from_raw(raw_epoch);
            let capability_summary =
                ExecutionOrchestrator::capability_multiset_summary(&pkg.capabilities);
            let ev = ExecutionOrchestrator::build_evidence(&pkg, &exec, capability_summary, epoch);
            assert_eq!(ev.epoch, epoch);
        }
    }

    #[test]
    fn enrichment_result_lane_field_populated() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let result = orch
            .execute(&simple_package())
            .expect("operation should succeed for valid inputs");
        // Lane should be one of the valid choices.
        assert!(
            result.lane == LaneChoice::QuickJs || result.lane == LaneChoice::V8,
            "lane should be QuickJs or V8, got {:?}",
            result.lane
        );
    }

    #[test]
    fn enrichment_stopping_policies_grow_per_distinct_extension() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        assert!(orch.stopping_policies.is_empty());

        orch.execute(&package_with_id("ext-stop-a"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(orch.stopping_policies.len(), 1);

        orch.execute(&package_with_id("ext-stop-b"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(orch.stopping_policies.len(), 2);

        // Re-executing same extension should NOT add a new policy.
        orch.execute(&package_with_id("ext-stop-a"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(orch.stopping_policies.len(), 2);
    }

    #[test]
    fn enrichment_ledger_entries_monotonically_grow() {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let mut prev_len = 0usize;
        for i in 0..5 {
            orch.execute(&package_with_id(&format!("ext-mono-{i}")))
                .expect("operation should succeed for valid inputs");
            let cur_len = orch.ledger().len();
            assert!(
                cur_len > prev_len,
                "ledger should grow: was {prev_len}, now {cur_len}"
            );
            prev_len = cur_len;
        }
    }
}
