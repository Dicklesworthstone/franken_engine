//! Structured control-plane budget and cancellation gate for extension-host
//! effect boundaries (`HostIoProvider` and `ProcessSpawnProvider`).
//!
//! This module stays strictly below the `control_plane` adapter layer: it never
//! imports upstream control-plane crates directly and never shadows canonical
//! control-plane type names (`TraceId`, `DecisionId`, `PolicyId`,
//! `SchemaVersion`, `Budget`, `Cx`). Higher crates (`franken-core` and
//! `franken-engine`) construct [`EffectControlGate`] from a canonical
//! `ContextAdapter` (`Cx` + `Budget` + `TraceId`) and thread it into every
//! effectful `HostIoProvider` and `ProcessSpawnProvider` call.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::host_io::{
    HostIoCapability, HostIoControl, HostIoError, HostIoOutcome, HostIoProvider, HostIoRequest,
};
use crate::process_spawn::{
    ProcessSpawnCapability, ProcessSpawnControl, ProcessSpawnError, ProcessSpawnOutcome,
    ProcessSpawnProvider, ProcessSpawnRequest,
};

/// Canonical reason tag emitted when a `HostIo` boundary is refused because
/// the enclosing execution context was cancelled.
pub const HOST_IO_EXECUTION_CANCELLED: &str = "HOST_IO_EXECUTION_CANCELLED";

/// Canonical reason prefix emitted when a `HostIo` boundary is refused because
/// the enclosing execution context exhausted its control-plane budget.
pub const HOST_IO_CX_BUDGET_EXHAUSTED: &str = "HOST_IO_CX_BUDGET_EXHAUSTED";

/// Canonical reason tag emitted when a `ProcessSpawn` boundary is refused
/// because the enclosing execution context was cancelled.
pub const PROCESS_SPAWN_EXECUTION_CANCELLED: &str = "PROCESS_SPAWN_EXECUTION_CANCELLED";

/// Canonical reason prefix emitted when a `ProcessSpawn` boundary is refused
/// because the enclosing execution context exhausted its control-plane budget.
pub const PROCESS_SPAWN_CX_BUDGET_EXHAUSTED: &str = "PROCESS_SPAWN_CX_BUDGET_EXHAUSTED";

/// Effect family guarded by an [`EffectControlGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectBoundaryKind {
    HostIo,
    ProcessSpawn,
}

impl EffectBoundaryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostIo => "host_io",
            Self::ProcessSpawn => "process_spawn",
        }
    }
}

impl fmt::Display for EffectBoundaryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic admission verdict recorded for each guarded host effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectControlVerdict {
    Admitted,
    Cancelled,
    BudgetExhausted,
}

impl EffectControlVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Cancelled => "cancelled",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }
}

impl fmt::Display for EffectControlVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured audit receipt emitted at each guarded extension-host effect
/// boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectControlReceipt {
    pub sequence: u64,
    pub trace_id: String,
    pub boundary: EffectBoundaryKind,
    pub operation: String,
    pub cost_ms: u64,
    pub budget_before_ms: u64,
    pub budget_after_ms: u64,
    pub verdict: EffectControlVerdict,
}

/// Typed fail-closed refusal returned when an [`EffectControlGate`] rejects an
/// extension-host effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectControlError {
    Cancelled {
        trace_id: String,
        boundary: EffectBoundaryKind,
        operation: String,
    },
    BudgetExhausted {
        trace_id: String,
        boundary: EffectBoundaryKind,
        operation: String,
        requested_ms: u64,
        remaining_ms: u64,
    },
}

impl EffectControlError {
    pub fn into_host_io_error(&self) -> HostIoError {
        match self {
            Self::Cancelled { .. } => HostIoError::Denied {
                reason: HOST_IO_EXECUTION_CANCELLED.to_string(),
            },
            Self::BudgetExhausted {
                trace_id,
                operation,
                requested_ms,
                remaining_ms,
                ..
            } => HostIoError::Denied {
                reason: format!(
                    "{HOST_IO_CX_BUDGET_EXHAUSTED}: trace={trace_id} op={operation} requested_ms={requested_ms} remaining_ms={remaining_ms}"
                ),
            },
        }
    }

    pub fn into_process_spawn_error(&self) -> ProcessSpawnError {
        match self {
            Self::Cancelled { .. } => ProcessSpawnError::Denied {
                reason: PROCESS_SPAWN_EXECUTION_CANCELLED.to_string(),
            },
            Self::BudgetExhausted {
                trace_id,
                operation,
                requested_ms,
                remaining_ms,
                ..
            } => ProcessSpawnError::Denied {
                reason: format!(
                    "{PROCESS_SPAWN_CX_BUDGET_EXHAUSTED}: trace={trace_id} op={operation} requested_ms={requested_ms} remaining_ms={remaining_ms}"
                ),
            },
        }
    }
}

impl fmt::Display for EffectControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled {
                trace_id,
                boundary,
                operation,
            } => write!(
                f,
                "extension-host effect cancelled: trace={trace_id} boundary={boundary} op={operation}"
            ),
            Self::BudgetExhausted {
                trace_id,
                boundary,
                operation,
                requested_ms,
                remaining_ms,
            } => write!(
                f,
                "extension-host effect budget exhausted: trace={trace_id} boundary={boundary} op={operation} requested_ms={requested_ms} remaining_ms={remaining_ms}"
            ),
        }
    }
}

impl std::error::Error for EffectControlError {}

/// Shared, thread-safe budget and cancellation gate threaded across both
/// [`HostIoProvider`] and [`ProcessSpawnProvider`] effect boundaries.
///
/// Hot I/O polls (`HostIoControl::checkpoint` and
/// `ProcessSpawnControl::checkpoint`) are lock-free `Acquire` loads on sticky
/// cancellation and budget-exhaustion latches. Boundary admission
/// (`admit_effect`) linearizes budget deduction and receipt emission under a
/// single mutex so every admitted or refused effect has a deterministic,
/// ordered [`EffectControlReceipt`].
#[derive(Debug)]
pub struct EffectControlGate {
    trace_id: String,
    initial_budget_ms: u64,
    remaining_budget_ms: AtomicU64,
    cancelled: AtomicBool,
    budget_exhausted: AtomicBool,
    receipts: Mutex<Vec<EffectControlReceipt>>,
}

impl EffectControlGate {
    /// Create a fresh effect-control gate bound to a canonical trace string and
    /// remaining budget in milliseconds.
    pub fn new(trace_id: impl Into<String>, initial_budget_ms: u64) -> Self {
        Self {
            trace_id: trace_id.into(),
            initial_budget_ms,
            remaining_budget_ms: AtomicU64::new(initial_budget_ms),
            cancelled: AtomicBool::new(false),
            budget_exhausted: AtomicBool::new(false),
            receipts: Mutex::new(Vec::new()),
        }
    }

    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    pub fn initial_budget_ms(&self) -> u64 {
        self.initial_budget_ms
    }

    pub fn remaining_budget_ms(&self) -> u64 {
        self.remaining_budget_ms.load(Ordering::Acquire)
    }

    pub fn consumed_budget_ms(&self) -> u64 {
        self.initial_budget_ms
            .saturating_sub(self.remaining_budget_ms())
    }

    /// Permanently cancel this gate so all subsequent admissions and in-flight
    /// provider checkpoints fail closed.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn is_budget_exhausted(&self) -> bool {
        self.budget_exhausted.load(Ordering::Acquire)
    }

    /// Snapshot all recorded boundary receipts in exact emission order.
    pub fn receipts(&self) -> Vec<EffectControlReceipt> {
        let guard = self
            .receipts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clone()
    }

    /// Admit one host effect of `cost_ms`, recording a structured
    /// [`EffectControlReceipt`] on both admission and fail-closed refusal.
    pub fn admit_effect(
        &self,
        boundary: EffectBoundaryKind,
        operation: impl Into<String>,
        cost_ms: u64,
    ) -> Result<EffectControlReceipt, EffectControlError> {
        let operation = operation.into();
        let mut receipts = self
            .receipts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let sequence = u64::try_from(receipts.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let budget_before_ms = self.remaining_budget_ms.load(Ordering::Acquire);

        if self.cancelled.load(Ordering::Acquire) {
            receipts.push(EffectControlReceipt {
                sequence,
                trace_id: self.trace_id.clone(),
                boundary,
                operation: operation.clone(),
                cost_ms,
                budget_before_ms,
                budget_after_ms: budget_before_ms,
                verdict: EffectControlVerdict::Cancelled,
            });
            return Err(EffectControlError::Cancelled {
                trace_id: self.trace_id.clone(),
                boundary,
                operation,
            });
        }

        if budget_before_ms < cost_ms {
            self.budget_exhausted.store(true, Ordering::Release);
            receipts.push(EffectControlReceipt {
                sequence,
                trace_id: self.trace_id.clone(),
                boundary,
                operation: operation.clone(),
                cost_ms,
                budget_before_ms,
                budget_after_ms: budget_before_ms,
                verdict: EffectControlVerdict::BudgetExhausted,
            });
            return Err(EffectControlError::BudgetExhausted {
                trace_id: self.trace_id.clone(),
                boundary,
                operation,
                requested_ms: cost_ms,
                remaining_ms: budget_before_ms,
            });
        }

        let budget_after_ms = budget_before_ms - cost_ms;
        self.remaining_budget_ms
            .store(budget_after_ms, Ordering::Release);
        let receipt = EffectControlReceipt {
            sequence,
            trace_id: self.trace_id.clone(),
            boundary,
            operation,
            cost_ms,
            budget_before_ms,
            budget_after_ms,
            verdict: EffectControlVerdict::Admitted,
        };
        receipts.push(receipt.clone());
        Ok(receipt)
    }
}

impl HostIoControl for EffectControlGate {
    fn checkpoint(&self) -> Result<(), HostIoError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(HostIoError::Denied {
                reason: HOST_IO_EXECUTION_CANCELLED.to_string(),
            });
        }
        if self.budget_exhausted.load(Ordering::Acquire) {
            return Err(HostIoError::Denied {
                reason: HOST_IO_CX_BUDGET_EXHAUSTED.to_string(),
            });
        }
        Ok(())
    }
}

impl ProcessSpawnControl for EffectControlGate {
    fn checkpoint(&self) -> Result<(), ProcessSpawnError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(ProcessSpawnError::Denied {
                reason: PROCESS_SPAWN_EXECUTION_CANCELLED.to_string(),
            });
        }
        if self.budget_exhausted.load(Ordering::Acquire) {
            return Err(ProcessSpawnError::Denied {
                reason: PROCESS_SPAWN_CX_BUDGET_EXHAUSTED.to_string(),
            });
        }
        Ok(())
    }
}

/// Dispatch one [`HostIoRequest`] through `provider` under `gate`, deducting
/// `cost_ms` and logging a structured [`EffectControlReceipt`] before any
/// provider I/O executes while passing `gate` into `perform_controlled` for
/// live polling.
pub fn perform_host_io_controlled(
    provider: &dyn HostIoProvider,
    request: &HostIoRequest,
    granted: &[HostIoCapability],
    gate: &Arc<EffectControlGate>,
    cost_ms: u64,
) -> HostIoOutcome {
    gate.admit_effect(EffectBoundaryKind::HostIo, request.kind(), cost_ms)
        .map_err(|err| err.into_host_io_error())?;
    let control: Arc<dyn HostIoControl> = Arc::<EffectControlGate>::clone(gate);
    provider.perform_controlled(request, granted, control)
}

/// Dispatch one [`ProcessSpawnRequest`] through `provider` under `gate`,
/// preflighting the request, deducting `cost_ms`, and logging a structured
/// [`EffectControlReceipt`] before passing `gate` into `perform_controlled`.
pub fn perform_process_spawn_controlled(
    provider: &dyn ProcessSpawnProvider,
    request: &ProcessSpawnRequest,
    granted: &[ProcessSpawnCapability],
    gate: &Arc<EffectControlGate>,
    cost_ms: u64,
) -> ProcessSpawnOutcome {
    provider.preflight_request(request)?;
    gate.admit_effect(EffectBoundaryKind::ProcessSpawn, request.kind(), cost_ms)
        .map_err(|err| err.into_process_spawn_error())?;
    let control: Arc<dyn ProcessSpawnControl> = Arc::<EffectControlGate>::clone(gate);
    provider.perform_controlled(request, granted, control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_io::{HostIoResponse, SandboxedHostIo};
    use crate::process_spawn::DenyAllProcessSpawn;

    #[test]
    fn admit_deducts_budget_exhausts_fail_closed_and_trips_checkpoints() {
        let gate = Arc::new(EffectControlGate::new(
            "0000000000000000000000000000002a",
            5,
        ));
        assert_eq!(gate.remaining_budget_ms(), 5);
        assert_eq!(gate.consumed_budget_ms(), 0);
        assert!(HostIoControl::checkpoint(gate.as_ref()).is_ok());
        assert!(ProcessSpawnControl::checkpoint(gate.as_ref()).is_ok());

        let r1 = gate
            .admit_effect(EffectBoundaryKind::HostIo, "fs_read", 2)
            .expect("first admit");
        assert_eq!(r1.sequence, 1);
        assert_eq!(r1.budget_before_ms, 5);
        assert_eq!(r1.budget_after_ms, 3);
        assert_eq!(r1.verdict, EffectControlVerdict::Admitted);

        let r2 = gate
            .admit_effect(EffectBoundaryKind::ProcessSpawn, "spawn", 3)
            .expect("second admit");
        assert_eq!(r2.sequence, 2);
        assert_eq!(r2.budget_before_ms, 3);
        assert_eq!(r2.budget_after_ms, 0);
        assert_eq!(r2.verdict, EffectControlVerdict::Admitted);
        assert_eq!(gate.consumed_budget_ms(), 5);

        let err = gate
            .admit_effect(EffectBoundaryKind::HostIo, "fs_read", 1)
            .expect_err("exhausted gate must refuse");
        assert!(matches!(
            err,
            EffectControlError::BudgetExhausted {
                requested_ms: 1,
                remaining_ms: 0,
                ..
            }
        ));
        assert!(gate.is_budget_exhausted());
        assert!(matches!(
            HostIoControl::checkpoint(gate.as_ref()),
            Err(HostIoError::Denied { reason }) if reason == HOST_IO_CX_BUDGET_EXHAUSTED
        ));
        assert!(matches!(
            ProcessSpawnControl::checkpoint(gate.as_ref()),
            Err(ProcessSpawnError::Denied { reason }) if reason == PROCESS_SPAWN_CX_BUDGET_EXHAUSTED
        ));

        let receipts = gate.receipts();
        assert_eq!(receipts.len(), 3);
        assert_eq!(receipts[2].sequence, 3);
        assert_eq!(receipts[2].verdict, EffectControlVerdict::BudgetExhausted);
        assert_eq!(receipts[2].budget_before_ms, 0);
        assert_eq!(receipts[2].budget_after_ms, 0);
    }

    #[test]
    fn cancellation_refuses_host_io_and_process_spawn_with_structured_receipts() {
        let gate = Arc::new(EffectControlGate::new(
            "00000000000000000000000000000099",
            100,
        ));
        gate.cancel();
        assert!(gate.is_cancelled());

        let io_err = gate
            .admit_effect(EffectBoundaryKind::HostIo, "fs_read", 1)
            .expect_err("cancelled host io must refuse");
        assert!(matches!(
            io_err.into_host_io_error(),
            HostIoError::Denied { reason } if reason == HOST_IO_EXECUTION_CANCELLED
        ));

        let proc_err = gate
            .admit_effect(EffectBoundaryKind::ProcessSpawn, "spawn", 1)
            .expect_err("cancelled process spawn must refuse");
        assert!(matches!(
            proc_err.into_process_spawn_error(),
            ProcessSpawnError::Denied { reason } if reason == PROCESS_SPAWN_EXECUTION_CANCELLED
        ));
        assert_eq!(gate.remaining_budget_ms(), 100);
        assert_eq!(gate.consumed_budget_ms(), 0);

        let receipts = gate.receipts();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].boundary, EffectBoundaryKind::HostIo);
        assert_eq!(receipts[0].verdict, EffectControlVerdict::Cancelled);
        assert_eq!(receipts[1].boundary, EffectBoundaryKind::ProcessSpawn);
        assert_eq!(receipts[1].verdict, EffectControlVerdict::Cancelled);
    }

    #[test]
    fn perform_host_io_controlled_threads_gate_through_sandboxed_host_io() {
        let dir = tempfile::tempdir().expect("tempdir");
        let provider = SandboxedHostIo::with_root(dir.path()).expect("sandboxed provider");
        let gate = Arc::new(EffectControlGate::new(
            "00000000000000000000000000000007",
            2,
        ));
        let granted = [HostIoCapability::FsRead, HostIoCapability::FsWrite];

        let write_req = HostIoRequest::FsWrite {
            path: "hello.txt".to_string(),
            data: b"cx-threaded".to_vec(),
        };
        assert!(matches!(
            perform_host_io_controlled(&provider, &write_req, &granted, &gate, 1),
            Ok(HostIoResponse::FsWrite { bytes_written: 11 })
        ));

        let read_req = HostIoRequest::FsRead {
            path: "hello.txt".to_string(),
        };
        assert!(matches!(
            perform_host_io_controlled(&provider, &read_req, &granted, &gate, 1),
            Ok(HostIoResponse::FsRead { bytes }) if bytes == b"cx-threaded"
        ));

        // Third effect exhausts the 2ms gate before dispatching to the provider.
        let denied = perform_host_io_controlled(&provider, &read_req, &granted, &gate, 1)
            .expect_err("third effect must fail closed on budget exhaustion");
        assert!(matches!(
            denied,
            HostIoError::Denied { reason } if reason.starts_with(HOST_IO_CX_BUDGET_EXHAUSTED)
        ));
        assert_eq!(gate.consumed_budget_ms(), 2);
        assert_eq!(gate.receipts().len(), 3);
        assert_eq!(
            gate.receipts()[2].verdict,
            EffectControlVerdict::BudgetExhausted
        );
    }

    #[test]
    fn perform_process_spawn_controlled_refuses_on_cancellation_and_exhaustion() {
        let provider = DenyAllProcessSpawn;
        let req = ProcessSpawnRequest::Cleanup {
            handle: "h-1".to_string(),
        };
        let gate = Arc::new(EffectControlGate::new(
            "00000000000000000000000000000008",
            0,
        ));
        let err = perform_process_spawn_controlled(&provider, &req, &[], &gate, 1)
            .expect_err("zero budget must refuse before provider dispatch");
        assert!(matches!(
            err,
            ProcessSpawnError::Denied { reason }
                if reason.starts_with(PROCESS_SPAWN_CX_BUDGET_EXHAUSTED)
        ));

        let cancelled_gate = Arc::new(EffectControlGate::new(
            "00000000000000000000000000000009",
            10,
        ));
        cancelled_gate.cancel();
        let err = perform_process_spawn_controlled(&provider, &req, &[], &cancelled_gate, 1)
            .expect_err("cancelled gate must refuse before provider dispatch");
        assert!(matches!(
            err,
            ProcessSpawnError::Denied { reason } if reason == PROCESS_SPAWN_EXECUTION_CANCELLED
        ));
    }
}
