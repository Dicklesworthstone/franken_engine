//! Shared, non-refundable admission for live host effects.
//!
//! Instruction fuel does not account for a blocked network call or many native
//! effects across separately admitted executions. This pool adds a lifetime
//! operation allowance and an in-flight ceiling at the actual provider seam.
//! Clones and providers share one balance. Failed effects and unwinding consume
//! their admission; only the in-flight slot is released. No guest callback is
//! invoked while accounting state is locked.
//!
//! This is an effect-admission bound, not a CPU, byte, disk-space, or elapsed-time
//! bound. Native provider policies, byte caps and deadlines remain necessary.
//! Construction is a trusted host operation. Snapshots below are observations,
//! not serializable authority or restorable allowances. Concurrent admission
//! follows host scheduling; deterministic replay must preserve that ordering.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoError, HostIoExceptionProvenance, HostIoOutcome,
    HostIoProvider, HostIoRequest, UnrestrictedHostIoControl,
};

use crate::execution_work_budget::{
    ExecutionAdmission, ExecutionTaskControl, ExecutionWorkPool, WorkScopeRevocation,
};

mod drain;
mod hierarchy;
mod process;
pub use drain::HostEffectDrainError;
pub use hierarchy::MAX_HOST_EFFECT_POOL_DEPTH;
pub use process::BudgetedProcessSpawn;

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod tests;

/// A provider can live for a tenant pool or exactly one prepaid execution.
/// Both bindings retain live ancestor revocation; neither can reset a scope.
#[derive(Clone)]
enum EffectScope {
    WorkPool(WorkScopeRevocation),
    Admission(ExecutionTaskControl),
}

impl EffectScope {
    fn is_revoked(&self) -> bool {
        match self {
            Self::WorkPool(scope) => scope.is_revoked(),
            Self::Admission(scope) => scope.is_cancelled(),
        }
    }
}

/// Trusted-host limits shared across every provider bound to this pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostEffectLimits {
    pub operations: u64,
    pub max_in_flight: usize,
}

/// Atomic observation of this scope. Committed operations include irreversible
/// child delegations as well as locally admitted calls; they are not a count of
/// successful effects. `in_flight` includes descendant and provisional permits.
/// A child spends its prepaid balance without charging ancestor credits again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostEffectSnapshot {
    pub remaining_operations: u64,
    pub committed_operations: u64,
    pub in_flight: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEffectBudgetError {
    Revoked,
    Exhausted,
    ConcurrencyLimit,
    AccountingPoisoned,
    HierarchyDepthExceeded,
    ConcurrencyLimitBroadened,
}

impl HostEffectBudgetError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Revoked => "HOST_EFFECT_SCOPE_REVOKED",
            Self::Exhausted => "HOST_EFFECT_BUDGET_EXHAUSTED",
            Self::ConcurrencyLimit => "HOST_EFFECT_CONCURRENCY_LIMIT",
            Self::AccountingPoisoned => "HOST_EFFECT_ACCOUNTING_POISONED",
            Self::HierarchyDepthExceeded => "HOST_EFFECT_HIERARCHY_DEPTH_EXCEEDED",
            Self::ConcurrencyLimitBroadened => "HOST_EFFECT_CONCURRENCY_LIMIT_BROADENED",
        }
    }

    fn host_io(self) -> HostIoError {
        HostIoError::Denied {
            reason: self.code().to_string(),
        }
    }
}

impl fmt::Display for HostEffectBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for HostEffectBudgetError {}

#[derive(Debug)]
struct Accounting {
    remaining: u64,
    in_flight: usize,
}

struct PoolState {
    limits: HostEffectLimits,
    accounting: Mutex<Accounting>,
    idle: Condvar,
    revoked: AtomicBool,
    // Immutable root-to-parent order. Children retain their ancestors, never
    // the other way around, so owner drops cannot detach limits or revocation.
    ancestors: Arc<[Arc<PoolState>]>,
}

/// One live allowance; cloning never creates new credits or concurrency slots.
/// Partitions reserve isolated credits but share every ancestor's dispatch cap.
#[derive(Clone)]
pub struct HostEffectWorkPool {
    state: Arc<PoolState>,
}

impl fmt::Debug for HostEffectWorkPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Do not recursively expand the shared ancestry DAG.
        f.debug_struct("HostEffectWorkPool")
            .field("limits", &self.state.limits)
            .field("depth", &self.state.ancestors.len())
            .field("revoked", &self.is_revoked())
            .finish_non_exhaustive()
    }
}

impl HostEffectWorkPool {
    /// Either zero limit creates a pool that admits no effects.
    pub fn new(limits: HostEffectLimits) -> Self {
        Self {
            state: Arc::new(PoolState {
                limits,
                accounting: Mutex::new(Accounting {
                    remaining: limits.operations,
                    in_flight: 0,
                }),
                idle: Condvar::new(),
                revoked: AtomicBool::new(false),
                ancestors: Arc::default(),
            }),
        }
    }

    pub fn limits(&self) -> HostEffectLimits {
        self.state.limits
    }

    pub fn snapshot(&self) -> Result<HostEffectSnapshot, HostEffectBudgetError> {
        let accounting = self
            .state
            .accounting
            .lock()
            .map_err(|_| HostEffectBudgetError::AccountingPoisoned)?;
        Ok(HostEffectSnapshot {
            remaining_operations: accounting.remaining,
            committed_operations: self.state.limits.operations - accounting.remaining,
            in_flight: accounting.in_flight,
        })
    }

    /// Permanently stop this scope and its descendants, not parents or siblings.
    /// Active cooperative native work observes the forwarded operation control.
    /// Revocation neither refunds credits nor proves drain/finalize completed.
    /// Use [`Self::revoke_and_drain`] to wait for admitted provider calls.
    pub fn revoke(&self) {
        self.state.revoked.store(true, Ordering::Release);
    }

    pub fn is_revoked(&self) -> bool {
        self.state.revoked.load(Ordering::Acquire)
            || self
                .state
                .ancestors
                .iter()
                .any(|scope| scope.revoked.load(Ordering::Acquire))
    }

    fn has_poisoned_accounting(&self) -> bool {
        self.state.accounting.is_poisoned()
            || self
                .state
                .ancestors
                .iter()
                .any(|scope| scope.accounting.is_poisoned())
    }

    fn check_active(&self) -> Result<(), HostEffectBudgetError> {
        if self.is_revoked() {
            Err(HostEffectBudgetError::Revoked)
        } else if self.has_poisoned_accounting() {
            Err(HostEffectBudgetError::AccountingPoisoned)
        } else {
            // Empty ancestor balances do not cancel prepaid descendant work.
            Ok(())
        }
    }

    /// Installable directly in the interpreter's existing host-I/O provider
    /// slot. The provider observes this pool AND the instruction work scope;
    /// revoking one child scope cannot revoke a sibling sharing the provider.
    /// The wrapped provider is deliberately not exposed by the returned owner.
    pub fn bind_host_io(
        &self,
        provider: Arc<dyn HostIoProvider>,
        execution: &ExecutionWorkPool,
    ) -> BudgetedHostIo {
        BudgetedHostIo {
            provider,
            pool: self.clone(),
            scope: EffectScope::WorkPool(execution.revocation_signal()),
        }
    }

    /// Bind I/O to one admission rather than the whole tenant work pool.
    /// Cancelling, completing or discarding that admission denies future calls
    /// and reaches controls already handed to cooperative providers. Sibling
    /// admissions keep their own scopes and share the unchanged effect limits.
    ///
    /// Install this wrapper in the admitted execution's host-I/O provider slot.
    /// Keep the admission alive until dispatch consumes it; binding a provider
    /// neither consumes it nor grants capabilities. Scope closure requests
    /// cancellation, not proof of provider drain or rollback of completed I/O.
    pub fn bind_host_io_for_admission(
        &self,
        provider: Arc<dyn HostIoProvider>,
        admission: &ExecutionAdmission,
    ) -> BudgetedHostIo {
        BudgetedHostIo {
            provider,
            pool: self.clone(),
            scope: EffectScope::Admission(admission.task_control()),
        }
    }

    fn admit(&self) -> Result<EffectPermit, HostEffectBudgetError> {
        self.check_active()?;
        // The state retains immutable ancestry. A prefix count is sufficient
        // for unwind-safe rollback: no allocation is needed during admission.
        let mut permit = EffectPermit {
            state: Arc::clone(&self.state),
            acquired_ancestors: 0,
            leaf_acquired: false,
        };
        for scope in self.state.ancestors.iter() {
            let mut accounting = scope
                .accounting
                .lock()
                .map_err(|_| HostEffectBudgetError::AccountingPoisoned)?;
            self.check_active()?;
            if accounting.in_flight >= scope.limits.max_in_flight {
                return Err(HostEffectBudgetError::ConcurrencyLimit);
            }
            accounting.in_flight += 1;
            permit.acquired_ancestors += 1;
            // Release each lock before acquiring the next. A failed admission
            // releases its provisional ancestor permits through Drop.
        }
        let mut accounting = self
            .state
            .accounting
            .lock()
            .map_err(|_| HostEffectBudgetError::AccountingPoisoned)?;
        self.check_active()?;
        if accounting.remaining == 0 {
            return Err(HostEffectBudgetError::Exhausted);
        }
        if accounting.in_flight >= self.state.limits.max_in_flight {
            return Err(HostEffectBudgetError::ConcurrencyLimit);
        }
        // Ancestor credits were prepaid when this scope was partitioned.
        // Charging them here again would deny legitimately reserved work.
        accounting.remaining -= 1;
        accounting.in_flight += 1;
        permit.leaf_acquired = true;
        drop(accounting);
        Ok(permit)
    }
}

struct EffectPermit {
    state: Arc<PoolState>,
    acquired_ancestors: usize,
    leaf_acquired: bool,
}

impl EffectPermit {
    fn release(scope: &PoolState) {
        // Recover only to release a permit; poison still denies admission and
        // drain certification. Exactly one release follows each increment.
        let mut accounting = scope
            .accounting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        accounting.in_flight -= 1;
        if accounting.in_flight == 0 {
            scope.idle.notify_all();
        }
    }
}

impl Drop for EffectPermit {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Providers can be shared across siblings. Unlike explicit child
            // revocation, an unwind quarantines the whole family rather than
            // letting another tenant reuse potentially corrupted native state.
            let root = self.state.ancestors.first().unwrap_or(&self.state);
            root.revoked.store(true, Ordering::Release);
        }
        if self.leaf_acquired {
            Self::release(&self.state);
        }
        // Root last: a successful root drain observes all descendant releases.
        for scope in self.state.ancestors[..self.acquired_ancestors].iter().rev() {
            Self::release(scope);
        }
    }
}

/// Live provider decorator. Capability checks, error provenance, typed requests
/// and native controls are preserved, not replaced by admission accounting.
#[derive(Clone)]
pub struct BudgetedHostIo {
    provider: Arc<dyn HostIoProvider>,
    pool: HostEffectWorkPool,
    scope: EffectScope,
}

impl fmt::Debug for BudgetedHostIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Do not format custom providers, requests, or caller controls: they
        // may retain secret paths, payloads, tokens and policy diagnostics.
        f.debug_struct("BudgetedHostIo")
            .field("limits", &self.pool.limits())
            .field(
                "revoked",
                &(self.pool.is_revoked() || self.scope.is_revoked()),
            )
            .finish_non_exhaustive()
    }
}

struct EffectControl {
    pool: HostEffectWorkPool,
    scope: EffectScope,
    caller: Arc<dyn HostIoControl>,
    refused: AtomicBool,
}

impl fmt::Debug for EffectControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostEffectControl").finish_non_exhaustive()
    }
}

impl HostIoControl for EffectControl {
    fn checkpoint(&self) -> Result<(), HostIoError> {
        if !self.refused.load(Ordering::Acquire)
            && (self.pool.is_revoked()
                || self.pool.has_poisoned_accounting()
                || self.scope.is_revoked()
                || self.caller.checkpoint().is_err())
        {
            self.refused.store(true, Ordering::Release);
        }
        if self.refused.load(Ordering::Acquire) {
            // Never turn custom-control diagnostics into catchable filesystem
            // errors or leak their potentially sensitive text to the guest.
            Err(HostEffectBudgetError::Revoked.host_io())
        } else {
            Ok(())
        }
    }
}

impl HostIoProvider for BudgetedHostIo {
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
        caller: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        let control = Arc::new(EffectControl {
            pool: self.pool.clone(),
            scope: self.scope.clone(),
            caller,
            refused: AtomicBool::new(false),
        });
        control.checkpoint()?;
        if !granted.contains(&request.required_capability()) {
            return Err(HostIoError::CapabilityMissing {
                capability: request.required_capability(),
            });
        }
        let _permit = self.pool.admit().map_err(HostEffectBudgetError::host_io)?;
        // A racing revocation may consume admission; it never refunds it.
        control.checkpoint()?;
        let outcome = self
            .provider
            .perform_controlled(request, granted, control.clone());
        control.checkpoint()?;
        outcome
    }
}
