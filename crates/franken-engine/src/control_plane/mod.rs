//! Narrow control-plane adapter surface for `/dp/asupersync` primitives.
//!
//! All production control-plane types, adapters, and `Cx` effect gates live in
//! the single canonical implementation at `frankenengine_core::control_plane`
//! and are re-exported verbatim here so `frankenengine-core` and
//! `frankenengine-engine` share identical nominal types under both standalone
//! (`--no-default-features`) and upstream (`--features asupersync-integration`)
//! builds (`bd-rc-2026-11-11-epic-g2vrp.12`).
//!
//! Callers inside `frankenengine-engine` must import control-plane symbols from
//! `crate::control_plane` rather than directly from upstream crates:
//! - `franken-kernel` (`franken_kernel`)
//! - `franken-decision` (`franken_decision`)
//! - `franken-evidence` (`franken_evidence`)

pub use frankenengine_core::control_plane::*;

// Compile-time nominal type-identity proofs when `asupersync-integration` is
// active: confirms `frankenengine_core::control_plane` re-exports the exact
// upstream crate types and keeps this approved adapter boundary wired to all
// three optional upstream crates without duplicating their definitions.
#[cfg(feature = "asupersync-integration")]
const _: fn(TraceId) -> franken_kernel::TraceId = |trace_id| trace_id;
#[cfg(feature = "asupersync-integration")]
const _: fn(DecisionOutcome) -> franken_decision::DecisionOutcome = |outcome| outcome;
#[cfg(feature = "asupersync-integration")]
const _: fn(EvidenceLedger) -> franken_evidence::EvidenceLedger = |entry| entry;

/// Test helper mock types stay test-only within the runtime crate so unit tests
/// keep a single `frankenengine_engine` type identity.
#[cfg(test)]
pub(crate) mod mocks {
    use std::collections::VecDeque;
    use std::thread;
    use std::time::Duration;

    use super::*;

    const ADAPTER_COMPONENT: &str = "control_plane_adapter";
    const MOCK_TS_MS: u64 = 1_700_000_000_000;

    fn new_event(
        request: &DecisionRequest,
        event: &str,
        outcome: &str,
        error_code: Option<&str>,
    ) -> AdapterEvent {
        AdapterEvent {
            trace_id: request.trace_id.to_string(),
            decision_id: request.decision_id.to_string(),
            policy_id: request.policy_id.to_string(),
            component: ADAPTER_COMPONENT.to_string(),
            event: event.to_string(),
            outcome: outcome.to_string(),
            error_code: error_code.map(std::string::ToString::to_string),
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub enum MockFailureMode {
        #[default]
        Never,
        FailAlways {
            code: &'static str,
        },
        FailAfterN {
            remaining_successes: u32,
            code: &'static str,
        },
        LatencyInjection {
            millis: u64,
        },
        PanicOnCall,
    }

    fn apply_failure_mode(mode: &mut MockFailureMode) -> Result<(), &'static str> {
        match mode {
            MockFailureMode::Never => Ok(()),
            MockFailureMode::FailAlways { code } => Err(code),
            MockFailureMode::FailAfterN {
                remaining_successes,
                code,
            } => {
                if *remaining_successes == 0 {
                    Err(code)
                } else {
                    *remaining_successes -= 1;
                    Ok(())
                }
            }
            MockFailureMode::LatencyInjection { millis } => {
                thread::sleep(Duration::from_millis(*millis));
                Ok(())
            }
            MockFailureMode::PanicOnCall => panic!("mock configured to panic"),
        }
    }

    /// Deterministic test-only trace-id constructor.
    pub fn trace_id_from_seed(seed: u64) -> TraceId {
        TraceId::from_parts(MOCK_TS_MS + seed, u128::from(seed))
    }

    /// Deterministic test-only decision-id constructor.
    pub fn decision_id_from_seed(seed: u64) -> DecisionId {
        DecisionId::from_parts(MOCK_TS_MS + seed, u128::from(seed) << 1)
    }

    /// Deterministic test-only policy-id constructor.
    pub fn policy_id_from_seed(seed: u64) -> PolicyId {
        PolicyId::new(format!("mock.policy.{seed}"), 1)
    }

    /// Deterministic test-only schema-version constructor.
    pub fn schema_version_from_seed(seed: u64) -> SchemaVersion {
        SchemaVersion::new(1, (seed % 10) as u32, (seed % 1_000) as u32)
    }

    /// Mutable mock budget with deterministic consumption tracking.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MockBudget {
        remaining_ms: u64,
        consumed_ms: u64,
        panic_on_overspend: bool,
    }

    impl MockBudget {
        pub fn new(remaining_ms: u64) -> Self {
            Self {
                remaining_ms,
                consumed_ms: 0,
                panic_on_overspend: false,
            }
        }

        pub fn panic_on_overspend(mut self, enabled: bool) -> Self {
            self.panic_on_overspend = enabled;
            self
        }

        pub fn remaining_ms(&self) -> u64 {
            self.remaining_ms
        }

        pub fn consumed_ms(&self) -> u64 {
            self.consumed_ms
        }

        pub fn consume(&mut self, requested_ms: u64) -> Result<(), ControlPlaneAdapterError> {
            if requested_ms > self.remaining_ms {
                if self.panic_on_overspend {
                    panic!("mock budget overspend requested={requested_ms}");
                }
                return Err(ControlPlaneAdapterError::BudgetExhausted { requested_ms });
            }
            self.remaining_ms -= requested_ms;
            self.consumed_ms += requested_ms;
            Ok(())
        }

        pub fn as_budget(&self) -> Budget {
            Budget::new(self.remaining_ms)
        }
    }

    /// Mock context (`Cx`) that can panic on overspend if requested.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MockCx {
        trace_id: TraceId,
        budget: MockBudget,
    }

    impl MockCx {
        pub fn new(trace_id: TraceId, budget: MockBudget) -> Self {
            Self { trace_id, budget }
        }

        pub fn budget_state(&self) -> &MockBudget {
            &self.budget
        }
    }

    impl ContextAdapter for MockCx {
        fn trace_id(&self) -> TraceId {
            self.trace_id
        }

        fn budget(&self) -> Budget {
            self.budget.as_budget()
        }

        fn consume_budget(&mut self, requested_ms: u64) -> Result<(), ControlPlaneAdapterError> {
            self.budget.consume(requested_ms)
        }
    }

    /// Mock decision adapter with configurable allow/deny/timeout responses.
    #[derive(Debug, Clone)]
    pub struct MockDecisionContract {
        responses: VecDeque<DecisionVerdict>,
        failure_mode: MockFailureMode,
        events: Vec<AdapterEvent>,
    }

    impl MockDecisionContract {
        pub fn new(responses: impl IntoIterator<Item = DecisionVerdict>) -> Self {
            Self {
                responses: responses.into_iter().collect(),
                failure_mode: MockFailureMode::Never,
                events: Vec::new(),
            }
        }

        pub fn with_failure_mode(mut self, failure_mode: MockFailureMode) -> Self {
            self.failure_mode = failure_mode;
            self
        }
    }

    impl DecisionAdapter for MockDecisionContract {
        fn evaluate(
            &mut self,
            request: &DecisionRequest,
        ) -> Result<DecisionVerdict, ControlPlaneAdapterError> {
            if let Err(code) = apply_failure_mode(&mut self.failure_mode) {
                self.events.push(new_event(
                    request,
                    "mock_decision_eval",
                    "error",
                    Some(code),
                ));
                return Err(ControlPlaneAdapterError::DecisionGateway { code });
            }

            let verdict = self
                .responses
                .pop_front()
                .unwrap_or(DecisionVerdict::Timeout);
            self.events.push(new_event(
                request,
                "mock_decision_eval",
                verdict.as_str(),
                None,
            ));
            Ok(verdict)
        }

        fn events(&self) -> &[AdapterEvent] {
            &self.events
        }
    }

    /// Mock evidence emitter with deterministic in-memory sink and failure
    /// injection support.
    #[derive(Debug, Clone, Default)]
    pub struct MockEvidenceEmitter {
        entries: Vec<EvidenceLedger>,
        failure_mode: MockFailureMode,
        events: Vec<AdapterEvent>,
    }

    impl MockEvidenceEmitter {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn with_failure_mode(mut self, failure_mode: MockFailureMode) -> Self {
            self.failure_mode = failure_mode;
            self
        }

        pub fn entries(&self) -> &[EvidenceLedger] {
            &self.entries
        }
    }

    impl EvidenceEmitter for MockEvidenceEmitter {
        fn emit(
            &mut self,
            request: &DecisionRequest,
            entry: EvidenceLedger,
        ) -> Result<(), ControlPlaneAdapterError> {
            if let Err(code) = apply_failure_mode(&mut self.failure_mode) {
                self.events.push(new_event(
                    request,
                    "mock_evidence_emit",
                    "error",
                    Some(code),
                ));
                return Err(ControlPlaneAdapterError::EvidenceEmission { code });
            }

            self.entries.push(entry);
            self.events
                .push(new_event(request, "mock_evidence_emit", "ok", None));
            Ok(())
        }

        fn events(&self) -> &[AdapterEvent] {
            &self.events
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mocks::{
        MockBudget, MockCx, MockDecisionContract, MockEvidenceEmitter, MockFailureMode,
        decision_id_from_seed, policy_id_from_seed, schema_version_from_seed, trace_id_from_seed,
    };
    use super::*;

    #[test]
    fn engine_control_plane_shares_exact_nominal_types_with_core() {
        let trace_id: frankenengine_core::control_plane::TraceId =
            TraceId::from_parts(1_700_000_000_000, 99);
        let budget: frankenengine_core::control_plane::Budget = Budget::new(12);
        let mut core_cx: frankenengine_core::control_plane::KernelContext<'_, NoCaps> =
            KernelContext::new(Cx::new(trace_id, budget, NoCaps));
        let gate: frankenengine_core::control_plane::CxEffectGate =
            CxEffectGate::from_context(&core_cx);

        let receipt = gate.admit_host_io("fs_read", 5).expect("admit host io");
        assert_eq!(receipt.verdict, EffectControlVerdict::Admitted);
        assert_eq!(gate.sync_consumed_budget_to(&mut core_cx).expect("sync"), 5);
        assert_eq!(core_cx.budget().remaining_ms(), 7);

        let mut mock_cx = MockCx::new(trace_id_from_seed(3), MockBudget::new(20));
        mock_cx.consume_budget(4).expect("mock consume");
        assert_eq!(mock_cx.budget().remaining_ms(), 16);
    }

    #[test]
    fn control_plane_mocks_cover_budget_failure_modes_and_evidence_emitter() {
        let schema = schema_version_from_seed(42);
        assert_eq!(schema, SchemaVersion::new(1, 2, 42));

        let mut budget = MockBudget::new(10).panic_on_overspend(false);
        assert_eq!(budget.remaining_ms(), 10);
        budget.consume(4).expect("budget consume");
        assert_eq!(budget.remaining_ms(), 6);
        assert_eq!(budget.consumed_ms(), 4);
        assert!(matches!(
            budget.consume(99),
            Err(ControlPlaneAdapterError::BudgetExhausted { requested_ms: 99 })
        ));

        let mut panic_budget = MockBudget::new(2).panic_on_overspend(true);
        let overspend_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = panic_budget.consume(5);
        }));
        assert!(overspend_panic.is_err());

        let request = DecisionRequest {
            decision_id: decision_id_from_seed(7),
            policy_id: policy_id_from_seed(7),
            trace_id: trace_id_from_seed(7),
            ts_unix_ms: 1_700_000_000_007,
            calibration_score_bps: 9_500,
            e_process_milli: 1_000,
            ci_width_milli: 50,
        };

        let mut latency_contract = MockDecisionContract::new([DecisionVerdict::Allow])
            .with_failure_mode(MockFailureMode::LatencyInjection { millis: 0 });
        assert_eq!(
            latency_contract.evaluate(&request).expect("latency allow"),
            DecisionVerdict::Allow
        );

        let mut panic_contract = MockDecisionContract::new([DecisionVerdict::Allow])
            .with_failure_mode(MockFailureMode::PanicOnCall);
        let contract_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = panic_contract.evaluate(&request);
        }));
        assert!(contract_panic.is_err());

        let entry = EvidenceLedgerBuilder::new()
            .ts_unix_ms(request.ts_unix_ms)
            .component("control_plane_test")
            .action("allow")
            .posterior(vec![0.9, 0.1])
            .expected_loss("allow", 0.05)
            .expected_loss("deny", 0.95)
            .chosen_expected_loss(0.05)
            .calibration_score(0.95)
            .fallback_active(false)
            .build()
            .expect("valid evidence entry");

        let mut emitter = MockEvidenceEmitter::new();
        emitter.emit(&request, entry.clone()).expect("emit ok");
        assert_eq!(emitter.entries().len(), 1);
        assert_eq!(emitter.events().len(), 1);

        let mut failing_emitter =
            MockEvidenceEmitter::new().with_failure_mode(MockFailureMode::FailAlways {
                code: "E_EMIT_FAIL",
            });
        assert!(matches!(
            failing_emitter.emit(&request, entry),
            Err(ControlPlaneAdapterError::EvidenceEmission {
                code: "E_EMIT_FAIL"
            })
        ));
    }
}
