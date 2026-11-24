# Resource Budget Demo

This example demonstrates the deterministic resource-exhaustion escalation contract for one extension workload: `throttle -> sandbox -> suspend -> terminate`.

## Status

**IMPLEMENTED (live subsystem wiring)**: `franken_resource_budget_demo` drives all four real runtime governance/control modules and assembles the replay-stable `EscalationLog` via `ResourceEscalationController::execute_escalation_from_inputs` (not the scripted template method):

- **Throttle**: invokes `queueing_admission_control::AdmissionController::check_admission` under real stage backlog and 88% utilization, emitting a content-hashed `AdmissionReceipt` (`adm-*`) and `AdmissionDecision::Queue`.
- **Sandbox**: invokes `resource_certificate_governance::GovernanceEvaluator::evaluate` with over-budget CPU/heap `CertificateEvidence` and a CPU regression, emitting a content-hashed `GovernanceReceipt` with `GovernanceVerdict::MultipleViolations`.
- **Suspend**: feeds the observed compute and memory usage into `runtime_decision_theory::DecisionContext::record_compute` / `record_memory` so `DecisionContext::decide` genuinely triggers `LaneAction::SuspendAdaptive` with `DemotionReason::BudgetExhausted`.
- **Terminate**: records `TerminationReason::PersistentExhaustion` and measured utilization/final measurements through `ResourceEscalationController::execute_escalation_from_inputs`.

## Run

From the repository root:

```bash
./examples/13_resource_budget_demo/demo.sh
./examples/13_resource_budget_demo/verify.sh
```

`verify.sh` fails closed unless the sequence order, monotonic timestamps, `queueing_admission_control` receipt hash, `resource_certificate_governance` `MultipleViolations` receipt hash and violation count, `DecisionContext::decide` `SuspendAdaptive`/`budget_exhausted` outcome, and measured final exhaustion values are all present.

## Why This Is Impossible By Default In Node Or Bun

Node and Bun do not provide per-extension deterministic resource semantics as a native runtime contract. They can report process-level pressure or let applications bolt on their own limits, but they do not ship:

- queue/admission receipts tied to one extension stage,
- certificate-governed CPU and heap budget evidence,
- replay-stable adaptive suspension on budget exhaustion,
- or a unified deterministic escalation artifact that moves one extension from throttle to terminate.

The checked-in [`sample_exhaustion_log.json`](./sample_exhaustion_log.json) is a historical fixed-timestamp schema illustration; live verification always runs `franken_resource_budget_demo`.
