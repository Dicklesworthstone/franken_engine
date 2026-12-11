# FrankenEngine Impossible-by-Default Demos

## How To Use This Index

Most entries below are directory-based demos and shell verifiers; run the listed
`verify.sh` or `demo.sh` command from the repository root. The `frankenengine-engine`
crate also ships five Cargo `[[example]]` targets (`live_guardplane_decision_example`,
`live_ifc_declassification_example`, `live_signed_decision_receipt_example`,
`self_replacement_lineage_replay`, and `live_revocation_first_gate`, with the last
two requiring `--features governance-surfaces`).

## Impossible-by-Default Capabilities

The following table maps FrankenEngine's 13 impossible-by-default capabilities
from PLAN section 3.2 to the shipped example directories in this repository.

| # | Capability | Demo Directory | Command |
|---|------------|----------------|---------|
| 1 | Receipts | `02_signed_decision_receipt` | `./examples/02_signed_decision_receipt/verify.sh` *(live JS + fresh Ed25519 receipt)* |
| 2 | Replay | `05_replay_demo` | `./examples/05_replay_demo/verify.sh` *(live JS via `frankenctl`)* |
| 3 | Checkpoints | `20_signed_checkpoints` | `./examples/20_signed_checkpoints/verify.sh` *(live compiled `policy_checkpoint_integration`)* |
| 4 | Quarantine | `07_quarantine_mesh` | `./examples/07_quarantine_mesh/demo.sh` *(IN_MEMORY_SIM_ONLY: 3-node in-memory sim — see `FE-CLAIM-005`)* |
| 5 | Proof-carrying adaptive optimization | `15_proof_carrying_optimization` | `./examples/15_proof_carrying_optimization/verify.sh` *(SPEC_FIXTURE_ONLY: unshipped runtime surface — see `FE-CLAIM-017`/`019` / `bd-bbs2p`)* |
| 6 | Capability-typed rejection boundary | `06_capability_typed` | `./examples/06_capability_typed/verify.sh` *(live JS via `frankenctl`)* |
| 7 | Deterministic resource exhaustion semantics | `13_resource_budget_demo` | `./examples/13_resource_budget_demo/verify.sh` *(live JS AARA budget exhaustion + 4 governance subsystems)* |
| 8 | Revocation-first execution gates | `14_revocation_first_gate` | `./examples/14_revocation_first_gate/verify.sh` *(live Ed25519 revocation gate via `run_live_revocation_first_gate_example.sh`)* |
| 9 | Distributed anti-entropy trust reconciliation | `09_anti_entropy_trust_reconciliation` | `./examples/09_anti_entropy_trust_reconciliation/verify.sh` *(SPEC_FIXTURE_ONLY: unshipped runtime surface — see `FE-CLAIM-005`)* |
| 10 | Red/Blue coevolution | `19_red_blue_coevolution` | `./examples/19_red_blue_coevolution/verify.sh` *(SPEC_FIXTURE_ONLY: unshipped runtime surface — see `FE-CLAIM-011` / `bd-0lim8`)* |
| 11 | Self-replacement lineage | `16_self_replacement_lineage` | `./examples/16_self_replacement_lineage/verify.sh` *(live compiled `self_replacement_lineage_replay`)* |
| 12 | Information-flow confinement | `17_information_flow_confinement` | `./examples/17_information_flow_confinement/verify.sh` *(live Ed25519 IFC pipeline via `22_live_ifc_declassification`)* |
| 13 | Security-proof-guided specialization | `18_proof_guided_specialization` | `./examples/18_proof_guided_specialization/verify.sh` *(SPEC_FIXTURE_ONLY: unshipped runtime surface — see `FE-CLAIM-019`/`020` / `bd-bbs2p`)* |

## Additional Examples

- `01_hello_world` - General FrankenEngine introduction
- `03_doctor_input` - Doctor diagnostic tooling
- `04_bench_vs_node` - Performance benchmarking
- `11_cli_workflow_smoke` - CLI workflow demonstration
- `12_frankenctl_react_demo` - Fail-closed React compile contract demo
- `23_differential_oracle` - Cross-runtime differential oracle: `./examples/23_differential_oracle/demo.sh`
- `24_conformance_frontier` - Ranked conformance coverage gaps: `./examples/24_conformance_frontier/demo.sh`
- `25_flight_recorder` - Evidence flight recorder + time-travel debugger: `./examples/25_flight_recorder/demo.sh`
- `26_non_exfiltration_certificate` - Signed E8 non-use/non-exfiltration certificate for an agent run: `./examples/26_non_exfiltration_certificate/demo.sh`

Each example directory contains its own README plus the command listed above.
