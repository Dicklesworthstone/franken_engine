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
| 1 | Receipts | `02_signed_decision_receipt` | `./examples/02_signed_decision_receipt/verify.sh` |
| 2 | Replay | `05_replay_demo` | `./examples/05_replay_demo/verify.sh` |
| 3 | Checkpoints | `20_signed_checkpoints` | `./examples/20_signed_checkpoints/verify.sh` *(fixture: runs no engine code)* |
| 4 | Quarantine | `07_quarantine_mesh` | `./examples/07_quarantine_mesh/demo.sh` |
| 5 | Proof-carrying adaptive optimization | `15_proof_carrying_optimization` | `./examples/15_proof_carrying_optimization/verify.sh` *(fixture: runs no engine code)* |
| 6 | Capability-typed rejection boundary | `06_capability_typed` | `./examples/06_capability_typed/verify.sh` |
| 7 | Deterministic resource exhaustion semantics | `13_resource_budget_demo` | `./examples/13_resource_budget_demo/verify.sh` |
| 8 | Revocation-first execution gates | `14_revocation_first_gate` | `./examples/14_revocation_first_gate/verify.sh` *(fixture: runs no engine code; live: `./scripts/run_live_revocation_first_gate_example.sh`)* |
| 9 | Distributed anti-entropy trust reconciliation | `09_anti_entropy_trust_reconciliation` | `./examples/09_anti_entropy_trust_reconciliation/verify.sh` *(fixture: runs no engine code)* |
| 10 | Red/Blue coevolution | `19_red_blue_coevolution` | `./examples/19_red_blue_coevolution/verify.sh` *(fixture: runs no engine code)* |
| 11 | Self-replacement lineage | `16_self_replacement_lineage` | `./examples/16_self_replacement_lineage/verify.sh` *(fixture: runs no engine code; live: `cargo run -p frankenengine-engine --no-default-features --features governance-surfaces --example self_replacement_lineage_replay`)* |
| 12 | Information-flow confinement | `17_information_flow_confinement` | `./examples/17_information_flow_confinement/verify.sh` *(fixture: runs no engine code; live: `./examples/22_live_ifc_declassification/verify.sh`)* |
| 13 | Security-proof-guided specialization | `18_proof_guided_specialization` | `./examples/18_proof_guided_specialization/verify.sh` *(fixture: runs no engine code)* |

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
