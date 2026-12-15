# Reality-Check 5-Epic Backlog Crosswalk & Gated BRIDGE Un-Deferral Plan (2026-12-14)

- **Consumer:** `scripts/e2e/p8_offline_demos_and_graph_audit.sh` and operators triaging `br ready` across overlapping 2026 reality-check epics.
- **Defect Class Justifying This Crosswalk:** Five concurrent reality-check / bridge epics (`tu32j`, `g2vrp`, `9vouw`, `ls9oh`, `kbhh6`) overlapped on CI migration, CLI portability, claim recertification, and Tier-I/B performance, while `259` `BRIDGE` child tasks were deferred without explicit re-entry gates.
- **Deletion Condition:** Delete once `bd-rc-2026-12-14-bridge-kbhh6` closes and the superseded epics (`g2vrp`, `ls9oh`, `9vouw`) are consolidated or closed in `.beads/issues.jsonl`.

## 1. Live Work-Graph Snapshot (`.beads/issues.jsonl`, 2026-12-14)

- **Total issues:** `5,234` (`4,547` closed, `357` open, `59` in_progress, `270` deferred, `1` blocked)
- **Active dependency cycles:** `0` (`br dep cycles` clean)

| Epic ID | Status | Children (Live Breakdown) | Primary Scope & Non-Duplication Boundary |
| --- | --- | --- | --- |
| `bd-performance-conformance-bridge-tu32j` | `open` | `465` (`195` open, `10` closed, `1` in_progress, `259` deferred) | Long-horizon Node/Bun parity, full ES2020 Test262, and fleet/TEE evidence tracks (`BRIDGE-2026`). |
| `bd-rc-2026-11-11-epic-g2vrp` | `open` | `25` (`11` closed, `10` open, `3` in_progress, `1` deferred) | Nov 2026 build/gate remediation. Deferred `.4` (`/dsr` CI) is superseded by `kbhh6.5`. |
| `bd-9vouw` | `open` | `538` (`472` closed, `33` open, `33` in_progress) | Core JS/TS/React/Node correctness and runtime security hardening; `.11` (`ADR-0010` owner ceremony) feeds `kbhh6.15`. |
| `bd-rc-1212-ls9oh` | `open` | `36` (`10` in_progress, `26` open) | Installed-CLI qualification & incident replay; `.5` (5 helper paths) is extended to full 21-site portability + skew guard by `kbhh6.1`; `.18/.22` truth-oracle alignment feeds `kbhh6.5`. |
| `bd-rc-2026-12-14-bridge-kbhh6` | `open` | `19` (`2` in_progress, `17` open) | Dec 2026 Reality-Check Bridge closing the 8 verified high-leverage gaps without duplicating closed work. |

## 2. Pillar Ownership & Deduplication Map

| `kbhh6` Pillar | Supersedes / Integrates With | Concrete Delivered Product Artifact |
| --- | --- | --- |
| **P1 (`.5/.6`)** `/dsr` CI & 13/13 Fresh Truth Oracle | Supersedes deferred `g2vrp.4`; integrates `ls9oh.18/.22`, `bd-15w28` | `scripts/dsr/franken_engine.yaml`, `claim_evidence_ledger.rs` M6 cone Merkle verifier, `frankenctl claims evaluate-matrix`, `docs/dsr/GITHUB_ACTIONS_RETIREMENT_APPROVAL.md` |
| **P2 (`.7/.8`)** Test262 YAML 1.2 + `ConformanceEval` + Ratchet | Integrates `tu32j.13.1` | `test262_harness.rs` YAML 1.2 escapes, crate-private `ConformanceEvalToken`, `test262_es2020_normative_manifest_v1.json` (`33,472` ES2020 tests), `scripts/run_test262_ratchet_gate.sh` |
| **P3 (`.3/.4`)** M1 `check`/`run` Soundness & Exit-3 | Integrates `bd-9vouw.7`, `FE-CLAIM-012` | `authority_footprint.rs` (`FE-CAP-0001`/`0002`), `lowering_pipeline.rs` dynamic codegen aliases, shared `CliExitDisposition` exit `3`, 50-vector integration suite |
| **P4 (`.1/.2`)** Workspace Portability & Sibling Skew Guard | Extends `ls9oh.5` (5 sites -> all 21 prod sites across 16 files) | `workspace_locator.rs`, `FE-PORTABILITY-0001` static ban, `FRANKENENGINE_BUILD_FINGERPRINT` + `SiblingBinarySkewError` |
| **P5a (`.13/.14`)** Tier-I De-Regression, 35/35 Heap Envelope, M3 GRO | Integrates `tu32j` perf lanes | Markov deopt hysteresis, Tarjan-SCC AARA hoisting, manifest `resource_envelope`, `perf_eprocess_gate.rs` |
| **P5b (`.15/.16`)** `ADR-0010` Kit, Tier-B OSR, Real Tier-A `.rco` | Integrates `bd-9vouw.11` | `scripts/sign_adr_0010_owner_approval.sh`, live Tier-B S1 OSR, real persisted `.rco` snapshots |
| **P6 (`.9/.10`)** M5 `QF_BV` SMT Verifier & 6/6 Track-G | Integrates `bd-bbs2p`, `bd-cixqu.7.13` | `optimization_proof_carriers.rs` M5 `QF_BV`+IFC+capability verifier, `scripts/run_track_g_full_proof_bundle.sh` (`1/6 -> 6/6` proven) |
| **P7 (`.11/.12`)** M4 Conformal + BOCPD Shadow Graduation | Integrates shadow daemon tracks | `shadow_promotion_controller.rs`, `frankenctl shadow burn-in` |
| **P8 (`.17/.18`)** Offline Prebuilt Demos & Crosswalk | Eliminates `GITHUB_ACTIONS=true` demo leaks | `examples/*/{demo,verify}.sh` prebuilt-first, `scripts/e2e/run_all_canonical_demos_offline.sh` (`<15s` offline), this crosswalk |

## 3. Gated `BRIDGE-2026` (`tu32j`) Un-Deferral Criteria

The `259` deferred `bd-performance-conformance-bridge-tu32j.*` tasks remain deferred until ALL four prerequisite gates pass at a single revision:
1. **Packaging & Portability Gate (`kbhh6.1/.2` closed):** Relocated `frankenctl` + sibling binaries pass `--build-fingerprint` skew checks with `0` production `CARGO_MANIFEST_DIR` sites.
2. **Constitutional `/dsr` Truth Gate (`kbhh6.5/.6` closed):** `dsr repos validate` clean (`workflow: null`) and M6 covered-cone verifier passes with `0` tampered locks.
3. **Test262 Monotonic Ratchet Gate (`kbhh6.7/.8` closed):** Packaged `frankenctl test test262` passes `6/6`, 53k-file `pyyaml` differential audit reports `0` discrepancies, and `run_test262_ratchet_gate.sh` guards the ES2020 pass set.
4. **Same-Invocation Incumbent Perf Baseline (`kbhh6.13/.14` closed):** `35/35` benchmarks execute exact-match against live Node and Bun in the same invocation with zero Tier-I regressions (`<1.0x` vs Tier-R).

Once Gates 1–4 pass, un-defer `tu32j` children strictly in wave order (ES2020 conformance slices -> Tier-B native codegen -> fleet/TEE hardware runs), never reopening deferred tasks speculatively.
