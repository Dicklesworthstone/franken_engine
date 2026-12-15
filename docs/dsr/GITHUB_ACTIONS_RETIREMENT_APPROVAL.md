# GitHub Actions Workflow Retirement Approval Packet (Rule-1 Safe)

- **Policy Basis:** `AGENTS.md` (CI / Releases / Automation: NEVER GitHub Actions — ONLY `/dsr`) + Rule 1 (NO FILE DELETION without explicit written user permission).
- **Canonical `/dsr` Replacement:** `scripts/dsr/franken_engine.yaml` (synced to `~/.config/dsr/repos.d/franken_engine.yaml` and `~/.config/dsr/repos.yaml`, `workflow: null`, validated live via `dsr repos validate` and `dsr repos info franken_engine --json`).
- **Status:** **PENDING EXPLICIT OWNER APPROVAL** — ZERO workflow files have been deleted or modified.
- **Enumerated Workflow Files (30):**

| # | File | Bytes | SHA-256 (prefix) | Replacement `/dsr` Check / Lane |
|---|---|---|---|---|
| 1 | `.github/workflows/adversarial_fuzz.yml` | 1008 | `e8bf958378814548` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 2 | `.github/workflows/agent-bead-ops.yml` | 3018 | `3ae046246851fdc2` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 3 | `.github/workflows/claim-truth-reconciliation.yml` | 6317 | `394f783f1cf4f43e` | `dsr quality --tool franken_engine` (`fmt`, `check`, `clippy`, `test`, claim-matrix) |
| 4 | `.github/workflows/collection-runtime.yml` | 2407 | `6b9577c157909e29` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 5 | `.github/workflows/dist.yml` | 4445 | `5af309490ecf0c92` | `dsr build --tool franken_engine` + `dsr release` + `dsr signing` + `dsr sbom` + `dsr slsa` |
| 6 | `.github/workflows/engine-object-id-legacy-parity.yml` | 3329 | `e6d41aaea7594751` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 7 | `.github/workflows/engine-object-id-v2-migration.yml` | 6198 | `6de1ee0a9d65145c` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 8 | `.github/workflows/engine-object-id-versioning-guard.yml` | 2744 | `bda5b413dc0bb0c1` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 9 | `.github/workflows/evidence_refresh.yml` | 4442 | `73f062764d3d73b9` | `scripts/dsr/franken_engine.yaml` `run_claim_to_proof_matrix_gate.sh` + `check_evidence_drift.py` |
| 10 | `.github/workflows/host-effect-journal.yml` | 3399 | `a27fccbddd9f7011` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 11 | `.github/workflows/host-effect-work-budget.yml` | 2627 | `9110a2571c5cd93f` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 12 | `.github/workflows/json-runtime.yml` | 5256 | `afe95f61e20ef0f3` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 13 | `.github/workflows/linux-process-spawn.yml` | 13978 | `052ba868971e5d4c` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 14 | `.github/workflows/main-safety.yml` | 1150 | `8824d8714e6b3763` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 15 | `.github/workflows/native-core-generator-semantics.yml` | 3618 | `e86f86c8be78d37b` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 16 | `.github/workflows/native-runtime.yml` | 39267 | `57b0ea5ce49c766f` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 17 | `.github/workflows/native-wasm.yml` | 3562 | `7ec9073013945492` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 18 | `.github/workflows/perf_regression_gate.yml` | 3367 | `6012f6b4409d112e` | `frankenctl differential-oracle perf` via `/dsr` + RCH |
| 19 | `.github/workflows/primitive-conversions.yml` | 4650 | `63472cc00ccd332d` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 20 | `.github/workflows/quality-gates.yml` | 6964 | `9ca344773ba8f16a` | `dsr quality --tool franken_engine` (`fmt`, `check`, `clippy`, `test`, claim-matrix) |
| 21 | `.github/workflows/reconcile-engine-object-id-migration.yml` | 3320 | `ebc966b7345bf928` | `dsr quality --tool franken_engine` (`fmt`, `check`, `clippy`, `test`, claim-matrix) |
| 22 | `.github/workflows/reconcile-fe-claim-011-docs.yml` | 2432 | `816d6fbbc7526469` | `dsr quality --tool franken_engine` (`fmt`, `check`, `clippy`, `test`, claim-matrix) |
| 23 | `.github/workflows/reconcile-red-team-contract-digest.yml` | 3367 | `e3df98455724d237` | `dsr quality --tool franken_engine` (`fmt`, `check`, `clippy`, `test`, claim-matrix) |
| 24 | `.github/workflows/red-team-repeated-trial-gate.yml` | 5182 | `69c91b0432884777` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 25 | `.github/workflows/red-team-repeated-trial-measurement.yml` | 7618 | `faec803afa96d08a` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 26 | `.github/workflows/reflect-properties.yml` | 3431 | `288aaebb56d53c09` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 27 | `.github/workflows/runtime-builtin-semantics.yml` | 20426 | `93a6bd20bfd54074` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 28 | `.github/workflows/runtime-value-provenance.yml` | 3672 | `ccf9dd7fcc01d8c3` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 29 | `.github/workflows/set-algebra-runtime.yml` | 2302 | `0b4e92c8195386d2` | `scripts/dsr/franken_engine.yaml` self-hosted `/dsr` + RCH check lane |
| 30 | `.github/workflows/version_matrix_conformance.yml` | 2467 | `28d66de250fcd676` | `scripts/run_test262_es2020_gate.sh` + `scripts/run_test262_ratchet_gate.sh` via `/dsr` |

## Owner Sign-Off Checklist (Required Before Any Removal)

- [ ] Confirm `dsr repos validate` reports `franken_engine: OK`.
- [ ] Confirm `dsr quality --tool franken_engine` completes green on `main`.
- [ ] Confirm explicit written owner authorization for the exact removal command (`git rm .github/workflows/*.yml`).
