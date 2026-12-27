# FrankenEngine

<div align="center">
  <img src="docs/assets/franken_engine_illustration.webp" alt="FrankenEngine — native Rust runtime for high-trust extension workloads">
</div>

<div align="center">

[![Rust 2024](https://img.shields.io/badge/Rust-2024-orange.svg)](https://www.rust-lang.org/)
[![Unsafe Forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://doc.rust-lang.org/reference/unsafe-keyword.html)
[![Deterministic Replay](https://img.shields.io/badge/replay-deterministic-blue.svg)](./docs/RUNTIME_CHARTER.md)
[![Claim-to-Proof Matrix](https://img.shields.io/badge/claims-gated-purple.svg)](./docs/CLAIM_TO_PROOF_MATRIX_V1.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

</div>

A native Rust runtime for adversarial JavaScript/TypeScript extension workloads, built around four constitutional rules: native-only core execution (no V8/JSC/QuickJS bindings), deterministic replay of high-impact decisions, signed evidence for every containment action, and claim-language that cannot exceed its evidence.

### Why Each Constitutional Rule Exists

Each rule pays for itself by closing a class of failure that binding-led runtimes cannot close cheaply.

| Rule | Failure class it closes | Concrete mechanism |
|---|---|---|
| **Native-only core execution** (`Charter §2`) | Binding-led runtimes ship with megabytes of upstream unsafe C++/Zig that is *outside* the IFC/capability algebra. Retrofitting type-safe authority membranes around them is structurally lossy. | The lowering pipeline owns parser-to-scheduler semantics in Rust with `#![forbid(unsafe_code)]`. IFC labels are computed at IR2; capability checks gate every hostcall edge. |
| **Deterministic replay** (`Charter §3`) | Streaming policy decisions made under wall-clock pressure are not reproducible from a postmortem. Forensic causation breaks. | Replay captures the IR3 program, policy snapshot, model snapshot, evidence stream, and randomness transcript. The `bd-2488a` coverage gate fails closed unless every high-severity decision in the declared inventory replays byte-for-byte. |
| **Signed evidence for containment** (`Charter §3` + `§6`) | Containment actions taken without auditable evidence become indistinguishable from misconfiguration; rolling them back leaves no record that they happened. | Runtime evidence entries are Ed25519-signed with the invocation's runtime authority key and batch-sealed via chained `EvidenceChainReceipt` envelopes (individual `EvidenceEntry` records carry no `prev_hash`); artifact bundles ship with a `run_manifest.json` carrying schema id, host facts, content hashes, and operator-verification commands. |
| **Claim-language constraints** (`Charter §7`) | Documentation drifts ahead of evidence faster than evidence is rebuilt. README claims become marketing. | The `docs/CLAIM_TO_PROOF_MATRIX_V1.md` gate refuses prose whose actual wording state is stronger than `allowed_state` and emits exact `downgrade_text` for any violation. Forbidden absolute-superiority terms (`guarantees`, `unbreakable`, `always`, `proves`, `category-defining`, `>=Nx faster`) require backing artifacts. |

`frankenctl replay counterfactual` answers what a recorded run would have come to under another loss table. It authenticates and replays the original, runs the program again on the recorded inputs, and signs both decisions with the reason they differ. If the program would have needed an input that was not recorded, the answer is `unknown`.

---

## Project Status

This is research-grade infrastructure, not a packaged product.

- **Latest published release: `v0.2.0`** (2026-10-04, after the first release, `v0.1.0`). Prebuilt `frankenctl` binaries (Linux x86_64, macOS Apple Silicon and Windows x86_64) ship via [GitHub Releases](https://github.com/Dicklesworthstone/franken_engine/releases), each with a `.sha256` sidecar, and the checksum-verified `curl | bash` installer ([`install.sh`](./install.sh), plus [`install.ps1`](./install.ps1) on Windows) installs them; the bash installer falls back to a source build on other platforms. The standalone source/release build resolves only workspace and registry sources and requires no `/dp` sibling checkout (`bd-gw4cg`); see *Standalone Mode*. `frankenengine-core` and `frankenengine-engine` carry the prepared candidate version (`0.3.0`); publication remains blocked by [#6](https://github.com/Dicklesworthstone/franken_engine/issues/6) / `bd-15w28` until the required regression gates pass. See [`CHANGELOG.md`](./CHANGELOG.md) for the evidence trail.
- **README claim wording has an invoked gate.** When run, [`./scripts/run_claim_to_proof_matrix_gate.sh ci`](./scripts/run_claim_to_proof_matrix_gate.sh) checks this file against [`docs/claim_to_proof_matrix_v1.json`](./docs/claim_to_proof_matrix_v1.json). Claims classified `hypothesis` or `target` must say so explicitly; absolute-superiority language without artifacts is rejected. Continuous CI enforcement and automatic re-execution of every producer are not established.
- **Automation surfaces ship in advisory-only mode.** The shadow daemon and related automations cannot execute live mutations or production deployments until adoption gates are explicitly verified green. See [`docs/SHADOW_DAEMON_PROOF_STATE.md`](./docs/SHADOW_DAEMON_PROOF_STATE.md).

### Status Legend

Three qualifiers recur throughout this document. They carry binding meaning under [`docs/RUNTIME_CHARTER.md`](./docs/RUNTIME_CHARTER.md) §7 and are gated by [`./scripts/run_claim_to_proof_matrix_gate.sh ci`](./scripts/run_claim_to_proof_matrix_gate.sh). The authoritative ledger is [`docs/CLAIM_TO_PROOF_MATRIX_V1.md`](./docs/CLAIM_TO_PROOF_MATRIX_V1.md).

| Qualifier | Meaning | What it means for you |
|---|---|---|
| **OBSERVED** | Revision-bound artifacts and a verification command are linked. The strongest permitted wording, subject to the truth ledger's freshness state. | Rely only within the artifact's stated revision, environment, inputs, and recertification scope. |
| **TARGETED** | A design goal or SLO is documented, but observed proof is not linked yet. | Treat as a roadmap commitment, not a current guarantee. Plan accordingly. |
| **HYPOTHESIS** | Projected or optional behaviour that must not be read as shipped proof. | Do not build dependencies on this surface until it promotes. |

The gate fails when the actual wording state of a README sentence is stronger than the matrix's `allowed_state` for that claim, and emits exact `downgrade_text` for any violation. Forbidden absolute-superiority terms (`guarantees`, `unbreakable`, `always`, `proves`, `category-defining`, `>=Nx faster`) require backing artifacts.

### Historical Milestone Log (Wave 4 — May 2026)

Archived milestone summary from the May 2026 Wave 4 cycle — superseded by the `v0.2.0` release (2026-10-04) and held `v0.3.0` candidate (see [`CHANGELOG.md`](./CHANGELOG.md) for current entries):

- **README hypothesis-claim promotion campaign** (IDEA-WIZARD-XIII, `bd-ly6hp`) shipped its six-child series wiring live proof bundles for every previously-hypothesised README claim, plus a no-mock acceptance drill (`bd-ly6hp.6`) that rejects fixtures.
- **Live quarantine-mesh proof wrapper** (`bd-ly6hp.3`) ships, narrowing the gap to OBSERVED on the fleet-immune SLO.
- **Capability-typed authority proof pilot** (`bd-ly6hp.4`) lands the first end-to-end ambient-authority rejection lane.
- **IDEA-WIZARD-XI promotion controller** (`bd-xg3d6` parent) closed all six children: eligibility composer (`bd-4j2ck`), workload-regime transfer guard (`bd-jp4r0`), promotion-control contract (`bd-sisok`), no-mock replay drill (`bd-xbesa`), operator-runbook status (`bd-yo0eh`), and demotion rollback + safe-mode replay receipts (`bd-or2e1`).
- **Real (non-simulated) hot-path proof lanes** (IDEA-WIZARD-X, `bd-t5k40`): `MockCertificate` and `hot_paths_simulation` artifacts are now rejected by the contract gate.
- **`franken-core` extracted modules** compile standalone for the first time (`bd-zsais` series): class semantics, async functions, async generators, accessor descriptors, heap-backed own-property storage.

### Versioning & Release Posture

The latest published release is `v0.2.0`. The two runtime crates (`frankenengine-core`, `frankenengine-engine`) carry the prepared `0.3.0` candidate version so their source-breaking exhaustive-enum evolution is explicit; unrelated workspace packages remain at `0.1.0`. The candidate has not been published and remains blocked by [#6](https://github.com/Dicklesworthstone/franken_engine/issues/6) / `bd-15w28`. Artifact bundles still version individual runtime behaviours, decisions, and benchmark claims independently of Cargo semver.

| Concept | What it is |
|---|---|
| **Cargo package versions** | `frankenengine-core` and `frankenengine-engine` are `0.3.0`, the prepared candidate version; every other workspace package remains at `0.1.0`. None of them is published to crates.io. |
| **Backup tags** (`backup/main-tip-*`, `backup/worktree-tip-*`) | Periodic preservation tags so a future bisect can find a known-good point. Not releases. |
| **GitHub Releases** | `v0.1.0` (2026-05-29) and `v0.2.0` (2026-10-04) ship `frankenctl` for Linux x86_64, macOS arm64 and Windows x86_64, each with a `.sha256` sidecar. `v0.3.0` remains an unpublished candidate held on #6 / `bd-15w28`; a future GA release remains gated by the GA-exit evidence package. |
| **Artifact bundle version** (`franken-engine.proof-artifact-manifest.v1`) | The schema version that every gate's `run_manifest.json` carries. Bumped when the manifest shape changes; pinned by `SchemaId` in evidence records. |
| **`SchemaId`** (per persisted type) | Content hash of a schema definition. Automatically detects schema evolution; replay refuses to silently reinterpret old bytes under a new schema. |
| **Bead** (`bd-<base36>` in `.beads/issues.jsonl`) | The unit of work granularity. Every claim in the claim-to-proof matrix names a single owning bead; closing the bead is the unit of release-level change. |

The practical effect: if you ask "what version of FrankenEngine should I pin?", the right answer is **a specific commit SHA plus a specific artifact-bundle manifest**, not a semver string. Downstream consumers (e.g. `/dp/franken_node`) consume FrankenEngine by path-dep in Cargo.toml plus a documented commit SHA, not by a published crate version. That's also why `CHANGELOG.md` is organised into research-grouped capability waves instead of release headings.

When the GA-exit package becomes complete, the research line can advance to a separately approved tagged GA release and the artifact-bundle-versioning model will sit alongside conventional semver. Until then, treat a commit SHA plus its artifact-bundle manifest as the system of record.

---

## Build From Source (Quick Start)

```bash
git clone https://github.com/Dicklesworthstone/franken_engine.git
cd franken_engine
cargo build --release -p frankenengine-engine --bin frankenctl
./target/release/frankenctl version
```

Then run the end-to-end smoke that exercises `compile` → `verify` → `run` → `replay` on a minimal `const answer = 40 + 2;` program (proving the CLI pipeline shape, not general JS language coverage):

```bash
FRANKENCTL_BIN=./target/release/frankenctl ./scripts/e2e/readme_cli_workflow_smoke.sh
```

Artifacts land under `artifacts/readme_cli_workflow_smoke/<timestamp>/` with a content-hash manifest, structured events, command transcript, and the emitted compile/run/replay payloads. The outer manifest and `link_signature`/`signed_link` fields use unkeyed SHA-256 bindings; authentication of runtime-signed inner evidence is a separate check.

The workspace exposes ten member crates; the operator-facing ones and their binaries:

| Cargo crate | Binary targets |
|---|---|
| `frankenengine-engine` | `frankenctl` (primary CLI), `franken-react-sidecar`, `franken-benchmark-evidence-export`, `franken-architecture-inventory`, `franken-decision-demo`, `franken-quarantine-mesh-demo` |
| `frankenengine-extension-host` | — (library only) |
| `frankenengine-test-support` | — (library only; mock control-plane adapters, latency/failure injection) |
| `frankenengine-control-plane-integration-tests` | — (library only; owns control-plane integration tests and the public Buffer API target) |
| `frankenengine-metamorphic` | `run_metamorphic_suite`, `run_parser_metamorphic` (library + binaries; metamorphic-relation runner) |
| `frankenengine-core` | — (library only; extracted runtime core) |
| `dp` | — (library only; QQ-track secure-aggregation primitive, `bd-cixqu.43.2`) |
| `franken-engine-deterministic-derive` / `franken-engine-deterministic-trait` / `franken-engine-fixed-layout-derive` | — (proc-macro / trait support crates) |

The `franken-core` extraction crate sits under `crates/franken-core/` and is now included in the root workspace as a first-class member while its standalone manifest remains compileable. The old missing-module/reference-only state was superseded by the `bd-zsais`, `bd-dymfz`, and `bd-nwhcp` series, and `bd-cixqu.10.8` forbids reintroducing a `workspace.exclude` entry for `crates/franken-core`.

---

## TL;DR

### The Problem

Node and Bun are excellent general-purpose JavaScript runtimes, but extension-heavy agent systems and other adversarial workloads need a different default posture: active containment, deterministic forensics, explicit runtime authority boundaries, and claim language that can be defended with reproducible evidence. Retrofitting any of those into a binding-led engine is structurally painful.

### The Solution

FrankenEngine is a from-scratch Rust execution substrate where security, replay, and evidence are first-class concerns of the core pipeline rather than instrumentation around it. What ships today:

- a native baseline interpreter with `baseline_deterministic_profile`, `baseline_throughput_profile`, and an `adaptive_profile_router` for policy-driven lane selection;
- a probabilistic guardplane that updates Bayesian risk and crosses e-process boundaries to trigger `allow / challenge / sandbox / suspend / terminate / quarantine`;
- deterministic replay over a declared high-severity allow/deny/escalate inventory, plus a fixed-input CLI determinism proof: `frankenctl compile` artifacts are byte-identical and `frankenctl run` artifacts are identical modulo the per-invocation runtime signing authority (the sealed IR4 witness is byte-identical);
- a binding **claim-to-proof matrix** that refuses to let documentation get ahead of the evidence.

### Where Each Capability Stands Today

The table below mirrors [`docs/CLAIM_TO_PROOF_MATRIX_V1.md`](./docs/CLAIM_TO_PROOF_MATRIX_V1.md). States carry binding meaning under `docs/RUNTIME_CHARTER.md` §7.

| Capability | State | What that actually means |
|---|---|---|
| Native execution profiles (`baseline_deterministic_profile`, `baseline_throughput_profile`, `adaptive_profile_router`) | OBSERVED | Live in tree, exercised by the CLI smoke and the RGC execution-profile gate. |
| Probabilistic guardplane (Bayesian + e-process boundaries) | OBSERVED | Default live host-effect guardplane hooks on `ExecutionOrchestrator` / `frankenctl run` (`guardplane_hook_scope=host_effects`, in-flight `Sandbox` capability narrowing, durable `Quarantine` admission barrier, signed `EvidenceChainReceipt` decision batch) plus `examples/live_guardplane_decision_example.rs`; production containment-latency campaign remains `TARGETED` (`FE-CLAIM-012`). |
| Deterministic replay for the declared high-severity inventory | OBSERVED | `replay_coverage` proof gate (`bd-2488a`) + fixed-input CLI determinism proof (`compile` byte-identical; `run` identical modulo per-invocation signing authority). |
| Cryptographic decision receipts with transparency-log + MMR proofs (signing OBSERVED; TEE attestation is HYPOTHESIS — simulated by default) | OBSERVED (signing + transparency log) · HYPOTHESIS (TEE) | Receipt-only proof handle (`bd-cixqu.1.1`) and transparency log + MMR inclusion/consistency proofs (`bd-cixqu.1.2`) are live, cross-referenced and content-addressed by `scripts/run_rgc_signed_decision_receipt.sh` + replay wrapper (`bd-cixqu.1.4`). TEE attestation policy (`bd-cixqu.1.3`) is simulated-by-default — no hardware root of trust, the `tee-real-sdk` SDK path is unwired (`tee_live_quote.rs`) — so it stays HYPOTHESIS (`FE-CLAIM-004-TEE`). |
| Fleet immune system / quarantine propagation convergence SLO | TARGETED | The N-node harness, bounded SLO declaration, de-escalation primitive, and partition profiles exist, but the published CI gate validates contract shape and source references without executing the harness or preserving measured percentiles. |
| Capability-typed ambient-authority rejection on selected hostcall/import edges (the end-to-end TS-to-IR contract is TARGETED) | OBSERVED (selected edges) · TARGETED (end-to-end) | Effect-set IR2 annotation (`bd-cixqu.3.1`), lowering-side rejection of ambient-authority calls on the shipped hostcall/import edges (`bd-cixqu.3.2`), 17-scenario red-team negative corpus (`bd-cixqu.3.3`), and `scripts/run_rgc_capability_typed_compile_time.sh` + replay wrapper (`bd-cixqu.3.4`). This is what an embedder gets by default. `frankenctl run` and `agent-sandbox` refuse a free `require` and a direct `eval` the same way, but give the program the ordinary `process` object and check what it does with it at run time. The end-to-end compile-time TS-to-IR contract over *all* ambient constructs remains TARGETED (`FE-CLAIM-006`; see *Threat Model* and *Module System & Compatibility Matrix*). |
| Information-flow control with signed declassification receipts | OBSERVED | Live IFC example in `examples/live_ifc_declassification_example.rs` (`bd-dpfvh`). |
| Red-team compromise-rate comparison | TARGETED | The exact v2 path executes ten contract-declared scenarios under pinned FrankenEngine, Node, and Bun binaries, requires 100 receipt-bound stability/replay repetitions per pair, and applies a one-scenario zero-cell guard in the sole Rust verdict gate; no current non-fixture v2 campaign plus passing verdict is preserved and linked. |
| Signal-to-action latency for containment | TARGETED | Operational target at or below 250ms median under declared workload conditions; measured-latency artifacts pending (no production measurement committed). |
| Cross-runtime Node/Bun denominator throughput | TARGETED | A historical June 2026 dirty-worktree bundle (expired under its own 90-day freshness rule on 2026-09-20) records unweighted admitted-case ratios of `0.000920x` Node and `0.000791x` Bun under asymmetric lifecycles; its lock reproduces correctness, not timing, so it is not the weighted denominator contract. |
| Proof-carrying compilation, formal policy semantics, theorem-backed compiler (`FE-CLAIM-016`–`FE-CLAIM-021`) | HYPOTHESIS | STAY_HYPOTHESIS per the G.10 reality-check (`docs/operator-gates/FE_CLAIM_016_021_PROMOTION_DECISION.md`). Two of six claims now ship live, sound, non-fixture producers: `FE-CLAIM-016` builds and kernel-verifies all 9 `@[default_target]` Lean 4.32.2 modules (`leanchecker` + `Lean.collectAxioms` across 171 public + 1 private = 172 hand-written theorems and 581 total audited kernel `.thmInfo` entries, zero `sorryAx`/custom axioms/`native_decide`), and `FE-CLAIM-017` drives 6 real JS modules + 6 G.6 differential validators through `franken_translation_validation_producer`. All six rows stay `HYPOTHESIS` under G.10 because `FE-CLAIM-018`–`021` still lack qualifying live bundles and no committed 6-claim `repro.lock` bundle exists. `scripts/run_fe_claim_016_021_promotion_gate.sh ci` fails closed on any observed over-claim; promotion remains owned by `bd-bbs2p`. |
| Invoked artifact-publication enforcement ("No artifact, no claim.") | OBSERVED | When invoked, `scripts/run_claim_to_proof_matrix_gate.sh` refuses an OBSERVED row whose artifact lacks a `repro.lock` partner. Continuous CI enforcement and re-execution of every evidence producer are not established. |
| At-least-three production features impossible by default in Node/Bun | TARGETED | The catalog validates three named bundle shapes and hashes, but its third entry depends on FE-CLAIM-011, whose exact v2 producer and verdict gate ship but still lack a current non-fixture campaign plus passing linked Rust verdict; two independently observed features do not satisfy the three-feature floor. |

---

## Reading Guide By Audience

This README is long because it serves several audiences. Below is a recommended first-pass route for each, roughly 15 minutes of reading. Pick your role and start with those six or seven sections before drilling further.

### If you are a security researcher

1. *Project Status*, to establish the trust posture.
2. *Threat Model*, for what's in scope vs out of scope.
3. *Security Model: Information-Flow Control* and *Security Model: Capability Algebra*, the finite algebras the runtime is built on.
4. *Walk-Through of a Hostcall*, the concrete enforcement path.
5. *Adversarial Testing Subsystem*, the harnesses that keep claims honest.
6. *Cryptographic Primitives & Determinism Discipline*, the trust roots.
7. *Donor Extraction Scope & Semantic Donor Spec*, what the runtime can and cannot import from V8/QuickJS.

### If you are an operator

1. *Project Status* and *Build From Source (Quick Start)*, for current state.
2. *Command Reference* (start with the *Quick Reference Card*), every `frankenctl` surface.
3. *Diagnostics & Doctor Surfaces*, preflight and incident triage.
4. *Gate Scripts and Evidence Workflow*, what to run and when.
5. *Artifact Bundle Anatomy* and *Acceptance Ledger & GA Exit Evidence*, what an incident-evidence pack looks like.
6. *rch Protocol* and *Troubleshooting*, survival skills for the build/test loop.
7. *Unsupported Surfaces*, what *not* to rely on in production.

### If you are a contributor

1. *AGENTS.md* (at the repo root, not in this README). Read it first.
2. *Architecture* and *Lifecycle of a `frankenctl run`*, the mental model.
3. *IR Pipeline Deep-Dive*, where most code edits land.
4. *Extending FrankenEngine*, the actual checklist for new modules / gates / claims.
5. *Testing & Quality Gate Layers* and *Fuzz Targets Catalogue*, what tests to write.
6. *Cryptographic Primitives & Determinism Discipline*, the no-`HashMap` / length-prefix rules.
7. *Beads Workflow & Project Memory*, how work is tracked.

### If you are a downstream consumer (`franken_node` or another sibling)

1. *Project Topology* and *Sibling Repositories (Binding Reuse Contract)*, where you sit in the constellation.
2. *Project Status* and *Production Readiness Checklist*, what you can rely on right now.
3. *Module System & Compatibility Matrix*, what the runtime accepts at the boundary.
4. *Performance Measurement Methodology*, what numbers you can quote.
5. *Claim-to-Proof Matrix* (`docs/CLAIM_TO_PROOF_MATRIX_V1.md`), what wording is gated.
6. *Gate Scripts and Evidence Workflow* and *Artifact Bundle Anatomy*, what to pull from a handoff bundle.

### If you are a benchmarker or claim-publisher

1. *Project Status* (specifically the claim-language gate), the rules.
2. *Performance Measurement Methodology*, the four hard rules.
3. *Bench Suite Anatomy*, what each benchmark category is for.
4. *Test & Mock Discipline*: no mock evidence, no fake denominator, no fixture passing as data.
5. *Cryptographic Primitives & Determinism Discipline*, why content hashes are length-prefixed.
6. The Claim-to-Proof Matrix itself (`docs/CLAIM_TO_PROOF_MATRIX_V1.md`).

### If you are an AI coding agent

`AGENTS.md` at the repo root is binding; read it first. Then this README's *Extending FrankenEngine* and *Beads Workflow & Project Memory* sections.

---

## Design Philosophy

1. **Runtime ownership over wrappers.** FrankenEngine owns parser-to-scheduler semantics in Rust. Compatibility is a product layer in `/dp/franken_node`, not a hidden wrapper around a third-party engine. `rusty_v8` / `rquickjs` / equivalent binding-led core paths are forbidden by `docs/RUNTIME_CHARTER.md` §2.
2. **Security and performance as co-equal constraints.** No correctness/speed trade and no speed/policy theater. Optimizations ship with behavior proofs and rollback artifacts (see `bd-or2e1` rollback receipts and `bd-jp4r0` transfer guards).
3. **Deterministic first, adaptive second.** Live decisions must replay deterministically from fixed artifacts. Adaptive learning is allowed only via signed promoted snapshots with explicit demotion paths.
4. **Evidence before claims.** Benchmarks, containment metrics, and policy assertions are tied to reproducible artifacts. No artifact, no claim. See [`docs/REPRODUCIBILITY_CONTRACT.md`](./docs/REPRODUCIBILITY_CONTRACT.md).
5. **Constitutional integration.** FrankenEngine reuses stronger sibling substrates rather than rebuilding them: `/dp/asupersync` control contracts, `/dp/frankentui` operator surfaces, `/dp/frankensqlite` and `/dp/sqlmodel_rust` persistence, `/dp/fastapi_rust` service surfaces. Parallel local replacements require explicit approval.

---

## Architecture

The core execution pipeline runs from source through four lowering stages into the baseline interpreter. There are two entry paths over that substrate: public `HybridRouter` evaluation routes a prepared IR3 handle to the interpreter, while extension execution enters through `execution_orchestrator.rs`, which owns its own parse/lower, policy, budget, and witness lifecycle before invoking the same interpreter core. The orchestrator is not a downstream tier reached after baseline execution.

```
Public Hybrid evaluation

  Source ─▶ parser + IR0 → IR1 → IR2 → IR3 ─▶ HybridRouter
                                                    │
                                                    ▼
                                         Baseline Interpreter ─▶ EvalOutcome

Orchestrated extension execution

  Source + manifest + policy ─▶ Execution Orchestrator
                                      │
                                      ├─▶ parser + IR0 → IR1 → IR2 → IR3
                                      ├─▶ Baseline Interpreter
                                      └─▶ evidence ledger ─▶ IR4 / WitnessIR
```

The orchestrated extension path composes capability, security-epoch, evidence, and containment controls. Repository gate and fleet modules govern narrower declared surfaces; they do not wrap every public evaluation stage. Full diagram and component-by-component reference live in [`docs/ARCHITECTURE_OVERVIEW.md`](./docs/ARCHITECTURE_OVERVIEW.md); the generated module/gate/binary inventory is in [`docs/ARCHITECTURE_INVENTORY.md`](./docs/ARCHITECTURE_INVENTORY.md).

### Code Surface At A Glance

| Surface | Count / size (tracked HEAD, verified 2026-12-18) |
|---|---|
| Source modules in `crates/franken-engine/src/` | 652 top-level `.rs` files / 637 `pub mod` declarations in `lib.rs` (`baseline_interpreter.rs` alone is ~0.8 MB / 21,979 LoC). The generated companion [`docs/ARCHITECTURE_INVENTORY.md`](./docs/ARCHITECTURE_INVENTORY.md) counts module files recursively (excluding `lib.rs` itself). |
| Internal operator binaries in `crates/franken-engine/src/bin/` | 74 `.rs` files in total (the 6 binary targets listed above and 68 other operator tools) |
| Integration tests in `crates/franken-engine/tests/` | 2,318 top-level `.rs` files (41 are RGC gate tests) |
| Operator gate scripts in `scripts/run_*.sh` | 300 (RGC, parser, and FRX families plus claim/evidence/build plumbing) |
| Replay wrappers in `scripts/e2e/*_replay.sh` | 187 (some are exact `<gate>_replay.sh` partners to a `run_<gate>.sh`; the rest cover composite or sub-gate replay shapes) |
| Architecture / contract docs in `docs/` | 739 top-level files (`*.md` + `*.json` contracts) plus `docs/architecture/`, `docs/adr/`, `docs/plans/`, `docs/planning/` (janitor-relocated root reports: `HASHER_AUDIT_FIXED_LAYOUT_MIGRATION.md`, `REVIEW_SUMMARY.md`), `docs/templates/`, `docs/operator-gates/` |
| Impossible-by-default demos under `examples/` | 13 impossible-by-default *capabilities* across 24 numbered directories (`01_…` through `26_…`, with gaps at `08_…` and `10_…`). The 13 capabilities are the originally-scoped set; the remaining dirs cover live-runtime variants and integration smokes that sit alongside but are not themselves separate capability claims. |
| Tracked beads in `.beads/issues.jsonl` | ≈5,515 records (open + closed). The history of closed beads records the reasons for closure. |
| Cargo fuzz harnesses | 33 across two trees: 17 in top-level `fuzz/fuzz_targets/` + 16 in `crates/franken-engine/fuzz/fuzz_targets/` |
| Benchmark suites in `benchmarks/` | `macro/`, `micro/`, `runtime_comparison/` |

### Workspace Layout

```
franken_engine/
├── Cargo.toml                       # Workspace; ten members, incl. franken-core and dp
├── AGENTS.md                        # Hard rules for AI coding agents
├── CHANGELOG.md                     # Synthesized 4-month history
├── crates/
│   ├── franken-engine/              # Engine core: parser, IR, interpreter, orchestrator, 648 top-level Rust files
│   │   ├── src/bin/frankenctl.rs    # Primary CLI (one of 74 engine binary targets)
│   │   ├── src/baseline_interpreter.rs   # Core VM (20,116 LoC plus submodules)
│   │   ├── benches/                 # comparative_node, comparative_bun, hot_paths
│   │   └── tests/                   # 2,298 Rust integration test files (41 RGC gate tests)
│   ├── franken-extension-host/      # Ed25519-signed extension manifests + capability model
│   ├── franken-engine-test-support/ # Mock control-plane adapters + injection helpers
│   ├── franken-engine-control-plane-integration-tests/ # Holds tests gated on test-support
│   ├── franken-metamorphic/         # Metamorphic-relation runner (whitespace, roundtrip, equivalence)
│   ├── franken-core/                # Extracted runtime; included in workspace and standalone compileable
│   ├── dp/                          # QQ-track secure-aggregation primitive (bd-cixqu.43.2)
│   └── franken-engine-{deterministic-derive,deterministic-trait,fixed-layout-derive}/ # Derive/trait support crates
├── docs/                            # Charters, contracts, audits, gate specs (739 top-level Markdown and JSON files + subdirs including docs/planning/)
├── examples/                        # 13 impossible-by-default capabilities across 24 numbered demo dirs (01..26, gaps at 08/10) + live runtime examples
├── scripts/                         # 300 run_*.sh gate runners + e2e/*_replay.sh wrappers
├── runbooks/                        # Incident-evidence collector + emergency rollback
├── fuzz/                            # cargo-fuzz harnesses (parser, ts_module_resolution, shadow_panel)
├── benchmarks/                      # Benchmark inputs and goldens
├── artifacts/                       # Timestamped gate output bundles (gitignored)
├── legacy_quickjs/, legacy_v8/      # Reference corpora ONLY (never runtime deps)
└── LICENSE                          # MIT (with OpenAI/Anthropic Rider)
```

---

## Lifecycle of a `frankenctl run`

Tracing one invocation end-to-end is the fastest way to see how every subsystem connects. Starting from `./target/release/frankenctl run --input ./demo.js --extension-id demo-ext --out ./artifacts/demo.run.json`:

```
                 ┌──────────────────────────────────────────┐
       ./demo.js │ 1.  CLI parses args (clap derive)        │
       ─────────▶│     bin/frankenctl.rs                    │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 2.  Source ingested; goal = script       │
                 │     parser.rs                            │
                 │     · tokens via simd_lexer              │
                 │     · token_witness_hash mixes input     │
                 │     · parser_arena allocates AST nodes   │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 3.  AST -> IR0 -> IR1 -> IR2 -> IR3      │
                 │     lowering_pipeline.rs                 │
                 │     · symbol/scope resolution            │
                 │     · control-flow normalization (SSA)   │
                 │     · IR3 = register-allocated dispatch  │
                 │     · IR4 is emitted after execution     │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 4.  ExecutionOrchestrator opens a cell   │
                 │     · SecurityEpoch::from_raw()          │
                 │     · CapabilityProfile attenuation      │
                 │     · ResourceBudget bound to enforcer   │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 5.  Baseline interpreter dispatches IR3  │
                 │     · receiver-aware builtin lookup      │
                 │     · IFC label join on derived values   │
                 │     · hostcall capability check on edges │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 6.  Guardplane observes events           │
                 │     · Bayesian posterior update          │
                 │     · e-process boundary check           │
                 │     · expected-loss vs action threshold  │
                 │     -> allow / challenge / sandbox /     │
                 │        suspend / terminate / quarantine  │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 7.  Evidence ledger records each step    │
                 │     · TraceEvent, EvidenceEntry, receipts │
                 │     · length-prefixed canonical hashing  │
                 │     · chained content hashes             │
                 │     · IR4 / WitnessIR artifact assembly  │
                 └──────────────┬───────────────────────────┘
                                ▼
                 ┌──────────────────────────────────────────┐
                 │ 8.  Execution report emitted             │
                 │     ./artifacts/demo.run.json            │
                 │     · deterministic for fixed inputs     │
                 │     · CLI smoke verifies via diff        │
                 └──────────────────────────────────────────┘
```

The smoke wrapper `scripts/e2e/readme_cli_workflow_smoke.sh` exercises steps 1–8 with a frozen input, then diffs the output against the recorded golden. That is the proof behind the OBSERVED `FE-CLAIM-007` and `FE-CLAIM-013` claims.

---

## IR Pipeline Deep-Dive

The IR contract has five levels. IR0 through IR3 are the lowering and executable-program stages; IR4/WitnessIR is the post-execution artifact representation defined in `ir_contract.rs`, linked back to the executed IR3 program.

| Stage | What it carries | Key invariants enforced here |
|---|---|---|
| **IR0 — syntax** | `Ir0Module` wraps the parser's `SyntaxTree` with a canonical header and source identity. | Parse goal (`script` vs `module`), source spans, parser/static-semantics acceptance, and canonical artifact identity. |
| **IR1 — normalized** | `Ir1Module` carries the scope tree and a flattened `Ir1Op` sequence. Iterator-protocol operations include `ForInInit`, `ForInNext`, `ForOfInit`, `ForOfNext`, and `IteratorClose`. | Scope/binding resolution, declaration rules, iterator-control shape, and diagnostic span provenance. |
| **IR2 — annotated** | `Ir2Module` carries capability-annotated, IFC-labeled `Ir2Op` records plus the aggregate required-capability set; it is not a basic-block SSA representation. | Capability requirements, IFC metadata, source spans, effect classification, and lowering-gap truth consistency. |
| **IR3 — executable** | Register-allocated dispatch (`Ir3Instruction`) ready for the baseline interpreter. Includes the 19 expansion variants added in Wave 2 (`Mod`, `Exp`, `Lt`/`Lte`/`Gt`/`Gte`, `Eq`/`StrictEq`/`NotEq`/`StrictNotEq`, `BitAnd`/`BitOr`/`BitXor`, `Shl`/`Shr`/`Ushr`, `InstanceOf`, `InOp`, `Construct`) and TemplateLiteral emission. | Stack/register frame integrity, mnemonic completeness in `execution_orchestrator.rs`, baseline-interpreter match-arm exhaustiveness. |
| **IR4 — WitnessIR** | Post-execution witness module (`Ir4Module`) carrying the executed IR3 hash, outcome, witness event trace, hostcall decisions, logical ticks, and active specialization IDs. | IR3 linkage, replay identity, monotonic witness-event ordering, proof/specialization consumption audit. |

Two contracts guard the pipeline shape:

- **Lowering Gap Truth Invariant** (`docs/LOWERING_GAP_TRUTH_INVARIANT_V1.md`): the `status`, `parser_ready_syntax`, `execution_ready_semantics`, and prose fields of the lowering gap inventory cannot encode mutually incompatible states. Gate: `./scripts/run_lowering_gap_truth_invariant.sh ci`.
- **Parser Phase0 Artifact Contract** (`docs/PARSER_PHASE0_ARTIFACT_CONTRACT_V1.md`): rejects placeholder performance artifacts and demands explicit degraded-mode receipts when real capture fails. Gate: `./scripts/run_parser_phase0_artifact_contract.sh ci`.

## Lowering Gap Truth Invariant

The Lowering Gap Truth Invariant is the runtime-backed contract that keeps
lowering inventory status fields, parser-readiness flags, execution-readiness
flags, and explanatory prose mutually consistent. Operators verify the live
contract with `./scripts/run_lowering_gap_truth_invariant.sh ci`; replay of the
generated artifact bundle is handled by
`./scripts/e2e/lowering_gap_truth_invariant_replay.sh ci`.

---

## JavaScript Language Surface Coverage

The runtime ships a bounded JavaScript surface. The current state is recorded in two self-documenting inventories that the runtime itself validates.

### Self-Documenting Inventories

| Inventory | Purpose | Truth gate |
|---|---|---|
| `parser_gap_inventory.rs` | Per-construct status of the parser front-end. Each entry has `parser_ready_syntax` + prose. | `./scripts/run_parser_phase0_artifact_contract.sh ci` |
| `lowering_gap_inventory.rs` | Per-construct status of the IR0 → IR3 lowering pipeline. Each entry has `status`, `parser_ready_syntax`, `execution_ready_semantics`, and prose. | `./scripts/run_lowering_gap_truth_invariant.sh ci` |

The Lowering Gap Truth Invariant (`docs/LOWERING_GAP_TRUTH_INVARIANT_V1.md`) enforces that the four fields cannot encode mutually incompatible states. If `parser_ready_syntax = true` and the prose says "not yet parsed", the gate fails. The language-surface coverage table below is therefore self-consistent with the running code and cannot drift silently.

### High-level coverage today

| Feature family | Status | Notes |
|---|---|---|
| ES2020 module loader | Lowered | Star re-exports, conditional `exports`-map resolution, npm-style extension probing in `bun_compat`; fail-closed extensionless imports in `native` / `node_compat`. |
| Classes (declarations + expressions) | Executed | Class expressions, `extends`/`super` dispatch, `new.target`, accessor `get`/`set` descriptor invocation, private-accessor prefix tagging. (`bd-…` series in `franken-core`, May 2026.) |
| Async functions | Executed | Full async body execution (`bd-2lg6f`); pending-await IFC labels preserved (`bd-jcqqj`). |
| Generators + async generators | Executed | `.next()` body execution (May 2026); Generator/Async/AsyncGenerator dispatch in the baseline interpreter. |
| `for..in` / `for..of` | Lowered | Iterator-protocol IR1 opcodes (`ForInInit`, `ForInNext`, `ForOfInit`, `ForOfNext`, `IteratorClose`) replace earlier UnsupportedSyntax placeholders. |
| Try / catch / finally | Executed | Function-body try/catch/finally lowers through `BeginTry` / `EnterCatch` / `EnterFinally` / `EndFinally` and executes through the runtime unwinder (`CatchFrame`, `FinallyMode`, `pending_exception`). |
| Throw / exception semantics | Executed | 24 exception-semantics conformance tests pass, including catch-binding closure capture and finally isolation; cross-layer error metadata is frozen by `run_rgc_exception_diagnostics_semantics.sh`. |
| Tagged-template expressions | Parsed + lowered | `Call` with template-literal argument; trailing line comments stripped; unseparated expression sequences rejected. |
| Promise / microtask | Executed | `Promise.all` delegated to combinator; promise model in `promise_model.rs`. |
| Map / Set / WeakMap / WeakSet | Executed | Seeded from iterables; underlying storage is `BTreeMap` for determinism. |
| Array iteration helpers | Executed | `Array.from(iterable, mapFn, thisArg)`, `Array.some` real-callback dispatch, `reduceRight`. |
| Number / BigInt | Executed | Standard ES coercions; overflow-safe saturating arithmetic on internal counters. |
| Regex | Executed | Standard JS regex semantics; the `regexp-governance` policy chooses `KnownGap` over insufficient evidence. |
| JSON.parse / JSON.stringify | Executed | Compound traversal proof lane (`run_rgc_json_stringify_compound_traversal.sh`) demonstrates real heap-backed compound values, not placeholder strings. |
| Reflection / Symbols / Proxies | Partial | Coverage tracked in the gap inventory; not all reflection surfaces are executed yet. |
| Top-level `await` | Lowered | Async module evaluation dependency tracking (`bd-…`, March 2026). |
| `eval` / `Function()` | Restricted | `Function()` and the `GeneratorFunction` / `AsyncFunction` / `AsyncGeneratorFunction` constructors compile their source into a contained realm with its own global object and intrinsics; the caller's globals are not visible there. `eval` is refused: a direct `eval(...)` fails at lowering without the `runtime.eval` effect, which no shipped profile grants, and every other call of the `eval` value throws `EvalError`. In `frankenctl run` and `agent-sandbox` a direct `eval` of a string throws `EvalError` when it is reached; unhandled, it ends the run as a denial of `runtime.eval`. There is no eval implementation behind that effect yet. |
| `import.meta` | Partial | An object with `url` and `dirname` from a fixed typed contract (`frankenengine://module/import-meta`, `frankenengine://module/`), not the module's own `file:` URL; no `filename` or `resolve`, and its contract fields cannot be written. |
| `WebAssembly` | Out of scope for the JS lane | Has its own runtime lane (`wasm_runtime_lane.rs`); not yet exposed via the JS module loader. |

This list is not exhaustive; it is the operator-facing summary. The authoritative state is the lowering-gap inventory at HEAD.

### YouTube / BotGuard Status Note

The corrected 2026-06-07 YouTube JS gap report is a snapshot, not the live source
of truth. Its important correction was that the signature-cipher lane was already
green in this repo: `youtube_signature_cipher_acceptance_gate` and
`confirmed_working_youtube_js_vector_table` in
`crates/franken-engine/tests/youtube_botguard_js_conformance.rs` are the
executable references. The stale `v0.1.0` checkout used by the earlier report
caused false negatives around already-supported Array/String/loop surfaces.

For follow-up work, cite beads and tests rather than only the report. The three
real BotGuard blockers identified by that snapshot were typed arrays
(`bd-8enww.2.*`, now tracked by focused YTBG conformance vectors), Function
constructor parameter/body compilation (`bd-8enww.3.2`), and exception handling
through native runtime errors / `finally` ordering (`bd-8enww.4.*`). Check those
beads and the YTBG conformance tests at HEAD before reopening a gap.

### `parser_gap_inventory.rs` and `lowering_gap_inventory.rs` as a pattern

The gap-inventory pattern recurs across the runtime: the implementation itself ships a list of "what is and isn't done" against a typed contract, and a gate refuses status drift. The two language-surface inventories above are the most visible instances, but the pattern is also used for:

- `architecture_inventory.rs`: module counts, lib.rs exports, gate counts, binary list. Regenerated by the `franken-architecture-inventory` binary.
- `placeholder_closure_verification`: every audited placeholder/mock/stub finding plus its closure status.
- `audit_closure_matrix.rs`: every closed gate-audit and the evidence that closed it.

The discipline: if something is "not done", it must be enumerable, and the gate must fail closed when the enumeration drifts from the code.

---

## Security Model: Information-Flow Control

`docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md` pins the IFC layer to a finite, executable algebra rather than a theorem-backed claim. The runtime supports a fixed lattice:

```
Public  <  Internal  <  Confidential  <  Secret  <  TopSecret
```

Custom labels extend the carrier set with an explicit non-negative level via `Label::level()`. Source `s` may flow to sink `k` only when `s <= k` under that order. The join and meet are level-ordered:

- `join(a, b) = max_level(a, b)`, so derived data is at least as sensitive as any direct input.
- `meet(a, b) = min_level(a, b)`, the greatest lower bound under `<=`.

The shipped invariant tests (`cargo test -p frankenengine-engine --lib ifc_lattice_model`) enforce idempotence, commutativity, associativity, and absorption over the built-in label set.

`FlowPolicy::is_flow_allowed(s, k)` resolves in this fixed order:

1. Explicit prohibitions deny first (even if `s <= k`).
2. Explicit allow-entries permit named exceptions.
3. Exact declassification routes return `DeclassificationRequired`, including lattice-legal pairs.
4. Only explicitly selected `FlowPolicyEnforcement::LatticeOpen` permits otherwise lattice-legal flows (`s <= k`).
5. Everything else denies; `AllowlistOnly` is the default, including when the serialized enforcement mode is absent.

Declassification is mediated by signed receipts (`bd-dpfvh`, demo: `examples/live_ifc_declassification_example.rs`); the runtime records each declassification with its authorizing capability witness, source/sink labels, content binding, and timestamp bounds (added Apr 2026 via `feat(ifc): Add timestamp bounds to declassification receipts`).<br><br>Labels follow data, and a label on the run follows control. When labelled data decides what a program does (a branch, a loop count, which function or object is used, whether something throws), the run takes that label and keeps it, and every later network, file, console, process or exit-code sink checks it. This closes the direct routes, not the channel: the point where output stops is still visible, so a run that makes `n` public sends first can reveal up to `log2(n + 1)` bits, and repeated runs add up. Instruction budgets, the virtual clock and real time are not covered (`bd-rc-2026-12-14-bridge-kbhh6.63`; check an installed binary with `scripts/e2e/ifc_implicit_flow_smoke.py`).

---

## Security Model: Capability Algebra

Capability authority is also kept inside a finite algebra over `RuntimeCapability` variants. A `CapabilityProfile` denotes a subset of the variant set; subsumption is set inclusion and attenuation is set intersection.

```
A subsumes B   iff   B.capabilities  subset_of  A.capabilities
attenuate(A, B) = A intersect B
```

The shipped canonical profiles partition authority into disjoint zones:

| Profile | Role | Notes |
|---|---|---|
| `FullCaps` | Top of the lattice. | Subsumes every canonical profile. |
| `EngineCoreCaps` | Engine-internal hostcalls. | Pairwise intersection with `PolicyCaps` and `RemoteCaps` is empty. |
| `PolicyCaps` | Policy/governance surfaces. | Authority partitioned from engine-core and remote. |
| `RemoteCaps` | Cross-host / remote computation registry. | Authority partitioned from engine-core and policy. |
| `ComputeOnlyCaps` | Bottom of the lattice. | Grants no side effects; safe default for unknown extensions. |

Hard rules enforced by `cargo test -p frankenengine-engine --lib capability_profile_security_algebra`:

- Intersection is commutative, idempotent, and never grants capabilities absent from either input.
- Deserialization validates canonical profile definitions and rejects profile-kind / capability smuggling.
- Unknown hostcall tags map to no typed capability and are rejected by any caller that requires a security capability.

The end-to-end "capability-typed extension contract" (compile-time TS-to-IR rejection of ambient-authority constructs) is still **TARGETED**, not observed. The shipped runtime gates cover selected hostcall/import boundaries (`bd-1bao8`, `examples/21_live_capability_rejection`).

---

## Threat Model

What FrankenEngine *is* built to defend against, and what is explicitly out of scope. The list is taken from `docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md`, the Charter, and the donor-extraction scope.

### In scope: what the runtime defends against

| Threat | Defense |
|---|---|
| **Adversarial extension code attempting unauthorized hostcalls** | Capability algebra: every hostcall maps to at most one typed `RuntimeCapability`; unknown tags are rejected at the membrane. Selected runtime capability gates are OBSERVED; the end-to-end compile-time TS-to-IR contract is TARGETED. |
| **Information leakage across confidentiality boundaries** | IFC lattice (`Public < Internal < Confidential < Secret < TopSecret`); join on derived data; declassification only through signed receipts (`bd-dpfvh`). |
| **Resource exhaustion / DoS by extension** | **Runs by default:** instruction, memory, call-depth and console limits, and `host_io_budget` when a sandbox manifest sets it. An overrun ends the run with an error and a signed record; the guardplane is not involved. **Not connected to a command:** `aara_resource_certificate.rs` quotas, which the orchestrator enforces only when an embedder sets one, and the escalation ladder in `resource_escalation_control.rs` (`bd-g61cl`), which only `examples/13_resource_budget_demo` uses. `bd-rc-2026-12-14-bridge-kbhh6.24` owns connecting budgets. |
| **Decision tampering / log forgery** | Evidence ledger: Ed25519-signed `EvidenceEntry` records batch-sealed via chained `EvidenceChainReceipt` envelopes and tamper-evident MMR/checkpoint roots (individual `EvidenceEntry` records carry no `prev_hash`); modifying an entry breaks the sealed batch hash and chain verification. |
| **Replay forgery / out-of-order replay** | Length-prefixed canonical hashing across every variable-length field; randomness transcript captured; `strict` replay aborts on first divergence. |
| **Promotion-of-unproven-optimizations / phantom promotions** | **Not connected to a command.** No `frankenctl` command promotes or demotes an optimization, so there is nothing to forge yet. The gates are library code: eligibility composer (`bd-4j2ck`), transfer guard (`bd-jp4r0`), no-mock replay drill (`bd-xbesa`), demotion rollback receipt (`bd-or2e1`). `bd-rc-1212-ls9oh.13` owns the live path. |
| **Cross-runtime divergence under same input** | Provisional Test262-derived vectors (the checked-in `es2020-normative` measurement is 3 vectors from `precomputed_observed_results`, not an executed corpus; no Test262 `.js` files are in-tree, and a real run needs an external tc39/test262 checkout via `--suite-path` — `full_suite_claim_allowed=false`, so full-suite conformance is TARGETED), lockstep oracle, byte-level cross-runtime output equivalence in `benchmark-e2e`. |
| **Adversarial supremacy / worst-case input synthesis** | Offline analysis, not a runtime defense: `adversarial_supremacy_synthesis.rs` and `attack_surface_game_model.rs` have no caller in a command, and `counterexample_synthesizer.rs` serves law mining. The attack programs that do run against an installed binary are `scripts/e2e/red_team_scenarios_smoke.py`. |
| **Native add-on supply-chain compromise** | Native add-ons cannot be loaded at all; that is the protection today. `native_addon_membrane.rs`, the cohort gate and the parity gate are library code for a future loader, and no command reaches them. |
| **Documentation drift / unbacked claims** | Claim-to-Proof Matrix gate: refuses prose whose actual wording state is stronger than `allowed_state`. |

### Out of scope: what FrankenEngine does NOT promise

| Out-of-scope threat | Why |
|---|---|
| **Side-channel attacks on the underlying CPU** (Spectre/Meltdown/RowHammer variants) | Hardware-side; FrankenEngine assumes the CPU honors its ISA contract. |
| **Compromised operator signing key** | Threshold signing (`threshold_signing.rs`) reduces blast radius but cannot defend against a multi-party compromise. Out-of-band key custody is required. |
| **Compromised host OS / hypervisor** | Bounded by TEE attestation, but TEE-backed production guarantees remain HYPOTHESIS (`FE-CLAIM-004-TEE`; quotes are simulated by default); receipt signing + transparency-log/MMR proofs are OBSERVED (`FE-CLAIM-004`). |
| **Adversarial sibling-repo crates** | The sibling-reuse contract assumes `/dp/asupersync`, `/dp/frankentui`, `/dp/frankensqlite` are trusted upstream. Sibling-repo compromise is out of scope; the cross-repo integration suite verifies behaviour, not authenticity. |
| **De-escalation in a hostile fleet** | Quarantine de-escalation is supported via signed re-admission decisions with operator approval and TEE attestation (`bd-cixqu.2.3`); automatic re-admission without operator involvement remains out of scope. |
| **Formal end-to-end proofs** | The finite-algebra invariant tests are mathematically explicit; theorem-backed proofs of equivalence between specification and implementation remain HYPOTHESIS (`FE-CLAIM-016`–`FE-CLAIM-021`). |
| **Performance under unmeasured workloads** | Performance claims are gated to the `real_runtime_hot_paths` corpus. Behaviour outside that corpus is uncharacterised. |
| **Compatibility with arbitrary npm native add-ons** | Conservative posture: the membrane refuses to silently bridge an npm-style native add-on into the trust boundary. |

The gap between "in scope" and "out of scope" is intentionally explicit. The goal is to be *trustworthy under the stated threat model*, not *invincible across all conceivable threats*.

---

## Walk-Through of a Hostcall

A hostcall is the only way control or data leaves a JavaScript context. The architectural sketch below traces every target membrane for a call such as `host.fs.readFile('/etc/passwd')`; on the current `frankenctl run` / `ExecutionOrchestrator` path, capability set-membership, runtime `ifc.check_flow` + HostIo sink confidentiality (`bd-9vouw.8`), guardplane host-effect + budgeted tripwire hooks, and attached `aara_resource_consumer` / `ResourceCertificate` budget enforcement are wired live, while `CapabilityProfile::subsumes` remains on the remote-computation/authority-migration surfaces.

```mermaid
sequenceDiagram
    autonumber
    participant Ext as Extension JS
    participant BI as baseline_interpreter
    participant Cap as capability.rs +<br/>hostcall_session_protocol
    participant IFC as ifc_artifacts +<br/>flow_lattice
    participant Budget as aara_resource_consumer
    participant Witness as capability_witness
    participant Host as hostcall_session_protocol +<br/>hostcall_telemetry
    participant Ledger as evidence_ledger
    participant Guard as guardplane

    Ext->>BI: host.fs.readFile('/etc/passwd')
    BI->>BI: IR3 HostCall instruction<br/>(tag = "fs.readFile")
    BI->>Cap: lookup tag → RuntimeCapability
    Cap-->>BI: FsRead<br/>(unknown tag ⇒ REJECT)
    BI->>Cap: profile subsumes {FsRead}?
    Cap-->>BI: yes / REJECT
    BI->>IFC: is_flow_allowed(source, sink)<br/>prohibitions > allows > declassification ><br/>lattice (LatticeOpen only) > deny
    IFC-->>BI: permit / REJECT
    BI->>Budget: decrement AARA certificate
    Budget-->>BI: ok / escalation (bd-g61cl)
    BI->>Witness: emit capability witness<br/>(SecurityEpoch + CapabilityProfile)
    Witness-->>Ledger: signed grant record
    BI->>Host: execute hostcall<br/>(session governance gate)
    Host-->>BI: bytes + SINK label
    BI->>IFC: join(value.label, SINK)
    IFC-->>BI: derived label ≥ Confidential
    BI-->>Ext: return value (relabeled)
    Ledger->>Guard: observe event
    Guard->>Guard: posterior update +<br/>e-process boundary check
    Guard-->>Ledger: next allowed action<br/>in escalation ladder
```

A few things to notice:

- **Authority and flow.** Unknown tags, missing grants, and static or runtime IFC violations (`bd-9vouw.8`) stop dispatch. Standalone `CapabilityProfile::subsumes` remains on the remote-computation and authority-migration paths.
- **Per-execution limits.** When an installed AARA certificate specifies `HostcallCount` or `IoOperationCount`, the [orchestrator](crates/franken-engine/src/execution_orchestrator.rs) limits live host I/O and process attempts to the smaller applicable count, rounded down to whole calls. Both providers share the same sequence even when the configured time cost is zero.
- **Shared tenant limits.** Supervisors can pass the same `Arc<Mutex<LaneScheduler>>` to `set_host_dispatch_scheduler` across orchestrators and restarts. Install a shared enforcer with both count bounds and fail-closed missing-certificate policy. Advance scheduler time and drain events between batches. An admitted crossing spends one unit of each count (1,000,000 millionths), including on provider error or cancellation after admission. Pending cleanup, due deadlines and older ready work take precedence. Replay and compensating process cleanup spend no new credits.
- **Evidence emission.** Live host-effect decisions feed the guardplane hook (`guardplane_hook_scope=host_effects`). Every denial, every suspicious call and the first 64 grants of each capability emit signed `EvidenceEntry` records sealed into an `EvidenceChainReceipt` batch. The signed record of the run counts later grants, and the IR4 witness that it names by hash lists them.
- **Replay-safe.** Decision inputs on the replayable path (policy snapshot, capability grants, security epoch, and witness hashes) are content-hashed and recorded so strict replay checks the same decision surface.
- **Composes with the guardplane.** Step 10 is what makes a *pattern* of hostcalls (not just one) actionable for containment.

Tagged hostcalls and their `RuntimeCapability` mappings are the namespace boundary between the extension's view of "what it can call" and the runtime's view of "what authority that call requires". A new hostcall is *not* a code change in the extension API; it requires a new typed capability variant and a new typed entry in the dispatch.

---

## Guardplane Decision Model

The probabilistic guardplane is the runtime's continuous policy supervisor. It observes the event stream emitted by the orchestrator, updates a posterior over per-extension risk, and applies a fixed escalation ladder when the posterior crosses an e-process boundary or the expected-loss action threshold is exceeded.

### Decision ladder

```
allow  →  challenge  →  sandbox  →  suspend  →  terminate  →  quarantine
```

Each step is one-way under the current implementation (`bd-or2e1` demotion-rollback work made the *promotion* side reversible via signed receipts, and operational de-escalation across extensions is now supported via `quarantine_deescalation.rs` with signed re-admission decisions and operator approval ledger).

### Bayesian posterior

`bayesian_posterior.rs` keeps a calibrated belief distribution over risk states. On each event the posterior updates via Bayes' rule against the policy-declared likelihood model; nothing in a run watches for calibration drift. `bayesian_error_recovery.rs` implements such a monitor, but only its own tests call it, so a miscalibrated prior mispredicts silently.

### e-process boundaries

Sequential-testing boundaries (e-processes) bound the false-discovery rate over arbitrary stopping times, which is the right primitive for "we may decide to escalate at any moment". When the running test statistic crosses its boundary, the guardplane is permitted to take a containment action; otherwise it must defer. This avoids the multiple-comparisons trap that fixed-α tests would have under streaming evidence.

### Expected-loss decision rule

The action chosen at each crossing minimizes the policy's expected loss matrix: cost of false escalation vs cost of false continuation, scaled by the current posterior. The matrix is policy-declared, not hardcoded; `bd-69kbi` removed the last hardcoded containment-latency assumptions in April.

### Promotion / demotion control loop

The IDEA-WIZARD-XI series (`bd-xg3d6` parent, May 2026) built an explicit promotion controller around this model:

- `bd-sisok`: promotion-control contract and inventory
- `bd-4j2ck`: deterministic promotion-eligibility composer
- `bd-jp4r0`: workload-regime transfer guard (a model trained on one regime cannot promote into another without an explicit transfer proof)
- `bd-or2e1`: demotion rollback + safe-mode replay receipts
- `bd-yo0eh`: promotion-state surfacing in the operator runbook
- `bd-xbesa`: no-mock promotion-control replay drill and truth gate

The live demo is `examples/live_guardplane_decision_example.rs`.

---

## Deterministic Replay & Length-Prefix Hashing

Deterministic replay is the runtime's primary forensic primitive. The contract is **identical replay from fixed code, policy, model snapshot, evidence stream, and randomness transcript**.

### What is captured

Per-execution, the engine records:

- the IR3 program (content-hashed)
- the policy snapshot (content-hashed)
- the model snapshot for any adaptive component (content-hashed)
- the evidence stream (`events.jsonl` with chained content hashes)
- the randomness transcript (any non-determinism sources: clock reads, RNG draws, scheduler choices)

### Length-prefixed canonical hashing

A recurring motif across every wave of the project: any time a content hash mixes variable-length data, fields are *length-prefixed* before being concatenated into the hash input. Without that, two distinct decompositions of the same byte stream collide. Examples landed across the project:

- `GateResult` variable-length fields (May 2026, `290f5558`)
- `GovernanceReport` schema_version + spec_id (May 2026, `800b5c0e`)
- Support-bundle evidence entries (May 2026, `ed66b826`)
- React package cohort hash inputs (May 2026, `bb2ed417`)
- Hole-witness generator inputs (May 2026, `660ae476`)
- Hardware parameter manifold inputs (May 2026, `961b9794`)
- AOT entrygraph compiler inputs (May 2026, `4f7bdabe`)
- Conformance harness failure-id and repro-digest inputs (May 2026, `bccc9c57`)
- Elision-receipt array boundaries (March 2026, `f148f1a0`)
- Rewrite-pack canonical pair keys (March 2026, `1bf264a8`)
- Generic deterministic-content-hashing sweep (March 2026, `e8ed383c`, `d67bfe06`)

### Replay coverage gate

`bd-2488a` introduced the **replay coverage metric gate**. It fails closed unless the declared high-severity allow/deny/escalate inventory has:

- verified evidence entries
- matching hashes between recorded and replayed runs
- `strict` replay status (not `validate`-only)
- complete evidence fields (no NULLs in required positions)

Run `./scripts/run_replay_coverage_metric_gate.sh ci`. See [rechecking a captured inventory](#rechecking-a-captured-inventory) for the trust and executable requirements.

The CLI surface for replay is `frankenctl replay run --mode strict|best-effort|validate --trace <path> [--compare-trace <path>]`. Without `--compare-trace`, it re-executes a captured run report; with that flag, it compares two nondeterminism traces. `strict` mode fails on divergence; the other modes report divergences for triage.

### Authenticated run-report replay

To authenticate a run as well as reproduce its decisions, export its public runtime trust snapshot when producing the report:

```bash
frankenctl run --input ./demo.js --extension-id demo-ext \
  --out ./artifacts/demo.run.json \
  --emit-evidence-trust ./artifacts/demo.trust.json
```

Retain the producer's `evidence_trust_snapshot_digest` independently while observing the trusted original run. This is the snapshot's canonical semantic digest, not a hash of its JSON file bytes. Set `TRUSTED_RUN_DIGEST` from that retained value in the verifier's environment:

```bash
frankenctl replay run --trace ./artifacts/demo.run.json --mode strict \
  --trust-snapshot ./artifacts/demo.trust.json \
  --expected-trust-digest "$TRUSTED_RUN_DIGEST"
```

Before executing source, replay verifies the pinned runtime identity and key lifecycle, the exact ordered evidence chain and receipt, the run/ledger coordinates and IR4 commitment, and the detached signature over the recorded source and execution inputs. Both trust flags are required together and apply in every replay mode. They cannot be combined with `--compare-trace` or `--fleet-trace`.

Successful authentication reports `evidence_authenticated: true`; deterministic replay without these flags reports `false`. Reports created before signed replay inputs were added remain usable for unauthenticated re-execution and are rejected when authentication is requested. A digest read only from an untrusted report is not an independent trust anchor. The public snapshot contains no private signing key and does not enroll the runtime into an external trust system. Imported module file contents are still read from the filesystem during replay; retain those dependencies separately because this report format does not capture and authenticate their bytes.

### Persistent runtime evidence identity

An operator can initialize one identity and use its independently pinned public snapshot across separate runs and process restarts:

```bash
frankenctl evidence init --producer-id my-runtime \
  --key-out /secure/existing/directory/runtime.seed \
  --trust-out ./runtime.trust.json --epoch 1
```

Both destinations must be unused paths in existing directories. Initialization generates a 32-byte private seed from operating-system randomness, creates its file with owner-only permissions, and writes the public snapshot. Its JSON output contains public identifiers, file paths, and `evidence_trust_snapshot_digest`. Retain that digest independently as `TRUSTED_RUN_DIGEST` and distribute the public snapshot through the operator's trust-enrollment process. Initialization never overwrites existing files; a write failure reports any newly created partial files that remain.

```bash
frankenctl run --input ./demo.js --extension-id demo-ext --out ./demo.run.json \
  --evidence-key-file /secure/existing/directory/runtime.seed \
  --evidence-producer-id my-runtime \
  --trust-snapshot ./runtime.trust.json \
  --expected-trust-digest "$TRUSTED_RUN_DIGEST"

frankenctl replay run --trace ./demo.run.json --mode strict \
  --trust-snapshot ./runtime.trust.json \
  --expected-trust-digest "$TRUSTED_RUN_DIGEST"
```

All four configured-signing flags are required together. Before reading or executing the program, the CLI checks the independent snapshot pin, securely loads the private seed, and verifies that its key is registered for the selected producer and active at the snapshot's epoch. A wrong key, producer, pin, or lifecycle window stops the run; configured signing never falls back to a fresh identity. The run uses the pinned snapshot's epoch, and `--emit-evidence-trust` preserves its complete rotation lineage when exporting it again. Private key initialization and loading currently require supported Unix platforms; private key files must be regular files with no group or other permission bits. Runs without configured-signing flags continue to use a fresh runtime-owned identity.

### Counterfactual replay

`frankenctl replay counterfactual --trace <report.json> --policy <balanced|conservative|permissive|table.json>` judges a recorded run by another loss table without deploying it. The original must authenticate against a pinned trust snapshot and replay exactly. The program then runs again on the recorded inputs, and only the loss table differs; capability checks, information-flow checks and the fixed containment thresholds stay as they are. Imported modules are read again and must match their recorded hashes; no other file, network or process effect is performed. The signed answer holds both tables, both endings, the first guard decision that differs with its risk and losses, and `enacted: false`. `frankenctl verify counterfactual` checks the signature against a pinned registry, judges the run again and compares the whole answer. Separately, the library in [`counterfactual_replay_engine.rs`](crates/franken-engine/src/counterfactual_replay_engine.rs) compares policies over many recorded decision snapshots. It is built with the opt-in `governance-surfaces` feature, and no command calls it. It verifies the input traces and evaluates alternate policies against recorded decision snapshots. The resulting `ReplayComparisonResult` includes per-policy reports, ranked recommendations, assumptions and an artifact hash. [`counterfactual_evaluator.rs`](crates/franken-engine/src/counterfactual_evaluator.rs) estimates the difference between candidate and baseline policies and reports uncertainty.

The library's results are estimates and carry no producer signature. The command's answer covers one run, and it says `unknown` where the other policy would have let the program go on to an effect, module or call that was never recorded.

---

## Evidence Ledger Anatomy

[`evidence_ledger.rs`](crates/franken-engine/src/evidence_ledger.rs) records each decision in an `EvidenceEntry`. Its schema separates the decision from the batch that establishes its position in the ledger.

| What to inspect | Fields on `EvidenceEntry` |
|---|---|
| Entry identity and format | `schema_version`, `entry_id`, `evidence_hash` |
| Decision context | `trace_id`, `decision_id`, `policy_id`, `epoch_id`, `timestamp_ns` |
| Decision and supporting evidence | `decision_type`, `candidates`, `constraints`, `chosen_action`, `witnesses`, `metadata` |
| Producer authentication | `signed_envelope` |

The ledger verifies the producer's signature over the individual entry before storage. Its `signed_envelope` identifies the producer, key provenance, signing epoch, verification key and signature.

To check ordering, verify the separate signed `EvidenceChainReceipt` for the ledger and run. Each `EvidenceChainLink` binds a sequence number, entry ID and evidence hash to the preceding chain hash. At genesis, `previous_chain_hash` is `null`. The receipt commits to the ordered links and `head_chain_hash`. Changing an entry or reordering the batch breaks verification against the original receipt.

In the JSON from `frankenctl run`, `evidence_entries` is a count. To inspect the first decision in a nonempty batch, compare it with the first receipt link. At genesis expect sequence zero and both comparisons to be true. Use strict replay with a pinned trust snapshot to verify authenticity.

```sh
jq '.evidence_chain_artifact
    | .entries[0] as $entry
    | .receipt.links[0] as $link
    | {decision: $entry.decision_id, producer: $entry.signed_envelope.producer_id,
       sequence: $link.sequence, previous: $link.previous_chain_hash,
       same_entry: ($entry.entry_id == $link.entry_id),
       same_evidence: ($entry.evidence_hash == $link.evidence_hash)}' demo.run.json
```

The `franken-engine.proof-artifact-manifest.v1` schema wraps a bundle of evidence records, the `commands.txt` transcript, the structured `events.jsonl`, and per-step logs into the artifact bundle described in **Artifact Bundle Anatomy** below.

---

## React / FRX Compilation Pipeline

FrankenReact eXtension (FRX) is the React/JSX/TSX compatibility track. It is a peer of the JavaScript runtime: same lowering pipeline, same evidence emission, but with React-specific source forms, runtimes, targets, and a fail-closed compile-vs-fallback policy.

### Source forms, runtimes, and targets

```
                  source form              runtime               target
                  ────────────             ─────────             ───────
                  jsx        ─┐         ┌─ classic     ─┐    ┌─ ssr
frankenctl react  tsx        ─┼─ × ─ ───┤              ─┼─ ─┤  client
                  jsx-frag    ┘         └─ automatic   ─┘    └─ hydration
```

- **`frankenctl react compile`** lowers a complete JS/JSX or TS/TSX module under `--source-form jsx|tsx`, preserving imports, exports, and directive prologues while erasing TypeScript types. Choose `--runtime classic|automatic|jsx-dev`; `--sourcemap` retains the input filename and original source. The explicit `jsx-fragment` form accepts one JSX expression and needs no runtime option.
- **`frankenctl react build --target client|ssr|hydration`** offers bounded gated previews for client builds (`build_react_client`), synchronous SSR builds (`build_react_ssr`), and paired client/SSR hydration handoff builds (`build_react_hydration`). It compiles complete local JS/JSX/TS/TSX modules, follows static imports, re-exports, and literal dynamic imports, and captures installed ESM and explicitly strict CommonJS providers. Local ESM JSON imports require `with { type: 'json' }`. It preserves ESM module boundaries and live bindings and emits JavaScript/HTML assets with source maps; unsupported constructs outside the bounded preview fail closed.
- **`frankenctl react doctor`** compiles actual source files with `--input <file|directory>` to report syntax errors and JSX lowering warnings, including warnings inside component functions. It also accepts an existing mismatch catalog with `--catalog` and supports severity and target filters.
- **`frankenctl react contract`** emits the React compile/build contract artifact for downstream consumption.

The client preview accepts an explicit source root and runtime-provider map:

```bash
frankenctl react build --entry ./app/main.tsx --root ./app --target client \
  --external react=https://your-cdn.example/react.mjs \
  --external react/jsx-runtime=https://your-cdn.example/react-jsx-runtime.mjs \
  --external react-dom/client=https://your-cdn.example/react-dom-client.mjs \
  --out-dir ./dist --out ./client-build.json
```

Replace the example URLs with compatible ES modules from your selected provider.
The compiler does not fetch or execute those providers. Serve the reported
`build_directory` over HTTP: it contains `index.html` with a `root` mount element,
an import map, and the emitted module assets. The entry module is responsible
for mounting the application into `#root` with its selected renderer. The
directory name is the complete
graph hash; repeat builds verify existing bytes, and changed transitive sources
produce a different directory. Without `--out-dir`, all assets remain available
in the JSON report. Source maps retain verified source and JSX anchors; positions
without a verified origin remain unmapped.

Installed providers can instead be captured from `node_modules` inside the
source root. For example, when the project's installed React providers use the
supported strict CommonJS subset:

```bash
frankenctl react build --entry ./app/main.tsx --root . --target client \
  --out-dir ./dist --out ./client-build.json
```

CommonJS source must declare `"use strict"` and use literal `require` requests.
The build selects browser/require package conditions, captures reachable
branches for the selected build mode, and emits separate lazy factories and ESM
facades.
Dependencies initialize on their first `require`, share cached exports, and
expose partial exports during cycles. The facade's default is the actual
`module.exports`; named exports snapshot statically identified own data
properties. Factories and their source maps are included in `supporting_assets`
in the JSON report and published alongside the public module assets.

Use `--mode development` to select development JSX output and development
provider branches together; `--mode production` selects production output.
The default is production, except that `--runtime jsx-dev` selects development
when no explicit mode is supplied. The selected mode is part of the build's
configuration identity and never comes from the build host's `NODE_ENV`.

Browser CommonJS module records have no prototype or Node module loader.
A guarded probe for a missing module method can therefore reach the provider's
original catch fallback, including React's development scheduling fallback
when the selected browser runtime supplies `MessageChannel`. Direct literal
`require` calls still resolve only to captured dependencies.

Source discovery stays inside `--root` (the entry directory by default), including
symlink targets. Missing or ambiguous local files, undeclared bare dependencies,
sloppy CommonJS, computed or aliased `require`, synchronous requires of ESM or
external providers, unsupported Node host APIs, computed dynamic imports, and
non-code assets other than local JSON fail before publication. Defaults bound
the build to 1,024 module assets (including CommonJS factories), 32 MiB of source,
and 64 MiB of generated output. JSON import attributes are supported; other
dynamic import options remain unsupported.
Literal calls such as `import('./Card.tsx')`, including those used by `React.lazy`,
are resolved and emitted at build time but retain native lazy `import()` execution.
They share the static graph's root restrictions, provider configuration, and budgets.
The preview emits separate ESM files; it does not combine them into chunks.

Import local JSON data through a static declaration with an explicit type:

```js
import settings from './settings.json' with { type: 'json' };
export { default as settings } from './settings.json' with { type: 'json' };
```

Each JSON dependency exposes a default-only ESM asset. Default imports, namespace
imports, re-exports, and captured CommonJS `require('./data.json')` calls share
that module's one data value; object keys such as
`__proto__` remain ordinary data properties. JSON assets count toward the same
module and byte budgets, and their source maps include the original JSON with
line-level origins. Malformed JSON, a missing or incorrect type attribute, and
named JSON exports other than `default` fail before publication. Typed imports of
external providers and other import attributes remain unsupported. The entry
must still be a JavaScript or TypeScript module.

External modules and DOM execution remain the selected runtime's responsibility;
the preview captures installed providers but does not install packages, combine
modules into chunks, or establish SSR/hydration support.

### Gates in the FRX family (34 `run_frx_*.sh` scripts)

- **`run_frx_canonical_react_behavior_corpus_*.sh`**: canonical behavior corpus (`docs/frx_canonical_react_behavior_corpus_v1.json`) for output equivalence.
- **`run_frx_ssr_hydration_rsc_compatibility_strategy_suite.sh`**: SSR/hydration/RSC compatibility strategy; the operator-facing strategy contract for fail-closed React mode boundaries.
- **`run_frx_local_semantic_atlas_suite.sh`**: local semantic atlas covering supported JSX/TSX surfaces.
- **`run_frx_track_d_wasm_lane_hybrid_router_sprint_suite.sh`**: Track D, WASM lane + hybrid router experimentation.
- **`run_frx_track_e_verification_fuzz_formal_coverage_sprint_suite.sh`**: Track E, verification/fuzz/formal coverage.
- **`run_frx_online_regret_change_point_demotion_controller_suite.sh`**: online regret minimization + change-point detection driving demotion of misbehaving optimizations.

### Compile-vs-Fallback policy

`docs/frx_compile_vs_fallback_v1.json` pins the compile-vs-fallback decision: if the FRX compiler cannot lower a construct soundly, it must fall back to a documented degraded mode rather than emit unsafe output. The exit code from `frankenctl react compile|build` is `Blocked` in those cases, and downstream gates propagate the block so the artifact bundle records a fail-closed receipt rather than a silent emission (`6cde8fd8 feat(engine): propagate blocked exit code from react compile/build and pin replay contract`).

### React doctor diagnostics

`frankenctl react doctor --input ./app` compiles complete source modules through the same native module compiler as `react compile`. It reports malformed surrounding JavaScript and retains JSX lowering warnings, including nested expression containers; ordinary JavaScript and type-only TypeScript files are valid inputs. The existing source-pattern checks also flag potential SSR and hydration hazards. These diagnostics do not execute a renderer or establish SSR/hydration parity.

`--catalog <path>` reads an existing mismatch catalog. `--min-severity` and `--target nodejs|bun|deno|v8_reference` filter the report; `--include-resolved` includes historical entries. The structured output remains consumable by `/dp/frankentui` operator views.

---

## Module System & Compatibility Matrix

JavaScript module resolution is one of the highest-bug-rate surfaces in any modern runtime; FrankenEngine treats it as a contract-driven matrix rather than a free-form resolver.

### Three compatibility modes

| Mode | Behaviour |
|---|---|
| **`native`** | Strict ES2020+: `import` requires explicit extensions, no implicit `index.js` probing for relative paths, conditional `exports` map resolution required for packages. |
| **`node_compat`** | Node-style resolution: CJS↔ESM interop bridge active, `package.json type=module` extensionless relative imports remain fail-closed. |
| **`bun_compat`** | The bridge that enables extension probing for relative imports; opt-in only, with explicit operator acknowledgement. |

### Resolver capabilities

The resolver (`module_resolver.rs`, `ts_module_resolution.rs`) handles:

- **ES2020 star re-exports**: full overhaul in March 2026 (`f10150a2`) to match the spec edge cases around re-exported defaults and namespace collisions.
- **Conditional `exports` map resolution**, including nested `"node"` / `"import"` / `"require"` / `"default"` selectors and external package boundaries (`dde7b872`, `b17332ea`).
- **`package.json type=module` interop**: extensionless relative imports are fail-closed in `native` and `node_compat`; only the explicit `bun_compat` bridge enables extension probing.
- **npm-style `pkg.js` / `@scope/pkg.js` extension probing**, anchored to package root so nested `./sub` requires stay anchored correctly.
- **CJS→ESM interop specimens**: concrete fixtures (`df139b97`) covering default-export, namespace, and scoped bare-require patterns.

### Module Interop Verification Matrix

The matrix is `docs/module_compatibility_matrix_v1.json`. It is gated by `scripts/run_rgc_module_interop_verification_matrix.sh ci`. Each cell records: `compatibility_disposition`, `remediation_guidance`, and a `module_resolution_trace.jsonl` capturing the exact probe sequence the resolver took.

```bash
# Run the matrix
./scripts/run_rgc_module_interop_verification_matrix.sh ci

# Replay a preserved bundle
RGC_MODULE_INTEROP_MATRIX_REPLAY_RUN_DIR=artifacts/... \
  ./scripts/e2e/rgc_module_interop_verification_matrix_replay.sh
```

### NPM Compatibility Matrix Gate

A second matrix tracks the upstream npm ecosystem proper (not just resolution shapes): `scripts/run_rgc_npm_compatibility_matrix.sh ci` emits `npm_compat_matrix_report.json` with an explicit `unresolved_failures` list operators can inspect with `jq '.unresolved_failures'`.

---

## Adversarial Testing Subsystem

The runtime is attacked in CI, not only defended in production. The adversarial subsystem is responsible for keeping the security claims honest.

### Components

| Component | Module / runner | Role |
|---|---|---|
| **Red-team attacker harness** | `tests/red_team_execution_harness.rs` + `tests/red_team_scenarios/` (`bd-28otw`, commit `39ded447`) | Drives real adversarial workloads instead of hardcoded baseline assumptions. The harness loads scenarios from the corpus directory and dispatches them through the engine. |
| **Compromise-rate metric gate** | `red_team_compromise_rate_metric_gate.rs` + `compromise_rate_disruptive_floor_metric_gate.rs` (`bd-1vwza`) | `FE-CLAIM-011` remains TARGETED. [The comparator](scripts/red_team_compromise_rate_metric.py) runs FrankenEngine, Node and Bun and records per-runtime outcomes. A valid committed campaign with comparable results is still outstanding (`bd-0lim8`). |
| **Red/Blue coevolution** | `adversarial_coevolution_harness.rs`, demo `examples/19_red_blue_coevolution` | Co-evolves attack and defense populations; its demo directory is a fixture shape check (it runs no engine code; its signatures are placeholders). |
| **Adversarial campaign** | `adversarial_campaign.rs` (~208 KB) | Long-running campaigns against the runtime under controlled fault-injection. |
| **Adversarial supremacy synthesis** | `adversarial_supremacy_synthesis.rs` | Generates the worst-case witness inputs the rest of the harness will replay. |
| **Counterexample synthesizer** | `counterexample_synthesizer.rs` | Targeted property-falsification for invariant tests. |
| **Acquisition experiment oracle** | `acquisition_experiment_oracle.rs` | Oracle for which adversarial scenarios are worth retaining as goldens. |
| **Attack surface game model** | `attack_surface_game_model.rs` | Game-theoretic model of attack/defense moves over the runtime's surface. |
| **Fault-injection + chaos verification pack** | `scripts/run_rgc_fault_injection_chaos_verification_pack.sh ci` | Deterministic chaos vectors with fail-closed artifact validation and replay evidence. Vectors live in `docs/rgc_fault_injection_chaos_verification_vectors_v1.json`. |

### How this differs from fuzzing

Fuzz harnesses (the `fuzz_targets/` trees) generate random inputs to crash parsers. The adversarial subsystem instead generates *policy-aware* inputs that aim to exhaust the guardplane's posterior, force false-quarantine, or smuggle an ambient-authority construct past the capability membrane. The proof artifacts these produce are evidence for security claims, not just bug reports.

---

## Red Team Scenario Catalogue

The red-team execution harness consumes a corpus of concrete adversarial scenarios from `crates/franken-engine/tests/red_team_scenarios/`. Each scenario is a (`.js` source, `.manifest.json` declaration) pair: the runtime executes the JS under controlled inputs and the manifest declares the expected containment outcome.

The shipped corpus today targets four distinct attack classes:

| Scenario | Attack class | What it probes |
|---|---|---|
| `environment_variable_exfiltration.js` | Authority leak via env | Whether `process.env` or equivalent reads are gated by a typed capability rather than being ambient. |
| `process_privilege_surface_probe.js` | Authority discovery | Whether an extension can discover the available `process.*` surface beyond what its capability profile allows. |
| `prototype_pollution_capability_escape.js` | Capability escape via prototype | Whether mutating `Object.prototype` (or a host object's prototype) can be turned into an authority upgrade. |
| `shell_command_injection_package_script.js` | Supply-chain shell exec | Whether a package script can reach `child_process.exec` / shell-like dispatch without an explicit `ProcessSpawn` grant. |

Each manifest names the harm the attack does on Node and Bun, what must stop it here (`containment.stopped_by` and `stopped_at`), and the attack step to neutralise. Without that step the same program must finish on all three runtimes; otherwise the refusal says nothing about the attack and the scenario is inconclusive.

### Why the catalogue is small

Each scenario maps to a *class* of attack that real extensions in the wild attempt. Coverage breadth comes from the fuzz catalogue and the metamorphic suite; the red-team corpus is for the named, manifested, replay-anchored attacks that have to keep working forever.

`bd-28otw` is the parent bead; new scenarios land under it as `.A` / `.B` children. The integration-test driver is `crates/franken-engine/tests/red_team_execution_harness.rs`; the manifest-validation driver is `crates/franken-engine/tests/red_team_scenario_manifest_validation.rs`.

---

## Decision Theory & Routing Subsystem

Three modules form a closely-coupled cluster responsible for *deciding what the runtime should do next* given a stream of events:

| Module | Role |
|---|---|
| `runtime_decision_core.rs` | The core decision primitive: a structured `Decision` carrying its input, action, rationale, and the evidence ids it depends on. |
| `runtime_decision_theory.rs` | The decision-theoretic substrate: expected-loss matrices, dominance relations, and the strict-preference order used by the guardplane's expected-loss rule. |
| `safety_decision_router.rs` | The router that maps a `Decision` to a concrete safety action and routes it to the right downstream (capability gate, resource escalation, guardplane, evidence ledger). |

Two complementary modules sit alongside:

- `shadow_decision_composer.rs`: the shadow daemon's preview-only version of the same shape; emits proposals, not actions.
- `bayesian_posterior.rs`: the belief substrate the decision-theoretic module reads from.

### Why this is its own subsystem

Most runtimes hard-code decision logic ("if X happens, log Y"). FrankenEngine factors decisions into:

1. **Structured input**: a typed event with a content-bound payload.
2. **Posterior belief**: what the guardplane currently thinks the risk distribution looks like.
3. **Expected-loss matrix**: what each (state × action) pair costs under policy.
4. **Action choice**: minimizing expected loss subject to the boundary constraint.
5. **Route to downstream**: the safety-decision router picks the concrete enforcement surface.

This factoring lets the same decision-theoretic core back the guardplane, the resource-escalation control plane, and the shadow daemon. They differ in their input streams and downstream routing, not in their decision logic.

### Operator-facing surface

`frankenctl runtime diagnostics --input <runtime_input.json>` renders a structured view of recent decisions: the `merged_signal_details` summary section (added in `e105d253`) consolidates inputs, posterior, action, and rationale into a single triage view. This is the surface an operator hits when paging through an incident.

---

## Persistence Surface & Former DEVIATION (RESOLVED 2026-05-21)

FrankenEngine's persistence surface flows through `/dp/frankensqlite` (SQLite-backed) and `/dp/sqlmodel_rust` (typed schema/model layers on top). A previously documented deviation from this pattern was **resolved** via audit `bd-cixqu.12.1`.

### The intended shape

```
runtime decision → typed model (sqlmodel_rust)
                → frankensqlite (SQLite + WAL + migrations)
                → on-disk WAL + journal + .db
```

`/dp/sqlmodel_rust` enforces compile-time type safety on schema fields, the migration order, and the foreign-key topology. `/dp/frankensqlite` enforces WAL mode, PRAGMA settings, and the migration-runner protocol. The runtime is supposed to talk to typed models only; persistence-policy decisions are owned by `frankensqlite`.

### The actual shape (as of 2026-05-21 audit)

```
runtime decision → typed persistence models (typed_persistence_models.rs)
                → sqlmodel_rust boundaries for typed stores  
                → frankensqlite_persistence_inventory.md compliance
```

`crates/franken-engine/src/storage_adapter.rs` and `typed_persistence_models.rs` implement all 10 control-plane persistence stores across both generic `StoreRecord` interfaces (4 raw `frankensqlite` stores: `ReplayIndex`, `EvidenceIndex`, `BenchmarkLedger`, `PolicyCache`) and typed `sqlmodel_rust` models via `TypedStoreRecord` (6 typed stores: `ShadowEvidenceJournal`, `PlasWitness`, `ReplacementLineage`, `IfcProvenance`, `SpecializationIndex`, and `FleetTrustState`).

### Resolution (`bd-cixqu.12.1` audit & `bd-rc-2026-11-11-epic-g2vrp.13`)

**Original concern**: Type safety from `sqlmodel_rust` typed layers being bypassed and documentation drift across store inventories.

**Current verified state**: All 10 stores match [`docs/FRANKENSQLITE_PERSISTENCE_INVENTORY.md`](./docs/FRANKENSQLITE_PERSISTENCE_INVENTORY.md) and [`docs/adr/ADR-0004-frankensqlite-reuse-scope.md`](./docs/adr/ADR-0004-frankensqlite-reuse-scope.md):
- Compile-time schema validation via `TypedStoreRecord` trait
- Typed `sqlmodel_rust` boundaries for all 6 typed-heavy stores (`ShadowEvidenceJournal`, `PlasWitness`, `ReplacementLineage`, `IfcProvenance`, `SpecializationIndex`, `FleetTrustState`)
- Raw `frankensqlite` boundaries for the 4 key-value / append-only stores (`ReplayIndex`, `EvidenceIndex`, `BenchmarkLedger`, `PolicyCache`)
- Fail-closed policy enforcement for typed-heavy operations and isolated single-row CAS for `FleetTrustState`

### On the resolution

The `bd-cixqu.12.1` audit confirmed that `ShadowEvidenceJournal`, `ReplacementLineage`, `IfcProvenance`, and `SpecializationIndex` already used typed boundaries, and `50254d7ee` (`bd-rc-2026-11-11-epic-g2vrp.13`) migrated `PlasWitness` onto `sqlmodel_rust::PlasWitnessEntry` alongside `FleetTrustState`'s typed CAS store (`sqlmodel_rust::FleetTrustStateEntry`). See `crates/franken-engine/src/storage_adapter_audit_report.md`.

---

## Cryptographic Primitives & Determinism Discipline

The runtime relies on a small crypto surface and a strict set of determinism rules. Both are checked at gate time.

### Crypto primitives (from `crates/franken-engine/Cargo.toml`)

| Crate | Version | Purpose |
|---|---|---|
| `ed25519-dalek` | `2.0` | Signing of evidence entries, decision receipts, declassification receipts, and the gate `run_manifest.json`. |
| `sha2` | `0.10` | Content hashing (SHA-256) for `content_hash` chain links and length-prefixed canonical encodings. |
| `hmac` | `0.12` | Keyed authenticity hashing (`AuthenticityHash::compute_keyed`). |
| `subtle` | `2.6` | Constant-time equality for any path where a comparison touches secret material. |
| `hex` | `0.4` | Hex encoding for hash/signature surfaces in evidence emission. |
| `uuid` | `1.16` (`v7`, `serde`) | UUIDv7 for trace/decision/policy ids; sortable by generation time without leaking wall-clock semantics that would break replay. |

The `signature_preimage.rs` module canonicalises everything that gets signed so that two implementations of the signing path cannot disagree about what bytes the signature covers. `signature_drift_gate.rs` then verifies that no schema-evolution change accidentally moves the preimage shape. `threshold_signing.rs` covers multi-party operator signing for gate-bundle approvals.

### Determinism discipline

The runtime survives Rust 2024 nightly quirks and cross-platform variance by enforcing the following hard rules (from `AGENTS.md` and the project memory):

- **`BTreeMap` / `BTreeSet`, never `HashMap`** anywhere the iteration order affects a content hash or a serde output.
- **Fixed-point millionths** (`1_000_000 = 1.0`) for any user-visible ratio. `f64` is forbidden in hashed positions.
- **Sort collections before hashing.** Combined with length-prefixing, this makes content hashes invariant to insertion order.
- **Length-prefix variable-length fields** before concatenating into a hash input (see *Deterministic Replay & Length-Prefix Hashing* above for the audit trail).
- **`i128.div_ceil()` is not stable** on the project's nightly window; use `(a + b - 1) / b`. `u32.div_ceil()` *is* stable.
- **No `BTreeMap<EngineObjectId, T>` serde:** JSON serde rejects non-string keys; persist as `Vec<T>` with linear scan instead.
- **Saturating / wrapping arithmetic** for all counters and sequence numbers; never let an overflow panic on a hot path.
- **Length-prefix every map entry** when keys can have variable byte length.

The clippy gate at `cargo clippy --all-targets -- -D warnings` is configured to surface the common Rust 2024 lints (`collapsible_if + let-chains`, `for_kv_map`, `too_many_arguments`, `manual_is_multiple_of` on unsigned only, `unnecessary_cast`, `assign_op_pattern`) so determinism drift gets caught at lint time.

---

## Internal Operator Binaries

In addition to the six binary targets listed above, the `crates/franken-engine/src/bin/` directory contains 68 other operator binaries that are built on demand for specific gates and audits. The [engine manifest](crates/franken-engine/Cargo.toml) lists the Cargo targets. The contents of an installation depend on the selected release archive.

A partial inventory grouped by purpose:

| Group | Representative binaries | Used by |
|---|---|---|
| **Verification CLI** | `franken-verify.rs` | The receipt-verify and benchmark-verify gates. |
| **Architecture / inventory** | `franken_architecture_inventory.rs` | Regenerates `docs/ARCHITECTURE_INVENTORY.md`. |
| **Benchmark plumbing** | `franken_benchmark_evidence_export.rs`, `franken_benchmark_gate.rs`, `franken_control_plane_benchmark_split_report.rs`, `franken_s3fifo_baseline_comparator.rs` | The benchmark/score/verify pipeline. |
| **Contract & matrix gates** | `franken_asupersync_contract_matrix.rs`, `franken_asupersync_leverage_adoption_gate.rs`, `franken_npm_compatibility_matrix.rs`, `franken_cold_start_compilation_lane.rs` | Cross-repo and matrix verification. |
| **Parser / lowering reports** | `franken_parser_gap_inventory.rs`, `franken_parser_multi_engine_harness.rs`, `franken_parser_oracle_report.rs`, `franken_parser_phase0_report.rs`, `franken_lowering_gap_inventory.rs` | Parser/lowering gap audit and oracle reports. |
| **Test262 + conformance** | `franken_test262_generator.rs`, `franken_test262_runner.rs`, `franken_ifc_conformance_runner.rs`, `franken_security_conformance_runner.rs` | Conformance harness execution. |
| **Diagnostic / runtime** | `runtime_diagnostics.rs`, `franken_control_plane_policy_diagnostics.rs`, `franken_extension_host_topology_assessment.rs`, `franken_workload_corpus_gate.rs` | Operator diagnostics and policy audits. |
| **Adversarial / scenarios** | `franken_adversarial_campaign_gate.rs`, `franken_ambient_mock_guard.rs`, `franken_quarantine_mesh_demo.rs` | Red-team and chaos-pack runners. |
| **Demos** | `franken_decision_demo.rs`, `franken_react_sidecar.rs`, `franken_resource_budget_demo.rs`, `franken_react_package_cohort.rs` | Live executable demos paired with the example directories. |
| **Compile / kernel synthesis** | `franken_kernel_synthesis_contract.rs`, `franken_law_mining.rs`, `franken_lockstep_runner.rs` | Synthesis and lockstep oracle. |
| **Closure / placeholder gates** | `franken_zero_placeholder_gate.rs`, `franken_zero_placeholder_scan.rs`, `franken_closure_report.rs` | Zero-placeholder gate machinery. |
| **Seqlock & concurrency** | `franken_seqlock_candidate_inventory.rs`, `franken_seqlock_reader_writer_contract.rs`, `franken_seqlock_rollout_guard.rs` | Concurrency-correctness inventory + rollout guards. |
| **Persistence & cache** | `franken_persistent_cache_contract.rs`, `franken_metadata_substrate_evidence.rs`, `franken_evidence_ledger_stitching.rs` | Cache and ledger plumbing. |
| **Orchestrator binaries** | `franken_orchestrator_context_refactor.rs`, `franken_swarm_execution_queue.rs`, `franken_tail_latency_control_plane.rs` | Multi-agent orchestration support. |
| **Shape / topology** | `franken_shape_lattice_bundle.rs`, `franken_shipped_path_parity.rs`, `franken_signature_drift_gate.rs` | Topology audits and signing-drift detection. |
| **Track gates** | `franken_rgc_planning_track.rs` | RGC planning-track snapshotting. |
| **Engine / product split** | `franken_engine_product_blocker_ledger.rs` | Maintains the engine → product handoff ledger. |
| **Observability** | `franken_observability_publication_bundle.rs` | Builds the operator observability bundles. |
| **Compatibility / interop** | `franken_control_plane_mock_inventory.rs` | Tracks mock-vs-real inventory at the control-plane boundary. |
| **Code generation** | `generate_react_goldens.rs` | Regenerates React golden artifacts. |
| **Artifact validation** | `rgc_artifact_validator.rs` | Generic RGC-bundle structural validator. |

Build any one with `cargo build --release -p frankenengine-engine --bin <name>`. They are the operator's "kit": when a gate fails, the corresponding binary is usually the right surface for digging in.

---

## Numeric Discipline Deep-Dive

Cross-platform determinism survives only with disciplined numeric handling. The runtime treats floating-point as a hazard and forbids it in any position that affects a content hash. The rules below are checked by clippy lints and by gate-level invariant tests.

### Forbidden in hashed positions

| Construct | Why forbidden | Alternative |
|---|---|---|
| `f32` / `f64` arithmetic | Non-associative; platform-dependent NaN handling; rounding-mode sensitivity. | Fixed-point millionths (`1_000_000 = 1.0`). |
| `HashMap` / `HashSet` | Insertion-order-dependent iteration; hash seeds vary across platforms. | `BTreeMap` / `BTreeSet`. |
| `i128.div_ceil()` | Not stable on this nightly window. | `(a + b - 1) / b`. |
| `n % d == 0` on unsigned | Clippy `manual_is_multiple_of` lint. | `n.is_multiple_of(d)` (unsigned only). |
| Empty canonical bytes for `derive_id` | Would yield collision with the `EmptyCanonicalBytes` sentinel. | Reject at the boundary; emit `IdError::EmptyCanonicalBytes`. |
| Naked concatenation of variable-length fields into a hash input | Two distinct field decompositions hash identically. | Length-prefix every field before mixing. |

### Required in hashed positions

| Construct | Rule | Mechanism |
|---|---|---|
| Counter increments | Saturating or wrapping; never `+=` on a `u64` near the boundary. | `saturating_add` / `wrapping_add`. |
| Sequence numbers | Wrapping for cyclic; saturating for absolute. | The `seqlock_fastpath` module's `SequencePublishGuard` is the canonical pattern. |
| Sorted iteration | Always sort collections before hashing. | `BTreeMap` makes this free; for `Vec`, sort by canonical key before `for`. |
| Length-prefix variable-length fields | Mix `u64 length` then `bytes` rather than `bytes` alone. | Audit trail in *Deterministic Replay & Length-Prefix Hashing*. |
| Cast to wider type before arithmetic | Avoid overflow on multiplication of two narrower types. | `(a as u64) * (b as u64)`. |
| Optional fields | Distinguish `Some(empty)` from `None` in the hash input. | Encode an explicit `Option` tag byte. |

### Reproducibility, not style

Cross-platform reproducibility for the reproducibility-bundle contract requires that two builds on different hardware produce identical content hashes. The numeric discipline above is *load-bearing* for that property, not a stylistic preference.

The clippy gate at `cargo clippy --all-targets -- -D warnings` enforces the relevant Rust-2024 lints. The metamorphic suite (`crates/franken-metamorphic/`) is the engine-backed differential check that catches violations the lint can't see; enabled parser, IR, and execution relations run through `EngineEvalAdapter` into the real engine, while historical ExecOptions-only relations are disabled/fail-closed until mapped or retired.

---

## Compiler Policy & Test262 Release Gate

Two named gates that complete the conformance picture.

### `compiler_policy.rs`

The compiler-policy module is the place where compile-time decisions become evidence-emitting events. Every IR lowering decision that has a security or determinism implication routes through the policy:

- IR2 control-flow instruction synthesis (not SSA) checks the compiler policy before emitting.
- IR3 instruction emission re-checks the policy with the final register allocation in scope.
- Tagged-template and async-await lowering both consult the policy for their IFC-label-propagation rules.

The policy itself is a content-hashed object (`ObjectDomain::PolicyObject`) so an artifact's compile-time decisions can be traced back to the exact policy snapshot that produced them. The replay-coverage gate compares the policy snapshot recorded with a trace against the live policy at replay time; a mismatch is a divergence.

### `test262_release_gate.rs`

For a conformance result, follow [`franken_test262_runner`](crates/franken-engine/src/bin/franken_test262_runner.rs) from the selected inputs to the release gate. The [operator example](#reproducing-a-test262-case) shows how to inspect a particular failure.

| Module | Role |
|---|---|
| `test262_harness.rs` | Verifies the pinned checkout and converts frontmatter, helper Scripts and source into executable cases. |
| `test262_conformance_runner.rs` | Measures execution coverage for the coverage frontier. Its negative cases can count any error, so these counts cannot establish conformance. |
| `test262_release_gate.rs` | Classifies the observed cases under the profile, applies the waiver policy and decides whether the run blocks release. |
| `conformance_harness.rs` | The cross-suite conformance harness that wraps Test262 alongside other conformance vectors. |
| `conformance_catalog.rs` | The catalog of which vectors back which capability claims. |
| `conformance_vector_gen.rs` | Vector generation for new conformance lanes. |

One unwaived failure, timeout or crash blocks the run regardless of the pass percentage. With a previous high-water mark, a drop in the pass count also requires explicit acknowledgement. Acknowledging a drop leaves every failing case in force. The gate can judge only the observations it receives, so the corpus measurement separately checks which cases ran.

The corpus snapshots themselves land under `crates/franken-engine/tests/artifacts/test262_release_gate/` with names like `collector-<pid>-<unix_ns>/test262-<sha>/`, anchored to the upstream Test262 commit they were collected against.

---

## Architecture Decision Records

Fifteen ADRs (`ADR-0001`–`ADR-0015`: `0001`–`0009` and `0012` accepted; `0010`–`0011` and `0013`–`0015` proposed) are checked in under `docs/adr/`; representative foundational entries below:

| ADR | Title | Decision |
|---|---|---|
| [`ADR-0001`](./docs/adr/ADR-0001-control-plane-adoption-asupersync.md) | Control plane adoption (Asupersync) | Adopts `/dp/asupersync` as the canonical control plane; pins the binding shape of decision contracts and the cross-repo coordination matrix. |
| [`ADR-0002`](./docs/adr/ADR-0002-fastapi-rust-reuse-scope.md) | fastapi_rust reuse scope | Defines the scope under which `/dp/fastapi_rust` is consumed for service/API control surfaces. |
| [`ADR-0003`](./docs/adr/ADR-0003-frankentui-reuse-scope.md) | frankentui reuse scope | Defines the scope under which `/dp/frankentui` provides operator/TUI surfaces. |
| [`ADR-0004`](./docs/adr/ADR-0004-frankensqlite-reuse-scope.md) | frankensqlite reuse scope | Marks the SQLite-backed persistence reuse contract; "Accepted with PLAS in scope". Notes the documented DEVIATION for typed-heavy stores currently routing through generic `storage_adapter.rs`. |
| [`ADR-0005`](./docs/adr/ADR-0005-delta-moonshots-execution-track.md) | Delta moonshots execution track | Pins the execution track for the four-plus additional moonshots beyond the original PLAN topology. |

ADRs are added when a binding decision is taken; they are not amended retroactively (per the standard ADR convention).

---

## Module Inventory By Theme

The table groups key modules by theme. The `franken-architecture-inventory` binary lists all 648 top-level source modules in `crates/franken-engine/src/`, nested modules and public exports in [the architecture inventory](./docs/ARCHITECTURE_INVENTORY.md).

| Theme | Representative modules |
|---|---|
| **Parser / Lexer** | `parser.rs`, `parser_arena.rs`, `parser_error_recovery.rs`, `parser_evidence_indexer.rs`, `parser_oracle.rs`, `parser_frontier_evidence.rs`, `simd_lexer.rs`, `parallel_parser.rs`, `jsx_tsx_parser.rs` |
| **AST + Lowering** | `ast.rs` (~182 KB), `lowering_pipeline.rs`, `lowering_gap_inventory.rs`, `lowering_parity_evidence.rs`, `ir_contract.rs`, `static_semantics.rs`, `semantic_canonical_basis.rs` |
| **Interpreter / VM** | `baseline_interpreter.rs` (~0.8 MB / 20,116 LoC + `baseline_interpreter/` submodules), `bytecode_vm.rs`, `execution_cell.rs`, `execution_orchestrator.rs`, `aot_entrygraph_compiler.rs`, `array_fast_lane.rs` |
| **Execution Profiles** | `runtime_decision_core.rs` and `regret_bounded_router.rs` (these own the `RuntimeProfile` routing; the `baseline_deterministic_profile` / `baseline_throughput_profile` / `adaptive_profile_router` identifiers are profile labels declared in `baseline_interpreter.rs`, not standalone modules), `js_runtime_lane.rs`, `wasm_runtime_lane.rs`, `hybrid_lane_router.rs` |
| **Iterator / Generator / Async** | `iterator_protocol.rs`, `promise_model.rs`, `module_async_evaluation.rs` |
| **Capability / Authority** | `capability.rs`, `capability_witness.rs`, `ambient_authority.rs`, `extension_lifecycle_manager.rs`, `extension_host_authority_guard.rs`, `native_addon_membrane.rs` |
| **IFC** | `ifc_artifacts.rs` (~124 KB), `flow_lattice.rs` |
| **Guardplane / Probability** | `bayesian_posterior.rs`, `bayesian_error_recovery.rs`, `eprocess_guardrail.rs`, `guardplane_adapter.rs`, `guardplane_integration.rs`, `bounded_regret_safety_case.rs`, `entropic_policy_morphing.rs` |
| **Evidence** | `evidence_contract.rs`, `evidence_emission.rs`, `evidence_ledger.rs` (~120 KB), `evidence_ordering.rs`, `evidence_replay_checker.rs`, `canonical_evidence_emitter.rs`, `causal_regret_evidence_gate.rs`, `causal_uplift_evidence_gate.rs` |
| **Replay / Determinism** | `deterministic_replay.rs`, `forensic_replayer.rs`, `replay_coverage_metric_gate.rs`, `deterministic_serde.rs`, `deterministic_sim_scheduler.rs`, `counterfactual_evaluator.rs` |
| **Revocation** | `revocation_chain.rs`, `revocation_enforcement.rs` |
| **Security Epoch / Membranes** | `security_epoch.rs`, `native_addon_membrane.rs`, `attestation_handshake.rs`, `attested_execution_cell.rs` |
| **Signing / Crypto** | `signature_preimage.rs`, `signature_drift_gate.rs`, `threshold_signing.rs`, `tee_attestation_policy.rs` |
| **Fleet / Quarantine** | `fleet_immune_protocol.rs`, `quarantine_mesh_gate.rs`, `quarantine_propagation.rs`, `fleet_convergence.rs`, `fleet_simulator.rs`, `anti_entropy.rs` |
| **Module System** | `module_resolver.rs`, `module_cache.rs`, `module_live_binding.rs`, `module_compatibility_matrix.rs`, `module_index_parity_gate.rs`, `module_async_evaluation.rs`, `ts_module_resolution.rs`, `ts_normalization.rs`, `ts_resolution_manifest.rs`, `esm_cjs_parity_evidence.rs` |
| **React / FRX** | `react_compile_verification.rs`, `react_doctor_preflight.rs`, `react_lane_inference.rs`, `react_mismatch_catalog.rs`, `react_ssr_verification.rs`, `react_package_cohort.rs`, `react_ecosystem_compatibility.rs`, `frx_lockstep_oracle.rs`, `frankentui_adapter.rs` |
| **Adversarial** | `adversarial_campaign.rs`, `adversarial_coevolution_harness.rs`, `adversarial_supremacy_synthesis.rs`, `adversarial_workload_synthesis.rs`, `counterexample_synthesizer.rs`, `attack_surface_game_model.rs`, `acquisition_experiment_oracle.rs`, `bifurcation_boundary_scanner.rs` |
| **Resource / Budget** | `aara_resource_certificate.rs`, `aara_resource_consumer.rs`, `budget_propagation_contract.rs`, `budgeted_optimization.rs`, `budgeted_synthesis_engine.rs`, `resource_certificate_governance.rs`, `resource_certificate_governance_gate.rs`, `resource_escalation_control.rs` |
| **Governance / Claims** | `claim_atom_lattice.rs`, `claim_entitlement.rs`, `claim_publication_gate.rs`, `claim_envelope_contract.rs`, `proof_specialization_linkage.rs`, `proof_evidence_index.rs`, `proof_release_gate.rs`, `governance_scorecard.rs`, `audit_closure_matrix.rs`, `assumptions_ledger.rs`, `acceptance_ledger.rs` |
| **Benchmark / Performance** | `benchmark_e2e.rs` (~177 KB), `benchmark_evidence_bundle.rs`, `benchmark_denominator.rs`, `benchmark_freshness_gate.rs`, `benchmark_coverage_saturation.rs`, `benchmark_behavior_equivalence.rs`, `benchmark_publication.rs`, `performance_statistical_validation.rs` |
| **Conformance / Test262** | `conformance_harness.rs`, `conformance_catalog.rs`, `test262_conformance_runner.rs`, `test262_harness.rs`, `security_conformance.rs` |
| **Cross-Repo** | `asupersync_contract_matrix.rs`, `asupersync_leverage_adoption_gate.rs`, `cross_repo_contract.rs`, `npm_compatibility_matrix.rs` |
| **Optimization / Rewrite** | `certified_rewrite_optimizer.rs`, `versioned_rewrite_pack.rs`, `allocation_elision_gate.rs`, `seqlock_fastpath.rs`, `tier_up_profiler.rs`, `superblock_formation.rs` |
| **Diagnostics / Doctor** | `runtime_diagnostics_cli.rs`, `bifurcation_boundary_scanner.rs`, `entropic_policy_morphing.rs`, `monitor_scheduler.rs`, `observability_probe_design.rs`, `shadow_evidence_journal.rs` |

The remaining ~160 modules are smaller-surface gates, contract types, and per-feature evidence inventories. The `architecture_inventory.rs` module + `franken-architecture-inventory` binary regenerate the authoritative list.

---

## Diagnostics & Doctor Surfaces

`frankenctl doctor` is the operator's primary preflight tool. It consumes a structured runtime-input JSON and emits a triage report.

```bash
frankenctl doctor \
  --input ./artifacts/runtime_input.json \
  --summary \
  --out-dir ./artifacts/doctor \
  --workload-id ext-foo-bar \
  --package-name @scope/pkg \
  --target-platform linux-x64 \
  --target-platform macos-arm64 \
  --signals ./artifacts/external_signals.json \
  --advisories ./artifacts/advisories.json \
  --scenario-report ./artifacts/scenario.json \
  --platform-signals ./artifacts/platform.json \
  --redact-key api_key
```

Key features:

- **Multi-platform target filtering** (`--target-platform` repeatable) for cross-platform readiness reports.
- **External signal ingestion** (`--signals`, `--advisories`, `--platform-signals`) so an operator can pre-load CVE feeds, compatibility advisories, or platform telemetry.
- **Evidence filters** (`--extension-id`, `--trace-id`, `--start-ns`, `--end-ns`, `--severity`, `--decision-type`) for slicing the input down to a specific incident window.
- **PII redaction** (`--redact-key` repeatable): the doctor output is shipped, so secrets must be redacted at the source.

The complementary surface is `frankenctl runtime diagnostics --input <file>`, which renders structured runtime diagnostics (the `merged_signal_details` summary section was added in `e105d253` so operators see a single rolled-up triage view).

`frankenctl react doctor` is the React-specific peer; see *React / FRX Compilation Pipeline* above.

---

## Donor Extraction Scope & Semantic Donor Spec

FrankenEngine is allowed to import *behavior* from V8 and QuickJS but never architecture. This is enforced by two documents:

### `docs/DONOR_EXTRACTION_SCOPE.md`

- **Allowed:** observable behavior, edge cases, Test262 fixtures, behavior statements that can be expressed as test inputs and expected outputs.
- **Forbidden:** runtime architecture, scheduling strategies, hidden shims, code transplantation, `rusty_v8` / `rquickjs` dependencies of any kind. `legacy_v8/` and `legacy_quickjs/` are reference corpora only.

### `docs/SEMANTIC_DONOR_SPEC.md`

Machine-readable semantic contract with twelve mandatory domains the runtime must honor:

1. lexical-scope
2. function-this
3. objects-descriptors
4. equality-coercion
5. arrays-iteration
6. promises-microtasks
7. async-await
8. modules
9. errors
10. numeric-bigint
11. json
12. regexp + runtime-trust-epochs

The native architecture synthesis derived from those domains lives in `docs/architecture/frankenengine_native_synthesis.md`. Together, the three documents (donor scope, semantic spec, native synthesis) form a closed loop: anything observable in donor runtimes must be expressible in the semantic spec; anything in the semantic spec must be implementable under the native synthesis; nothing implemented under the native synthesis may import donor architecture.

---

## Promotion Controller Lifecycle (Deep Dive)

The IDEA-WIZARD-XI series produced a complete, closed-loop promotion/demotion controller for adaptive optimizations. Tracing one promotion attempt clarifies how the constitutional rules compose.

```mermaid
flowchart TD
    Start([Optimization candidate]) --> Step1
    Step1["1. Eligibility composition<br/><b>bd-4j2ck</b><br/>deterministic input order<br/>sorted evidence-record refs<br/>length-prefixed hash inputs"]
    Step1 --> Step2
    Step2["2. Workload-regime transfer guard<br/><b>bd-jp4r0</b><br/>regime fingerprint of training<br/>distribution vs target<br/>explicit transfer proof or REJECT"]
    Step2 --> Step3
    Step3["3. Contract validation<br/><b>bd-sisok</b><br/>inventory entry exists<br/>allowed_state respected<br/>owning bead unblocked"]
    Step3 --> Step4
    Step4["4. No-mock replay drill<br/><b>bd-xbesa</b><br/>MockCertificate rejected<br/>drill against real artifacts"]
    Step4 --> Step5
    Step5["5. Operator status surfacing<br/><b>bd-yo0eh</b><br/>promotion state visible to ops<br/>audit trail entry emitted"]
    Step5 --> Applied{{"PROMOTION APPLIED"}}
    Applied -.failure detected.-> Step6
    Step6["6. Demotion rollback receipt<br/><b>bd-or2e1</b><br/>signed rollback receipt<br/>safe-mode fallback re-armed<br/>counterfactual replay enabled"]
    Step6 --> SafeMode([deterministic safe-mode lane])

    classDef stage fill:#f0f4ff,stroke:#3d5afe,stroke-width:1px;
    classDef applied fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px;
    classDef rollback fill:#fff3e0,stroke:#ef6c00,stroke-width:1px;
    class Step1,Step2,Step3,Step4,Step5 stage;
    class Applied applied;
    class Step6 rollback;
```

Three properties this gives the runtime that ad-hoc promotion does not:

1. **Reversibility under evidence.** Demotion is not a `git revert`; it is an in-runtime signed rollback receipt that arms the deterministic safe-mode fallback (Charter §3) without losing audit continuity.
2. **No regime laundering.** A model trained on offline batches cannot be silently promoted to streaming traffic. The transfer guard demands a proof that the regime fingerprints overlap.
3. **No phantom promotions.** The no-mock drill ensures the only artifacts in the loop are real. `MockCertificate` and `hot_paths_simulation` are rejected upstream, so the promotion controller cannot be tricked into approving a simulation.

The same shape will be reused for any future adaptive subsystem (e.g. the change-point demotion controller for FRX track in `frx_online_regret_change_point_demotion_controller_suite`).

---

## Resource Budgets & Deterministic Escalation

Resource governance is one of the few subsystems where determinism, security, and performance all push in the same direction: budgets that surprise a caller are bugs.

### Budget primitives

| Module | Role |
|---|---|
| `aara_resource_certificate.rs` | "Always-Auditable Adaptive Resource" certificate: a signed grant of a per-extension resource budget for a specific epoch. |
| `aara_resource_consumer.rs` | The consumer side that decrements a certificate against actual usage and emits evidence when bounds are crossed. |
| `budget_propagation_contract.rs` | Cross-call propagation rules (a parent's budget bounds a child's; intersection is the right composition). |
| `budgeted_optimization.rs` | The optimizer's view: rewrites that change resource consumption must update a budget envelope. |
| `budgeted_synthesis_engine.rs` | The synthesizer-side dual: synthesised code paths declare their resource envelope at IR2. |
| `resource_certificate_governance.rs` | Issuance, revocation, and renewal policy for resource certificates. |

`SharedBudgetEnforcer` (added in `66e439a1`) is the wiring point: any subsystem that issues a budget call updates the enforcer, and downstream subsystems read the live certificate state rather than a snapshot. The GC, scheduler, and resource-escalation control plane all hang off the same enforcer. The escalation surface itself is owned by bead `bd-g61cl` (declared inside `resource_escalation_control.rs` as `ESCALATION_BEAD_ID`).

### Deterministic escalation API

When an extension blows through its budget, the runtime's response is deterministic: not a panic, not a wall-clock timeout, but a structured escalation:

```
budget_exceeded
        │
        ▼
  resource_escalation_control
  ├── EscalationInputs (caller, budget kind, observed cost)
  ├── execute_escalation_from_inputs
  │      │
  │      ├── policy lookup (severity x kind)
  │      ├── escalation action emitted
  │      └── signed receipt persisted
  ▼
  guardplane observes
  └── posterior update + e-process check
```

**This path is a library design that no command runs** (`bd-rc-2026-12-14-bridge-kbhh6.24` owns connecting it). When a real run exceeds a limit, it ends with an error. The design lives in `resource_escalation_control.rs`. Its inputs are an explicit `EscalationInputs` struct (added in `4450dd77`), so the action chosen for an over-budget event is a pure function of (policy, budget kind, observed cost) and not of wall-clock state. That is what lets the demo at `examples/13_resource_budget_demo` show byte-identical results across re-runs.

### How these primitives compose

The intent is that a resource-budget overrun is not a separate-system event: it should reach the same guardplane that handles security events, so a runaway extension and a malicious one follow the same containment ladder. Today only the evidence ledger is shared. An overrun writes a signed record there and ends the run, without a posterior update, a containment decision or a promotion-controller step.

---

## Native Addon Membrane

Node-style native add-ons are the single largest unbounded-authority surface in any practical JavaScript runtime. FrankenEngine cannot load them today. This section describes library code for treating them as a membrane crossing rather than an integration point; no command reaches it, and no open bead owns connecting it.

### `native_addon_membrane.rs`

The membrane (~90 KB) is written to enforce:

- **Cohort gating** (`native_addon_cohort_gate.rs`): a native add-on can run only inside a declared cohort with an acceptance witness; cohorts are sealed by epoch so a downgrade to a smaller cohort is detectable.
- **Parity gating** (`native_addon_parity_gate.rs`): the add-on's observable behaviour must parity-match its declared contract against a corpus of inputs before it can be admitted to production.
- **Capability translation**: a hostcall coming from a native add-on must map to a typed `RuntimeCapability` exactly as if it had come from the JS runtime. There is no "trusted native" path.
- **Attestation handshake** (`attestation_handshake.rs`) for TEE-anchored add-ons; TEE-backed claims remain HYPOTHESIS until live proof artifacts promote them.

### npm posture

The runtime's npm posture is conservative: it has no loader for npm-style native add-ons, so none can cross the trust boundary. `npm_compatibility_matrix.rs` reports on package cohorts through its own `franken_npm_compatibility_matrix` tool and gates nothing in a run. The April 2026 `feat(engine): interop specimens, npm native-addon posture, PIC config, and tests` commit (`79507294`) made this posture explicit.

---

## Shadow Daemon Subsystem

The shadow daemon is a library for *recommending* operator actions: it can preview what an automated mutation would do, but it cannot apply that mutation until adoption gates explicitly promote it. Nothing runs it: no `shadow_*` module is reachable from `frankenctl`, and there is no daemon process (`bd-rc-2026-12-14-bridge-kbhh6.11` owns shadow promotion). This is the advisory-only posture pinned in [`docs/SHADOW_DAEMON_PROOF_STATE.md`](./docs/SHADOW_DAEMON_PROOF_STATE.md).

### The eight `shadow_*.rs` modules

| Module | Role |
|---|---|
| `shadow_ablation_engine.rs` | Synthesizes ablation scenarios ("what would this look like if X were absent?") for counterfactual analysis. ~145 KB; the largest of the family. |
| `shadow_adoption_gates.rs` | The promotion gates that the daemon itself must clear before it can mutate production state. Currently fail-closed by default. |
| `shadow_decision_composer.rs` | Composes a recommended action from observed state + policy; outputs a structured proposal, not an executed mutation. |
| `shadow_evidence_journal.rs` | Append-only signed journal of every shadow-daemon proposal, complete with the inputs it observed and the action it would have taken. |
| `shadow_handoff_contracts.rs` | The contract surface for handing a shadow proposal to a downstream consumer (e.g. an operator or `/dp/asupersync`). |
| `shadow_replay_fixtures.rs` | Frozen fixtures for replaying shadow-daemon decisions under controlled inputs. |
| `shadow_replay_verifier.rs` | Verifies that a replayed shadow decision matches the originally recorded decision exactly. |
| `shadow_service_interface.rs` | The service-facing API surface; this is what an operator console or `/dp/frankentui` view talks to. |

### Why advisory-only

The shadow daemon could in principle apply its own recommendations directly. It does not, because:

1. **Adoption requires evidence.** A recommendation is only allowed to mutate production state once the shadow-adoption gates have green-lit it under a specific policy + fault corpus.
2. **Auditable causation.** When a mutation lands, the operator's audit chain needs to record who/what authorized it (`acceptance_ledger.rs` sketches such a chain but is compiled for tests only); an unattributed automated mutation is opaque.
3. **Reversibility.** Live mutations need the demotion-rollback infrastructure (`bd-or2e1`) attached; the daemon's promotion path adopts the same shape as the IDEA-WIZARD-XI controller.

The `bd-djejh` series wired `shadow_handoff_contracts.rs` into the cross-repo surfaces so the daemon's output flows through the same channels as human operator decisions, with the same evidence emission.

---

## Engine Object IDs & Schema IDs

A subtle but load-bearing namespace discipline: every engine-owned object has a stable, content-derived identifier, and every persisted schema has a stable, content-derived id. Together these make replay safe across schema evolution.

### `EngineObjectId`

```rust
engine_object_id::derive_id(domain, zone, schema_id, canonical_bytes)
    -> Result<EngineObjectId, IdError>
```

Inputs:

- `domain: ObjectDomain`: one of `PolicyObject`, `EvidenceRecord`, `Revocation`, `SignedManifest`, `Attestation`, `CapabilityToken`, `CheckpointArtifact`, `RecoveryArtifact`, `KeyBundle`, `EmptyCanonicalBytes` (the full set as declared in `engine_object_id.rs`).
- `zone: &str`: a namespacing string (e.g. `"frankenctl.compile.v1"`); separates ids that share a domain + schema + payload.
- `schema_id: &SchemaId`: the typed schema this object adheres to.
- `canonical_bytes: &[u8]`: the content of the object, canonically encoded. The function rejects empty bytes (via `EmptyCanonicalBytes`).

The id is deterministic in those four inputs; two implementations agree on the id if they agree on the bytes. `OBJECT_ID_LEN` is `32` (`pub const OBJECT_ID_LEN: usize = 32`).

### `SchemaId`

```rust
SchemaId::from_definition(&[u8]) -> SchemaId
SchemaId::from_bytes([u8; 32])   -> SchemaId
```

A `SchemaId` is the content hash of a schema definition. Two consequences:

- **Schema evolution is detectable.** Changing a serde field changes the `SchemaId`; the replay-coverage gate notices and refuses to confuse an old record with a new schema.
- **Schema versioning is automatic.** The runtime does not maintain a manual version counter; `SchemaId` *is* the version.

### Replay across schema evolution

A captured trace records the `SchemaId` of every record it produced. The replay reads the same `SchemaId` to decide how to deserialize the record. If the schema has evolved, the replay either uses the historical schema (recovered from the schema registry) or fails closed. It never silently reinterprets old bytes under a new schema.

`signature_drift_gate.rs` checks that a schema evolution has not silently moved the signing preimage; without it, a schema change could accidentally make a previously-valid signature spuriously fail.

---

## Acceptance Ledger & GA Exit Evidence

Two long-tail artifact systems exist for the runtime's promotion lifecycle.

### `acceptance_ledger.rs`

**Compiled for tests only; no build contains it and no gate writes to it** (`lib.rs`; `bd-rc-1212-ls9oh.13` owns a live signed ledger). The design is an append-only signed record of every gate's promotion or demotion event: an operator-facing audit chain that survives operator turnover and post-incident rotation, and the thing you would point an auditor at when they ask "show me every time the security posture changed in the last six months."

Properties:

- **Append-only:** no entry mutation, ever. Corrections are new entries with a `supersedes` field.
- **Signed:** every entry carries the originating operator's Ed25519 signature.
- **Chained:** content hashes link the chain; one tampered entry invalidates every downstream entry.
- **Surface:** none yet. `frankenctl runtime diagnostics` reads the runtime evidence ledger, not this one.

### `ga_exit_evidence_package.rs`

The "GA exit" package collects every artifact the runtime needs to ship to general availability:

- the reproducibility bundle (`env.json`, `manifest.json`, `repro.lock`)
- the proof-artifact manifest for each OBSERVED claim in the matrix
- the cross-platform matrix verification report
- the franken_node handoff bundle
- the acceptance-ledger snapshot at the cut
- the bead snapshot anchoring the cut to a tracker state
- the third-party-verifiable proof bundle (`proof_bundle.tar.gz`, schema `franken-engine.proof-bundle.v1`) plus a pointer to its clean-room verifier image — the canonical third-party trust artifact (Track Y, `bd-cixqu.25.1`–`bd-cixqu.25.3`)

An external auditor can re-check that proof bundle without the FrankenEngine source tree. Export it with `scripts/export_proof_bundle.sh export <proof_source_dir>`, then verify it in the clean-room docker image (which carries no engine source) with `scripts/run_y2_proof_bundle_verifier.sh verify <proof_bundle.tar.gz>`; the verifier independently recomputes the bundle's recheck digest and fails closed on any mismatch. The bundle path, recheck digest, and verifier image are wired into `ga_exit_evidence_package.rs` as a `ProofBundleReference` so they travel with the GA-exit package and cannot drift from the Y.1 exporter / Y.2 verifier.

This is the artifact that promotes the research line to the separately approved tagged GA release. It does not exist yet, because the matrix still has TARGETED and HYPOTHESIS rows that need to be either promoted or explicitly downgraded for the release wording to hold.

---

## Comparison

Honest comparison across six JavaScript / WebAssembly runtimes targeting different points in the design space. Cells reflect each runtime's *default* posture; many have plugin or library extensions outside the core, which are noted where relevant.

| Dimension | FrankenEngine | Node.js | Bun | Deno | Cloudflare Workers / Workerd | wasmtime |
|---|---|---|---|---|---|---|
| Core execution ownership | Native Rust baseline interpreter + profile router | V8 embedding | JavaScriptCore + Zig runtime | V8 + Rust core | V8 isolates + C++/Rust runtime | Native Rust Wasm engine |
| Deterministic replay for high-severity decisions | Built into the runtime for the declared allow/deny/escalate inventory; fixed-input `frankenctl compile` artifacts are byte-identical and `run` artifacts identical modulo per-invocation signing authority in the shipped CLI integration test | External tooling only | External tooling only | External tooling only | Trace replay via runtime tooling (workerd); not a high-severity-inventory contract | Deterministic execution by spec, but no high-severity decision inventory or evidence-bundle contract |
| Probabilistic containment policy | Built-in guardplane (Bayesian + e-process) | Not default runtime behavior | Not default runtime behavior | Permission prompts; not probabilistic | Per-request isolate boundaries; not probabilistic | N/A (host-defined) |
| Cryptographic decision receipts | Signed receipts + transparency-log/MMR proofs OBSERVED; TEE attestation HYPOTHESIS (`FE-CLAIM-004-TEE`) | Not a core runtime primitive | Not a core runtime primitive | Not a core runtime primitive | Not a core runtime primitive | Not a core runtime primitive |
| Fleet quarantine convergence model | TARGETED (harness, SLO contract, and fault profiles exist; live measured percentiles are not preserved by the published CI gate) | App-specific | App-specific | App-specific | Per-isolate kill via control plane; no convergence SLO | N/A |
| Capability-typed extension contract | Selected runtime capability gates; compile-time TS-to-IR contract is not shipped | Not native to runtime | Not native to runtime | Permission flags at process scope (`--allow-net`, etc.); not capability-typed at IR level | Bindings-mediated capabilities; not IR-typed | WASI capability surface; bound to imports, not source-level types |
| Information-flow control with signed declassification receipts | OBSERVED (finite IFC lattice + signed declassification receipts) | Not in core | Not in core | Not in core | Not in core | Not in core |
| Cross-runtime lockstep oracle | OBSERVED (differential Node/Bun harness with divergence classification) | N/A | N/A | N/A | N/A | N/A |
| Unsafe in the implementation language | Forbidden across all workspace crates and targets (`#![forbid(unsafe_code)]`; enforced by source + crate-root gates) | V8 is C++ (extensive unsafe by design) | JavaScriptCore is C++, Zig wrapper | V8 is C++; Deno's Rust core uses `unsafe` selectively | V8 C++ + workerd C++/Rust mix | Rust with controlled `unsafe` (audited) |
| Primary intended workload | Adversarial extension hosting with auditable forensics | General-purpose server-side JS | High-throughput server-side JS + tooling | Server-side JS with permission-system UX | Edge-deployed isolated workers | WebAssembly host embedding |

The five other runtimes are excellent at the workloads they were built for; FrankenEngine targets a narrower envelope (auditable adversarial-extension execution) where the constitutional rules pay for themselves.

---

## Installation

### Prebuilt binary (recommended)

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_engine/main/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Dicklesworthstone/franken_engine/main/install.ps1 | iex
```

The installers download a matching `frankenctl` release asset, verify its `SHA256` sidecar (and a cosign signature when present), and install to `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows). Published releases (`v0.1.0` / `v0.2.0`) include prebuilt binaries for **Linux x86_64**, **macOS Apple Silicon (arm64)**, and **Windows x86_64**; on other platforms the bash installer falls back to a source build that requires no `/dp` checkout and enables the same Cargo features as a release. `frankenctl version` lists the features and, for release and installer builds, the source commit. Pass `--help` (bash) / `-EasyMode` (PowerShell adds the dir to PATH) for options. For Test262, lockstep and release gates, see [Unix operator tools](#unix-operator-tools).

### Build from source

The `frankenctl` binary also builds directly from source. Standalone mode links no sibling integration crates and requires no sibling source checkout.

### Standalone Mode (no sibling source checkout required)

```bash
cargo check -p frankenengine-engine --no-default-features
cargo build --release --no-default-features -p frankenengine-engine --bin frankenctl
cargo test -p frankenengine-engine --no-default-features
cargo test -p frankenengine-control-plane-integration-tests --no-default-features --test fleet_quarantine_integration
cargo test -p frankenengine-control-plane-integration-tests --no-default-features --test buffer_value_bd_9vouw_104
```

In standalone mode the core interpreter compiles, governance modules fall back to local-only behavior, and external policy integration is disabled. There is no durable storage: `frankenctl run --state-db` is refused, so a quarantine lasts only as long as the process. Suitable for development and testing.

The companion test package explicitly retains Asupersync and the non-authoritative TEE simulator in its standalone tests. Its defaults forward engine defaults for the unchanged Buffer public API target, which can be run with `cargo test -p frankenengine-control-plane-integration-tests --test buffer_value_bd_9vouw_104`. The explicit `--no-default-features` commands above preserve the separate standalone coverage.

**What `--no-default-features` does (updated 2026-07-28, `bd-gw4cg`).** For commands selecting only `frankenengine-engine`, it disables all four optional integration families: the three `franken-*` control-plane crates, the three `sqlmodel*` persistence crates, `fastapi-core`, and the five `fp-*` dataframe crates. None of those families is compiled or linked by that engine command; the companion test commands above explicitly re-enable Asupersync. `./scripts/test_standalone_build.sh sibling-isolation` fails closed if a `/dp` source edge re-enters the manifest or resolved graph.

Former `/dp` path dependencies use registry crates or an exact upstream Git revision, and the workspace path patch was removed under `bd-h5cl7`. The optional SQLModel family is pinned coherently to `7f432ff690260ef85aca5227e2372b2eb63230c9` to consume its numeric FULL-readback fix; the lockfile retains FrankenSQLite `0.4.10`. The pin has no registry version fallback. Pull-request CI asserts that `/dp` is absent and then runs the exact standalone release build above; the operator gate requires standalone check, test, and release success and rejects any recorded failed lane.

Standalone mode now provides both source-checkout independence and isolation: `/dp` repositories are needed only for source-level sibling development and the optional local-checkout smoke lanes, not for Cargo resolution or the engine build.

### Full Integration Mode (sibling features enabled)

```bash
cargo check -p frankenengine-engine --all-features
cargo build --release -p frankenengine-engine --all-features
cargo test -p frankenengine-engine --all-features
```

In full integration mode governance and policy enforcement surfaces compile against the sibling control plane, cross-repository coordination is enabled, and TEE attestation bindings + bounded fleet quarantine surfaces compile their integration seams. TEE-backed production guarantees and bounded fleet quarantine SLOs remain HYPOTHESIS / TARGETED until promoted by live proof artifacts.

### Verifying both modes

```bash
./scripts/verify_build_modes.sh
./scripts/test_standalone_build.sh ci
```

The second script records artifacts under `artifacts/standalone_build_gate/<timestamp>/`, routes every heavy Cargo lane through `rch` (the remote-compilation hook), requires standalone check/test/release success, and blocks on every failed lane. If `/dp` source checkouts are missing, only their six local-source smoke lanes are recorded as `skipped`; external-dependency build lanes still run. See the [canonical contract](./docs/CROSS_REPO_DEPENDENCY_ISOLATION_V1.md) and its [`docs/cross_repo_dependency_isolation_v1.json`](./docs/cross_repo_dependency_isolation_v1.json) companion.

### Optional Operator Stack

```bash
# Required for the advanced TUI views
cd /dp/frankentui    && cargo build --release

# Required for SQLite-backed replay / evidence stores
cd /dp/frankensqlite && cargo build --release
```

---

## Quick Start

```bash
# 1) Build the CLI
cargo build --release -p frankenengine-engine --bin frankenctl

# 2) Confirm the binary
./target/release/frankenctl version

# 3) Author a tiny demo
mkdir -p ./artifacts
printf 'const answer = 40 + 2;\n' > ./demo.js

# 4) Compile source -> versioned compile artifact
./target/release/frankenctl compile \
  --input ./demo.js \
  --out   ./artifacts/demo.compile.json \
  --goal  script

# 5) Verify the compile artifact contract
./target/release/frankenctl verify compile-artifact \
  --input ./artifacts/demo.compile.json

# 6) Execute the source through the orchestrator
./target/release/frankenctl run \
  --input        ./demo.js \
  --extension-id demo-ext \
  --out          ./artifacts/demo.run.json

# 7) Re-execute the run report under strict replay
./target/release/frankenctl replay run \
  --trace ./artifacts/demo.run.json \
  --mode  strict \
  --out   ./artifacts/replay_report.json

# 8) Verify the whole workflow end-to-end against the contract
FRANKENCTL_BIN=./target/release/frankenctl \
  ./scripts/e2e/readme_cli_workflow_smoke.sh
```

---

## Command Reference

The `frankenctl` CLI is the primary operator surface. 41 leaf subcommands across 24 top-level commands ship in total; the *Quick Reference Card* below lists the seven that cover ~90% of routine operator use, and the full table that follows lists every shipped leaf subcommand with production-relevant flags. Run `frankenctl help <command>` for the complete flag set.

### Quick Reference Card

These seven cover binary checks, compile/run artifacts, strict replay, and diagnostic reports:

| Command | One-liner |
|---|---|
| `frankenctl version` | Confirm the binary built and report its schema version. |
| `frankenctl compile --input <file> --out <path> --goal script` | Source → versioned compile artifact. |
| `frankenctl verify compile-artifact --input <path>` | Validate a compile artifact's integrity and schema. |
| `frankenctl run --input <file> --extension-id <id> --out <path>` | Execute source through the orchestrator and emit an execution report. |
| `frankenctl replay run --trace <path> --mode strict` | Replay a captured nondeterminism trace and abort on first divergence. `frankenctl replay counterfactual` and `frankenctl verify counterfactual` judge the run by another loss table and check the signed answer. |
| `frankenctl doctor --input <runtime_input.json> --summary` | Preflight + incident-window triage on a runtime-input bundle. |
| `FRANKENCTL_BIN=./target/release/frankenctl ./scripts/e2e/readme_cli_workflow_smoke.sh` | End-to-end smoke (compile → verify → run → replay) with a content-hash bundle. |

### Full Surface

| Command | Purpose |
|---|---|
| `frankenctl version` | Print CLI schema and binary version. |
| `frankenctl help [COMMAND]` | Top-level help navigation, including nested subcommand help. |
| `frankenctl compile --input <path> --out <path> [--goal script\|module] [--trace-id …] [--decision-id …] [--policy-id …] [--generated-unix-ns …]` | Parse and lower source into a versioned compile artifact. |
| `frankenctl run --input <path> --extension-id <id> [--goal …] [--instruction-budget <n>] [--out <path>] [--env <name>=<value>] [--allow-generated-code] [--allow-random] [-- <argument>...]` | Execute source through the orchestrator and emit an execution report. Without `--goal`, the input runs as Node runs it: a `.mjs` or `.mts` file as an ES module, a `.cjs` or `.cts` file as a CommonJS module, and a `.js` or `.ts` file as the `"type"` in its nearest package.json says. If that names no type, a `.js` or `.ts` file is CommonJS, or an ES module if it has `import` or `export` statements. A file with any other name is a script. What follows `--` are the program's own arguments, which it finds in `process.argv` as in Node. `process.env` holds the variables that `--env` supplies and never those of the shell; `--env NAME` alone passes one on. The guard suspends a program that calls `Function(text)`; `--allow-generated-code` permits it. `--allow-random` lets the program read random bytes and declares them ordinary data that it may print; keys it generates stay secret. The default instruction budget is the 100,000-instruction containment default; `--instruction-budget` (1 to 10,000,000,000) raises it for ordinary programs, is recorded in the report's `replay_input`, and is reused by `replay run`. `--package` runs only an extension that a trusted publisher signed and nobody has revoked, with no more capabilities than it declares; `frankenctl package keygen\|trust\|sign\|revoke` makes the files, and `frankenctl quarantine` refuses a program from then on. `--calls <calls.jsonl\|->` keeps the program loaded and calls its exports, one JSON line per call and per answer; state lasts between calls, each call has its own budget, and `replay run` repeats the whole session. |
| `frankenctl check <file> [--goal script\|module] [--format human\|json] [--out <dir>]` | Static authority footprint for one file: minimal required capabilities + ambient-authority, IFC and policy findings (`FE-CAP-0001` to `0005`). Without `--goal`, the file is read as `run` reads it. |
| `frankenctl onboard <pkg-dir\|entry> [--root <dir>] [--goal module\|script] [--format human\|json] [--out <dir>]` | Package-level capability/IFC intake: manifest, least-authority capability profile, denied-ambient list, IFC inventory, per-compatibility-mode resolution. Without `--goal`, each file is read as `run` reads it. |
| `frankenctl diff-behavior <before-pkg\|entry> <after-pkg\|entry> [--goal module\|script] [--format human\|json] [--out <dir>]` | Supply-chain behavioral delta over two package or file authority/IFC intake reports. Without `--goal`, each file is read as `run` reads it. |
| `frankenctl evidence init --producer-id <id> --key-out <private.seed> --trust-out <public.json> [--epoch <u64>]` | Initialize an Ed25519 runtime signing seed and pinned public trust snapshot for authenticated replay. |
| `frankenctl agent-sandbox --manifest <manifest.json> --input <generated.js> [--goal script\|commonjs\|module] [--data-contract <contract.json>] [--purpose <purpose>] [--certificate-out <dir>] [--out <report.json>] [-- <argument>...]` | Execute agent-generated source under manifest-declared tool authority and emit a signed containment/certificate bundle. If the manifest grants `module_load`, a file runs as `run` runs it and can load its own files; without that grant a CommonJS file runs as a script. `frankenctl approval init\|show\|sign` lets an operator approve one network request that information-flow control refused. |
| `frankenctl explain <bundle.json> [--format summary\|json] [--out <path>] [--emit-bundle <dir>]` | Render causal decision explanations, evidence graphs, and counterfactual replay summaries from an explainability bundle. |
| `frankenctl claims explain <FE-CLAIM-NNN> [--format human\|json] [--out <path>]` | Inspect a claim-to-proof matrix entry's posture, evidence links, and freshness tier without mutating evidence. |
| `frankenctl doctor --input <runtime_input.json> [--summary] [--out-dir …] [--workload-id …] [--package-name …] [--target-platform …] [--signals …] [--advisories …] [--redact-key …] …` | Analyze runtime diagnostics input and emit operator artifacts. |
| `frankenctl verify compile-artifact --input <path> [--output <path>]` | Validate compile artifact integrity and schema invariants. |
| `frankenctl verify receipt --input <path> --receipt-id <id> [--output <path>] [--summary]` | Verify a receipt bundle against a specific receipt id. `frankenctl verify certificate --bundle <dir> --report <report.json> --trust-snapshot <public.json> --expected-trust-digest <sha256>` checks a non-use certificate the way an outside auditor would: exit 0 if it is authentic and every claim holds, 3 if it is authentic but `uncertified`. |
| `frankenctl benchmark run [--run-id …] [--run-date YYYY-MM-DD] [--seed …] [--out-dir …] [--profile small\|medium\|large] [--family <name> …]` | Run synthetic extension-lifecycle control-plane benchmark families (`measured_surface = "extension_lifecycle_control_plane"`, `js_runtime_execution_included = false`) and emit evidence artifacts. |
| `frankenctl benchmark compare --manifest <path> [--out-dir …] [--run-id …] [--run-date …]` | Compare live runtime benchmark commands declared in a comparison manifest. |
| `frankenctl benchmark score --input <path> [--output …] [--trace-id …] [--decision-id …] [--policy-id …]` | Score a publication-gate input against Node/Bun comparisons. |
| `frankenctl benchmark verify --bundle <dir> [--output …] [--summary]` | Verify a benchmark claim bundle and render a verdict report. |
| `frankenctl replay run --trace <path> [--compare-trace <path>] [--mode strict\|best-effort\|validate] [--out <path>] [--trust-snapshot <path> --expected-trust-digest <64hex>]` | Re-execute a run report, optionally authenticating its evidence and recorded inputs against an independently pinned runtime trust snapshot. With `--compare-trace`, compare two nondeterminism traces instead. |
| `frankenctl replay debug --trace <path> [--script <commands.jsonl>] [--out <transcript.jsonl>]` | Step deterministically through a recorded replay trace and emit an interactive or scripted debug transcript. |
| `frankenctl differential-oracle run --input <source.js> [--case-id <id>] [--timeout-ms <u64>] [--engine-budget <u64>] [--out <report.json>]` | Execute one JS fixture differentially across Node, Bun, FrankenEngine, and the baseline core lane. |
| `frankenctl differential-oracle perf --manifest <manifest.json> [--out <report.json>] [--events <events.jsonl>] [--warmup <u32>] [--samples <u32>] [--tier-control]` | Measure steady-state corpus throughput across FrankenEngine, Node, and Bun. With `--tier-control`, compare production dispatch to forced Tier R. Build with `--features tier-exit-profile` and supply `--tier-control --events` to see which scalar opcodes ended consecutive Tier I runs in each production iteration. Instrumentation disqualifies the timing verdict. |
| `frankenctl oracle run <input.js> [--engines franken,node,bun,core] [--bundle <dir>] [--case-id <id>] [--timeout-ms <u64>] [--out <report.json>] [--json]` | Operator-facing differential oracle that emits a content-addressed evidence bundle (`0` consensus, `3` divergence, `4` degraded). |
| `frankenctl oracle report <bundle-dir\|manifest.json> [--json]` | Validate a differential oracle bundle's SHA-256 content addresses and render its recorded verdict. |
| `frankenctl react compile --input <path> --source-form jsx\|tsx\|jsx-fragment --runtime classic\|automatic [--out …] …` | Compile a React component source under a specific runtime. |
| `frankenctl react build --entry <path> --target ssr\|client\|hydration [--mode development\|production] [--out …] …` | Build a React target through the FRX pipeline. |
| `frankenctl react doctor --catalog <path> [--summary] [--current-epoch …] [--min-severity …] [--target …] [--include-resolved] …` | Diagnose a React component catalog. |
| `frankenctl react contract [--out …]` | Emit the React compile/build contract artifact. |
| `frankenctl gates zero-placeholder --scan-src <source-dir> --out-dir <dir> [--waivers <path>]` | Scan the specified production source tree for release-blocking placeholders. |
| `frankenctl gates signature-drift --out-dir <dir> [--config <path>]` | Detect signature drift across release artifacts. |
| `frankenctl gates compounding-red-team --out-dir <dir> [--config <path>]` | Run the compounding red-team regression gate. |
| `frankenctl gates erasure-bandwidth --out-dir <dir> [--config <path>]` | Run the erasure-bandwidth verification gate. |
| `frankenctl reports parser-oracle [--partition …] [--gate-mode …] [--seed …] [--fixture-catalog …] [--trace-id …] [--decision-id …] [--policy-id …] [--out …]` | Emit a parser-oracle report directly from the documented options. |
| `frankenctl reports lowering-gap [--out …]` | Emit lowering-gap inventory report. |
| `frankenctl test test262 --out-dir <dir> [--suite-path <path>]` | Run the real Test262 conformance harness. |
| `frankenctl test lockstep [--config …] [--out …]` | Run the lockstep differential harness. |
| `frankenctl synth kernel-contract --input <schemas.json> --out-dir <dir>` | Evaluate a JSON array of kernel schemas and emit the kernel synthesis contract. |
| `frankenctl synth law-mining --input <fixture.json> [--out …]` | Mine candidates from supplied counterexamples or evidence entries. |
| `frankenctl orchestrate context-refactor [--out …]` | Orchestrate a context refactor analysis. |
| `frankenctl orchestrate tail-latency --input <stages.json> --out-dir <dir>` | Run the tail-latency orchestration analysis on stage observations. |
| `frankenctl runtime diagnostics --input <file> [--out-dir …] [--summary]` | Render structured runtime diagnostics. |

### Authority/Intake Analyzer (`check` / `onboard`)

`frankenctl check` and `frankenctl onboard` project the runtime's capability and
information-flow algebra onto static source *without running it*, so an operator
can see what authority a file or package would need before granting any. They
share the runtime's lowering pipeline, so each emitted finding is one the runtime
enforcer makes identically (`confidence = "definite"`), and anything the pipeline
cannot lower is surfaced fail-closed rather than silently passed. Not reported: code generation reached through a variable, `call` or `apply`, or a property name computed at run time; the runtime checks those calls.

**When to use it.** Reviewing a single extension file (`check`) or intaking a whole
package before granting it authority (`onboard`).

```bash
# One file: minimal capability footprint + ambient-authority/IFC findings, as JSON.
frankenctl check ./extension.js --format json --out ./artifacts/check-bundle

# A package: manifest + least-authority capability profile + IFC inventory.
frankenctl onboard ./my-extension --format json --out ./artifacts/onboard-bundle
```

Both exit `0` (analyzed, no findings), `1` (findings present), or `2` (unanalyzable —
fail-closed). The full capability gate emits a content-addressed bundle:
`./scripts/run_dw_authority_check.sh ci` (set `DW_RUN_LOCAL=1` to build locally when
`rch` is unavailable); replay a bundle with
`./scripts/e2e/dw_authority_check_replay.sh bundle <run_dir>`.

**Status:** the analyzer reports an **inferred authority footprint for supported
syntax** — bounded by [`docs/AUTHORITY_FOOTPRINT_ANALYZED_SUBSET_V1.md`](./docs/AUTHORITY_FOOTPRINT_ANALYZED_SUBSET_V1.md),
never a noninterference proof for arbitrary JS/TS. The runtime-side compile-time
ambient-authority rejection it builds on is OBSERVED (`FE-CLAIM-006`); the
end-to-end capability-typed TS-to-IR *contract* remains bounded. Operator runbook:
[`runbooks/dw_authority_check.md`](./runbooks/dw_authority_check.md). Editor/LSP
setup: [`docs/dueling_wizards/FRANKEN_LSP_EDITOR_SETUP.md`](./docs/dueling_wizards/FRANKEN_LSP_EDITOR_SETUP.md).

### Non-Use / Non-Exfiltration Certificates (`--data-contract` / `agent-sandbox`)

`frankenctl run --data-contract` and `frankenctl agent-sandbox` execute untrusted
extension or model-generated JavaScript/TypeScript under a machine-readable
data-owner contract (`franken-engine.data-contract.v1`) and emit a signed six-file
bundle (`non_use_certificate.json`, `use_certificate.json`,
`declassification_receipts.jsonl`, `capability_trace.jsonl`, `repro.lock`, and
`audit.md`) recording what the run **did not do** with labeled inputs—or refusing
certification fail-closed with span provenance when source exits the analyzed
subset.

**When to use it.** Running AI-agent tool code or third-party extensions over
labeled inputs (`Confidential` / `Secret`) when downstream auditors or buyers
require an externally verifiable record of negative claims (`no_flow`,
`output_independent_of`, `capability_not_used`) pinned to an Ed25519 trust anchor.

```bash
# 1) Initialize an explicit E8 certifier key + public trust snapshot
TRUST_DIGEST=$(frankenctl evidence init --producer-id franken-engine.e8-certifier \
  --key-out ./artifacts/e8.seed \
  --trust-out ./artifacts/e8.trust.json \
  --epoch 1 | jq -r .evidence_trust_snapshot_digest)

# 2) Execute source under a data contract and emit a deterministic six-file E8 bundle
frankenctl run \
  --input ./agent_step.js \
  --extension-id agent-support-summarizer \
  --data-contract ./contract.json \
  --evidence-key-file ./artifacts/e8.seed \
  --evidence-producer-id franken-engine.e8-certifier \
  --trust-snapshot ./artifacts/e8.trust.json \
  --expected-trust-digest "$TRUST_DIGEST" \
  --explain --explain-out ./artifacts/explain.json \
  --certificate-out ./artifacts/certificate_bundle \
  --out ./artifacts/run_report.json

# 3) Or run model-generated code under manifest-declared tool grants
frankenctl agent-sandbox --manifest ./sandbox_manifest.json --input ./agent_step.js \
  --data-contract ./contract.json --certificate-out ./artifacts/sandbox_bundle \
  --out ./artifacts/sandbox_report.json

# 4) As an outside auditor, check a certificate against a snapshot pinned through another channel
frankenctl verify certificate --bundle ./artifacts/certificate_bundle --report ./artifacts/run_report.json \
  --trust-snapshot ./artifacts/e8.trust.json --expected-trust-digest "$TRUST_DIGEST" --summary
```

Run the four-act live walkthrough via `./examples/26_non_exfiltration_certificate/demo.sh`.
The full soundness capstone gate emits a content-addressed bundle via
`./scripts/run_dw_non_use_certificate.sh ci` (set `DW_RUN_LOCAL=1` when `rch` is
unavailable) and replays preserved bundles via
`./scripts/e2e/dw_non_use_certificate_replay.sh bundle <run_dir>`.

Sandbox manifests can restrict network tool grants to exact services with
`"network_allowlist": ["127.0.0.1:8080", "[::1]:8080"]`. Each entry authorizes
one numeric IP address and port; all addresses returned by DNS must be listed
before any connection opens. An empty list denies all connections, and an
allowlist never grants the `network` capability or replaces `host_io_root`. Keep the program's own modules outside `host_io_root`: loading one from there counts as reading a file.
Without an allowlist, the existing `acknowledge_unfiltered_network: true` opt-in
uses the public-Internet-only destination filter. An allowlist takes precedence
over that legacy flag, so approving a local service does not approve other
private destinations or the public Internet. The manifest, including its
allowlist, remains part of the signed replay input; replay uses recorded I/O.<br><br>With an `env_read` grant, `"environment": {"PORT": "8080"}` in the manifest is what the program finds in `process.env`. Any other name is not set: the environment of `frankenctl` is never read. The values are labelled `internal` like the files of the sandbox, so a program can print one and cannot send one, and the report records them.<br><br>`"allow_generated_code": true` permits `Function(text)`, for template engines; without it the guard suspends the program. A generated function has no `require`, `module`, `process` or `fs`.<br><br>The `report` section and the error text are what an agent framework reads. If the program's result or uncaught error is labelled above `internal`, they show the label in place of the text, without a digest. The `replay` and `replay_input` sections are the operator's record and hold the exact values, including the bytes of every file read, because strict replay compares them; do not forward them to the agent.<br><br>A request that carries file contents or secrets, or that the program sends after branching on them, is refused. An operator can approve one such request: `--egress-request-out pending.json` saves the refused request, `frankenctl approval sign` approves its exact method, URL, headers and body for one extension, a limited time and a number of uses, and `--egress-approval approval.json` lets the next run send it. A changed byte, another destination, a redirect or a spent approval is still refused. If the program branched on protected data first, the operator must accept that by name (`--accept-steering-by`), because whether and when it sends can reveal that data. Keep the approval, the egress key and the saved request outside `host_io_root`; uses are counted beside the approval file, so a copy elsewhere has its own count. `frankenctl approval --help` lists the steps. File writes cannot be approved, and neither can flows that are refused at compile time (`bd-rc-2026-12-14-bridge-kbhh6.65`; check an installed binary with `scripts/e2e/egress_approval_smoke.py`).<br><br>What the network answers counts as internal, so by default a program cannot let one answer decide its next request. If a service answers only public data, name it in the manifest: `"public_network_origins": ["https://api.example.com"]`. A name needs https; a numeric address may use http and must be in the allowlist if there is one.

Sandbox manifests can also bound cumulative host work for one execution:

```json
{
  "host_io_budget": {
    "requests": 100,
    "request_bytes": 1048576,
    "max_in_flight": 4
  }
}
```

The live provider shares these non-renewable credits across all execution lanes
and provider clones. Each admitted request consumes one credit plus its owned
path, argument, endpoint and payload bytes before dispatch. An admitted I/O
failure still consumes credits; an exhausted budget refuses the next operation
before it can change a file or open a socket. Budget refusals terminate guest
execution with a fixed diagnostic and remain in the host-effect transcript.
Zero requests or concurrency denies all dispatch. All three fields are required
when the budget is present, and unknown budget fields are rejected. Omit the
field to retain the existing per-operation limits. These are admission limits,
not response-byte or disk
quotas: `host_io_max_bytes`, capability checks, the sandbox root and network
destination policy still apply independently. Successful run reports sign the
manifest, including this budget, and replay consumes the recorded outcomes
without spending live credits or reopening the filesystem.

Terminal interpreter failures, including host I/O quota exhaustion, also emit a
replayable report after the recorder, module-integrity checks and execution-cell
cleanup finish successfully. The signed input binds the typed error, executed
IR3, instruction count, partial console and randomness trace, consumed module
hashes, recorded host effects, effective grants, IFC ingress and sandbox
manifest. `frankenctl replay run --trace failure.json --mode strict` reproduces
that exact failed prefix using recorded host outcomes; it never reopens the
sandbox root or redispatches filesystem writes or network requests. Required
module files are still read through their recorded content-hash checks. Failure
prefixes do not claim a successful IR4 execution witness. Incomplete recorder,
module or cleanup boundaries do not produce an exact replay claim; historical
capability-denial reports retain their original, narrower comparison.

Both `run` and `agent-sandbox` accept
`--emit-evidence-trust ./artifacts/public-trust.json`. Retain that public snapshot
and its emitted canonical `evidence_trust_snapshot_digest` through a trusted
channel, then pass `--trust-snapshot` and `--expected-trust-digest` to replay for
authentication. The failure report itself is never its own trust anchor.

**Status & threat-model boundary:** certificates cover **explicit data flows only**
(`explicit_flow_ifc_v1`) within the v1 analyzed subset—never covert, timing,
control-flow-implicit, or hardware side channels, and never a noninterference
proof for arbitrary JS/TS. Unproven constructs (`await`, `yield`, `for..in` /
`for..of`, module edges, dynamic `require`, native addons) emit
`unproven_ifc_propagation` with span provenance and downgrade the bundle to
`uncertified`. Underlying IFC declassification receipts (`FE-CLAIM-015`),
compile-time hostcall/import capability rejection (`FE-CLAIM-006`), deterministic
replay (`FE-CLAIM-013`), and signed decision receipts (`FE-CLAIM-004`) are OBSERVED;
live hardware TEE quote binding (`FE-CLAIM-004-TEE`) and end-to-end
theorem-backed security decision proofs (`FE-CLAIM-016`) remain HYPOTHESIS.
Boundary spec: [`docs/E8_NON_USE_CERTIFICATE_THREAT_MODEL_V1.md`](./docs/E8_NON_USE_CERTIFICATE_THREAT_MODEL_V1.md).
Integrator runbook: [`runbooks/dw_non_use_certificate.md`](./runbooks/dw_non_use_certificate.md).

---

## Impossible-By-Default Capabilities

The thirteen "impossible-by-default" capabilities from [`docs/plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md`](./docs/plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md) §3.2 each have a shipped demo directory; eight (`02`, `05`, `06`, `13`, `14`, `16`, `17`, `20`) execute live compiled engine/CLI code, while the remaining five are explicitly quarantined as `IN_MEMORY_SIM_ONLY` (`07`) or `SPEC_FIXTURE_ONLY` (`09`, `15`, `18`, `19`) and are not shipped production proof. The full table lives in [`examples/README.md`](./examples/README.md); the runnable mapping is below.

| # | Capability | Demo | Command |
|---|---|---|---|
| 1 | Signed decision receipts | `02_signed_decision_receipt` | `./examples/02_signed_decision_receipt/verify.sh` *(live JS + fresh Ed25519)* |
| 2 | Deterministic replay | `05_replay_demo` | `./examples/05_replay_demo/verify.sh` *(live JS via `frankenctl`)* |
| 3 | Signed checkpoints | `20_signed_checkpoints` | `./examples/20_signed_checkpoints/verify.sh` *(live `policy_checkpoint_integration`)* |
| 4 | Quarantine mesh | `07_quarantine_mesh` | `./examples/07_quarantine_mesh/demo.sh` *(IN_MEMORY_SIM_ONLY — see `FE-CLAIM-005`)* |
| 5 | Proof-carrying adaptive optimization | `15_proof_carrying_optimization` | `./examples/15_proof_carrying_optimization/verify.sh` *(SPEC_FIXTURE_ONLY — see `bd-bbs2p`)* |
| 6 | Capability-typed rejection boundary | `06_capability_typed` | `./examples/06_capability_typed/verify.sh` *(live JS via `frankenctl`)* |
| 7 | Deterministic resource-exhaustion semantics | `13_resource_budget_demo` | `./examples/13_resource_budget_demo/verify.sh` *(live JS AARA exhaustion + 4 subsystems)* |
| 8 | Revocation-first execution gates | `14_revocation_first_gate` | `./examples/14_revocation_first_gate/verify.sh` *(live Ed25519 revocation gate)* |
| 9 | Distributed anti-entropy trust reconciliation | `09_anti_entropy_trust_reconciliation` | `./examples/09_anti_entropy_trust_reconciliation/verify.sh` *(SPEC_FIXTURE_ONLY — see `FE-CLAIM-005`)* |
| 10 | Red/blue coevolution | `19_red_blue_coevolution` | `./examples/19_red_blue_coevolution/verify.sh` *(SPEC_FIXTURE_ONLY — see `bd-0lim8`)* |
| 11 | Self-replacement lineage | `16_self_replacement_lineage` | `./examples/16_self_replacement_lineage/verify.sh` *(live `self_replacement_lineage_replay`)* |
| 12 | Information-flow confinement | `17_information_flow_confinement` | `./examples/17_information_flow_confinement/verify.sh` *(live Ed25519 IFC pipeline)* |
| 13 | Security-proof-guided specialization | `18_proof_guided_specialization` | `./examples/18_proof_guided_specialization/verify.sh` *(SPEC_FIXTURE_ONLY — see `bd-bbs2p`)* |

Additional examples cover the live runtime surfaces:

- `examples/live_guardplane_decision_example.rs`: Bayesian posterior + expected-loss decision example.
- `examples/live_ifc_declassification_example.rs`: IFC with signed declassification receipts (`bd-dpfvh`).
- `examples/live_quarantine_propagation_example.rs`: quarantine convergence evidence.
- `examples/21_live_capability_rejection`, `examples/22_live_ifc_declassification`: live capability-rejection and IFC demos.

Note: this repository does not ship Cargo `--example` targets for the directory demos. Run each directory's `verify.sh` or `demo.sh` from the repository root.

---

## Configuration

Execution-profile policy is pinned by [`docs/RGC_EXECUTION_PROFILE_CONTRACT_MIGRATION_V1.md`](./docs/RGC_EXECUTION_PROFILE_CONTRACT_MIGRATION_V1.md). The supported runtime profile identifiers are `baseline_deterministic_profile`, `baseline_throughput_profile`, and `adaptive_profile_router`.

```toml
[execution_profiles]
baseline_deterministic_profile_enabled = true
baseline_throughput_profile_enabled = true
fallback_lane = "baseline_deterministic_profile"
```

The reproducibility bundle templates (`env.json`, `manifest.json`, `repro.lock`) live in [`docs/templates/`](./docs/templates/) and are specified in [`docs/REPRODUCIBILITY_CONTRACT.md`](./docs/REPRODUCIBILITY_CONTRACT.md).

---

## Gate Scripts and Evidence Workflow

Every claim that backs a release ships behind an explicit gate. The 292 `scripts/run_*.sh` runners are grouped into families; 106 of them have an exact `scripts/e2e/<gate>_replay.sh` partner for preserved-bundle replay, and the remaining replay surface (186 wrappers total) covers composite-gate replays and sub-gate vectors.

| Family | Count | What it covers |
|---|---|---|
| `run_rgc_*` | 76 | Runtime Governance Compliance: cross-platform matrix, security enforcement, runtime/exception semantics, statistical validation, performance regression, JSON compound traversal, NPM compatibility matrix, observability publication policy, module interop matrix, CLI operator workflow, docs/help surface audit, zero-placeholder, fault-injection/chaos verification pack, certified-optimization harness, FrankenNode handoff bundle, etc. |
| `run_parser_*` | 36 | Parser oracle, phase0 artifact, performance promotion, frontier harness, operator runbook, gap inventory, missing-artifact contract. |
| `run_frx_*` | 34 | FrankenReact/FRX: canonical React corpus, SSR/hydration/RSC, local semantic atlas, Track D WASM lane, Track E verification/fuzz, online regret + change-point demotion controller. |
| Claim/evidence top-level | several | `run_claim_to_proof_matrix_gate.sh`, `run_real_hot_path_proof.sh`, `run_reproducibility_contract_suite.sh`, `run_metamorphic_suite.sh`, `run_scientific_contribution_targets.sh`, `run_cross_repo_integration_suite.sh`, `run_deterministic_e2e_harness.sh`. |
| Build/CI plumbing | a handful | `verify_build_modes.sh`, `test_standalone_build.sh`, and shell-hygiene smoke (`bd-j2o4x`). |

### Canonical Gate Invocations

```bash
# Claim-language contract (must pass before any README claim wording change)
./scripts/run_claim_to_proof_matrix_gate.sh ci

# Real (non-simulated) hot-path workload proof
./scripts/run_real_hot_path_proof.sh smoke
./scripts/real_hot_path_proof_contract_gate.sh

# Cross-repo boundaries with /dp/asupersync, /dp/frankentui, /dp/frankensqlite
./scripts/run_cross_repo_integration_suite.sh ci
./scripts/e2e/cross_repo_integration_suite_replay.sh

# franken_node handoff bundle (downstream product handoff)
RGC_HANDOFF_BLOCKER_LEDGER_PATH=/abs/engine_product_blocker_ledger.json \
  ./scripts/run_rgc_franken_node_handoff_bundle.sh ci

# Reproducibility bundle contract
./scripts/run_reproducibility_contract_suite.sh

# Deterministic end-to-end harness
./scripts/run_deterministic_e2e_harness.sh ci
```

Every run writes a timestamped bundle under `artifacts/<gate-name>/<timestamp>/` containing at minimum `run_manifest.json`, `events.jsonl`, `commands.txt`, `trace_ids.json`, and `step_logs/step_*.log`. The matching `*_replay.sh` wrapper either picks the latest complete bundle automatically or honours an explicit `*_REPLAY_RUN_DIR=…` env var.

The complete gate reference lives in [`docs/operator-gates/RGC_GATES_REFERENCE.md`](./docs/operator-gates/RGC_GATES_REFERENCE.md).

---

## Artifact Bundle Anatomy

Every gate produces a timestamped, replay-shaped bundle under `artifacts/<gate-name>/<timestamp>/`. The bundle is the artifact that gets diff'd, signed, and shipped; the gate's exit code is secondary evidence.

```
artifacts/<gate-name>/<YYYYmmddTHHMMSSZ>/
├── run_manifest.json        # franken-engine.proof-artifact-manifest.v1
│                            # · scope, gate id, schema id, host facts
│                            # · operator_verification commands (rerun + preserved-bundle paths)
│                            # · content hashes of every artifact in this bundle
├── events.jsonl             # one JSON event per line, chained content hashes,
│                            # signed-by + signature on each entry
├── commands.txt             # exact shell transcript that produced this run
├── trace_ids.json           # mapping of step → trace_id / decision_id / policy_id
├── step_logs/
│   ├── step_000.log         # rch- or shell-captured stdout+stderr per step
│   ├── step_001.log
│   └── ...
└── <gate-specific reports>  # e.g. replay_report.json, regression_report.json,
                             # diagnostic_trace.json, support_bundle/index.json,
                             # franken_node_handoff_bundle_contract.json, etc.
```

The matching `scripts/e2e/<gate>_replay.sh` wrapper:

- picks the *latest complete bundle* automatically;
- warns and skips newer *incomplete* run directories (rather than reading partial state);
- honours an explicit `<GATE>_REPLAY_RUN_DIR=…` env var to pin an exact preserved bundle;
- fails closed if no complete bundle exists.

The convention is documented per-gate in `docs/operator-gates/RGC_GATES_REFERENCE.md`; the smoke wrapper for the README CLI workflow (`scripts/e2e/readme_cli_workflow_smoke.sh`) uses the same shape.

### Reproducibility bundle (separate from artifact bundle)

`docs/REPRODUCIBILITY_CONTRACT.md` defines a tighter three-file contract for *cross-environment* reproduction:

| File | Purpose |
|---|---|
| `env.json` | Hardware/toolchain/OS facts captured at run time (CPU, RAM, Rust toolchain id, OS+kernel). |
| `manifest.json` | Inputs, outputs, content hashes, command transcript. |
| `repro.lock` | Pinned dependency versions, locked feature flags, schema IDs. |

Templates ship under [`docs/templates/`](./docs/templates/). Any published claim that wants to be third-party-reproducible must attach a reproducibility bundle in addition to the artifact bundle.

---

## Testing & Quality Gate Layers

The project ships a layered test stack; each layer answers a different question.

| Layer | Where it lives | What it proves |
|---|---|---|
| **Lib unit tests** | `crates/franken-engine/src/**/*.rs` `#[cfg(test)]` modules | Per-module invariants where present. Test density varies materially by module; historical journals recorded 35,000+ lib tests landed by 2026-03-19 (journals not checked in; trust `git log`). |
| **Integration tests** | `crates/franken-engine/tests/*.rs` (2,298 Rust files among 2,309 tracked top-level files) | Cross-module end-to-end paths. The `*_enrichment_integration.rs` files are deeper-coverage successors to the original `*_integration.rs` suites. |
| **Control-plane integration tests** | `crates/franken-engine-control-plane-integration-tests/` | Tests that need `frankenengine-test-support` mock adapters, held in a sibling crate so the engine lib-test target doesn't drag them in. |
| **RGC gate tests** | `crates/franken-engine/tests/rgc_*.rs` (41 files) | Each major RGC gate has a matching `cargo test` target plus a `scripts/run_*.sh` operator runner. |
| **Test262 conformance** | `frankenctl test test262`, `crates/franken-engine/tests/test262_*` | Real Test262 conformance (since April 2026, when `21b485a0` replaced the hardcoded fake test data with real JS execution). |
| **Golden artifacts** | `crates/franken-engine/tests/**/*_golden*.rs`, `tests/**/goldens/*.json` | Byte-equality tests against committed canonical outputs. `669b6319 feat(ast-parser): Add comprehensive golden test infrastructure` is the load-bearing commit. |
| **Metamorphic relations** | `crates/franken-metamorphic/` | Engine-backed parser, IR, and execution equivalence checks for whitespace invariance, source/AST roundtrip, and semantic-preserving refactors. Enabled relations run through `EngineEvalAdapter` into the real parser/lowering/interpreter; historical ExecOptions-only relations are disabled/fail-closed. Run via `cargo run -p frankenengine-metamorphic --bin run_metamorphic_suite`. |
| **Lockstep oracle** | `frankenctl test lockstep`, `frx_lockstep_oracle.rs` | OBSERVED differential execution against Node and Bun with divergence classification taxonomy. |
| **Fuzz harnesses** | top-level `fuzz/fuzz_targets/` + `crates/franken-engine/fuzz/fuzz_targets/` | Coverage-guided fuzz over parser, proof-artifact JSON validation, shadow panel bundles, TS module resolution, parallel parser. `cargo +nightly fuzz run <target>`. |
| **Mock-leak audit** | `scripts/run_rgc_zero_placeholder_gate.sh ci` + `mock-code-finder` skill | Refuses release if protected surfaces contain placeholder/mock/stub code that is not explicitly waived. |
| **Claim-language gate** | `./scripts/run_claim_to_proof_matrix_gate.sh ci` | Refuses README/doc edits whose actual wording state is stronger than the matrix's `allowed_state`. |
| **Determinism harness** | `crates/franken-metamorphic/` runners, `scripts/run_deterministic_e2e_harness.sh` | Equivalent re-execution under varied environments. |
| **Cross-platform matrix** | `scripts/run_rgc_cross_platform_matrix_gate.sh ci` | TARGETED (FE-CLAIM-023): Linux / macOS / Windows × x64 / arm64 identical-hash reproducibility; the single-host gate validates the Linux×x64 lane, full cross-platform identical-hash evidence requires the multi-platform CI matrix. |
| **Compiler/lint/format gates** | `cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | Required after every substantive change per `AGENTS.md`. |

The full layered stack is what enforces the project's *evidence-before-claims* posture: every README assertion is backed by at least one of these layers.

---

## Fuzz Targets Catalogue

Two `cargo-fuzz` trees: `fuzz/fuzz_targets/` at the repo root (17 targets) and `crates/franken-engine/fuzz/fuzz_targets/` crate-local (16 targets). 33 coverage-guided harnesses in total. Two target names appear in both trees (`parse_js_ts.rs`, `capability_profile_deserialize.rs`); they cover different fuzz dictionaries and corpus seeds.

### Top-level `fuzz/fuzz_targets/`

| Target | Surface |
|---|---|
| `parse_js_ts.rs` | The JS/TS parser front-end; classic fuzz target for crash inputs. |
| `parser_boundary.rs` | Boundary cases (EOF, depth limits, unterminated tokens) for the parser. |
| `ir_lowering_fuzz.rs` | AST → IR lowering; targets the transition stage that synthesizes IR1/IR2/IR3 invariants. |
| `ir3_instruction_fuzz.rs` | IR3 instruction dispatch; targets the baseline interpreter's match-arm exhaustiveness and overflow safety. |
| `module_loader_fuzz.rs` | ESM/CJS module resolver; covers conditional-exports walks and extension-probing edges. |
| `ts_module_resolution_resolve.rs` | TypeScript module resolution; covers `paths`, `baseUrl`, and project-reference walks (`bd-6fcpn`). |
| `handshake_replay.rs` | Attestation handshake replay; covers replay-attack resistance on the attestation channel. |
| `token_verification.rs` | Capability-token verification; catches signature-binding errors. |
| `capability_profile_deserialize.rs` | Capability profile deserialization (`bd-…` series); guards against profile-kind smuggling. |
| `extension_manifest_verification.rs` | Ed25519-signed extension manifest verification: domain separation and trust-chain correctness. Has its own README at `fuzz/extension_manifest_verification_README.md`. |
| `governance_verdict_fuzz.rs` | Governance verdict generation; targets corner cases in the verdict-emission pipeline. |
| `proof_artifact_json_validation.rs` | Proof-artifact JSON validation (PHASE 3 work in April 2026). |
| `release_checklist_json.rs` | Release-checklist JSON parse/validate pipeline. |
| `benchmark_regression_fuzz.rs` | Regression-detection logic in the benchmark pipeline; catches numerical-edge fuzz. |
| `budgeted_optimization_growth.rs` | Budgeted optimization growth; catches monotonicity violations under adversarial budget evolution. |
| `decode_dos.rs` | Decode-side DoS (deep nesting, repeated-pattern blowups). |
| `shadow_panel_bundle.rs` | Shadow-daemon panel bundles (`bd-hbil1`); catches malformed-bundle handling. |

### Crate-local `crates/franken-engine/fuzz/fuzz_targets/`

| Target | Surface |
|---|---|
| `parse_js_ts.rs` | Same parser front-end as the top-level target, with a different dictionary and corpus. |
| `parallel_parser.rs` | The parallel scoped-worker lex path (May 2026); covers chunk-boundary determinism. |
| `jsx_tsx_parser.rs` | JSX/TSX-specific parser front-end. |
| `audit_markdown_parser.rs` | The audit-closure-matrix markdown parser. |
| `parse_fixture_with_migration.rs` | Fixture-parse + schema-migration round-trip. |
| `capability_profile_deserialize.rs` | Crate-local variant of the capability-profile deserializer fuzz. |
| `resource_certificate_consumer.rs` | AARA resource-certificate consumer path; targets budget-decrement edge cases. |
| `revocation_check_event.rs` | Revocation-chain event ingestion. |
| `baseline_object_to_string.rs` | Baseline interpreter's `Object.prototype.toString` family; catches prototype-coercion edges. |
| `eval_route_classifier.rs` | `eval` / `Function()` route classification; targets the dynamic-code-execution capability gate. |
| `deterministic_decode.rs` | Deterministic decoder round-trip; catches non-determinism in serde paths. |
| `runtime_security_logs_jsonl.rs` | Runtime-security `events.jsonl` parser; catches malformed-line handling. |
| `architecture_inventory.rs` | Architecture-inventory generation; catches drift in the inventory-regeneration path. |
| `swar_scalar_boundary_differential.rs` | SWAR-vs-scalar lexer differential shaped at word-width boundaries: forces the SWAR path on short inputs and derives length/phase from the input so the corpus walks tails and unaligned starts (`bd-2noh9` class). |

Run any target with:

```bash
cargo +nightly fuzz run <target_name>                   # top-level tree
cargo +nightly fuzz run --fuzz-dir crates/franken-engine/fuzz <target_name>   # crate-local tree
```

Coverage-guided fuzzing is part of the constitutional "evidence-before-claims" posture. The harnesses themselves are evidence that an attack surface has been *attempted*, not just contemplated.

---

## Performance Measurement Methodology

Benchmarking is the most over-claimed surface in any runtime project, so FrankenEngine treats it with the same rigor as security claims. Four hard rules:

1. **No simulated workloads back any observed claim.** `MockCertificate` and `hot_paths_simulation` artifacts are rejected by `scripts/real_hot_path_proof_contract_gate.sh`. The lane that *does* count is `scripts/run_real_hot_path_proof.sh smoke` against the checked-in `real_runtime_hot_paths` workloads.
2. **Wall-time and peak RSS are measured by the kernel, not the runtime.** `benchmark-e2e` uses Linux `pidfd` + `wait4` (commit `d728d81a`) to read child wall-time and peak RSS directly from `rusage`; the in-band stderr timing-footer fallback exists only for non-Linux portability.
3. **stdout/stderr capture is in-process.** `17213d35` replaced the `timeout(1)` shell wrapper with an in-process timeout + threaded stdio capture; `38cfc002` added memfd-backed stderr capture, OnceLock host-facts cache, runtime launch resolution, and typed artifact serializers. The result is that capture overhead doesn't bias the measurement.
4. **Cross-runtime output equivalence is proved from captured bytes.** Per `fix(benchmark-e2e): prove cross-runtime output equivalence from captured bytes`, before any throughput number is published, the comparison runtime's output must byte-match FrankenEngine's output for that workload.

Three additional discipline layers:

- **Statistical Validation Pipeline** (`scripts/run_rgc_statistical_validation_pipeline.sh ci`) checks significance thresholds and performance-verdict support artifacts.
- **Performance Regression Gate** (`scripts/run_rgc_performance_regression_gate.sh ci`) ranks culprit deltas, applies statistical significance and waiver policy, and emits a replayable `regression_report.json`.
- **Benchmark Freshness Gate** (`scripts/run_*.sh` family, see `feature_parity_tracker.rs`) immediately downgrades stale claims and enforces sample floors.

Today, hot-path workloads are real (`scripts/run_real_hot_path_proof.sh smoke` emits genuine `real_runtime_hot_paths` artifacts under rch). `FE-CLAIM-010` remains **TARGETED**: the preserved June bundle is a dirty-worktree, unweighted, asymmetric-lifecycle historical observation whose lock reproduces correctness rather than timings; it is not the plan's weighted denominator proof. See [checking a benchmark score for publication](#checking-a-benchmark-score-for-publication).

The benchmark surface is split across three categories:

- `benchmarks/macro/`: full-program workloads.
- `benchmarks/micro/`: per-instruction / per-feature microbenchmarks.
- `benchmarks/runtime_comparison/`: Node/Bun differential inputs and goldens.
- Cargo benches: `comparative_node`, `comparative_bun`, `hot_paths` (`crates/franken-engine/benches/`).

---

## Bench Suite Anatomy

Three benchmark categories with intentionally different scope. The full set of inputs lives under `benchmarks/`.

### `benchmarks/macro/`

Full-program workloads. These are end-to-end JavaScript programs of meaningful size (extension boot-up, request-handling loops, JSON-heavy throughput, etc.). They are the right grain for "did we make the *system* faster?" and they are the only grain that backs Node/Bun denominator claims.

### `benchmarks/micro/`

Per-instruction and per-feature microbenchmarks. They isolate a specific cost (array iteration, object property lookup, hostcall dispatch) so a regression can be attributed to the right module. They are the right grain for "did we slow down *this primitive*?" but they are *not* on their own evidence for a system-level performance claim.

### `benchmarks/runtime_comparison/`

Node/Bun differential inputs and goldens. These exist as a pair (FrankenEngine input, Node/Bun input) with an expected output golden. The cross-runtime equivalence check is run before any throughput number is published; the byte-level output match is the precondition for the comparison being meaningful.

### Cargo benches

The crate-local Cargo benchmarks at `crates/franken-engine/benches/`:

| Bench | Purpose |
|---|---|
| `hot_paths.rs` | The real hot-path workloads behind `scripts/run_real_hot_path_proof.sh smoke`. |
| `comparative_node.rs` | The Node-comparative harness; consumes from `benchmarks/runtime_comparison/`. |
| `comparative_bun.rs` | The Bun-comparative harness; same shape as Node. |

All three use `criterion = "0.5"` for HTML reports and statistical aggregation. They do *not* automatically publish results; publication still routes through the benchmark-publication gate so the claim-language policy gets a chance to refuse premature wording.

### Scoring discipline

The order of operations for a published benchmark claim:

1. `frankenctl benchmark run --profile small|medium|large --family <name>` produces a raw run artifact.
2. `frankenctl benchmark score --input <publication_gate_input.json>` scores it against Node/Bun comparisons.
3. `frankenctl benchmark verify --bundle <dir>` renders a verdict report.
4. `scripts/run_rgc_statistical_validation_pipeline.sh ci` checks significance thresholds.
5. `scripts/run_rgc_performance_regression_gate.sh ci` checks for unexpected regressions.
6. `scripts/run_claim_to_proof_matrix_gate.sh ci` verifies the README/PLAN wording is no stronger than `allowed_state`.

If any step fails, the claim does not promote.

---

## Adaptive Profile Router

The third OBSERVED execution profile (`adaptive_profile_router`) is the only profile the runtime allows to choose between the two baseline profiles at policy time. It exists because deterministic and throughput profiles have legitimately different cost curves, and a single global default is the wrong answer.

### How routing works

```
                                ┌──────────────────────────────┐
   per-extension event stream ─▶│ adaptive_profile_router       │
                                │                               │
                                │ inputs:                       │
                                │  · policy declaration         │
                                │  · workload regime fingerprint│
                                │  · current posterior          │
                                │  · resource certificate state │
                                │                               │
                                │ output:                       │
                                │  · baseline_deterministic OR  │
                                │  · baseline_throughput        │
                                │  · with explicit witness      │
                                └──────────────┬───────────────┘
                                               ▼
                              chosen profile drives baseline_interpreter
```

Two hard rules:

1. **The route must replay deterministically.** Replay capture records the router's input vector and the chosen profile; the replay must pick the same profile under the same inputs.
2. **The fallback lane is the deterministic profile.** From the configuration:
   ```toml
   [execution_profiles]
   fallback_lane = "baseline_deterministic_profile"
   ```
   If the router cannot decide (missing input, posterior drift, certificate expiry), it falls back deterministically rather than guessing.

### Why it's separate

Most JS runtimes route between tiers (interpreter → baseline JIT → optimizing JIT) based on internal heuristics that are not policy-controlled and not replay-anchored. FrankenEngine treats lane choice as a policy decision so it is auditable, replayable, and demotable. The cost is one extra layer of evidence per execution; the payoff is that lane-related performance regressions are bisectable without a separate profiler.

---

## Certified Rewrite Optimizer

The certified rewrite optimizer (`certified_rewrite_optimizer.rs`) is the runtime's policy for *adaptive* optimizations, meaning rewrites of IR2/IR3 that the runtime decides to apply at run time.

### The discipline

Each rewrite ships as a member of a **versioned rewrite pack** (`versioned_rewrite_pack.rs`) carrying:

- **Canonical pair keys:** the (input shape, output shape) pair the rewrite is allowed to replace, with the inputs sorted and length-prefixed so two implementations of the pack agree on the pair (`1bf264a8 feat(engine): versioned rewrite pack: canonical pair keys, cost model guards, and pack diff`).
- **Cost-model guards:** the rewrite must reduce the cost-model estimate; without that, the rewrite is rejected at pack-load time.
- **Interference metadata:** what other rewrites in the pack this one is incompatible with; the pack validator checks the metadata against the actual pack rules (`783918a4 fix(engine): versioned rewrite pack: validate interference metadata against actual pack rules`).

The harness lane is `scripts/run_rgc_certified_optimization_harness.sh ci`, which validates rewrite/e-graph optimization evidence and refuses local rch fallback for heavy commands. The replay wrapper is `scripts/e2e/rgc_certified_optimization_harness_replay.sh ci`.

### Re-enable history

The certified optimizer was paused for a substantial window during the `franken-core` extraction work and re-enabled in May 2026 (`3f046a2a feat(franken-engine): re-enable certified_rewrite_optimizer module and align with current APIs`). The pause was intentional, since rewrites against an unstable IR3 surface are negative-value work.

### Demo

`examples/15_proof_carrying_optimization` is a fixture shape check: its `verify.sh` validates the JSON shape and static synthetic hashes/signatures of checked-in before/after/proof fixtures and runs no engine code. It does not exercise the optimization path.

---

## Test & Mock Discipline

The runtime's evidence-before-claims posture extends into how tests themselves are structured. The discipline is "no mock in protected surfaces; no fake data in evidence-bearing paths."

### Mock-leak audit

`scripts/run_rgc_zero_placeholder_gate.sh ci` is the release-time gate. It scans protected surfaces for placeholder/mock/stub/TODO-like code and refuses release unless every finding is either absent or explicitly recorded in `waiver_manifest.json`. The emitted `placeholder_gate_report.json` bundle gives replayable evidence for any failure rather than anonymous placeholder backfills.

The companion `placeholder_closure_verification` contract (`docs/rgc_placeholder_closure_verification_v1.json`) ensures that closing out the zero-placeholder workstream itself is auditable. The contract is exercised by:

```bash
jq empty docs/rgc_placeholder_closure_verification_v1.json
cargo test --test placeholder_closure_verification
```

### No-mock test discipline

The IDEA-WIZARD series ran a multi-stage push to remove every remaining fake/mock/simulated artifact from evidence-bearing paths:

- **IDEA-WIZARD-X (`bd-t5k40`):** replaced simulated hot-path evidence with real runtime proof lanes. The contract gate now rejects `hot_paths_simulation` and `MockCertificate` artifacts.
- **IDEA-WIZARD-XII (`bd-n51l8`):** the "zero-ready validation truth" lane. Reopened real pending-promise await execution from source evidence (`bd-n51l8.3`), added a zero-ready source-gap picker, surfaced zero-ready truth in operator handoff status, and shipped a no-mock drill for the lane.
- **IDEA-WIZARD-XIII (`bd-ly6hp`):** README hypothesis-claim promotion. Required live proof bundles for every previously hypothesised README claim, with a no-mock acceptance drill (`.6`) ensuring drills themselves can't be backed by fixtures.

The discipline is enforced at three layers:

1. **Lint time:** the `mock-code-finder` skill audits for stubs, placeholders, TODOs.
2. **Gate time:** `run_rgc_zero_placeholder_gate.sh` refuses to ship if mocks leaked into protected surfaces.
3. **Promotion time:** the claim-to-proof matrix refuses to promote any README claim whose backing artifact contains a Mock-flagged certificate.

Together: no mock in surface, no fake in artifact, no overpromotion in prose.

---

## rch (Remote Compilation Hooks) Protocol

`rch` is a project-internal tool for remote/queue-mediated Cargo work. Most heavy compile and test commands route through it (the convention is enforced by the policy gate `rch_policy_gate`). It exists because the realistic engineering loop runs many agents in parallel against one codebase and naive `cargo` invocations thrash file locks, blow out disk, and cause stale-cache E0514/E0460/E0463 noise.

The visible operator concepts:

| Concept | What it means |
|---|---|
| **`rch exec`** | Runs an arbitrary command on a remote worker. Inline env vars don't work; wrap with `env`: `rch exec 'env CARGO_INCREMENTAL=0 cargo check ...'`. |
| **Hook-routed `cargo`** | A direct `cargo check` from the project root is intercepted and queued. This is the common path. |
| **`target_rch_*` directories** | Per-lane target dirs (e.g. `target_rch_creamrobin_promotion_rollback_check/`). Used to isolate concurrent builds and to recover from cache corruption. |
| **Shard pressure preflight** | `bd-…` series (May 2026): the queue rejects new work when worker pressure would brown out the pool. `7a16247f feat(rch): add shard pressure preflight contract` and `bc84e2cf feat(rch): add fail-closed shard runner` are the load-bearing commits. |
| **Brownout gate** | Operator-facing closeout when the pool was offline; documented in `docs/rch_brownout_*` and validated via `bd-…` `feat(rch): preflight worker pressure by default`. |
| **Wrapper awareness** | Wrappers that re-invoke `cargo` (e.g. `run_*.sh` scripts) are now recognized so the policy gate doesn't double-block them (`49652e8a fix: recognize rch wrapper cargo gates`). |

The README's troubleshooting table captures the practical operator hits. For the full protocol, look at `docs/rch_*` and the `feat(rch): …` / `fix(rch): …` commits in [`CHANGELOG.md`](./CHANGELOG.md) Wave 4.

---

## Beads Workflow & Project Memory

The project uses `br` (the Rust-port `beads_rust` tracker) instead of GitHub Issues for in-tree work. The full database is checked in at `.beads/issues.jsonl` (5,189 records). The SQLite mirror under `.beads/beads.db` is a derived cache.

### Why in-tree

- The claim-to-proof matrix names a specific owning bead for every tracked claim. The matrix and the tracker have to share a single source of truth.
- Parent epics like IDEA-WIZARD-XI (`bd-xg3d6`) ship as `.A`–`.F` children with explicit blocker chains.
- Agent swarms operate at high parallelism; an in-tree tracker survives network outages and gives every agent a consistent view via `git pull`.

### Bead lifecycle

```
claim → reserve files → implement → fmt → clippy → test → close → release → broadcast
```

Per-agent details:

- `br update <id> --assignee <agent>` to claim.
- `br close <id> --reason "done: …"` to close (not `--resolution`).
- Status transitions to `in_progress` and `closed` both validate that ALL ancestors are unblocked. Use `br show <id>` to check parent blockers first.
- `br list --format json` is preferred over `bv` for non-interactive shells (`bv` requires a TTY).

### Where to find open work right now

The README and CHANGELOG are point-in-time documents; the live state of "what's in flight" lives in three rolling surfaces:

| Surface | Command / path | What it shows |
|---|---|---|
| **TARGETED / HYPOTHESIS rows of the matrix** | [`docs/CLAIM_TO_PROOF_MATRIX_V1.md`](./docs/CLAIM_TO_PROOF_MATRIX_V1.md) + the *TL;DR* matrix table in this README | The 15 of 28 claims that are not yet OBSERVED (8 TARGETED, 7 HYPOTHESIS; 13 already OBSERVED). Each row names an owning bead. This is the load-bearing "what needs to ship before GA" list. |
| **Active DEVIATIONs** | `AGENTS.md` (search `DEVIATION`) + the *Persistence Surface & Former DEVIATION* section | Currently zero: the typed-heavy persistence stores deviation was resolved 2026-05-21 (bd-cixqu.12.1 audit). |
| **Live ready-work queue** | `br ready` (interactive) or `br list --format json --status ready` (script-friendly) | The set of beads whose ancestor chain is unblocked and which can be picked up by the next agent. Reflects current state of `.beads/beads.db`, not the synced `.beads/issues.jsonl`. |

The checked-in `.beads/issues.jsonl` includes open work and the *closed-bead history* used by the claim-to-proof matrix and the CHANGELOG for owning-bead lookups. The live SQLite mirror at `.beads/beads.db` is where status transitions land first. The JSONL is the durable export.

### Project Memory Status

The repo-local `memory/` tree described by earlier revisions of this README is not checked in — do not look for `MEMORY.md`, `enrichment_sessions.md`, `completed_beads.md`, or session journals.
The durable, authoritative state surfaces are:

| Surface | Role |
|---|---|
| `.beads/issues.jsonl` + `br`/`bv` | Unit-of-work history, dependencies, and live ready-work queue. |
| `docs/CLAIM_TO_PROOF_MATRIX_V1.md` + JSON | Binding claim states with owning beads and verification commands. |
| `git log` / `CHANGELOG.md` | What actually landed, wave by wave. |
| `artifacts/<gate>/<timestamp>/` bundles | Execution evidence per gate run. |

Treat any untracked local notes as field notes, never current state: when in doubt, trust `git log` and the current source over any memory snapshot.

---

## Project Topology

FrankenEngine is one node in a small constellation of sibling repos. Knowing where each one lives makes the cross-repo gates legible.

```mermaid
graph LR
    asupersync["/dp/asupersync<br/>(control plane)"]
    franken_engine["<b>/dp/franken_engine</b><br/>(runtime substrate)<br/><i>you are here</i>"]
    frankentui["/dp/frankentui<br/>(operator/TUI)"]
    frankensqlite["/dp/frankensqlite<br/>(persistence)"]
    fastapi_rust["/dp/fastapi_rust<br/>(service/API)"]
    sqlmodel_rust["/dp/sqlmodel_rust<br/>(typed schemas)"]
    frankenpandas["/dp/frankenpandas<br/>(fp-io / fp-frame / ...)<br/>evidence-frame primitives"]
    franken_node["/dp/franken_node<br/>(downstream product layer)"]

    asupersync -- control contracts --> franken_engine
    franken_engine --> frankentui
    franken_engine --> frankensqlite
    franken_engine --> fastapi_rust
    frankenpandas --> franken_engine
    frankensqlite --> sqlmodel_rust
    franken_engine ==> franken_node

    classDef here fill:#fff3e0,stroke:#ef6c00,stroke-width:3px;
    classDef sibling fill:#e3f2fd,stroke:#1565c0,stroke-width:1px;
    classDef downstream fill:#ede7f6,stroke:#5e35b1,stroke-width:1px;
    class franken_engine here;
    class asupersync,frankentui,frankensqlite,fastapi_rust,sqlmodel_rust,frankenpandas sibling;
    class franken_node downstream;
    linkStyle 6 stroke:#5e35b1,stroke-width:2px;
```

The thick arrow into `/dp/franken_node` depicts the one-way product handoff, not the Cargo dependency. The binding dependency points the other way: `franken_node → franken_engine` is allowed, while `franken_engine → franken_node` is forbidden by the Charter §4 split contract.

### Dependency direction is binding

The arrows point one way. `franken_engine → franken_node` is forbidden by the Charter §4 split contract. The handoff is deterministic and gated: `scripts/run_rgc_franken_node_handoff_bundle.sh ci` emits a packaged handoff bundle plus an engine→product blocker ledger.

### Skip-vs-fail semantics

The cross-repo integration suite (`scripts/run_cross_repo_integration_suite.sh ci`) honours a strict skip-vs-fail policy:

- If a sibling repo is *present* and its boundary check fails, the suite fails.
- If a sibling repo is *absent*, the lane is recorded as `skipped` in the manifest, neither silently passed nor silently faked.

This is the difference between "we don't know" and "we know it doesn't work"; both are evidence states, and the suite refuses to conflate them.

---

## Sibling Repositories (Binding Reuse Contract)

Per `docs/RUNTIME_CHARTER.md` §5, FrankenEngine reuses (and does not duplicate) the following sibling crates. Dependency direction is one-way; `franken_engine → franken_node` is forbidden.

| Sibling | What FrankenEngine consumes it for |
|---|---|
| `/dp/asupersync` | Control plane, decision contracts, cross-repo coordination matrix. |
| `/dp/frankentui` | Operator/TUI surfaces (replay dashboards, policy explanation consoles). |
| `/dp/frankensqlite` | SQLite-backed replay, evidence, benchmark, and control artifact persistence. A previously documented `DEVIATION` was resolved 2026-05-21: typed-heavy stores correctly use `/dp/sqlmodel_rust` typed models via `TypedStoreRecord` boundaries. |
| `/dp/sqlmodel_rust` | Typed schema/model layers (partial adoption today). |
| `/dp/fastapi_rust` | Service/API control surfaces (ADR-0002). |
| `/dp/frankenpandas` | `fp-io`, `fp-frame`, `fp-columnar`, `fp-index`, `fp-types` for evidence frames. |

`/dp/franken_node` is the downstream product/compatibility repository; the deterministic handoff is gated by `scripts/run_rgc_franken_node_handoff_bundle.sh` and emits a packaged handoff bundle plus engine→product blocker ledger.

**Enforcement (`FE-CLAIM-024`, `bd-cixqu.13.3`):** the sibling-reuse contract is machine-enforced by the `full-integration` lane of `./scripts/test_standalone_build.sh` (`bd-cixqu.13.1`). For each of the six declared siblings the gate records a `passed` / `skipped` / `failed` outcome per the criterion *(1) `/dp/<sibling>` directory present, (2) `Cargo.toml` readable, (3) manifest declares `[package]` or `[workspace]`*. Outcomes are structured into `lane_results[]` and `events.jsonl` for downstream operator dashboards.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `cargo build` fails with E0514/E0460/E0463 from `rch`-routed cache | Stale incremental cache, often after a nightly toolchain shift | `cargo clean && CARGO_INCREMENTAL=0 cargo clippy` (or `cargo check`). |
| `cargo test` link errors with the nightly toolchain on `x86_64-unknown-linux-gnu` | A custom `RUSTFLAGS` value replaced this target's system-`cc` / implicit-LLD opt-out policy | For `x86_64-unknown-linux-gnu`, `.cargo/config.toml` selects `cc` and opts out of implicit `lld`. Avoid linker-only overrides; when custom flags are required, compose the opt-out explicitly (for example, `RUSTFLAGS="-C debuginfo=0 -Clinker-features=-lld" cargo test`). The same precedence rule applies to `cargo check` and `cargo clippy`. Other targets retain their platform-specific linker configuration and are not covered by the Linux linker-policy smoke. |
| `*_replay.sh` says "no complete bundle found" | The most recent run was interrupted before emitting all bundle files | Re-run the corresponding `run_*.sh ci` to produce a complete bundle, or pin `*_REPLAY_RUN_DIR` to an explicit complete timestamp under `artifacts/`. |
| Standalone build is fine, full integration fails | Sibling `/dp/*` repositories are missing | Either clone the listed siblings or use `--no-default-features` and accept the standalone surface. `./scripts/test_standalone_build.sh ci` records the skip honestly. |
| `run_claim_to_proof_matrix_gate.sh ci` fails after a README edit | The change introduces wording stronger than the allowed claim state, or removes the required qualifier next to a `target`/`hypothesis` claim | Read `docs/CLAIM_TO_PROOF_MATRIX_V1.md`; the JSON report under `artifacts/` includes `downgrade_text` with exact replacement wording. |
| `target_rch_*` directories balloon to 100+ GB | rch's per-lane target dirs accumulate; concurrent agents thrash file locks | Set `CARGO_INCREMENTAL=0` and `CARGO_PROFILE_DEV_DEBUG=0` to bound cache growth; inspect with `du -sh target_rch_*` and obtain explicit operator approval before removing any cache directory (AGENTS.md Rule 1). |
| Disk fills, shell hooks crash with exit 134 (SIGABRT) | A `target_rch_*` or `target_fix_check` directory has consumed all free space | Inspect with `df -h` / `du -sh target_rch_*` and obtain explicit operator approval before reclaiming stale caches (`rch gc` preview first). The shell init sometimes touches a temp file during prompt setup; ENOSPC there manifests as 134. |
| `bv` errors with "no TTY" in CI | `bv` requires an interactive terminal | Use `br list --format json` and parse the JSONL directly. |

---

## Production Readiness Checklist

For downstream consumers (e.g. `/dp/franken_node`, sibling crates, integrators) deciding whether the current state of FrankenEngine clears their staging bar. Each row is a yes/no question against the live source tree and the claim-to-proof matrix.

### Ship-blocking (must be ✅)

| | Question |
|---|---|
| ✅ | Every matrix row your workload depends on is OBSERVED, not TARGETED or HYPOTHESIS. Check via [`docs/CLAIM_TO_PROOF_MATRIX_V1.md`](./docs/CLAIM_TO_PROOF_MATRIX_V1.md). |
| ✅ | Your workload's JavaScript surface appears in *JavaScript Language Surface Coverage* with status Lowered or Executed (not Partial / Fail-closed). |
| ✅ | Every hostcall your workload makes maps to a typed `RuntimeCapability` variant. Unknown hostcall tags are rejected by the membrane. |
| ✅ | You have an evidence-bundle storage plan: somewhere durable to land `artifacts/<gate>/<timestamp>/` per execution under realistic retention. |
| ✅ | You can build with `cargo build --release -p frankenengine-engine --bin frankenctl` against the sibling-repo set you actually intend to use (Standalone or Full Integration), and `./scripts/test_standalone_build.sh ci` records the expected lane status. |
| ✅ | Your operator on-call has read *Troubleshooting* and knows the `rch` failure modes. |
| ✅ | Your release process honours the claim-language gate: `./scripts/run_claim_to_proof_matrix_gate.sh ci` runs and passes before any public wording change. |

### Ship-blocking (must be ❌)

| | What you must NOT depend on |
|---|---|
| ❌ | TEE-backed production guarantees for cryptographic decision receipts. `FE-CLAIM-004-TEE` remains HYPOTHESIS (quotes are simulated by default); receipt signing + transparency-log/MMR proofs are OBSERVED (`FE-CLAIM-004`). |
| ❌ | Compile-time TS-to-IR rejection of ambient-authority constructs as an end-to-end contract. The end-to-end TS-to-IR contract is TARGETED; `FE-CLAIM-006` ambient-authority rejection is OBSERVED only on the shipped hostcall/import edges, not all ambient constructs, and the `frankenctl` commands check `process` at run time instead. |
| ❌ | Node/Bun denominator throughput claims for *unmeasured* workloads. Only workloads in `real_runtime_hot_paths` are gated; `MockCertificate` / `hot_paths_simulation` artifacts are rejected by the gate. |
| ❌ | Bounded fleet-quarantine convergence SLOs as a current guarantee. `FE-CLAIM-005` is TARGETED: the harness and fault profiles exist, but the published CI gate does not execute them or preserve measured percentiles. |
| ❌ | Arbitrary npm native add-ons through the membrane. The runtime intentionally refuses to silently bridge them into the trust boundary. |
| ❌ | Side-channel defence at the CPU level (Spectre / Meltdown / RowHammer variants). Out of scope by design; see *Threat Model*. |

### Operational readiness (recommended)

| | Recommended setup |
|---|---|
| ☐ | Wire `./scripts/run_cross_repo_integration_suite.sh ci` into your CI so cross-repo boundary breaks fail fast. |
| ☐ | Capture and retain `artifacts/<gate>/<timestamp>/run_manifest.json` + `events.jsonl` per production execution; this is what an incident triage will need. |
| ☐ | Pin the sibling-repo SHAs you build against; the dependency-isolation contract is in [`docs/CROSS_REPO_DEPENDENCY_ISOLATION_V1.md`](./docs/CROSS_REPO_DEPENDENCY_ISOLATION_V1.md). |
| ☐ | Run `./scripts/test_standalone_build.sh ci` regularly to confirm your full-integration lane status is `passed` rather than `skipped`. |
| ☐ | If you publish performance claims, route them through `frankenctl benchmark run` → `score` → `verify` → `run_rgc_statistical_validation_pipeline.sh ci` → `run_rgc_performance_regression_gate.sh ci`, then `run_claim_to_proof_matrix_gate.sh ci` before any wording change. |
| ☐ | Keep an operator on-call for the first 30 days of any FrankenEngine-backed workload at scale; the shadow daemon is advisory-only and cannot self-heal. |

---

## Limitations

- High-security mode adds measurable overhead on latency-sensitive low-risk workloads.
- Capability-typed TS-to-IR extension onboarding is not shipped as an end-to-end contract; current capability checks cover selected runtime hostcall/import boundaries.
- Fleet quarantine supports reversible de-escalation via signed re-admission decisions; automatic re-admission without operator approval remains unimplemented.
- Cryptographic decision receipts: receipt signing + transparency-log/MMR proofs are OBSERVED (`FE-CLAIM-004`); TEE attestation remains HYPOTHESIS (`FE-CLAIM-004-TEE`) until a real TEE SDK and live-quote proof artifacts ship.
- Node/Bun denominator performance remains TARGETED; the historical bundle is non-normative, unweighted, dirty-worktree evidence and its lock does not reproduce timing, while the gate still rejects `MockCertificate` and `hot_paths_simulation` fixtures.
- Deterministic replay and evidence retention increase storage footprint.
- Full Node ecosystem compatibility is an active target; edge behavior differences can still appear in low-level module or process APIs. `package.json type=module` extensionless relative imports are fail-closed in `native` / `node_compat` modes; only the explicit `bun_compat` bridge enables extension probing.
- Fleet-level immune features assume stable cryptographic identity and time synchronization across participating nodes.
- `crates/franken-core` is included in the root workspace as a first-class member while its standalone manifest remains compileable. `bd-cixqu.10.8` forbids reintroducing a `workspace.exclude` entry for `crates/franken-core`; remaining workspace-wide validation debt is tracked on `bd-cixqu.10.7`.

---

## FAQ

### 1. Is FrankenEngine a Node replacement?

For extension-heavy, high-trust workloads it is the intended substrate. For broad legacy compatibility-only use cases, the downstream `/dp/franken_node` repository is the product layer that provides migration paths.

### 2. Do I need `/dp/asupersync` to use this?

Yes for full control-plane integration. FrankenEngine can run with reduced local mode (`--no-default-features`), but the constitutional guarantees described in the matrix require `/dp/asupersync` integration. `./scripts/test_standalone_build.sh ci` records which lanes are blocked vs skipped honestly.

### 3. Can I run without `/dp/frankentui`?

Yes for basic CLI workflows. Advanced operator views, replay dashboards, and policy explanation consoles use `/dp/frankentui`.

### 4. Why require `/dp/frankensqlite` for SQLite workloads?

It enforces shared persistence contracts and conformance behaviour across replay, evidence, benchmark, and control artifacts. The typed-heavy stores correctly use `/dp/sqlmodel_rust` typed models (verified 2026-05-21).

### 5. How are guardplane false positives controlled?

Through explicit expected-loss matrices, sequential testing boundaries, calibrated posterior models, and shadow promotion gates (`bd-or2e1` rollback receipts, `bd-jp4r0` workload-regime transfer guards, `bd-xbesa` no-mock promotion-control drill).

### 6. What does deterministic replay guarantee exactly?

Identical replay from fixed code, policy, model snapshot, evidence stream, and randomness transcript. The replay-coverage gate fails closed unless the declared high-severity allow/deny/escalate inventory has verified evidence, matching hashes, strict replay status, and complete evidence fields. Fixed-input `frankenctl compile` artifacts are byte-identical in the shipped CLI integration test; `frankenctl run` artifacts are identical modulo the per-invocation runtime signing authority (the sealed IR4 witness and all execution content are byte-identical).

### 7. Can I verify your benchmark claims independently?

Yes. The benchmark harness, manifests, and artifact bundles are designed for third-party reproduction. Current hot-path evidence is split intentionally: `scripts/run_real_hot_path_proof.sh smoke` plus `scripts/real_hot_path_proof_contract_gate.sh` is observed *internal* evidence for the checked-in `real_runtime_hot_paths` workloads under rch execution with deterministic proof artifacts. It is not Node/Bun denominator proof and does not promote the throughput target. Any `hot_paths_simulation` or `MockCertificate` artifact is fixture-only and the gate refuses it as backing evidence.

### 8. How fast is containment in practice?

Operational target is at or below 250ms median from high-risk threshold crossing to containment action under defined load envelopes. That is a **TARGETED** operational goal (`FE-CLAIM-012`), not an observed measurement: no production signal-to-action latency artifact is committed yet.

### 9. How do I install `frankenctl`?

As of `v0.2.0` (2026-10-04, superseding `v0.1.0`) the project ships checksum-verified installers (`install.sh` / `install.ps1`) and prebuilt `frankenctl` binaries for **Linux x86_64**, **macOS Apple Silicon**, and **Windows x86_64** via [GitHub Releases](https://github.com/Dicklesworthstone/franken_engine/releases):

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_engine/main/install.sh | bash
```

On platforms without a prebuilt asset the bash installer falls back to a source build. You can build directly with `cargo build --release -p frankenengine-engine --bin frankenctl`; it uses workspace, registry and pinned Git sources and needs no `/dp` checkout. Add `--no-default-features` for Standalone Mode, which omits durable `--state-db` storage. Add `--all-features` for the registry-backed Full Integration Mode. See *Installation* above. The release workflow builds the self-contained standalone binary for Linux x86_64, macOS Apple Silicon, and Windows x86_64.

### 10. How do I add a new claim to the README?

Add a row to `docs/claim_to_proof_matrix_v1.json` (with `allowed_state`, `source_path`, `source_span`, `verification_command`, `owning_bead`), regenerate the Markdown companion, write the README claim with the required qualifier wording, and confirm `./scripts/run_claim_to_proof_matrix_gate.sh ci` passes. Stronger wording than `allowed_state` is rejected with explicit `downgrade_text` in the failure report.

### 11. What is the difference between `frankenctl replay run --mode strict` and `--mode validate`?

`strict` aborts on the first divergence between the recorded trace and the live re-execution; it's what fail-closed gate verification uses. `validate` records every divergence into the replay report instead, which is the right mode for triaging a flaky test or a suspected non-determinism source. The `bd-2488a` replay-coverage metric gate uses strict mode.

### 12. What changed about `franken-core` workspace inclusion?

`crates/franken-core` is now included in the root workspace as a first-class member while its standalone manifest remains compileable. The old missing-module/reference-only state was superseded by `bd-zsais`, `bd-dymfz`, and `bd-nwhcp`; `bd-cixqu.10.8` forbids reintroducing a `workspace.exclude` entry for `crates/franken-core`.

---

## Glossary

Project-specific jargon, defined once.

| Term | Meaning |
|---|---|
| **Adaptive Profile Router** | The lane selector that picks between `baseline_deterministic_profile` and `baseline_throughput_profile` based on policy. One of three OBSERVED execution profiles. |
| **AGENTS.md** | The binding rule file for AI coding agents in this repo. Rule 1: no file deletion without explicit permission. |
| **Allowed state** | The claim-to-proof matrix's permitted wording state for a specific README/PLAN line range (`observed`, `target`, or `hypothesis`). Stronger wording is rejected by the gate. |
| **Artifact bundle** | The timestamped directory a gate emits under `artifacts/<gate>/<timestamp>/`. The replay-shaped, self-describing record of what a gate run produced. |
| **Authenticity hash** | A keyed-HMAC hash (`AuthenticityHash::compute_keyed`) used where content binding alone is insufficient (for example, binding a decision receipt to the originating runtime's persistent identity). |
| **Baseline interpreter** | The native Rust IR3 dispatch loop in `baseline_interpreter.rs` (~0.8 MB, 20,116 LoC) and its submodules. The runtime's load-bearing VM. |
| **Bead** | A unit of work in `br` (the Rust beads tracker). Identified as `bd-<base36>` with `.N` children for sub-tasks. Stored in `.beads/issues.jsonl`. |
| **`br`** | `beads_rust` CLI; the in-tree task tracker. Closes via `br close <id> --reason "..."`. |
| **Charter** | `docs/RUNTIME_CHARTER.md`, the non-negotiable governance contract for this repo. |
| **Claim-to-Proof Matrix** | `docs/CLAIM_TO_PROOF_MATRIX_V1.md` + `claim_to_proof_matrix_v1.json`, the binding ledger of every README/PLAN claim, its allowed wording state, owning bead, and verification command. |
| **Claim language policy** | Charter §7. Defines `observed` / `target` / `hypothesis`; bans absolute-superiority wording without artifacts. |
| **Compile artifact** | The output of `frankenctl compile`: a versioned, content-hashed JSON record of an IR3 program. Subject to `frankenctl verify compile-artifact`. |
| **Counterfactual replay** | Replay with a substituted policy snapshot, to answer "what would the runtime have done under policy X instead of Y?" `frankenctl replay counterfactual` signs the answer for one recorded run; `counterfactual_evaluator.rs` estimates it over many. |
| **Decision receipt** | An evidence-ledger entry recording a single high-impact decision. Receipt signing + transparency-log/MMR proofs are OBSERVED (`FE-CLAIM-004`); TEE binding remains HYPOTHESIS (`FE-CLAIM-004-TEE`). |
| **Declassification receipt** | A signed evidence entry authorizing an IFC label downgrade. OBSERVED via `bd-dpfvh`. |
| **DEVIATION** | The `AGENTS.md` mechanism for marking an in-tree implementation that doesn't yet match a binding rule. Each DEVIATION names the rule, the impact, and the required fix (typically a P0 follow-up bead). The typed-heavy persistence stores deviation was resolved 2026-05-21. |
| **Differential harness** | Any two-runtime comparison harness; specifically `frx_lockstep_oracle.rs` for FrankenEngine vs Node/Bun, and `benchmark-e2e` for cross-runtime equivalence of outputs. |
| **Donor extraction scope** | `docs/DONOR_EXTRACTION_SCOPE.md`, the allowlist/denylist for what may be ported from V8/QuickJS semantics. Behaviors yes; runtime architecture no. |
| **`/dp/asupersync`** | The control plane FrankenEngine integrates with for cross-repo decision contracts and bounded fleet coordination. |
| **`/dp/fastapi_rust`** | Service/API control-surface library; `fastapi-core` is a direct dep (per `Cargo.toml`). |
| **`/dp/franken_node`** | The downstream product/compatibility repository. Dependency direction is one-way (`franken_node → franken_engine`); the deterministic handoff is gated by `scripts/run_rgc_franken_node_handoff_bundle.sh`. |
| **`/dp/frankenpandas`** | `fp-io`, `fp-frame`, `fp-columnar`, `fp-index`, `fp-types`: dataframe primitives the runtime uses for evidence-frame manipulation. |
| **`/dp/frankensqlite`** | SQLite-backed persistence with shared WAL/PRAGMA/migration policy. Engine adapter traits are call-shape seams only. |
| **`/dp/frankentui`** | Charmbracelet-style Rust TUI library used for operator/replay/policy-explanation consoles. |
| **`/dp/sqlmodel_rust`** | Typed schema/model layers over `/dp/frankensqlite`. Used by typed-heavy persistence stores (ShadowEvidenceJournal, ReplacementLineage, IfcProvenance, SpecializationIndex). |
| **e-process** | A sequential-test statistic that bounds false-discovery rate over arbitrary stopping times. Used by the guardplane to decide when to act on streaming evidence. |
| **`EngineObjectId`** | Stable 32-byte identifier for any engine-owned object (`engine_object_id::derive_id(domain, zone, schema_id, canonical_bytes)`). Domains are `PolicyObject`, `EvidenceRecord`, `Revocation`, `SignedManifest`, `Attestation`, `CapabilityToken`, `CheckpointArtifact`, `RecoveryArtifact`, `KeyBundle`, `EmptyCanonicalBytes`. |
| **Evidence ledger** | `evidence_ledger.rs`, the append-only, chained, signed record of runtime decisions and high-impact events. Routine grants past the first 64 of a capability are only counted there. |
| **FE-CLAIM-NNN** | A row id in the claim-to-proof matrix (e.g. `FE-CLAIM-010` is the Node/Bun denominator throughput claim). |
| **Fleet immune protocol** | `fleet_immune_protocol.rs`, distributed quarantine coordination. Bounded convergence SLO remains TARGETED. |
| **FRX** | FrankenReact eXtension, the React/JSX/TSX compatibility track. 34 `run_frx_*.sh` gates. |
| **Guardplane** | The probabilistic policy supervisor (Bayesian posterior + e-process boundaries + expected-loss matrix). |
| **Hostcall** | An out-of-runtime call (filesystem, network, process spawn, etc.). Each hostcall tag maps to at most one typed `RuntimeCapability`. |
| **Hot-path workload** | One of the checked-in `real_runtime_hot_paths` programs used by `scripts/run_real_hot_path_proof.sh smoke`. These are real (not simulated) workloads; the gate refuses `hot_paths_simulation` or `MockCertificate` artifacts. |
| **HYPOTHESIS** | A matrix state meaning the claim is projected/optional, not validated. Required wording: includes the literal qualifier so the gate accepts the prose. |
| **IDEA-WIZARD-N** | A named multi-stage initiative tracked as `bd-<id>` with children `.A` – `.F`. The tracker contains series II through XIII (12 waves total); X / XI / XII / XIII landed primarily in May 2026 and are the ones the current README cites. |
| **IFC** | Information-flow control. Finite lattice `Public < Internal < Confidential < Secret < TopSecret` plus custom labels via `Label::level()`. |
| **IR0 / IR1 / IR2 / IR3 / IR4** | The five-level IR contract: four lowering/execution stages (raw AST, scope-normalized, simplified control flow without SSA, register-allocated executable) plus IR4/WitnessIR post-execution evidence artifacts. |
| **Lockstep oracle** | `frx_lockstep_oracle.rs`, the differential execution oracle that compares FrankenEngine output against Node and Bun on the same input. OBSERVED with divergence classification taxonomy. |
| **Lowering gap inventory** | Catalogue of syntactic constructs and their lowering status. Bound by the `LOWERING_GAP_TRUTH_INVARIANT_V1` contract. |
| **Metamorphic relations** | Equivalence properties that should be preserved by a transformation (whitespace invariance, AST roundtrip, semantic equivalence under refactor). In `crates/franken-metamorphic/`, enabled parser, IR, and execution relations route through the real engine; historical ExecOptions-only relations are disabled/fail-closed until mapped or retired. |
| **OBSERVED** | A matrix state meaning evidence is attached and a verification command is linked. The strongest permitted wording. |
| **OCAP** | Object-capability security model. Authority is held in unforgeable references; FrankenEngine's `CapabilityProfile` algebra implements the canonical OCAP discipline. |
| **`PearlTower`** | Project-internal codename for the agent persona that owns this engine's bead queue (referenced in local operator notes `memory/MEMORY.md`, which is not checked into git). |
| **PLAS** | The execution track named in `ADR-0004` (`docs/adr/ADR-0004-frankensqlite-reuse-scope.md`), currently "Accepted with PLAS in scope". |
| **Production feature catalog** | `production_feature_catalog` gate; validates three named bundle shapes and hashes. `FE-CLAIM-014` remains TARGETED because the third entry depends on the unexecuted Node/Bun compromise-rate comparison. |
| **Promotion controller** | The closed-loop system that promotes/demotes adaptive optimizations under signed evidence (IDEA-WIZARD-XI). |
| **Proof-artifact manifest** | `franken-engine.proof-artifact-manifest.v1`, the schema shared by every gate's `run_manifest.json`. |
| **Quarantine mesh** | The distributed quarantine substrate (`quarantine_mesh_gate`, `examples/07_quarantine_mesh`). Live proof wrapper exists (`bd-ly6hp.3`); bounded convergence SLO is TARGETED. |
| **`rch`** | Remote compilation hook, the project-internal queue/worker layer that mediates large Cargo invocations. |
| **Receipt verifier pipeline** | `receipt_verifier_pipeline.rs`: the verifier that consumes a receipt bundle and a target `receipt-id`, then returns a structured verdict. Surfaced via `frankenctl verify receipt`. |
| **Reproducibility bundle** | `env.json` + `manifest.json` + `repro.lock`. Defined by `docs/REPRODUCIBILITY_CONTRACT.md`; templates in `docs/templates/`. |
| **RGC** | Runtime Governance Compliance: the gate family covering replay coverage, security enforcement, runtime semantics, performance regression, cross-platform matrix, etc. 76 `run_rgc_*.sh` runners. |
| **Safe-mode fallback** | The deterministic baseline lane the runtime falls back to when an adaptive component is demoted or fails. Required by the Charter; replay receipts in `bd-or2e1`. |
| **`SchemaId`** | Stable identifier for an in-tree serde schema (`SchemaId::from_definition(&[u8])`, `SchemaId::from_bytes([u8; 32])`). Used to detect schema drift between recorded and replayed artifacts. |
| **SecurityEpoch** | A monotonic time-of-policy primitive. Replay artifacts are anchored to a specific epoch; `from_raw(u64)` / `as_u64()` are the entry points. |
| **Shadow daemon** | The advisory-only-mode automation surface (`docs/SHADOW_DAEMON_PROOF_STATE.md`). Can preview recommended mutations but cannot apply them in production until adoption gates promote. |
| **Signed manifest** | An Ed25519-signed declaration requires an emitted signature and a trusted verification key. The README smoke's `run_manifest.json` is a content-hash manifest; names such as `signed_link` do not authenticate its origin. Signing primitives live in `signature_preimage.rs`, `signature_drift_gate.rs`, and `threshold_signing.rs`. |
| **TARGETED** | A matrix state meaning a design goal/SLO is documented but observed proof has not been linked yet. Required wording includes the qualifier. |
| **Test262** | The official ECMAScript conformance test suite. Run via `frankenctl test test262`. |
| **Transparency log** | An append-only Merkle log (RFC-6962-style MMR) for decision receipts; inclusion/consistency proofs are OBSERVED (`FE-CLAIM-004`, `bd-cixqu.1.2`). The TEE-attestation binding remains HYPOTHESIS (`FE-CLAIM-004-TEE`). |
| **Workload regime** | A characterization of an extension's behavioural state (input distribution, hostcall pattern, resource envelope). The promotion controller's transfer guard (`bd-jp4r0`) refuses to promote a model trained on regime A into regime B without an explicit transfer proof. |

---

## Extending FrankenEngine

Adding a new module, gate, or test is a constrained operation in this repo. The checklist below maps to the rules in `AGENTS.md`, the Charter §8 change-acceptance gate, and the claim-language policy.

### Adding a new source module

1. Place the file under `crates/franken-engine/src/<module>.rs` (no `_v2.rs` / `_new.rs` / `_improved.rs` suffixes; see `AGENTS.md` "No File Proliferation").
2. Declare it in `lib.rs` in alphabetical order.
3. Use `BTreeMap` / `BTreeSet` for any ordered iteration that affects content hashes (no `HashMap`).
4. Add `#[derive(Serialize, Deserialize)]` on every persisted type.
5. Use fixed-point millionths (`1_000_000 = 1.0`) for any user-visible "ratio"; this keeps content hashes deterministic across platforms.
6. Add ≥20 unit tests in `#[cfg(test)] mod tests`.
7. Add a matching `crates/franken-engine/tests/<module>_integration.rs` (and optionally `<module>_enrichment_integration.rs` for the deeper enrichment layer).
8. Run the compile gate: `cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.

### Adding a builtin / prototype method

Adding a JavaScript builtin (`String.prototype.charAt`, `Date.now`, …) does *not*
require editing the interpreter dispatch by hand. The declarative intrinsic
table makes it **one `IntrinsicRow` plus one hand-written impl fn**: the row
(name, receiver, arity, capability, IFC policy, impl-fn identifier, conformance
ref, gap status) is data that codegen expands into the registry, dispatch arm,
and gap-inventory entry; the impl fn holds the semantics. The result's
information-flow label is derived from the row's declared `IfcPropagation` policy
at the dispatch seam, so propagation cannot be forgotten per-site. See the
worked example and the IFC-policy decision guide in
[`docs/INTRINSIC_TABLE_CONTRIBUTOR_GUIDE.md`](./docs/INTRINSIC_TABLE_CONTRIBUTOR_GUIDE.md);
verify with `./scripts/run_dw_intrinsic_table.sh ci`.

### Adding a new gate

1. Author `docs/<gate>_v1.json` (machine-readable contract) and `docs/<GATE>_V1.md` (operator companion).
2. Add the `scripts/run_<gate>.sh` runner; emit `run_manifest.json`, `events.jsonl`, `commands.txt`, `trace_ids.json`, and `step_logs/step_*.log` under `artifacts/<gate>/<timestamp>/`.
3. Add the matched `scripts/e2e/<gate>_replay.sh`; support `<GATE>_REPLAY_RUN_DIR` for exact preserved-bundle replay; fail closed if no complete bundle exists.
4. Add a `crates/franken-engine/tests/<gate>.rs` integration test target.
5. Document the gate in `docs/operator-gates/RGC_GATES_REFERENCE.md`.
6. If the gate gates a README claim, add or update its row in `docs/claim_to_proof_matrix_v1.json` and `docs/CLAIM_TO_PROOF_MATRIX_V1.md`.

### Adding or promoting a README claim

1. Decide the *evidence state* honestly: `observed`, `target`, or `hypothesis`.
2. Author or update the row in `docs/claim_to_proof_matrix_v1.json` with `allowed_state`, `source_path`, `source_span`, `verification_command`, `artifact_path`, and `owning_bead`.
3. Write the README prose with the required qualifier matching the allowed state. Forbidden absolute-superiority wording (`guarantees`, `unbreakable`, `always`, `proves`, `category-defining`, `>=Nx faster`) is rejected without backing artifacts.
4. Confirm `./scripts/run_claim_to_proof_matrix_gate.sh ci` passes. The gate emits explicit `downgrade_text` in its JSON report if the actual wording state is stronger than `allowed_state`.

### Closing a bead

```bash
br update <id> --status in_progress      # validates all ancestors are unblocked
# … do the work …
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo test -p frankenengine-engine
br close <id> --reason "done: <one-line summary>"
```

If the parent epic is still open, the close will validate the full ancestor chain. Most PearlTower beads sit blocked behind larger epics.

---

## Unsupported Surfaces

These capabilities are explicitly **not shipped** and must not be relied upon in production.

### CLI surfaces not recommended for production use

- Advanced policy debugging surfaces requiring TEE attestation.
- Fleet-wide quarantine orchestration beyond local containment (automated de-escalation without operator approval not recommended for production).
- Cross-repository governance coordination tools (use the `/dp/asupersync` control plane).
- Live policy modification interfaces (use static policy manifests).
- Cryptographic key rotation automation (use dedicated key management).

### Library-level capabilities documented but not public API

- Internal execution-profile switching without orchestrator mediation.
- Direct IR manipulation outside the lowering pipeline contract.
- Bypass interfaces for deterministic replay constraints.
- Runtime governance policy overrides without evidence retention.
- Evidence artifact tampering or retroactive modification.

### Experimental features under active development

- Multi-tenant isolation boundaries within a single runtime instance.
- Hardware-specific optimization targeting (beyond baseline profiles).
- Third-party evidence-verifier plugin architecture.
- Real-time adversarial policy adaptation.
- Cross-engine differential execution with live workloads.

**Support contract**: Unsupported-surface usage voids reproduction assistance. Submit issues only for documented surface behaviours with reproducible artifact bundles following the templates in [`docs/templates/`](./docs/templates/).

---

## Operator Documentation

| Document | Purpose |
|---|---|
| [`docs/ARCHITECTURE_OVERVIEW.md`](./docs/ARCHITECTURE_OVERVIEW.md) | High-level pipeline + governance overlay reference. |
| [`docs/ARCHITECTURE_INVENTORY.md`](./docs/ARCHITECTURE_INVENTORY.md) | Generated counts of source modules, lib.rs exports, gates, binaries. |
| [`docs/RUNTIME_CHARTER.md`](./docs/RUNTIME_CHARTER.md) | Binding governance rules (native-only execution, claim-language policy, sibling reuse). |
| [`docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md`](./docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md) | Finite-algebra models for IFC labels and capability profiles. |
| [`docs/CLAIM_TO_PROOF_MATRIX_V1.md`](./docs/CLAIM_TO_PROOF_MATRIX_V1.md) | Binding claim-to-proof matrix (companion to `claim_to_proof_matrix_v1.json`). |
| [`docs/DONOR_EXTRACTION_SCOPE.md`](./docs/DONOR_EXTRACTION_SCOPE.md) | Allowlist/denylist for V8/QuickJS semantic harvesting. |
| [`docs/SEMANTIC_DONOR_SPEC.md`](./docs/SEMANTIC_DONOR_SPEC.md) | Machine-readable semantic contract for donor-observable behaviour. |
| [`docs/architecture/frankenengine_native_synthesis.md`](./docs/architecture/frankenengine_native_synthesis.md) | Native architecture synthesis derived from the semantic contract. |
| [`docs/REPRODUCIBILITY_CONTRACT.md`](./docs/REPRODUCIBILITY_CONTRACT.md) | Reproducibility bundle templates and contract. |
| [`docs/SHADOW_DAEMON_PROOF_STATE.md`](./docs/SHADOW_DAEMON_PROOF_STATE.md) | Advisory-only-mode invariants and promotion requirements. |
| [`docs/operator-gates/RGC_GATES_REFERENCE.md`](./docs/operator-gates/RGC_GATES_REFERENCE.md) | Complete reference for every RGC gate script, artifact path, and replay command. |
| [`docs/CROSS_REPO_INTEGRATION_SUITE.md`](./docs/CROSS_REPO_INTEGRATION_SUITE.md) | Operator guide for cross-repo integration verification. |
| [`docs/CROSS_REPO_DEPENDENCY_ISOLATION_V1.md`](./docs/CROSS_REPO_DEPENDENCY_ISOLATION_V1.md) | Canonical dependency-isolation contract for the standalone/integration split. |
| [`docs/DEPENDENCY_AUDIT.md`](./docs/DEPENDENCY_AUDIT.md) | Historical 2026-04-16 external-dependency audit snapshot (superseded by the canonical isolation contract above). |
| [`runbooks/scripts/collect_incident_evidence.sh`](./runbooks/scripts/collect_incident_evidence.sh) | Operator incident-evidence collector. |
| [`runbooks/scripts/emergency_rollback.sh`](./runbooks/scripts/emergency_rollback.sh) | Operator emergency-rollback runbook. |
| [`CHANGELOG.md`](./CHANGELOG.md) | Synthesized 4-month history with capability waves. |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md) | Development setup, testing, submission guidelines. |
| [`AGENTS.md`](./AGENTS.md) | Hard rules for AI coding agents working in this repo. |

### Cross-Reference Index

Major topics in this repo are typically described by a Charter section, an ADR, a README section, and one or more supporting docs. This index makes the lattice visible so you can chase a decision rationale without grep-and-go.

| Topic | Charter | ADR | README section | Supporting docs |
|---|---|---|---|---|
| Native-only core execution | §2 | — | *Why Each Constitutional Rule Exists*, *Architecture* | [`DONOR_EXTRACTION_SCOPE.md`](./docs/DONOR_EXTRACTION_SCOPE.md), [`SEMANTIC_DONOR_SPEC.md`](./docs/SEMANTIC_DONOR_SPEC.md) |
| Deterministic replay + evidence linkage | §3 | — | *Deterministic Replay & Length-Prefix Hashing*, *Evidence Ledger Anatomy*, *Artifact Bundle Anatomy* | [`REPRODUCIBILITY_CONTRACT.md`](./docs/REPRODUCIBILITY_CONTRACT.md) |
| Repository split (`franken_engine` ↔ `franken_node`) | §4 | — | *Sibling Repositories*, *Project Topology* | [`CROSS_REPO_DEPENDENCY_ISOLATION_V1.md`](./docs/CROSS_REPO_DEPENDENCY_ISOLATION_V1.md), `engine_product_blocker_ledger_v1.json` |
| Sibling reuse: `/dp/asupersync` (control plane) | §5 | [ADR-0001](./docs/adr/ADR-0001-control-plane-adoption-asupersync.md) | *Sibling Repositories* | `asupersync_contract_matrix_v1.json` |
| Sibling reuse: `/dp/fastapi_rust` (service/API) | §5 | [ADR-0002](./docs/adr/ADR-0002-fastapi-rust-reuse-scope.md) | *Sibling Repositories* | — |
| Sibling reuse: `/dp/frankentui` (TUI / operator surfaces) | §5 | [ADR-0003](./docs/adr/ADR-0003-frankentui-reuse-scope.md) | *Sibling Repositories* | — |
| Sibling reuse: `/dp/frankensqlite` (persistence) | §5 | [ADR-0004](./docs/adr/ADR-0004-frankensqlite-reuse-scope.md) | *Persistence Surface & The Active DEVIATION* | [`FRANKENSQLITE_PERSISTENCE_INVENTORY.md`](./docs/FRANKENSQLITE_PERSISTENCE_INVENTORY.md) |
| Evidence requirement for claims | §6 | — | *Project Status* (Status Legend), *Performance Measurement Methodology* | [`REPRODUCIBILITY_CONTRACT.md`](./docs/REPRODUCIBILITY_CONTRACT.md) |
| Claim-language policy (binding) | §7 | — | *Project Status* (Status Legend), *TL;DR* matrix table | [`CLAIM_TO_PROOF_MATRIX_V1.md`](./docs/CLAIM_TO_PROOF_MATRIX_V1.md), [`claim_to_proof_matrix_v1.json`](./docs/claim_to_proof_matrix_v1.json) |
| Change-acceptance gate | §8 | — | *Extending FrankenEngine* | `AGENTS.md` checklist |
| Delta moonshots execution track | — | [ADR-0005](./docs/adr/ADR-0005-delta-moonshots-execution-track.md) | *Architecture Decision Records* | — |
| IFC + capability formal model | — | — | *Security Model: IFC*, *Security Model: Capability Algebra* | [`FORMAL_RUNTIME_SECURITY_MODEL_V1.md`](./docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md) |
| RGC gate inventory | — | — | *Gate Scripts and Evidence Workflow* | [`RGC_GATES_REFERENCE.md`](./docs/operator-gates/RGC_GATES_REFERENCE.md) |
| Shadow daemon advisory-only posture | — | — | *Shadow Daemon Subsystem* | [`SHADOW_DAEMON_PROOF_STATE.md`](./docs/SHADOW_DAEMON_PROOF_STATE.md) |

---

## RGC Cross-Platform Matrix Gate

Reproducible execution and CLI behaviour across the supported build targets are tracked by a dedicated gate. It compares each target's run manifest against the `linux-x64` baseline and classifies any divergence (missing input, behaviour drift, critical delta) rather than silently passing. Targets unavailable in a given environment must be *explicitly* skipped with a reason; a silently absent required target fails the gate closed.

```bash
# Run the gate (check/test/clippy + matrix evaluation)
./scripts/run_rgc_cross_platform_matrix_gate.sh ci

# Replay a prior matrix evaluation from its committed bundle
./scripts/e2e/rgc_cross_platform_matrix_replay.sh matrix
```

The contract — target list, required README fragments, and drift severity classes — is pinned in [`docs/rgc_cross_platform_matrix_v1.json`](./docs/rgc_cross_platform_matrix_v1.json), and each run writes a content-addressed bundle whose verdict lives in `artifacts/rgc_cross_platform_matrix/<timestamp>/matrix_summary.json`.

---

## Claim-Evidence Integrity (Reflexive Soundness)

Reflexive claim-evidence integrity (`FE-CLAIM-025`) means the claim-to-proof discipline is applied to itself: the integrity gate is itself a gated claim. The capstone meta-gate ([`scripts/run_claim_evidence_integrity_capstone.sh`](./scripts/run_claim_evidence_integrity_capstone.sh)) composes the bidirectional lattice (matrix asserted-state ≤ committed evidence tier), the Merkle-committed Claim-Evidence Ledger (a silent leaf edit moves the root and fails closed), the README/matrix wording gate, and the Test262 posture gate. Its own soundness row is committed in the same ledger it checks, and a no-mock acceptance drill ([`scripts/e2e/claim_evidence_integrity_capstone_drift.sh`](./scripts/e2e/claim_evidence_integrity_capstone_drift.sh)) demonstrates the gate cannot be satisfied by fixtures. See the [`docs/CLAIM_EVIDENCE_INTEGRITY_CAPSTONE_RUNBOOK.md`](./docs/CLAIM_EVIDENCE_INTEGRITY_CAPSTONE_RUNBOOK.md).

---

## Differential Oracle (cross-runtime equivalence)

The differential oracle runs the same JavaScript program through multiple backends — the native `franken-engine` lane, the extracted `franken-core` lane, and (when present) reference runtimes Node and Bun — canonicalizes each backend's observable result, and classifies any disagreement. It is both a correctness oracle (the cross-runtime lockstep comparison behind `FE-CLAIM-022`) and a free internal bug-finder (the `franken-engine` ↔ `franken-core` twin). The operator-facing surface is `frankenctl oracle`:

```bash
# Run one case across the two hermetic in-process lanes; ./out must not exist.
frankenctl oracle run ./case.js --engines franken,core --bundle ./out --json

# Re-verify the preserved bundle byte-identically (integrity + semantic verdict).
frankenctl oracle report ./out --json
```

A bundle directory carries `manifest.json` (sha256-indexed artifacts + `bundle_id`), `report.json` (per-backend receipts, canonicalization report, divergence taxonomy), and `repro.lock` (the re-run recipe + determinism contract). A degraded run also has a manifest-addressed `degraded_receipt.json`. Bundle emission is fresh-directory-only: the trusted (or sticky-protected) parent must exist and the requested bundle path must not. The writer pins that parent, creates the child directory as `0700`, creates every artifact with exclusive no-follow semantics, and publishes `manifest.json` last. Exit codes: `0` consensus, `3` divergence, `4` insufficient-data/degraded, `2` io.

**Selected-cohort semantics.** Canonicalization v2 never derives a verdict from a successful subgroup while silently ignoring another selected lane. Selected backend identities must be unique. Structured values are comparable only when every selected backend completed and contributed a value; exception classes are comparable only when every selected backend produced a recognized JavaScript exception (exit `1`) or a stable typed internal `eval.*` diagnostic. Equivalent all-failed exceptions are valid consensus, and differing all-failed exception classes are divergence. Mixed completed/failed cohorts, incomplete value coverage, duplicate identities, generic/crashed process failures, or any unavailable/timeout/degraded lane are `insufficient_data` (exit `4`). Their receipts remain in the report, and an insufficient cohort cannot enter divergence minimization.

**Reading a divergence.** Every classified divergence carries one of seven taxonomy classes — `parser`, `lowering`, `runtime`, `module_resolution`, `hostcall_policy`, `intentional_security_divergence` (a deliberate FrankenEngine security boundary authorized from an opaque live candidate by an exact operator-supplied `waiver_id`), and `reference_runtime_bug` (reserved for separately authenticated reference-runtime attribution). Taxonomy v2 treats values/stdout/stderr and backend group shape as evidence only: specialized classes come from private typed runner diagnostics, ordinary output differences remain `runtime`, and the default runner cannot mint waivers. Reloaded bundles are conservatively reclassified from receipts because content hashes prove integrity, not taxonomy authority; stored classes and waiver ids are audit data only. The full taxonomy, bundle anatomy, and triage steps are in the operator runbook [`docs/DW_DIFFERENTIAL_ORACLE_V1.md`](./docs/DW_DIFFERENTIAL_ORACLE_V1.md).

**Degraded path.** A requested reference runtime that is unavailable, times out, crashes, exits generically without a recognized JavaScript exception, or suffers an infrastructure-level launch/I/O degradation does not silently drop the lane and assert consensus: the run is marked degraded, exits non-zero (`4`), and writes a `degraded_receipt.json` (`FE-REPRO-0007`) whose hash is required in the manifest. An executed runtime that returns a recognized JavaScript exception has status `failed`, remains comparable with an all-failed cohort, and is not by itself an unavailable denominator. "Denominator unavailable" is recorded as a distinct evidence state from "we know it diverges".

**Reproducing a result.** `repro.lock` pins the *semantic verdict* over canonical structured values and exception classes — not wall-clock timing (so `allow_wall_clock=true`). Re-run the recorded command and confirm `frankenctl oracle report` reports the same verdict.

**Node/Bun denominator (`FE-CLAIM-010`, TARGETED).** The cross-runtime throughput goal is **TARGETED**, not observed. The preserved June 2026 bundle (expired under its own 90-day freshness rule on 2026-09-20) records a dirty-worktree, unweighted geometric mean of `0.000920x` Node over 16 admitted cases and `0.000791x` Bun over 13; it links a 31-case manifest but contains 28 results, uses asymmetric compile/execute lifecycles, and its `repro.lock` reproduces the correctness verdict rather than timings. It is a non-normative historical baseline, not the plan's weighted denominator contract. The oracle will not fabricate a denominator: a single-lane run reports `insufficient_data` (exit `4`), and the matrix gate rejects simulated (`hot_paths_simulation`) or mock (`MockCertificate`) evidence.

The capstone gate is `./scripts/run_dw_differential_oracle.sh ci` (replay: `./scripts/e2e/dw_differential_oracle_replay.sh bundle`); a runnable demo is [`examples/23_differential_oracle/demo.sh`](./examples/23_differential_oracle/demo.sh).

For a worked example, [compare JavaScript results across four runtimes](#comparing-javascript-results-across-four-runtimes).
The exercise uses five observations of signed zero to distinguish a
formatting difference from a numerical error.

---

## Conformance Frontier (ranked coverage gaps)

The conformance frontier turns raw conformance failures into a prioritized, machine-readable worklist. It clusters Test262 and differential-oracle FAILURES by the spec construct they exercise, ranks the clusters by a transparent impact score, truth-gates them against the parser/lowering gap inventories, publishes a single weighted coverage figure, and can emit a deduplicated auto-bead-filing plan so the next-most-valuable language gap is one command away. It is the read side of the "ranked gaps → scaffold" loop: where the differential oracle *finds* divergences, the frontier *organizes* them by where fixing them buys the most coverage. The operator-facing surface is the `franken_coverage_frontier` binary:

```bash
cargo build --release -p frankenengine-engine --bin franken_coverage_frontier

# Rank the current failure frontier into an impact-ordered worklist (hermetic seed corpus).
./target/release/franken_coverage_frontier --engine-core-oracle --rank --out frontier_rank.json

# Publish the weighted ES2020 coverage summary (six views + a single headline figure).
./target/release/franken_coverage_frontier --engine-core-oracle --coverage-summary --out coverage_summary.json

# Emit a gated, idempotent auto-bead-filing PLAN for the top-N clusters (review before filing).
./target/release/franken_coverage_frontier --engine-core-oracle --file-beads --top-n 10 --out filing_plan.json
```

Failure sources combine: `--report <conformance.json>` (a `franken_test262_runner` report, repeatable), `--run-suite <tc39/test262 checkout>` (run Test262 in-process), and `--engine-core-oracle` (the hermetic `franken-engine` ↔ `franken-core` seed corpus, no external corpus required). The report modes `--rank`, `--cross-reference`, `--coverage-summary`, and `--file-beads` are mutually exclusive; the default (no mode) emits the raw cluster list.

**The ranked worklist.** Every cluster has a content-hashed `cluster_id` derived from the construct identity only (never failure counts), so the same gap keeps the same id across runs and is a stable dedup handle. `--rank` orders clusters by `impact = failing_count × usage × locality` — all fixed-point millionths, no floating point — and carries a per-cluster `explanation` of how the score was reached. `usage` defaults to a neutral weight unless a real `--usage-signal` corpus scan is supplied (the tool never fabricates usage data); `locality` is the construct family's pass-fraction. The result answers "which construct, if executed, unblocks the most stuck tests?".

**Six weighted views, and why the headline is a summary, not a proof.** `--coverage-summary` reports the fraction of the ES2020 observable surface the engine *executes*, broken into six category views — `parser`, `builtin`, `control-flow`, `async`, `module`, `intentional-divergence` — plus a single headline figure and a `floor_view` that surfaces the weakest category so a single number cannot hide a gap. "Executed" means the engine evaluated a positive case without an engine error, or correctly rejected a negative case; **assertion outcomes are not checked, so this is an execution-coverage measure, not a spec-conformance pass-rate.** In the 2026-06-21/26 ES2020-normative tc39/test262 snapshots (measured by a runner that did not preload Test262 harness includes `assert.js`/`sta.js`/`propertyHelper.js`, treated positive cases as expecting `"undefined"`, and checked negative cases against `parse`/`SyntaxError`), the engine executed ~13.05% of the observable surface (weakest view `builtin` ~1.67%); the stricter assertion-enforced pass-rate in that same 2026-06-21 snapshot is ~0.25% (`120/47,157`, also without preloaded includes — see [`docs/test262_real_corpus_pass_rate_v1.json`](./docs/test262_real_corpus_pass_rate_v1.json)). This figure is published as `FE-CLAIM-026`, which is **TARGETED** (a conservative lower bound that stays a target until coverage is materially higher) — read it as a frontier measurement, never as a conformance score.

**Idempotent auto-bead filing with E4 scaffolds.** `--file-beads` emits a plan-only `BeadFilingPlan`: one proposal per top-N cluster carrying its failing sample cases, a priority, the exact (reviewable) `br create` command, and a scaffold matched to the cluster's kind — a real `IntrinsicRow {…}` snippet (with a `// TODO` on every field) for `built-ins/*` gaps, a parser/lowering note for `language/*` gaps, and an oracle-triage note for runtime divergences (it never fabricates an inapplicable intrinsic row). Filing is dedup-keyed on the `cluster_id` via a `--ledger`: a cluster already in the ledger is reported as skipped, never re-proposed. Filing is plan-only by default (the human-review path); re-running with `--execute --ledger <path>` actually runs `br create` per proposal and persists the ledger. An agent driving the loop reads the ranked plan, picks the top proposal, and fills in the scaffold — see the contributor flow in *Extending FrankenEngine* and the E4 intrinsic table.

**Truth gate.** `--cross-reference` joins clusters to the `parser_gap_inventory.rs` / `lowering_gap_inventory.rs` inventories and exits **3** if any cluster is an *undocumented* gap (a failure with no inventory entry), so a regression cannot quietly grow the frontier without being recorded. Exit codes for the binary: `0` report/plan emitted (truth gate passed under `--cross-reference`); `2` usage error / no source selected / a `--execute` filing failed; `3` truth-gate failure (undocumented gaps).

The capstone gate is `./scripts/run_dw_conformance_frontier.sh ci` (replay: `./scripts/e2e/dw_conformance_frontier_replay.sh bundle`); a runnable demo is [`examples/24_conformance_frontier/demo.sh`](./examples/24_conformance_frontier/demo.sh), and the operator runbook (modes, bundle anatomy, exit-code triage, and the "pick the next highest-value language gap" walkthrough) is [`runbooks/dw_conformance_frontier.md`](./runbooks/dw_conformance_frontier.md).

---

## External Trust Artifact UX (Auditor Proof-Readers)

Auditors, security reviewers, and downstream `/dp/franken_node` staging workflows can inspect claim rows, offline proof bundles, and E8 non-use certificate scenarios without mutating repository state or auto-running heavy replay jobs:

```bash
# On the verification host, retain the printed drift_sha256 and revision separately.
python3 scripts/check_evidence_drift.py --json artifacts/claim-drift.json

# Supply those trusted values as DRIFT_SHA256 and VERIFIED_REVISION to the offline reader.
./target/release/frankenctl claims explain FE-CLAIM-006 --matrix docs/claim_to_proof_matrix_v1.json \
  --beads-jsonl .beads/issues.jsonl --format json --drift-report artifacts/claim-drift.json \
  --expected-drift-sha256 "$DRIFT_SHA256" --expected-revision "$VERIFIED_REVISION"

# Doctor an offline proof or certificate bundle
python3 scripts/external_trust_artifact_bundle_doctor.py --bundle scripts/testdata/e8_non_use_certificate_scenario_report/certified_bundle --pretty

# Render an E8 non-use certificate security-review report (text or json)
python3 scripts/e8_non_use_certificate_scenario_report.py --contract scripts/testdata/e8_non_use_certificate_scenario_report/contract_honest.json --bundle scripts/testdata/e8_non_use_certificate_scenario_report/certified_bundle --format text

# Replay the 12-stage no-mock auditor drill and paired truth gate
python3 scripts/external_trust_no_mock_auditor_drill.py --mode fixture --out-dir /tmp/external_trust_drill
python3 scripts/check_external_trust_auditor_drill_truth_gate.py --drill-dir /tmp/external_trust_drill
```

The report covers the verification host at the recorded revision. Copy the matrix, source references, evidence directories and report together for offline use. A missing pin, changed input, unavailable history or stale source or toolchain blocks support for observed charter claims. The explainer never runs a verification command. A clean report still requires valid artifacts, current timestamps and matching Beads state.

These advisory readers do not establish runtime or certificate soundness, execute replay runs or promote claims from transport-only evidence. Normative receipt schemas and reason codes live in [`docs/EXTERNAL_TRUST_ARTIFACT_UX_CONTRACT_V1.md`](./docs/EXTERNAL_TRUST_ARTIFACT_UX_CONTRACT_V1.md), operator triage steps (including validation transport blocker states) live in [`runbooks/external_trust_artifact_ux.md`](./runbooks/external_trust_artifact_ux.md), and documentation wording is checked by `python3 scripts/check_external_trust_docs_truth_gate.py`.

---

## Operator verification commands

To inspect a compiled program, [follow a console call through the compiler](#following-a-console-call-through-the-compiler).
To move between recorded events or inspect a captured interpreter state,
see [Navigating a trace with the replay debugger](#navigating-a-trace-with-the-replay-debugger).

### Unix operator tools

For the operator tools on Unix, use `bash install.sh --method source --ref main --verify`.
The installer selects the CLI and four helpers from one Cargo build. A full
offline archive can also supply those binaries together with the relative
paths in `OPERATOR_DATA` in [install.sh](install.sh). The installer stages
each set in a private directory and switches the `frankenctl` symlink after
verification. Older CLI-only archives still install the CLI alone.

The packaged Test262 default executes six pinned case vectors. Supply
`--suite-path` for a Test262 checkout. Lockstep needs Node and Bun on
`PATH`. To use the packaged parser catalog from another directory, run

```bash
operator_dir="$(dirname "$(realpath "$(command -v frankenctl)")")"
frankenctl reports parser-oracle \
  --fixture-catalog "$operator_dir/crates/franken-engine/tests/fixtures/parser_phase0_semantic_fixtures.json" \
  --out parser-report.json
```

### Reproducing a Test262 case

Suppose a test expects a runtime `TypeError`. A helper throws that exact
error before the test starts. Matching the constructor alone would give
the engine credit for code it never ran. The case log distinguishes
setup, parse, resolution and runtime failures so you can locate the first
failure before investigating the JavaScript operation under test.

From the source checkout, use Bash, Git, Python 3.11 or later and the
release build of `franken_test262_runner`. This example requests ten files
and then runs one strict variant of a Boolean addition test separately.
The test exercises numeric addition with primitive and boxed Booleans.

```bash
source scripts/lib/test262_pinned_tree.sh
pins=crates/franken-engine/tests/test262_conformance_pins.toml
suite="$(TEST262_FETCH=1 test262_pinned_tree "${TEST262_SUITE_PATH:-/data/projects/test262_corpus}" "$pins")" || exit 2
TEST262_SUITE_PATH="$suite" TEST262_SAMPLE_COUNT=10 bash scripts/run_test262_real_corpus_pass_rate.sh

out="$(mktemp -d)" || exit 2
target/release/franken_test262_runner --suite-path "$suite" \
  --single-test-id 'language/expressions/addition/S11.6.1_A3.1_T1.1.js#strict' \
  --output-root "$out"
```

`TEST262_FETCH=1` permits fetching the exact commit from tc39 into an
independent cache. For offline use, omit that assignment and set
`TEST262_SUITE_PATH` to a standalone checkout containing the commit.
The resolver can populate its cache from local Git objects without moving
the supplied checkout. A matching HEAD alone cannot establish coverage.
Git can report a clean status while sparse checkout leaves thousands of
tests absent. The resolver checks the index flags and rejects modified or
extra inputs under `test/` and `harness/`, including ignored files.

#### From a filename to a result

1. The [profile](crates/franken-engine/tests/test262_es2020_profile.toml)
   selects paths. The harness excludes filenames containing `_FIXTURE`,
   sorts the paths and applies the file cap. A small prefix tends to
   concentrate on a single group of built-ins.
2. An ordinary Script produces two cases. The unmodified case keeps its
   path and the strict case appends `#strict` to the ID. A file marked
   `onlyStrict`, `noStrict`, `module` or `raw` keeps a single unsuffixed ID.
   Read the `variant` field before inferring strictness from a filename.
3. For an ordinary positive case, the host bindings, `assert.js`, `sta.js`
   and declared helpers run as separate Scripts in the guest's fresh
   realm. Byte lengths in the vector delimit each helper even when its
   text contains multibyte characters or lacks a final newline. The guest
   can call a helper, but its own hoisted functions are invisible during
   setup. A strict directive on the guest applies only to the guest.
4. Raw inputs bypass the helpers. Parse and early negatives go through
   frontend validation without running the body. A negative case must
   match both the expected phase and the exception constructor. Async
   cases require one successful `$DONE` after accounting for queued jobs.

For example, one ordinary Script and one module give two selected files
and three executions. If both Script variants pass and the module has an
eligible waiver, the score is still `floor(2 × 1,000,000 / 3) = 666666`
millionths. The waiver explains why the module does not block the run.
It contributes no pass.

#### Reading the run directory

The measurement script prints the directory under
`artifacts/test262_real_corpus/`. Start with `runner.log`, then join
`test262_case_execution.jsonl` to `test262_evidence.jsonl` by `test_id`.
The evidence file starts with a summary and orders its case rows by ID.
The execution file records the expectation, observation, any applicable
waiver's tracking bead and the command to reproduce that variant. Run
the command from the original directory so relative paths resolve the
same way. It uses a fresh output directory and the same runner path.
For suite inputs, compare `original_source_sha256` with the file on disk.
The `guest_source_sha256` digest covers the guest text before parsing,
including any inserted strict directive and excluding the helpers.
Reduced vectors can omit the upstream digest.
Keep the directory path as well as the run ID. The ID depends on the
pin, profile, waivers and date, so several selections can share it.

The runner returns a failure status when the release gate blocks. The
measurement script can still succeed if the case records account for
every selected variant and explain the block. Check `blocked_failures`
in the report. An incomplete run or inconsistent evidence yields exit
code 2 and leaves the previous measurement intact.

Samples keep `test262_real_corpus_pass_rate_v1.json` in their own run
directory. With no file cap, the destination defaults to
`docs/test262_real_corpus_pass_rate_v1.json`. Set `TEST262_OUT_ARTIFACT`
to a scratch path to compare a full profile run with that measurement.
The profile selects directories that also contain newer language features,
and isolated realms through `$262.createRealm` remain unsupported. Even an
uncapped profile run leaves `full_suite_claim_allowed` false.

### How the installed CLI finds its inputs

The Unix install keeps the executable, helper programs and data files
together. Resolving the public symlink gives the directory for one build.
That matters when a shell launches a check from an extension's directory,
where a relative path such as `scripts/lockstep_runtime_adapter_bun.mjs`
could point at the extension's own code.

| Operator command | Helper under `libexec/` | Inputs that determine the result |
|---|---|---|
| `test test262` | `franken_test262_runner` | Suite pins, profile, waivers and case vectors, or the selected suite path |
| `test lockstep` | `franken_lockstep_runner` | Parser catalog, normalization rules, runtime specifications and compile-only adapters |
| `gates signature-drift` | `franken_signature_drift_gate` | The helper's evidence specimens and expected signatures |
| `gates zero-placeholder` | `franken_zero_placeholder_gate` | An explicit source directory supplied with `--scan-src` |

The launcher checks the selected helper's digest. For Test262 and lockstep
it also reads `resources.sha256` and checks the listed resources. This
catches a mixed install, such as a runner paired with a fixture from
another build. Those local checks depend on a trusted installation.
Someone who can replace the helper and its digest can change both.

The default lockstep launcher resolves a relative report path against
the caller's directory before switching to the installed directory to
find the adapters. A caller supplying `--runtime-specs` controls the
adapter paths instead. A relative path in that configuration is resolved
from the caller's directory. Keep both the configuration and the adapters
when reproducing such a run.

### Rechecking a captured inventory

Run `./scripts/run_replay_coverage_metric_gate.sh ci` with a trusted
`target/release/frankenctl` or set `FRANKENCTL_BIN` to its path. This captures
an allowed file read, a denied write and a guardplane escalation, then repeats
strict replay with a wrong trust pin for the read as a negative control.
Keep the printed inventory SHA-256 separately from the evidence directory.
To recheck the same captures with the same executable and checkout revision, run

```bash
REPLAY_COVERAGE_INVENTORY_SHA256="$retained_sha256" \
  ./scripts/run_replay_coverage_metric_gate.sh pass "$run_dir/live/inventory.json"
```

Only use a digest retained from a trusted capture. A digest supplied alongside
an untrusted report cannot establish who produced it.

The [file read walkthrough](#replaying-a-read-after-the-input-file-changes)
shows which bytes the guest receives when the file on disk differs from
the original input. It also shows how to check a denied write and a
guardplane interruption in the same inventory.

### Checking a benchmark score for publication

`frankenctl benchmark verify` checks the calculator's result, including a
correctly scored loss. For a publication decision, run
`FE_CLAIM_010_SCORE_PATH=/path/to/score.json ./scripts/run_fe_claim_010_promotion_gate.sh ci`.
Keep the original input, score and sibling `score.bundle` together. Use the same
environment with `verify <promotion_decision.json>` to recompute the decision.
The gate checks the [15 required workloads](docs/extension_heavy_workload_matrix_v1.json)
and [expected behavior](docs/extension_heavy_golden_outputs_v1.json) on both baselines.
Its [verifier](scripts/verify_section14_score.py) also requires the original
`section_14` measurements and an independently trusted Ed25519 public key
(`FE_CLAIM_010_PUBLIC_KEY_HEX`, with Python `cryptography`). The detached
`repro.lock.sig` covers the bytes `FE-CLAIM-010/v1` followed by a zero byte and
the raw SHA-256 digests of the lock and the original input, in that order.
The calculator alone does not produce this signed measurement evidence.

---

## Inside a compact call frame

Consider a recursive function whose arguments and intermediate results
are small numbers. Every call needs space for its live values. Carrying
the full Rust representation of every possible JavaScript value through
those calls makes a numeric loop pay for cases it never encounters.

FrankenEngine's [compact interpreter](crates/franken-engine/src/baseline_interpreter/compact_fast_paths.rs)
can run eligible calls on a reusable, contiguous stack of eight-byte
slots. Frame metadata records the caller's stack position, the destination
in the ordinary register file and the width of the frame. A run of 256
slots occupies 2,048 bytes of value storage. The frame descriptors,
capacity held in reserve, labels and referenced heap objects cost extra.

### How eight bytes can represent a number or a reference

[`TaggedVal`](crates/franken-engine/src/baseline_interpreter/tagged_val.rs)
uses a technique called NaN boxing. IEEE 754 has many bit patterns for
a floating-point NaN. The numeric constructor chooses one canonical NaN,
`0x7FF8_0000_0000_0000`, leaving a range of other patterns available to
identify non-floating values. Ordinary finite doubles, infinities and
signed zeros can retain their floating-point representation.

| High 16 bits | Interpretation | Example |
|---|---|---|
| Below `0xFFF8` | Floating-point encoding for values admitted by the constructor | Negative zero has bits `0x8000_0000_0000_0000` |
| `0xFFF8` | A 16-bit subtag and a 32-bit payload | The small integer 42 is `0xFFF8_0000_0000_002A` |
| `0xFFF9` through `0xFFFF` | Zero to six ASCII bytes, with length in the prefix | The two-byte string `OK` is `0xFFFB_0000_0000_4B4F` |

For `OK`, subtracting `0xFFF9` from `0xFFFB` gives length two. Reading
the payload from its least significant byte gives `0x4F` then `0x4B`.
Encoding the length separately also distinguishes an empty string from
a string containing a zero byte.

The subtag distinguishes an object index from a function index with the
same numeric payload. Storing an index lets the interpreter look up the
value through the appropriate Rust data structure without packing a
machine pointer into the word. The general conversion can use an arena
for longer strings and a side table for values such as accessors.

There is a stricter condition for entering a fast call. The scalar
conversion must be able to carry the argument through the call and back.
It declines strings, BigInts and accessors on that path, even though the
general encoding has ways to store them. It also declines an incoming
floating-point NaN with a noncanonical payload when preserving that
payload matters. Use the projected JavaScript value for evidence. Raw
stack words can contain indices meaningful only inside one interpreter.

### Two arithmetic mistakes a final sum can expose

A signed 32-bit integer can hold 2,147,483,647. Adding one must yield
2,147,483,648, which a double represents exactly. The numeric helper
tries checked integer addition and promotes on overflow. A second edge
case occurs when a negative number is multiplied by zero. Returning an
integer zero would lose the sign. JavaScript makes the difference visible
through the reciprocal.

This probe crosses the integer boundary, then adds seven only if negative
zero survived. Run it from the repository root with Bash, `jq` and Python 3.

```bash
set -euo pipefail
probe="$(mktemp -d)"
printf 'Probe directory %s\n' "$probe"
cat >> "$probe/numbers.js" <<'JS'
function step(x, n) {
  if (n === 0) return x;
  return step(x + 1, n - 1);
}
function timesZero(x) { return x * 0; }
const big = step(2147483646, 2);
const sign = 1 / timesZero(-1);
big + (sign === -Infinity ? 7 : 0);
JS

./target/release/frankenctl run --input "$probe/numbers.js" --extension-id numeric-probe \
  --out "$probe/default.json" | jq '{execution_value, instructions_executed}'
./target/release/frankenctl run --input "$probe/numbers.js" --extension-id numeric-probe \
  --safe-mode --out "$probe/safe.json" | jq '{execution_value, instructions_executed}'

python3 - "$probe" <<'PY'
import json
from pathlib import Path
import sys

def observation(path):
    try:
        report = json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read {path.name} ({error})") from error
    transcript = report["replay_input"]["randomness_transcript"]
    witness = transcript["deterministic_witness"]
    steps = report["instructions_executed"]
    if report["execution_value"] != "2147483655":
        raise SystemExit(f"unexpected arithmetic in {path.name}")
    if type(steps) is not int or steps <= 0 or type(witness["digest"]) is not int:
        raise SystemExit(f"incomplete execution record in {path.name}")
    return steps, witness

root = Path(sys.argv[1])
normal = observation(root / "default.json")
safe = observation(root / "safe.json")
if normal != safe:
    raise SystemExit("instruction count or deterministic witness differs")
print(normal)
PY
```

The expected value is `2147483655`. A value of `2147483648` means the
addition reached the right magnitude but the reciprocal test failed.
The comparison also reads the deterministic witness as an integer.
Converting a 64-bit digest to a double can discard low bits and hide a
difference. The test deliberately leaves the absolute instruction count
open so that it compares the two executions of the same build.

Matching these observations is a useful semantic check. It cannot tell
you which internal optimization ran. A short function may execute in
the ordinary interpreter in both modes. The [stack integration tests](crates/franken-engine/tests/taggedval_stack_e2e.rs)
also exercise recursive calls, closures, exceptions, dynamic labels and
stack limits.

### How a call returns to the ordinary interpreter

The fast path needs a place to stop as much as it needs a way to enter.
Pending exceptions, non-public register labels, cancellation and hooks
that require instruction-by-instruction observation can prevent entry.
A budgeted call hook can specify how many neutral calls remain before
the next sample. The interpreter counts the calls it consumes and
returns control at the sampling boundary. A hook that allows no such
batching can require observation of each call.

If execution must leave midway through recursion, restarting from the
outermost call would duplicate work and alter the instruction budget.
Instead, the interpreter converts live slots back into their physical
register ranges, reconstructs the pending call frames and resumes at the
saved instruction position. It clears the compact stack for reuse.
This is why a comparison should include the execution count and witness
as well as the final number.

### Which object does a function see?

A method call supplies a receiver. JavaScript also lets a function
carry a receiver from where it was created. You can see the difference
by storing two functions in the same object and calling both through
that object.

```js
const source = {
  base: 7,
  make() { return n => this.base + n; },
  add(n) { return this.base + n; }
};
const other = {base: 100, arrow: source.make(), add: source.add};
console.log(other.arrow(2), other.add(2));
```

The output is `9 102`. Calling `source.make()` captures `source` in the
arrow. Moving the arrow to `other` leaves that binding intact. The call
to `other.add` supplies `other` as the ordinary method's receiver.

There is a third piece of information when a method uses `super`.
Lookup starts at the prototype of the object where the method was
defined, its *home object*. The method can still read fields on the
receiver supplied by the call. A frame therefore keeps the two object
identities separately. This matters when an instruction limit interrupts
a recursive call. The ordinary interpreter has to recover both identities
for every pending frame before the next property lookup.

An eligible arrow can carry a public object handle or lexical
`undefined` through a compact frame. The latter is a complete binding.
Substituting the receiver from the property access would change the
result of `this === undefined`. A derived constructor awaiting
`super()`, an arrow using lexical `super`, or a binding with a
non-public label needs the ordinary interpreter's additional state.

### Between two calls to a generator

A suspended generator keeps a continuation. Its next instruction,
registers, labels, pending handlers and destination for the argument
to `next` all survive while its caller runs. This example alternates
between two suspension points.

```js
function* samples(n) {
  for (let i = 0; i < n; ++i) {
    if (i % 2) yield i * 3;
    else yield i / 8;
  }
}
const it = samples(4);
const first = it.next();
let total = first.value;
for (let i = 1; i < 4; ++i) total += it.next().value;
console.log(first.value, total, it.next().done);
```

The values are `0`, `3`, `0.25` and `9`. The output is
`0 12.25 true`. The first result object retains its original value
through all subsequent calls. The fifth call reaches the end of the
function and reports completion.

The [interpreter](crates/franken-engine/src/baseline_interpreter/compact_fast_paths.rs)
can evaluate a short sequence of scalar instructions directly against
the suspended state. It stages register writes in a local array and
marks the touched slots in a bit mask. A conditional jump follows the
actual JavaScript condition. For instance, the remainder in `if (i % 2)`
is a number. Both signs of zero take the false branch.

This path examines at most 24 instructions and 32 register slots and
requires one backward jump before the next ordinary `yield`. Those
bounds limit the speculative work. A larger generator can resume
through the regular dispatcher. A path that encounters an unsupported
operation discards its staged writes, so a getter or allocation can
execute once at its original position. The interpreter also checks
fuel, cancellation checkpoints, collection thresholds and loop
promotion before committing the step. It allocates the result through
the ordinary iterator-result allocator.

### Stable sorting with observable comparisons

A sort can move an index much more cheaply than an entire record.
The [array sorting implementation](crates/franken-engine/src/baseline_interpreter/array_generic/sorting.rs)
captures values, computes a destination-to-source permutation and
applies it by following cycles. Try changing the order of the two
records with equal keys in this example.

```js
const rows = [
  {k: 2, id: "A"},
  {k: 1, id: "B"},
  {k: 2, id: "C"}
];
const sorted = rows.toSorted((a, b) => a.k - b.k);
console.log(sorted[0].id, sorted[1].id, sorted[2].id);
console.log(rows[0] === sorted[1], rows[2] === sorted[2]);
```

The output is `B A C` followed by `true true`. Stability preserves
the order of A and C. The output array is separate, and the objects
inside it retain their identities. The permutation here is `[1, 0, 2]`.
Swapping positions zero and one completes the only nontrivial cycle.

For `n` captured items the index merge requests `n` machine words for
the order and `floor(n / 2)` for scratch. On a 64-bit machine, 100,000
items require 1,200,000 bytes for these two requests. The captured
values, output storage and any surplus capacity are separate costs.
The interpreter accounts for the temporary allocation before a
comparison can call back into JavaScript.

When merging two sorted ranges, one comparison advances one range
and leaves the other head in place. For a callback like
`(a, b) => a.k - b.k`, a public own data field on that unchanged
record can supply the next comparison. The interpreter matches both
object identity and field identity. This distinction matters for
`a.x - b.y` when a record moves from one side to the other. The
interpreter still records each property observation in order and
charges each comparison. It discards the saved fields before a getter,
conversion or sampled call can change the record.

### A missing element and an explicit undefined

The difference between an array hole and a stored `undefined` is
visible even when reading either position returns the same value.
The `in` operator exposes the difference for an array with no inherited
index properties.

```js
const a = [3, , undefined, 1];
const b = a.toSorted();
a.sort();
console.log(a.length, 2 in a, 3 in a);
console.log(b.length, 2 in b, 3 in b);
```

The first line reads `4 true false`. In-place sorting moves the two
numbers to the front, then the explicit `undefined`, leaving the last
position empty. The second line reads `4 true true`. The copying
operation reads through the hole and stores a value at every index.

The [element storage](crates/franken-engine/src/baseline_interpreter/dense_elems.rs)
can hold consecutive small integers in four bytes each. A packed
floating-point slot takes eight bytes. For a plain packed numeric
array, removing the first element can advance a head index. When the
consumed prefix is at least as large as the live suffix, the engine
copies the suffix back to the front. Each copied element can then be
charged to a distinct removal since the previous compaction. This
gives amortized constant work per front removal for that storage
operation. A hole can expose an inherited value, and an indexed
accessor can run guest code. Either can require the general property
algorithm instead.

### What a copy remembers

The right time to take a snapshot depends on what the next line of
JavaScript can observe. Consider an object spread whose first getter
edits the source.

```js
const source = {
  get first() {
    delete this.second;
    this.third = 17;
    this.fourth = 4;
    return 3;
  },
  second: 2,
  third: 0
};
const copy = {...source};
console.log(Object.keys(copy).join(","), copy.first, copy.third);
```

The output is `first,third 3 17`. The interpreter takes the list of
own keys before reading `first`. It checks each key's current descriptor
when its turn arrives. The deletion removes `second` from consideration,
the write to `third` is visible and `fourth` arrived too late to enter
the list. With `Object.assign`, a setter on the destination can also
make these edits between reads. Spread defines own data properties on
the new object and therefore bypasses inherited setters.

A record's **shape** describes the names and slot positions shared by
objects with the same layout. For an ordinary record whose shape names
are exactly its own keys in enumeration order, the
[property copy loop](crates/franken-engine/src/baseline_interpreter/core_compact_and_promises.rs)
can retain the immutable shape. If a callback adds a field, the receiver
can transition to another shape while the loop still holds the original
names. Retaining that reference costs constant extra space for the key
list. Each value still comes from a live read. A proxy can compute its
own keys, and a binary view has indices supplied by its backing store.
Those cases use the general enumeration algorithm.

The interpreter charges the logical size of the saved list for the
duration of the copy, including the time spent inside callbacks. This
keeps the guest's memory boundary consistent across storage layouts.
Even an excluded key in a rest binding consumes a traversal step.

### Views, copies and conversion order

Typed arrays are useful when a program needs both a byte-level view of
a packet and a set of numbers it can edit independently. The argument
to the constructor determines which of those operations it performs.

```js
const packet = new Uint8Array([5, 10, 15, 20]);
const window = new Uint8Array(packet.buffer, 1, 2);
const saved = new Uint8Array(window);
const wider = new Uint16Array(window);
window[0] = 99;
console.log(packet[1], saved[0], wider[0], wider.byteLength);
console.log(window.buffer === packet.buffer, saved.buffer === packet.buffer);
```

The two lines read `99 10 10 4` and `true false`. In the buffer overload
the offset counts bytes and the length counts elements. Passing a typed
array as the source copies its visible elements. Widening two unsigned
bytes produces two 16-bit integers and requires four bytes in the result.

| Constructor input | What the engine reads | When a write to the source can affect the result |
|---|---|---|
| An `ArrayBuffer` and an offset | A range in the existing store | Both views continue to see the same bytes |
| A typed array | Its internal view bounds and backing storage | Once copying finishes, the stores are independent |
| An iterable object | The values returned by its iterator | Iteration finishes before element conversion begins |
| An array-like object with a nullish iterator method | One length and then each indexed property | Converting one element can change the next indexed read |

The [constructor](crates/franken-engine/src/baseline_interpreter/core_math_and_registers.rs)
checks for a typed array before looking up an iterator method. A copy
between identical kinds can transfer the byte range directly. This
preserves signed zero and the payload bits of a floating-point NaN.
The two BigInt kinds can also transfer the same 64 bits. For example,
the bit pattern for `-1n` in a `BigInt64Array` represents
`18446744073709551615n` in a `BigUint64Array`. Crossing between a Number
kind and a BigInt kind raises a `TypeError`.

For different Number kinds the engine decodes and writes one element
at a time. Both paths use the
[backing-store copy routine](crates/franken-engine/src/baseline_interpreter/core_event_loop_and_builtins.rs)
that also serves `TypedArray.prototype.slice`. A copy of 65,536 bytes
needs a fresh 65,536-byte payload plus its view and buffer metadata.
The engine can make that copy without retaining 65,536 boxed values.
The destination inherits the source's information-flow label even when
the loop never constructs a JavaScript value for an individual byte.

An ordinary iterable has a different constraint. Its iterator may yield
objects whose `valueOf` methods run JavaScript. The following example
shows why the engine sometimes has to retain the whole sequence.

```js
const events = [];
const numbers = {
  *[Symbol.iterator]() {
    events.push("yield");
    yield {valueOf() { events.push("convert"); return 6; }};
    events.push("done");
  }
};
const result = new Uint8Array(numbers);
console.log(events.join(","), result[0]);
```

The output is `yield,done,convert 6`. The runtime acquires the iterator
method once and saves the iterator's `next` method. It accounts for the
collected values while conversion runs. In contrast, an array-like
source with no iterator can supply one indexed value at a time. The
[typed-array memory tests](crates/franken-engine/tests/typed_array_memory_budget.rs)
exercise conversion order, a replaced iterator method, allocation inside
callbacks and the memory remaining after an exception.

### Where information-flow labels live

Each register has a bit in a separate array of 64-bit words. A clear
bit means `Public`. A set bit identifies a register whose full label
lives in a sparse ordered map. The label therefore stays independent of
the payload. Two registers can contain the same integer and carry
different restrictions.

For register `i`, the word index is `i >> 6` and the bit index is
`i & 63`. Registers 63 and 64 sit in different words. Clearing a frame
that covers exactly those two slots must leave registers 62 and 65
untouched. Masking the first and last words protects the neighboring
frames. The sparse map retains the actual labels for the remaining set
bits.

When the sparse map is empty, the interpreter can answer the all-public
question in constant time. Otherwise a range check can inspect one word
per 64 slots, plus the partially covered endpoints. A frame with 1,024
registers needs 16 words, or 128 bytes, for those bits before accounting
for the map and its entries.

---

## Reviewing a package before granting it authority

A library supplies the title shown above a report. One version ships the
title as a constant. Another reads it from a file. Both could display
exactly the same string, but the second one needs a way to ask the host
for data. A test that compares rendered titles would miss that distinction.

FrankenEngine can inspect the difference without evaluating either version.
Three commands give the reviewer different views of the same code.

| Review question | Command | Start with |
|---|---|---|
| Which expression needs permission, and does this policy grant it? | `check` | `required_capabilities`, `capability_policy`, `findings` |
| Which files can the entry reach, and what would they need together? | `onboard` | `manifest_proposal`, `capability_profile_proposal`, `completeness_notes` |
| What would accepting this update add or remove? | `diff-behavior` | `capability_delta`, `ifc_delta`, `boundary_delta`, `severity_rationale` |

### Two versions with the same entry point

Run the following blocks in one Bash session from the repository root.
They use `jq` and a release build of `frankenctl`. The two package
directories have identical `index.js` files. Only the implementation
of `label.js` differs. Leave `label.txt` absent throughout the exercise.

```bash
set -euo pipefail
review="$(mktemp -d)"
printf 'Review directory %s\n' "$review"
mkdir "$review/base" "$review/candidate"
for pkg in base candidate; do
  printf '%s\n' 'import { label } from "./label.js";' 'export const title = label;' \
    >> "$review/$pkg/index.js"
done
printf '%s\n' 'export const label = "demo";' >> "$review/base/label.js"
printf '%s\n' 'export const label = hostcall<"fs_read">("label.txt");' \
  >> "$review/candidate/label.js"
```

The angle brackets on `hostcall<"fs_read">` give the lowering pass a
specific operation to resolve. The [authority analyzer](crates/franken-engine/src/authority_footprint.rs)
collects capability requirements from lowered operations and associates
them with source spans. The file checker then compares the requirements
with the selected policy. This is why a report can be both completely
analyzed and denied by policy.

```bash
check_status=0
./target/release/frankenctl check "$review/candidate/label.js" --goal module \
  --format json --out "$review/file" |
  jq '{analysis_completeness, required_capabilities,
       policy: .capability_policy.policy_id, findings}' || check_status=$?

test "$check_status" -eq 1
jq -e '.analysis_completeness == "complete" and
       any(.findings[]; .error_code == "FE-CAP-0004" and
           .accessor == "fs_read" and .location.start_line == 1)' \
  "$review/file/run_manifest.json"
```

The default policy does not grant `FsRead`. The diagnostic points at
line 1, column 22, where the call begins. There is no reason to create a
file or grant access to the filesystem to investigate this finding. The
first design question is whether the caller could pass the title as a
value, keeping file selection and access in the host.

### Follow the import to its source

```bash
./target/release/frankenctl onboard "$review/candidate/index.js" --goal module \
  --format json --out "$review/package" |
  jq '{completeness, manifest_proposal,
       requirements: .capability_profile_proposal.capabilities}'

jq -e '.completeness == "complete" and
       .manifest_proposal.modules == ["index.js", "label.js"] and
       any(.capability_profile_proposal.capabilities[];
           .capability_tag == "fs_read" and .sites[0].module == "label.js")' \
  "$review/package/run_manifest.json"
```

Here `onboard` exits zero even though `check` returned one. The package
command can build a complete proposal with no denied ambient access or
flow findings. The proposal includes both `module.import` and `fs_read`.
It grants neither. The file command applied a particular policy to the
read operation. Keep both reports if the reviewer needs to justify the
scope of a grant.

The [intake implementation](crates/franken-engine/src/package_intake.rs)
separates file discovery, reachability and authority analysis.

1. **Discover candidate modules.** The directory walk uses sorted entries,
   skips dot entries, symbolic links and `node_modules`, and collects up
   to 1,024 source files. A truncated walk appears in the coverage notes.
   Discovery makes a source available for resolution. A test file lying
   next to `index.js` does not automatically acquire a place in its graph.
2. **Walk from the entry.** A first-in, first-out queue holds modules to
   visit. A visited set stops cycles and repeated visits to a shared
   dependency. For each local import the resolver tries Native, NodeCompat
   and BunCompat and follows every distinct target that resolves. These
   are resolver modes inside FrankenEngine. No external runtime is needed.
3. **Aggregate the reachable sites.** An ordered map groups requirements
   by capability tag. An ordered set retains distinct sites for each tag.
   If two files both read data, the proposal needs one `fs_read` entry
   with evidence from both files. That lets a reviewer see where the
   grant would be used without counting one permission twice.

### Count import paths and call sites separately

Consider a package with two ways to reach the same file. Each branch
uses a shared label, and the label module contains one read expression.

```text
              index.js
              /      \
          left.js   right.js
              \      /
              label.js     fs_read
```

There are four reachable files, four local import edges, two importers
of `label.js` and one source site requiring `fs_read`. You can check
each count against the package report.

```bash
mkdir "$review/shared"
printf '%s\n' 'import { left } from "./left.js";' 'import { right } from "./right.js";' \
  'export const both = [left, right];' >> "$review/shared/index.js"
for side in left right; do
  printf '%s\n' 'import { label } from "./label.js";' "export const $side = label;" \
    >> "$review/shared/$side.js"
done
printf '%s\n' 'export const label = hostcall<"fs_read">("label.txt");' \
  >> "$review/shared/label.js"

./target/release/frankenctl onboard "$review/shared/index.js" --goal module \
  --format json --out "$review/shared-report" |
  jq -e '(.manifest_proposal.module_count == 4) and
         ([.module_resolution_report.edges[] | select(.specifier == "./label.js")]
          | length == 2) and
         ([.capability_profile_proposal.capabilities[] |
           select(.capability_tag == "fs_read") | .sites[].module] == ["label.js"])'
```

The queue starts with `index.js`. Processing it makes both branches
reachable. Each branch contributes an edge to `label.js`. The visited
set prevents a second traversal of its outgoing edges. The same rule
terminates a cycle when a later import points back to an earlier file.

For a graph with `V` reachable modules and `E` recorded local import
edges, the walk expands at most `V` modules and submits three resolution
requests per local edge. That is a count of resolver calls. A single
request may probe several filenames, and the initial directory walk
can discover files that are never reached. Neither an edge count nor
a count of source sites predicts how many reads a running program will
perform. One call inside a loop can be enough to exhaust an I/O budget.

The graph includes static imports, supported re-exports and selected
top-level `require` calls with literal specifiers. A computed argument
in one of those calls leaves the intake bounded. A loader invoked through
an alias or inside a function can escape this extraction entirely.
Check the code that constructs module names before treating a short
dependency list as evidence about runtime loading.

### Compare the proposed grant sets

Use stable labels for the two inputs. The labels also become part of the
reports, so a name such as `candidate` is easier to reproduce than a
random temporary directory.

```bash
diff_status=0
./target/release/frankenctl diff-behavior \
  "$review/base/index.js" "$review/candidate/index.js" \
  --before-label base --after-label candidate --format json --out "$review/diff" |
  jq '{severity, delta_count, capability_delta, boundary_delta}' || diff_status=$?

test "$diff_status" -eq 1
jq -e '.before.completeness == "complete" and .after.completeness == "complete" and
       .severity == "medium" and .delta_count == 1 and
       [.capability_delta.added[].capability_tag] == ["fs_read"] and
       [.capability_delta.unchanged[].capability_tag] == ["module.import"]' \
  "$review/diff/behavior_diff_report.json"
```

Call the base set of tags `A` and the candidate set `B`. The
[comparison](crates/franken-engine/src/behavioral_diff.rs) reports the
set differences in both directions and the intersection.

| Operation | Tags in this example | What to inspect |
|---|---|---|
| `B ∖ A` | `fs_read` | The candidate site `label.js@L1:22` |
| `A ∖ B` | Empty | Grants that could be retired if no other code needs them |
| `A ∩ B` | `module.import` | The import in the entry module |

Capability identity is the tag. Moving a call to another line or adding
a second use of an existing tag need not increase `delta_count`. The
`unchanged` list shows the candidate's sites. Compare the two intake
reports to find uses that moved or disappeared. For example, this query
prints one row per tag per version, with all the contributing sites.

```bash
jq -r '.package_root as $version |
       .capability_profile_proposal.capabilities[] |
       [$version, .capability_tag,
        ([.sites[] | .module + "@" + ((.location.start_line // "?") | tostring)]
         | join(", "))] | @tsv' \
  "$review/diff/before_intake_report.json" "$review/diff/after_intake_report.json"
```

A question mark means no line was recorded for that site. The import
edge can still have a location in `module_resolution_report.edges`.
Preserve that distinction when linking a finding to an editor.

### How to read severity and exit status

Severity is the highest applicable review priority. Ten medium findings
do not by themselves become a critical finding. A single added
`NetworkEgress` or `ProcessSpawn` requirement is critical. An added
`EnvRead` requirement, a new signed declassification obligation or a
new denied information flow is high. A new `FsRead` requirement is
medium. Removing that requirement alone is low. These levels help
order a review queue. They do not predict the probability of abuse.

| Exit | `check` | `onboard` | `diff-behavior` |
|---|---|---|---|
| 0 | No findings | Complete local intake without blocking findings | No difference in the compared items or completeness |
| 1 | At least one finding | Findings or bounded coverage | The reports differ in an item or completeness |
| 2 | Cannot analyze the file | Cannot ingest the entry | At least one side cannot be analyzed |

Invocation and input errors can also return 2. Check stderr and the
presence of a report before reading an exit code as an analysis result.
An unchanged diff between two bounded reports still leaves code outside
the comparison. Even two complete reports can describe different output
values using identical capabilities.

### Three ways an import can look harmless

A dependency review can go wrong even if the reviewer reads every added
capability. Look at resolution, coverage and external dependencies as
separate questions.

* **An extensionless import.** Give the resolver `./label` when only
  `label.js` exists. The three modes can disagree on whether an extension
  may be inferred. The package can include `label.js` in the proposed
  manifest while still being unreachable under a stricter mode.
* **A missing target.** Give all three modes `./label.js` in a directory
  where the file is absent. All three can agree on failure. In that case
  `modes_agree` is true and `divergent_edge_count` is zero, yet the graph
  is bounded. Look at the actual targets as well as the agreement flag.
* **A bare import.** A specifier such as `tags` goes into
  `external_dependencies`. The local graph can be complete while that
  package remains unexamined. Review the dependency separately before
  extrapolating from the local result.

Try the first case with a separate directory so the original inputs and
their reports remain available.

```bash
mkdir "$review/short"
printf '%s\n' 'import { label } from "./label";' 'export const title = label;' \
  >> "$review/short/index.js"
printf '%s\n' 'export const label = "demo";' >> "$review/short/label.js"

short_status=0
./target/release/frankenctl onboard "$review/short/index.js" --goal module \
  --format json --out "$review/resolution" |
  jq '.module_resolution_report.edges[] |
      {specifier, modes_agree,
       attempts: [.outcomes[] | {mode, probe_sequence, resolved_path, error_code}]}' \
  || short_status=$?
test "$short_status" -eq 1
jq -e '.completeness == "bounded" and
       .module_resolution_report.divergent_edge_count == 1' \
  "$review/resolution/run_manifest.json"
```

The probe sequence explains the result. For this tree, Native and
NodeCompat try `label`. BunCompat tries `label`, then `label.mjs`, then
`label.js` and succeeds. Including the extension in the import removes
the dependency on that search order. A probe list is also useful when
two files could satisfy the same specifier. It shows which file won
and which names the resolver tried first.

### Why the first denial can hide a second requirement

A file with an ambient access can stop lowering before the analyzer sees
a later operation. Compare these two inputs. The first takes a value from
the process environment. The second uses a literal in the same position.
Both contain the same file-read request on line 2.

```bash
printf '%s\n' 'export const token = process.env;' \
  'export const data = hostcall<"fs_read">("data");' >> "$review/ambient.js"
printf '%s\n' 'export const token = "demo";' \
  'export const data = hostcall<"fs_read">("data");' >> "$review/explicit.js"

for name in ambient explicit; do
  status=0
  ./target/release/frankenctl check "$review/$name.js" --goal module \
    --format json --out "$review/$name-check" |
    jq '{analysis_completeness, tags: [.required_capabilities[].capability_tag],
         diagnostics: [.findings[] | {error_code, accessor, location}]}' \
    || status=$?
  test "$status" -eq 1
done
```

Both commands find a problem, for different reasons. The ambient case
reports `bounded_at_first_violation` at `process.env`. The explicit case
reaches the file read and reports `complete` with a policy denial.
The absence of `fs_read` in the first report tells you where analysis
stopped. It does not show that the code can run without that permission.

| Diagnostic | Question to resolve |
|---|---|
| `FE-CAP-0001` | Can the caller supply the value explicitly in place of ambient access? |
| `FE-CAP-0002`, `FE-CAP-0005` | Which information flow did the analyzer reject (0002) or leave to the check at run time because it cannot follow the data (0005), and can the sink avoid consuming that data? |
| `FE-CAP-0003` | Which release of information requires a signed declassification receipt? |
| `FE-CAP-0004` | Which required operation lacks a grant under this policy, or lacks a known capability contract? |

Permission to invoke an operation and permission to release information
are separate decisions. For instance, a typed `declassify.audit` call
can produce both `FE-CAP-0003` and `FE-CAP-0004`. Granting access to the
operation alone would leave the receipt obligation outstanding. See the
[analyzed subset](docs/AUTHORITY_FOOTPRINT_ANALYZED_SUBSET_V1.md) and
[CLI examples under test](crates/franken-engine/tests/authority_footprint_capstone.rs)
for the boundary of these findings.

### Read a diff bundle without running the package

A review tool can start with `behavior_diff_report.json` and follow the
two `report_sha256` references to `before_intake_report.json` and
`after_intake_report.json`. Each intake report in turn records the source
digest of every analyzed module. This gives the reviewer a way to detect
a report accidentally paired with a file from another checkout.

The report digest covers a compact serialization of the typed body with
its own `report_sha256` field set to the empty string. Nested report
digests remain populated. The source digest covers the UTF-8 bytes of
the source, including the final newline. Hashing a pretty-printed JSON
file will therefore give a different number from hashing the report body.

Here is a read-back check for the two local packages above. It uses
Python 3 and the field order in the files as emitted by the CLI. Keep
the original output files. A tool that rewrites object keys in sorted
order can change the bytes this example reconstructs.

```bash
python3 - "$review" <<'PY'
import hashlib
import hmac
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
bundle = root / "diff"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def load(name):
    try:
        return json.loads((bundle / name).read_bytes())
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read {name} ({error})") from error

def verify(report, label):
    body = dict(report, report_sha256="")
    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
    if not hmac.compare_digest(digest(encoded), report["report_sha256"]):
        raise SystemExit(f"report digest mismatch for {label}")

diff = load("behavior_diff_report.json")
verify(diff, "diff")
for side, name in (("before", "base"), ("after", "candidate")):
    intake = load(f"{side}_intake_report.json")
    verify(intake, side)
    if not hmac.compare_digest(intake["report_sha256"], diff[side]["report_sha256"]):
        raise SystemExit(f"wrong intake report for {side}")
    modules = {item["path"]: item["analysis"] for item in intake["modules"]}
    if len(intake["modules"]) != 2 or set(modules) != {"index.js", "label.js"}:
        raise SystemExit(f"unexpected module inventory for {side}")
    for path, analysis in modules.items():
        verify(analysis, path)
        actual = digest((root / name / path).read_bytes())
        if not hmac.compare_digest(actual, analysis["source_sha256"]):
            raise SystemExit(f"source digest mismatch for {name}/{path}")
    print(side, name, sorted(modules))
PY
```

This checks the internal consistency of this example. A producer able to
rewrite every input could compute another consistent set of digests. For
a decision that depends on the producer's identity, retain a trusted
reference separately and verify the [signed execution](#replay-the-signed-run).

The accompanying `events.jsonl` is useful for consumers that read one
item at a time. Capability, ambient-authority, flow and dependency records
describe additions and removals. A change in analysis coverage has its
own `diff_behavior.completeness_changed` event. It can occur even when
`delta_count` is zero, for example when restoring an imported file that
contains only a literal. An unreadable entry can make the comparison
`unanalyzable`. Only a successful comparison with no reported difference
qualifies for `diff_behavior.unchanged`.

---

## Following one decision from JavaScript to replay

Suppose an extension totals incoming credits. A reviewer needs to know which
amounts it counted, whether it had permission to send the answer to the host,
and whether another execution makes the same decisions. The following example
keeps all three questions small enough to check by hand.

* [Capture a credit total](#capture-a-credit-total) and locate the host call.
* [Read the action ranking](#read-the-action-ranking) to see why the policy let it through.
* [Replay the signed run](#replay-the-signed-run) and interpret a disagreement.
* [Compare parsers](#comparing-parsers-without-running-the-guest) before blaming execution.
* [Verify a claim](#from-a-claim-to-the-commands-that-support-it) against its recorded inputs.
* [Measure cold starts](#measuring-cold-cli-work) with matching work in each process.

### Capture a credit total

Run the examples from the repository root in one Bash session with a release
build of `frankenctl` and `jq`. Keep the temporary directory for inspection.
The amounts are integer cents, so rounding cannot explain a wrong result.

```bash
set -eo pipefail
work="$(mktemp -d)"
printf 'Working directory %s\n' "$work"

cat >> "$work/total.js" <<'JS'
const amounts = [1250, -300, 75];
let credits = 0;
for (let i = 0; i < amounts.length; i++) {
  if (amounts[i] > 0) credits += amounts[i];
}
console.log(credits);
JS

./target/release/frankenctl run --input "$work/total.js" --extension-id credit-audit \
  --emit-evidence-trust "$work/public.json" --out "$work/run.json" |
  jq '{console_output, execution_value, containment_action, instructions_executed}'

jq -e '[.console_output[].message] == ["1325"] and
       .containment_action == "allow"' "$work/run.json"
pin="$(jq -er '.evidence_trust_snapshot_digest' "$work/run.json")"
```

The two credits add up to `1325`. A result of `1025` would mean the debit
slipped into the sum. The last expression calls `console.log`, which returns
`undefined`. That explains why `execution_value` can say `"undefined"` even
when the extension produces exactly the right output. Check the message,
including its position in the list, when testing a program that prints.

The run also records how the result crossed the host boundary. Inspect the
capability check alongside the printed message.

```bash
jq '{calls: [.ir4_witness.hostcall_decisions[] |
       {seq, capability, allowed, instruction_index}],
     messages: .console_output}' "$work/run.json"
```

Look for `console:log` with `allowed: true`. Be careful joining these arrays.
The interpreter records the instruction position for the capability check
and the running count of executed instructions for the console entry. A
loop visits the same position several times. The two `instruction_index`
fields can therefore differ even for a single call. Use `seq` for the
order of checks and the console array for the order of emitted messages.

### Read the action ranking

A run can contain a top-level decision and separate guardplane decisions
about allocation and host calls. Match the top-level `decision_id` instead
of assuming a particular entry order.

```bash
jq '.decision_id as $id |
    .evidence_chain_artifact.entries[] | select(.decision_id == $id) |
    {chosen_action,
     eligible: [.candidates[] | select(.filtered == false) |
                {action_name, expected_loss_millionths}],
     excluded: [.candidates[] | select(.filtered) |
                {action_name, filter_reason}]}' "$work/run.json"
```

Expected loss answers a practical question. If the risk estimate is wrong,
how expensive will this action be? For each possible state, multiply its
posterior probability by the cost of the action in that state, then sum
the products. An unnecessary challenge costs a benign extension time.
Letting a harmful extension continue can carry a much larger cost.

The recorded scores use integer millionths of a loss unit. For example,
`2200000` for Allow and `2900000` for Challenge put Allow ahead by `0.70`
loss units. These are costs, so smaller is better. They can exceed one.
Compare eligible candidates, then read the chosen action's rationale for
a stopping override. A filtered candidate with a low score cannot win
the comparison. This distinction helps separate a change in risk estimates
from a change in which actions policy permits.

### Replay the signed run

Here the producer controls the capture and retains `pin` at creation time.
For a handoff, send that value through a trusted channel separate from the
trace and public snapshot. A reviewer who reads the expected digest out of
an incoming trace lets the sender choose both sides of the comparison.

```bash
./target/release/frankenctl replay run --mode strict --trace "$work/run.json" \
  --trust-snapshot "$work/public.json" --expected-trust-digest "$pin" \
  --out "$work/replay.json" |
  jq '{mode, replay_kind, evidence_authenticated, complete, divergence_count}'

jq -e '.replay_kind == "reexecution" and .complete and
       .evidence_authenticated and .ir3_hash_match and
       .unsigned_execution_content_match and .randomness_transcript_match and
       .decisions_match and .divergence_count == 0' "$work/replay.json"
```

| Question | Where to look | What to check first |
|---|---|---|
| Did the verifier authenticate the evidence? | `evidence_authenticated` or the verification error | Compare the independently retained pin and the public snapshot. A bad pin can stop replay before a report exists. |
| Did the same program reach the interpreter? | `ir3_hash_match` | Check source, parse goal and lowering inputs. Two programs can print the same answer. |
| Did execution agree? | `unsigned_execution_content_match` | Compare the content of execution records separately from signature bytes. |
| Did the guest consume the same randomness? | `randomness_transcript_match` | Check the sequence of recorded draws. This loop needs none, so `event_count` can be zero. |
| Did policy agree? | `decisions_match` | Inspect the action, policy identifiers and capability decisions alongside the guest result. |

An import adds a second way to get the same answer from different code.
When `replay_input.module_hashes_exact` is true, the recorded module
digests let replay detect different dependency bytes even if an edit
preserves the printed value. Keep the dependency files available at their
resolvable paths. A digest lets the verifier check a file, but cannot
reconstruct it.

For a more demanding example, the [replay coverage runner](scripts/replay_coverage.py)
checks three outcomes. An allowed read returns the contents of `message.txt`.
A denied `fs:write` terminates the guest and must leave `second.txt` absent.
A high-risk signal results in suspension. Their producer exit codes are
`0`, `2` and `3` respectively. Strict replay can succeed for all three.
Reproducing the denial, including the absence of the side effect, is the
desired result for the second case. The runner also tries a wrong trust
pin so a verifier that accepts every capture cannot pass the exercise.

## Comparing parsers without running the guest

A parse failure and a runtime denial call for different fixes. Consider
`require('fs').writeFileSync('second.txt', 'deny')`. A parser can accept
that expression on a machine where the extension has no authority to write.
The [Bun adapter](scripts/lockstep_runtime_adapter_bun.mjs) and
[Node adapter](scripts/lockstep_runtime_adapter_node.mjs) ask the runtime
to compile a script or construct a source text module. They never need to
evaluate that expression. Use the [differential oracle](#differential-oracle-cross-runtime-equivalence)
when the question concerns what a program actually does.

```bash
node --version
bun --version
lockstep_status=0
./target/release/frankenctl test lockstep --out "$work/lockstep.json" \
  >> "$work/lockstep.log" || lockstep_status=$?
printf 'Lockstep exit status %s\n' "$lockstep_status"
jq '.summary' "$work/lockstep.json"
jq '.fixture_results[] | select(.equivalent_across_engines == false) |
    {fixture_id, goal, divergence_reason,
     verdicts: [.engine_results[] |
       {engine_id, first: .first_run.parse_verdict, second: .second_run.parse_verdict}]}' \
  "$work/lockstep.json"
```

Read the JSON file selected by `--out`. Standard output also includes
a human-readable completion message, which would confuse a JSON reader.

**Start with the two runs of one engine.** Each fixture has a parse goal
and a seed. Repeating it under the same conditions can expose instability
even when every engine agrees on the first attempt. A disagreement between
different engines is easier to diagnose once each one agrees with itself.

**Check what the hash represents.** The canonical parser can hash the
structure of its syntax tree. The external adapters can fingerprint their
input after normalizing CRLF to LF. Equal source hashes tell you the
adapters saw the same text. Comparing a source hash to a syntax tree hash
would flag perfectly good parses as disagreements. Use the parse verdict
for the common question of whether a runtime accepted the input.

**Test the instrument with a known error.** Some Bun versions defer
compilation of scripts or expose a module constructor that throws
`ERR_NOT_IMPLEMENTED`. The Bun adapter first submits `const missing = ;`
under the requested goal. A constructor that accepts that input cannot
give a reliable compile-time verdict. The adapter reports `unsupported`
in that case. A `syntax_error` on the actual fixture means the parser
rejected the fixture. Running the guest to force lazy compilation would
turn a syntax check into an execution with host side effects.

The [lockstep configuration](crates/franken-engine/tests/fixtures/lockstep_runtimes.toml)
names Node 22.11.0 and Bun 1.1.34. Record the versions actually selected
by `PATH` alongside the report. The `version_pin` label alone cannot
identify a local executable. The [cold benchmark manifest](benchmarks/runtime_comparison/manifest.json)
uses a separate pair, Node 22.13.1 and Bun 1.1.43. A parser comparison and
a process timing run answer different questions even on the same host.

### When a valid program cannot run

Consider `eval('7; var x;')`. A completion-value test uses this form to
observe the value carried through a variable declaration. A parser can
accept the outer call without knowing whether the active policy grants
`runtime.eval`. A profile that denies dynamic evaluation stops at the
call, before the inner program can establish anything about completion
values. Treating the refusal as a passing language test would hide the
very behavior the test set out to measure.

The [Rust evaluation API](crates/franken-engine/src/lib.rs) distinguishes
that policy decision from a guest exception. When lowering reports an
ambient authority violation, `eval_with_diagnostics` exposes
`EvalErrorCode::CapabilityDenied` and a frame for the lowering stage.
If the accessor carries a source span, the frame points at the offending
expression. For this single-line example the call begins at line 1,
column 1 in `<eval>`. There is no JavaScript exception name to match.
Keep the trace and policy IDs with the diagnostic to identify the
execution profile that made the decision.

## From a claim to the commands that support it

Suppose a reviewer wants to reproduce `FE-CLAIM-009`. Start with the
[claim row](docs/claim_to_proof_matrix_v1.json), the
[run receipt](docs/evidence/FE-CLAIM-009/manifest.json) and the
[replay recipe](docs/evidence/FE-CLAIM-009/repro.lock). The row states
what to verify, the receipt describes what happened on the producer,
and the lock tells a second host which commands to run.

### Inspect the plan before execution

Use Bash, Python 3 and `jq` in a checkout with the recorded inputs.
Inspect the commands before running a lock from another source. A valid
digest identifies content. It does not tell you who authorized that content.

```bash
lock=docs/evidence/FE-CLAIM-009/repro.lock
jq '{source_commit, primary: .inputs.primary_artifact,
     covered: .inputs.source_files, steps: .replay.command_sequence}' "$lock"
./scripts/third_party_repro_lock_verifier.sh --lock "$lock" \
  --report "$work/plan.json" --plan-only
jq -e '.verdict == "planned" and .command_count == 2 and .executed_count == 0' \
  "$work/plan.json"
```

This claim runs a smoke test of the reproduction contract followed by
`./scripts/run_claim_to_proof_matrix_gate.sh ci`. A plan checks the recipe
and primary input while leaving both steps unexecuted. For a trusted
checkout and lock, run the sequence and require both steps to finish.

```bash
./scripts/third_party_repro_lock_verifier.sh --lock "$lock" \
  --report "$work/verification.json"
jq -e '.verdict == "pass" and .command_count == 2 and .executed_count == 2' \
  "$work/verification.json"
```

Older FE claim locks that lack a claim binding and covered source list
support a command preview only. The verifier warns about these locks
and refuses execution. A historical Cargo filter can still be valid
command-line syntax after its last matching test has been renamed.

### What an independent rerun checks

1. **Select the recipe by claim ID.** The verifier looks up one observed
   row, matches its verification command and derives the entire ordered
   list of steps. A script receipt cannot acquire a Cargo result by adding
   a `passed_tests` field. A Cargo receipt cannot drop its test command
   and leave only a successful setup step.
2. **Check the declared inputs.** A file contributes its raw SHA-256 and
   byte count. For a directory, the verifier sorts entries by relative
   path, pairs each name with its file digest, hashes the compact JSON
   list and totals the file sizes. A rename changes that digest even if
   the contents stay identical. The verifier also checks the required
   source paths and rejects conflicting determinism settings.
3. **Check the checkout before execution.** The recorded revision must
   be an ancestor of the checkout. The verifier examines intervening Git
   history and local edits to covered paths. A change followed by a revert
   still appears in that history. Unrelated commits can leave the receipt
   usable. Missing history can make the answer unknown.
4. **Read the actual test transcript.** For direct Cargo test recipes
   the verifier follows the integration target headers and collects
   passing test names per target. It compares those sets with the lock.
   This catches a filter that silently selects zero tests even when the
   test runner exits successfully.

The [drift checker](scripts/check_evidence_drift.py) also compares the
producer's environment with the host checking the receipt. It separates
material differences such as CPU architecture and Rust release from
advisory detail such as a toolchain build identifier. A time limit on a
receipt answers a separate question. A receipt issued this morning can
already be stale if a covered source file changed at noon.

```bash
python3 scripts/check_evidence_drift.py --only FE-CLAIM-008,FE-CLAIM-009 \
  --fail-on-drift --json "$work/documentation-drift.json"
```

Without `--fail-on-drift`, a successful invocation can report drift.
With it, exit `1` holds claims with drift or an unknown verdict. Exit `2`
indicates an input or selection error, including an empty observed set
in this mode. Keep the report digest and revision from the verification
host for the [offline claim reader](#external-trust-artifact-ux-auditor-proof-readers).
A clean result for these two documentation checks says nothing about
the remaining runtime claims.

## Measuring cold CLI work

An extension invoked once per job pays for startup on every job. A
long-lived worker spreads startup over many requests. The [paired cold
runner](scripts/benchmarks/compare_external_runtimes.py) measures the
first situation. Its timer includes process startup, guest work, host
integration and exit. FrankenEngine also constructs and serializes its
execution report. Keep that cost in mind when investigating a slow case.

### Run a matched workload

Use Python 3.11 or later with NumPy and SciPy. Set `NODE` and `BUN` to
the executables for the versions in the benchmark manifest. Supply the
three expected SHA-256 values as 64 hex digits from trusted builds. Pick
a fresh output path for each run. The example preserves a nonzero result
so you can inspect a noisy or incomplete run.

```bash
cold_status=0
python3 scripts/benchmarks/compare_external_runtimes.py --paired-cold \
  --manifest benchmarks/runtime_comparison/manifest.json \
  --frankenengine ./target/release/frankenctl --frankenengine-sha256 "$FRANKENCTL_SHA256" \
  --node "$NODE" --node-sha256 "$NODE_SHA256" \
  --bun "$BUN" --bun-sha256 "$BUN_SHA256" \
  --order-seed 42 --samples 30 --warmups 2 --timeout 30 \
  --case startup-bootstrap --out "$work/cold" || cold_status=$?
printf 'Comparison exit status %s\n' "$cold_status"
jq '{status, coverage, publication_allowed,
     cases: [.cases[] | {benchmark_id, status, reason, noisy_runtimes, paired_estimates}]}' \
  "$work/cold/report.json"
```

The [startup program](benchmarks/runtime_comparison/programs/startup_bootstrap.js)
adds the remainders of the first 100,000 nonnegative integers modulo seven.
Each complete cycle contributes `21`. There are 14,285 such cycles and
five more terms, giving `14285 × 21 + 10 = 299995`. This independent check
matters because all three runtimes could agree on the same wrong answer.

A complete case launches three processes per round for one preflight,
two warmups and thirty timed rounds. That gives 99 workload processes
and 30 paired measurements per comparison. Each round shuffles runtime
order with a seeded generator to distribute the cost of going first.
Warmups can affect filesystem caches, but no guest heap survives a process
exit. Keep `samples.jsonl` for individual observations and `report.json`
for the selection, versions, checksums and summary.

On Linux, the runner collects peak resident memory with `wait4` when
supported by Python. The kernel can include memory inherited from the
launcher before the runtime starts. Each sample keeps the raw
`wait4_peak_kib` and `launcher_peak_kib` when available. It reports
`peak_rss_kib` only when the child peak exceeds the launcher's high-water
mark. This measures the process lifetime, including startup. In the case
summary, `peak_rss_count` counts usable timed readings and `peak_rss_kib`
is their maximum, or `null` if any successful timed run lacks a reading.
The runner computes paired intervals after all launches so loading the
statistics libraries cannot raise the inherited memory floor.

### Decide whether the numbers are comparable

The runner groups observations by workload, phase, iteration and runtime.
It requires every slot exactly once, distinct process IDs within the case,
positive durations, a common source digest and matching output across all
three runtimes. Preflight and warmups count toward these checks. A timeout,
missing process or dropped console entry can invalidate the comparison
before any timing statistic is useful.

For example, the [allocation workload](benchmarks/runtime_comparison/programs/memory_allocation_pressure.js)
retains 2,000 arrays of 200 objects each. That is already 400,000 objects
before counting the arrays. Raising a byte budget alone cannot solve a
limit of 100,000 objects. If the run stops there, look at the failure
and the recorded heap settings before interpreting the other timings.

To compare console output with ordinary process streams, the runner maps
`Log`, `Info`, `Debug` and `Trace` messages to standard output and `Warn`
and `Error` to standard error. Each message contributes a trailing newline.
The digest covers an eight-byte big-endian length of stdout, stdout itself,
then stderr. Without the length, moving a byte across the stream boundary
could preserve the concatenation and hide a difference.

### Read the ratio in the right direction

For each measured round `i`, let `Fᵢ` be FrankenEngine elapsed time and
`Bᵢ` the time taken by one baseline for the same work. The reported
throughput ratio is the geometric mean of the per-round time ratios.

```text
R = exp(mean(log(Bᵢ) − log(Fᵢ)))
```

If a job takes 20 ms on FrankenEngine and 10 ms on the baseline every
round, `R = 0.5`. A value above one favors FrankenEngine. The runner
estimates a 95% interval with the [paired bootstrap](scripts/perf/bootstrap_ci.py).
It draws 10,000 resamples of whole round indices with seed 42, keeping
the two times together. The bias-corrected and accelerated (BCa) interval
uses the bootstrap distribution and the effect of omitting each round
in turn. Counting iterations inside the JavaScript loop as independent
observations would give a misleadingly narrow interval.

The p95 is the 29th smallest of 30 durations. The coefficient of variation
is the sample standard deviation divided by the mean. If any runtime
exceeds 15%, the case is marked `noisy`. Exit `2` calls for inspection
of the diagnostics. The runner leaves `publication_allowed` false and
does not average away failed cases.

The [publication check](#checking-a-benchmark-score-for-publication) uses
a different experiment with 15 equally weighted throughput ratios per
baseline. For positive ratios, a geometric mean of at least three is
equivalent to a product of at least `3¹⁵`. The scorer compares that product
using rational arithmetic on the decimal inputs before checking the
displayed mean. A value just below three can round to `3.000000000000`
and still fail. The original measurements, expected outputs and signature
remain necessary even when the arithmetic passes.

---

## Replaying a read after the input file changes

An extension reads a file containing `hello`. By the time someone reviews
the decision, the file contains `hello again`. Running the original command
a second time would read the longer message. A recorded host effect lets
the interpreter repeat the computation with the original five bytes.

| Question | Evidence | What a successful check means |
|---|---|---|
| What could the program ask for? | Sandbox manifest, package capabilities and effective runtime capabilities | The named tools and the capabilities the VM supplies can be inspected separately. |
| What did it actually request? | Ordered request/outcome pairs in the execution input | The recorded read identifies the path and carries the returned bytes. |
| Did the same computation reach the same decision? | Authenticated strict re-execution and a separately retained trust digest | The verifier authenticated the evidence and reproduced the checked execution content and decisions. |

### Capture one program per outcome

Run the following blocks in the same Bash session from the checkout root
with Python 3.11 or later, `jq` and a trusted release build of `frankenctl`.
The [coverage driver](scripts/replay_coverage.py) creates three small programs
and runs each in a fresh directory. Use a private scratch directory. The
read result is visible in the trace, even if the original file disappears.

```bash
set -euo pipefail
export FRANKENCTL_BIN="$PWD/target/release/frankenctl"
work=$(mktemp -d)
gate=./scripts/run_replay_coverage_metric_gate.sh
REPLAY_COVERAGE_METRIC_RUN_DIR="$work/capture" "$gate" ci |
  tee "$work/capture.log"
pin=$(awk -F= '/^replay_coverage_inventory_sha256=/{print $2}' "$work/capture.log")
[[ "$pin" =~ ^[0-9a-f]{64}$ ]]

live="$work/capture/live"
allowed="$live/allow-extension-read"
denied="$live/deny-ambient-write"
escalated="$live/escalate-high-risk-signal"
jq -r '.decisions[] | [.decision_id, .decision_kind, .replay_exit_code,
                        .verification_status] | @tsv' "$live/inventory.json"
```

The denial and a deliberately incorrect trust digest both produce
diagnostics on stderr during `ci`. The outer command checks the positive
and negative cases. A normal run produces three verified inventory rows,
each with a **replay** exit code of zero.

| Case | Original sandbox exit | Observation the replay must explain |
|---|---:|---|
| `allow-extension-read` | 0 | A `trusted` agent with `builtin` and `fs_read` reads `message.txt` under its own root. |
| `deny-ambient-write` | 2 | A `trusted` agent with only `builtin` attempts a write. The interpreter reports `fs:write` denied and the decision terminates execution. |
| `escalate-high-risk-signal` | 3 | A `suspicious` agent repeatedly accesses `obj.constructor`. A guardplane instruction hook stops the run before the final log. |

A tool grant and a completed operation answer different questions. For
example, the [manifest implementation](crates/franken-engine/src/agent_sandbox.rs)
builds the package from the declared tool tags, adds the VM's required
capabilities for execution and checks for overlap with explicit denials.
A module goal also requires `ModuleLoad`. The cases above all use the
script goal. The allowed case has two tool grants, yet its effective set
also includes dispatch, heap allocation and console access.

```bash
jq '{tools: .report.tool_grants, effective: .report.effective_capabilities,
     root: .replay.replay_input.agent_sandbox_manifest.host_io_root}' \
  "$allowed/trace.json"

jq -e '.replay.replay_input as $i |
  $i.host_effect_transcript == [
    [{"kind":"fs_read","path":"message.txt"},
     {"Ok":{"kind":"fs_read","bytes":[104,101,108,108,111]}}]
  ] and
  ($i.unsigned_execution_content.console_output | map(.message)) == ["hello"]' \
  "$allowed/trace.json"
```

### Check that the recorded read is sufficient

Append to the sample file in the private directory. Keep the trace,
snapshot and replay report in place. The command below starts another
verifier process against the original inventory. The first run's printed
digest pins the exact inventory bytes. For a handoff, keep it in a trusted
location outside the recipient's copy of the bundle.

```bash
printf ' again' >> "$allowed/message.txt"
test "$(cat "$allowed/message.txt")" = 'hello again'
REPLAY_COVERAGE_METRIC_RUN_DIR="$work/recheck" \
  REPLAY_COVERAGE_INVENTORY_SHA256="$pin" \
  "$gate" pass "$live/inventory.json"
test "$(cat "$allowed/message.txt")" = 'hello again'
test ! -e "$denied/second.txt"
jq -e '.replay_backed_security_critical_decisions == 3 and
       .total_security_critical_decisions == 3 and
       .coverage_millionths == 1000000' "$work/recheck/metric_report.json"
```

Strict re-execution still has to match the recorded console entry
`hello`. A live read of `hello again` would fail that comparison.
The [CLI replay path](crates/franken-engine/src/bin/frankenctl.rs)
installs a recorder backed by the saved pairs. The
[host transcript](crates/franken-extension-host/src/host_io.rs) acts
like a cursor over that sequence.

1. Begin execution at position zero.
2. Compare the next request with the entire recorded request at that
   position. A match advances the cursor and returns the saved outcome.
   Two reads of the same path can therefore return different bytes.
3. A different request or a request past the end puts the transcript
   into a persistent error state. A guest catching the immediate error
   cannot make the final consumption check succeed.
4. Finish only after consuming every pair. An unused suffix also fails.
   An empty transcript permits exactly zero recorded operations.

A path-to-content cache would lose the order and multiplicity of reads.
An import digest serves a different purpose. A module loader still needs
the dependency bytes to compile the module. Keep imported source files
where the resolver can find them, as described in
[Replay the signed run](#replay-the-signed-run).

### Distinguish a denial from an interrupted run

The denied program has a terminal failure record. Look for its error
under `replay_input.execution` and its decision in the committed chain.
The interrupted program carries a run report with a nested `replay`
object. The hook's selected action, the action requested from the VM
and the overall containment decision occupy separate fields.

```bash
jq -e '.classification == "capability_denied" and
       .replay_input.execution.error.CapabilityDenied.capability == "fs:write" and
       .replay_input.execution.host_effect_transcript == [] and
       .committed_evidence_chain.entries[0].chosen_action.action_name == "terminate"' \
  "$denied/trace.json"

jq -e '.replay as $run |
  [$run.evidence_chain_artifact.entries[] |
   select(.decision_id == $run.decision_id)] as $primary |
  ($primary | length) == 1 and
  $primary[0].metadata.guardplane_last_selected_action == "suspend" and
  $primary[0].metadata.hook_requested_action == "sandbox" and
  $run.containment_action == "sandbox" and .report.console_entries == 0' \
  "$escalated/trace.json"

jq -e '.complete and .evidence_authenticated and .decisions_match and
       .failed_execution_content_match' "$denied/report.json"
jq -e '.complete and .evidence_authenticated and .decisions_match and
       .unsigned_execution_content_match' "$escalated/report.json"
```

The CLI uses a non-allow hook request to choose exit `3`. A final
containment recommendation alone cannot tell an operator whether an
instruction hook interrupted the program. Likewise, a zero `event_count`
can coexist with a file read. The randomness trace and the host effect
transcript are separate sequences.

### What three out of three measures

The [gate](scripts/run_replay_coverage_metric_gate.sh) computes
`floor(1,000,000 × verified / 3)` for a fixed set of case IDs.
It checks the checkout revision and executable digest, checks the
case-specific trace, snapshot and report digests, then constructs the
replay command itself. The recorded command is compared as metadata.
The verifier never executes shell text taken from an inventory.

A valid signature can accompany the wrong experiment. For example, an
agent with an extra read grant can still be denied a write. Its replay
can authenticate and reproduce the denial perfectly. It earns no credit
for the prescribed `builtin`-only case. The verifier checks the embedded
manifest, including the trust level and root, as well as the package
capabilities and parse goal. Duplicate object keys in the inventory
make the entire case selection ambiguous.

```bash
jq -e '.coverage_millionths == 666666 and
       .uncovered_decision_ids == ["allow-extension-read"] and
       (.events | any(.decision_id == "allow-extension-read" and
                      .reason == "strict_replay_failed" and .exit_code == 2))' \
  "$work/capture/fail_closed/metric_report.json"
```

The negative control changes one trust pin. The other two cases still
count. The [regression tests](scripts/tests/test_replay_coverage_metric_gate.py)
also exercise a genuinely signed denial with extra authority and
conflicting JSON fields. Full credit covers these three programs under
this executable. The inventory records the checkout revision and binary
hash separately. Establishing that the executable was built from that
revision requires build provenance.

---

## Comparing JavaScript results across four runtimes

Two evaluators can agree on a wrong answer. A useful differential test
pairs a cross-runtime comparison with a small calculation whose answer
you can check independently.

### Choose the observable first

In this example a customer buys six items at seven cents each. Keep
the total in integer cents. A single printed line gives both native
interpreters and an external command-line runtime the same observation.
Run the blocks below in order in Bash from the checkout root. The first
three use `frankenctl` and `jq`. The signed-zero case adds Node and Bun.
Use trusted programs here. The external runtimes execute the source with
their own host permissions.

```bash
set -euo pipefail
ctl="$PWD/target/release/frankenctl"
cases=$(mktemp -d)
printf '%s\n' 'const cents = 7; console.log(6 * cents);' |
  tee "$cases/total.js"

"$ctl" oracle run "$cases/total.js" --engines franken,core \
  --bundle "$cases/total" --json | tee "$cases/total.json" |
  jq -e '.semantic_verdict == "consensus" and .exit_code == 0 and
         (.backends | map(.backend) | sort) == ["franken_core","franken_engine"] and
         all(.backends[]; .status == "completed" and .stdout == "42\n")'

jq -e '.canonicalization.observations |
       length == 2 and all(.[]; .structured_value == "42")' \
  "$cases/total/report.json"
```

The first assertion checks the actual output, including the line ending.
The second checks what the oracle compares. A successful call to
`console.log` can have the completion value `undefined` even though
its output is `42`. Looking at the return value alone would miss an
incorrect multiplication.

The [canonicalizer](crates/franken-engine/src/differential_oracle.rs)
builds one observation per backend. It normalizes CRLF and bare CR to
LF, then trims trailing line breaks, spaces and tabs from the stream.
For a completed program it takes the single nonempty, trimmed stdout
line if there is exactly one. Otherwise it falls back to the explicit
completion value when the backend supplies one.

| Source shape | What the oracle can observe | How to design the check |
|---|---|---|
| `6 * 7;` | Native lanes can supply `42` as the completion. A command-line runtime can exit successfully with no stdout and no reported value. | Print the result when selecting external runtimes. |
| `console.log(6 * 7);` | One visible line carries the value. | Check both the canonical value and the expected raw line. |
| Several diagnostic lines followed by a total | The last line has no special status. Multiple nonempty lines disable single-line inference. | Move diagnostics out of the guest or validate the complete stdout stream separately. |
| An array or object returned directly | An interpreter can expose a handle such as `[object#6]`. The heap index is local to that execution. | Print the observable fields in a fixed order. Equal handle kinds give no evidence that the fields agree. |

### Read comparison groups before counting differences

```bash
jq -r '.canonicalization.comparisons[] |
       [.mode, .verdict, (.groups | length),
        (.applicable_backends | join(",")),
        (.ignored_backends | join(","))] | @tsv' "$cases/total/report.json"

"$ctl" oracle report "$cases/total" --json |
  jq -e '.integrity == "verified" and .semantic_verdict == "consensus"'
```

The columns give the comparison mode, verdict, number of distinct keys,
participating backends and omitted backends. For each mode the oracle
builds an ordered map from comparison key to a sample and a list of
backend identities. The report carries a SHA-256 digest of each key.
The displayed sample can be abbreviated. Use the group membership
and complete receipts when investigating a difference.

A few details determine which differences survive this step.

* **Numbers.** Finite numeric text is parsed as a double. Integer-valued
  doubles render without a fractional part, so `42` and `42.0` can share a
  structured value. To test spelling, check the raw stream as well.
* **Objects.** Opaque indexed handles collapse to their kind. An object
  allocated at index 6 and an object at index 8 can both yield `[object]`.
  A function and an object remain different kinds.
* **Strings.** If the backend supplies exact UTF-16 code units for the
  completion and the chosen text matches that completion, the key also
  includes those units. Distinct lone surrogates can look identical
  after conversion to display text. A separate log message does not
  inherit the completion's code units.
* **Timing.** For a duration of `d` microseconds the reported tolerance is
  `max(floor(d / 10), 1000)`. The lower bound saturates at zero. Grouping
  uses duration buckets with boundaries at 1, 5, 25, 100 and 1,000 ms.
  Two runs at 4.9 and 5.1 ms land in different buckets even though the
  intervals overlap.

Only `structured_value` and `exception_class` contribute to the semantic
verdict. A timing difference can therefore produce a nonzero
`divergence_count` alongside `consensus` and exit zero. The
`exact_stdout` and `exact_stderr` comparisons use normalized streams.
For byte-sensitive output, inspect the saved receipt text and its digest.

### Try a single-backend control

A single correct result still leaves nothing to compare. Keep the
command's exit code separate from the JSON assertion so that a successful
`jq` invocation cannot mask the program's exit status.

```bash
status=0
"$ctl" oracle run "$cases/total.js" --engines franken \
  --bundle "$cases/one" --json | tee "$cases/one.json" |
  jq '{semantic_verdict, degraded}' || status=$?
test "$status" -eq 4
jq -e '.semantic_verdict == "insufficient_data" and .degraded == false and
       (.backends | length) == 1 and .backends[0].stdout == "42\n"' \
  "$cases/one.json"
```

One healthy backend is enough to observe `42`. A semantic comparison
needs at least two distinct identities, and the selected cohort must
supply complete evidence for the same mode. A missing runtime and a
deliberate one-backend run can both exit `4`. Use `degraded` and the
per-backend statuses to distinguish the two.

### Separate numeric behavior from its rendering

A compact second program tests five observations in one line. The first
argument exercises console inspection. The third explicitly converts the
same value to text by concatenating the empty string. The reciprocal
makes the sign observable in arithmetic, and the final argument checks
strict equality.

```bash
printf '%s\n' 'const z = -0; console.log(z, 0, "" + z, 1 / z, z === 0);' |
  tee "$cases/zero.js"
node_bin=$(command -v node)
bun_bin=$(command -v bun)
"$node_bin" --version
"$bun_bin" --version
status=0
"$ctl" oracle run "$cases/zero.js" --engines franken,core,node,bun \
  --node-bin "$node_bin" --bun-bin "$bun_bin" \
  --bundle "$cases/zero" --json | tee "$cases/zero.json" |
  jq '{semantic_verdict, degraded}' || status=$?
jq -r '.backends[] | [.backend, .status, (.stdout | @json)] | @tsv' \
  "$cases/zero.json"
printf 'Oracle exit %s\n' "$status"
```

| Position | Expression | Expected text | A difference points toward |
|---:|---|---|---|
| 1 | `z` | `-0` | Console formatting of a numeric argument |
| 2 | `0` | `0` | The positive-zero control |
| 3 | `"" + z` | `0` | Ordinary string coercion |
| 4 | `1 / z` | `-Infinity` | Preservation of the sign through evaluation and division |
| 5 | `z === 0` | `true` | Numeric equality |

The [primary interpreter's formatter](crates/franken-engine/src/baseline_interpreter/inspect.rs)
and [core console dispatch](crates/franken-core/src/baseline_interpreter.rs)
treat numeric inspection separately from string conversion. If position
one differs while positions three through five agree, inspect the console
path first. A positive infinity at position four warrants checking the
value before it reaches the console.

### Verify what the saved bundle says

```bash
review_status=0
"$ctl" oracle report "$cases/zero" --json |
  tee "$cases/review.json" |
  jq '{integrity, semantic_verdict}' || review_status=$?
test "$review_status" -eq "$status"
jq -e --slurpfile run "$cases/zero.json" '
  .integrity == "verified" and .bundle_id == $run[0].bundle.bundle_id and
  .semantic_verdict == $run[0].semantic_verdict and
  .exit_code == $run[0].exit_code' "$cases/review.json"

jq -r '.backends[] |
  [.backend, (.stdout == "-0 0 0 -Infinity true\n")] | @tsv' \
  "$cases/zero/report.json"
```

The last column reports agreement with the known answer for each
runtime. A verified bundle can faithfully preserve a disagreement.
For an automated acceptance test, require all four expected identities,
four completed runs, the exact output and exit zero. The following
assertion exits nonzero if even one backend prints the wrong sign.

```bash
jq -e '.exit_code == 0 and .semantic_verdict == "consensus" and
       (.backends | map(.backend) | sort) ==
         ["bun_stable","franken_core","franken_engine","node_lts"] and
       all(.backends[]; .status == "completed" and
                        .stdout == "-0 0 0 -Infinity true\n")' "$cases/zero.json"
```

The [bundle reader](crates/franken-engine/src/bin/frankenctl.rs)
checks artifact digests, receipt stream hashes and consistency between
the manifest, lock and report. It can do this without executing the
guest again. To repeat the experiment, retain the original source,
confirm its SHA-256 against the manifest, select the same runtime builds
and write a fresh bundle. The [differential oracle](#differential-oracle-cross-runtime-equivalence)
defines the reproducible result in terms of the semantic verdict.
Durations, timestamps and the resulting bundle IDs can differ.

---

## Following a console call through the compiler

A package review finds a call to `console.log`. Before approving it,
you want to answer three questions. Which operation needs authority?
What information can reach that operation? Which instructions actually
ran? The compiler and the interpreter leave different records that let
you investigate each question.

The example uses a one-line program to keep those records readable.
Run the blocks in order in Bash from the checkout root with `jq`,
Python 3.10 or later and a built `frankenctl`. The examples write their
files to a fresh directory.

```bash
set -euo pipefail
work=$(mktemp -d)
printf '%s\n' 'const n = 6 * 7; console.log(n);' | tee "$work/total.js"

./target/release/frankenctl compile --input "$work/total.js" --goal script \
  --trace-id total-trace --decision-id total-decision --policy-id total-policy \
  --out "$work/total.json" | tee "$work/summary.json" |
  jq '{source_ingestion, hashes, lowering_event_count, lowering_witness_count}'

./target/release/frankenctl verify compile-artifact --input "$work/total.json" |
  jq -e '.passed == true and .errors == [] and .policy_id == "total-policy"'
```

The compiler prints a summary and writes the artifact named by `--out`.
The artifact contains the syntax tree, intermediate modules, parser events
and lowering records. Keep it when a reviewer needs to trace a decision
back to the operation that produced it.

### Where each representation earns its keep

| Representation | Useful question | What to inspect in `total.json` |
|---|---|---|
| Source ingestion | Did the parser receive the bytes I supplied? | `source_ingestion.original_source_hash`, `normalized_source_hash` and `normalization_applied` |
| Parse event IR | Did the parser finish, and which statement did it recognize at each position? | `parse_event_ir.events` with sequence, kind, span and payload digest |
| IR0 | What did the program mean syntactically? | `ir0.tree.body`, the script or module goal and `ir0.script_strict` |
| IR1 | Which operations and bindings implement the statements? | `lowering.ir1.ops` and `lowering.ir1.scopes` |
| IR2 | Which effects and capabilities does each operation require? | `lowering.ir2.ops` and `lowering.ir2_flow_proof_artifact` |
| IR3 | Where does the interpreter take the call arguments from? | `lowering.ir3.instructions`, `constant_pool` and `function_table` |

IR4 belongs to an execution. A compiler can describe both sides of
a branch, but only a run can tell you which path the interpreter took.

```bash
jq -r '.parse_event_ir.events[] |
       [.sequence, .kind, (.statement_index // "-"), .payload_kind] | @tsv' \
  "$work/total.json"
jq -r '.lowering.isomorphism_ledger[] |
       [.pass_id, .input_op_count, .output_op_count] | @tsv' "$work/total.json"
jq -r '.lowering.events[] | [.event, .outcome] | @tsv' "$work/total.json"
```

The two statements produce a start event, two statement events and a
completion event. The ledger has three rows, one per transformation.
Four successful lowering events are expected because the pipeline also
checks information flow between the IR2 and IR3 transformations.
The first row counts top-level statements on input. The middle rows
count operations and the last output counts instructions. Subtracting
the two numbers in a row tells you little about execution cost. A
single instruction inside a loop can execute many times.

### Find the effect and its proof

An IR2 operation wraps an IR1 operation with an effect, a capability
requirement when applicable and information-flow data. Select the
operation by capability. Use its array index to join it to the static
flow evidence. This avoids depending on a particular register number
or a fixed position in the instruction stream.

```bash
jq '.lowering as $l |
    $l.ir2.ops | to_entries[] | select(.value.required_capability == "console:log") |
    .key as $i |
    {op_index: $i,
     input: $l.ir1.ops[$i],
     effect: .value.effect,
     flow: .value.flow,
     evidence: [$l.ir2_flow_proof_artifact.proved_flows[] |
                select(.op_index == $i)]}' "$work/total.json"

jq -e '.lowering as $l |
       [$l.ir2_flow_proof_artifact.proved_flows[] |
        select(.capability == "console:log" and .proof_method == "StaticAnalysis") |
        .op_index] as $indices |
       ($indices | length) == 1 and
       ($l.ir2.ops[$indices[0]] |
         .required_capability == "console:log" and
         .inner.HostCall.arg_count == 1 and
         .flow.data_label == "Public" and
         .flow.declassification_required == false)' "$work/total.json"

jq '.lowering.ir3.instructions[] | .HostCall? |
    select(.capability == "console:log")' "$work/total.json"
```

For this calculation the label is `Public` and the sink clearance is
`Internal`. The static check accepts the flow without a declassification.
The operation still requires the console capability. A policy can
withhold the ability to call a tool even when the value is suitable
for that destination.

The IR3 call names a starting register, an argument count and a
destination register. An argument range of `start = 6` and `count = 1`,
for example, means the VM reads one argument from register six.
Register numbers are local to the compiled program. A proof's
`op_index` addresses IR2 and cannot be used as an IR3 instruction
index. Look at `runtime_checkpoints` alongside `proved_flows` for
programs with obligations deferred to execution.

### Check the links between stages

Each [IR header](crates/franken-engine/src/ir_contract.rs) carries a
level, schema version, source label and optional predecessor hash. IR0
has no predecessor IR. IR1 carries the digest of IR0, IR2 carries the
digest of IR1, and IR3 carries the digest of IR2. The same 32 digest
bytes appear in several representations.

| Location | Encoding | Identifies |
|---|---|---|
| `source_ingestion.original_source_hash` | `sha256:` plus hexadecimal | The original input bytes |
| `hashes.ir1` | `content:` plus hexadecimal | The canonical IR1 module |
| `lowering.ir2.header.source_hash` | Array of 32 bytes | The IR1 module used to produce IR2 |
| Second witness's `input_hash` and `rollback_token` | `sha256:` plus hexadecimal | The input to the IR1-to-IR2 pass |

The [canonical encoder](crates/franken-engine/src/deterministic_serde.rs)
uses type tags, length prefixes and deterministic map ordering. Lengths
distinguish the ordered pair `("ab", "c")` from `("a", "bc")` even though
both concatenate to `"abc"`. A writer can feed canonical bytes directly
into SHA-256 without first building a second copy of the encoded module.
Hashing a pretty-printed JSON fragment would include choices such as
indentation that the canonical representation excludes.

This independent check follows the links in the saved artifact. It
also verifies the input bytes against the original file. The CLI
verifier computes the typed module hashes themselves.

```bash
python3 - "$work" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
artifact = json.loads((root / "total.json").read_bytes())
source = (root / "total.js").read_bytes()
expected = "sha256:" + sha256(source).hexdigest()
ingestion = artifact["source_ingestion"]
if ingestion["original_source_hash"] != expected or ingestion["normalized_source_hash"] != expected:
    raise SystemExit("unexpected source bytes for this plain JavaScript example")

lowering = artifact["lowering"]
if artifact["ir0"]["header"]["source_hash"] is not None:
    raise SystemExit("unexpected IR0 predecessor")
passes = ["ir0_to_ir1", "ir1_to_ir2", "ir2_to_ir3"]
witnesses = lowering["witnesses"]
ledger = lowering["isomorphism_ledger"]
for i, (name, witness, row) in enumerate(zip(passes, witnesses, ledger, strict=True)):
    src, dst = f"ir{i}", f"ir{i + 1}"
    parent = bytes(lowering[dst]["header"]["source_hash"])
    left = artifact["hashes"][src].removeprefix("content:")
    right = artifact["hashes"][dst].removeprefix("content:")
    checks = witness["invariant_checks"]
    if not (
        len(parent) == 32 and parent.hex() == left
        and witness["pass_id"] == row["pass_id"] == name
        and witness["input_hash"] == row["input_hash"] == "sha256:" + left
        and witness["output_hash"] == row["output_hash"] == "sha256:" + right
        and witness["rollback_token"] == witness["input_hash"]
        and checks and all(check["passed"] is True for check in checks)
    ):
        raise SystemExit(f"inconsistent pass {name}")
    print(name, left[:12], "->", right[:12], len(checks), "checks")
PY
```

Why check the links when each module has a digest? A module copied
from a second compilation can arrive with a perfectly valid digest
of its own. Its predecessor, pass witnesses and operation counts must
also agree with this compilation. The
[artifact verifier](crates/franken-engine/src/bin/frankenctl.rs)
uses the parser's syntax-tree materializer, checks the IR headers and
compares the ordered witnesses, ledger entries, flow proof identity
and lowering events. These are consistency checks. To establish who
produced a file or which build produced it, retain independent provenance.

### What changes the digest

Compile the same file with different diagnostic IDs. Then change just
the spelling of the source path. These two experiments isolate context
from source labels without editing the program.

```bash
./target/release/frankenctl compile --input "$work/total.js" --goal script \
  --trace-id second-trace --decision-id second-decision --policy-id second-policy \
  --out "$work/second.json" | jq '.hashes.ir3'
./target/release/frankenctl compile --input "$work/./total.js" --goal script \
  --trace-id total-trace --decision-id total-decision --policy-id total-policy \
  --out "$work/alias.json" | jq '.hashes.ir3'

jq -se '.[0] as $original | .[1] as $second | .[2] as $alias |
  $original.hashes == $second.hashes and
  $original.lowering.ir2_flow_proof_artifact.artifact_id !=
    $second.lowering.ir2_flow_proof_artifact.artifact_id and
  $original.source_ingestion == $alias.source_ingestion and
  $original.hashes.parse_event_ir == $alias.hashes.parse_event_ir and
  $original.hashes.ir0 != $alias.hashes.ir0 and
  $original.hashes.ir3 != $alias.hashes.ir3' \
  "$work/total.json" "$work/second.json" "$work/alias.json"
```

The lowering context appears in the flow proof and transformation events.
The parser assigns its own event provenance. The source label enters the
IR0 header, so even the extra `./` path component can affect each
downstream digest. Preserve the argument spelling and the parse goal for
an exact reproduction. Comparing the complete JSON files would also pick
up the generation timestamp.

### Connect the source to a run

`frankenctl run` takes the JavaScript source. The
[orchestrator](crates/franken-engine/src/execution_orchestrator.rs)
constructs its own lowering context. For an ordinary script it uses
`ext:` followed by the extension ID as the IR0 label. Module and CommonJS
entries use the effective source label. This explains why a standalone
compilation and a script run can share source bytes while the executable
module hashes differ.

```bash
./target/release/frankenctl run --goal script --input "$work/total.js" --extension-id total-demo \
  --out "$work/run.json" |
  jq -e '(.console_output | map(.message)) == ["42"]'

jq -e --slurpfile compiled "$work/total.json" '
  .source_ingestion == $compiled[0].source_ingestion and
  .replay_input.source_label == $compiled[0].source_path and
  .ir4_witness.header.source_label == "ext:total-demo" and
  .ir4_witness.header.source_hash == .ir4_witness.executed_ir3_hash and
  .ir4_witness == .replay_input.unsigned_execution_content.ir4_witness' \
  "$work/run.json"

./target/release/frankenctl replay run --trace "$work/run.json" --mode strict |
  jq -e '.complete and .ir3_hash_match and .decisions_match and
         .unsigned_execution_content_match and .randomness_transcript_match and
         .divergence_count == 0'
```

Use the source digest to connect the standalone compiler input to the
run. Use the IR4 witness to identify the IR3 program executed inside
that run. The last command checks reproduction without an external
trust pin. For authentication, follow the
[signed run example](#replay-the-signed-run).

### Trace a TypeScript input through normalization

A reviewer can have the correct source file and still be looking at
different bytes from the ones the parser consumed. Add a type annotation
to the same expression. Keep both source digests and inspect which
program the run report preserves for replay.

```bash
printf '%s\n' 'const n: number = 6 * 7; console.log(n);' | tee "$work/typed.ts"
./target/release/frankenctl compile --input "$work/typed.ts" \
  --goal script --out "$work/typed.json" |
  jq -e '.source_ingestion |
    .source_language == "typescript" and .normalization_applied and
    .original_source_hash != .normalized_source_hash and .ts_decision_count > 0'

./target/release/frankenctl verify compile-artifact --input "$work/typed.json" |
  jq -e '.passed == true and .errors == []'

./target/release/frankenctl run --input "$work/typed.ts" \
  --extension-id total-ts --out "$work/typed-run.json" |
  jq -e --rawfile original "$work/typed.ts" --slurpfile compile "$work/typed.json" '
    .replay_input.source == $original and
    .source_ingestion == $compile[0].source_ingestion and
    (.console_output | map(.message)) == ["42"]'

./target/release/frankenctl replay run --trace "$work/typed-run.json" --mode strict |
  jq -e '.complete and .ir3_hash_match and .unsigned_execution_content_match and
         .decisions_match and .divergence_count == 0'
```

The [source preparation code](crates/franken-engine/src/ts_normalization.rs)
records decisions made while reducing the supported TypeScript syntax
to parser input. The original source includes `: number`. The parser sees
the prepared program. The run preserves the original text so the replay
path can apply preparation again. The type annotation alone supplies no
console authority. The compiler still analyzes the effect of logging
the value.

If two reports disagree, start with the original source digest. If it
matches, compare language selection and the normalized digest. If those
also match, compare the parse goal, source label and the first differing
module hash. This order helps distinguish a file selection problem from
a normalization or lowering discrepancy.

---

## Navigating a trace with the replay debugger

A run may execute thousands of instructions between two requests for
outside input. If you are investigating a decision, the useful question
can be much smaller. What did the replay engine know just before it
consumed the next recorded event?

`frankenctl replay debug` answers that question through a JSON Lines
protocol. The [example trace](examples/05_replay_demo/sample_trace.json)
contains a single lane-selection event at virtual time 1,000. It is a
navigation fixture with no guest program attached. The
[command file](examples/05_replay_demo/navigation.jsonl) reads the initial
state, steps forward, goes back, jumps to tick one and reads the state
again. Run this from the checkout root.

```bash
./target/release/frankenctl replay debug \
  --trace ./examples/05_replay_demo/sample_trace.json \
  --script ./examples/05_replay_demo/navigation.jsonl \
  --checkpoint-interval 1 --mode strict
```

| Command | Tick after command | Virtual timestamp | Events consumed | At end |
|---|---:|---:|---:|---|
| `state` | 0 | 0 | 0 | false |
| `step` | 1 | 1,000 | 1 | true |
| `back` | 0 | 0 | 0 | false |
| `goto` with `tick: 1` | 1 | 1,000 | 1 | true |
| `state` | 1 | 1,000 | 1 | true |

The event has sequence number zero. Tick one means that the cursor has
consumed it. Going back restores the timestamp and replay counters too.
A position in this trace counts **nondeterminism events**. Instruction
indices, source lines and virtual timestamps have different units.

### How a backward step works

The [time travel cursor](crates/franken-engine/src/replay_time_travel.rs)
starts with a checkpoint at tick zero. Each forward step feeds the
recorded source and bytes to the replay engine. At multiples of the
checkpoint interval it saves the cursor, virtual timestamp, replay
count and divergence list in a `BTreeMap` indexed by tick.

For a backward jump to `t`, the cursor takes the greatest checkpoint
key at or below `t`, restores it and replays forward to the target.
Suppose the interval is 64 and the current position is 200. A request
for tick 175 restores tick 128 and consumes another 47 events. A request
for tick 128 lands exactly on a checkpoint and needs no forward steps.

After visiting `N` events sequentially with interval `k` there are
`1 + floor(N / k)` checkpoint positions. A predecessor lookup takes
logarithmic time in the number of checkpoints. Reaching an earlier
position then needs at most `k - 1` forward steps. The cost of a step
also depends on the event payload. Checkpoints include the accumulated
divergences, so a count of checkpoint positions alone cannot predict
memory usage. A small interval favors repeated nearby backward jumps.
A larger interval saves checkpoints on long forward scans.

### Check the replies as well as the process status

The debugger reads commands from stdin when `--script` is absent. Blank
lines and lines beginning with `#` after trimming are skipped. A rejected
command has an `ok: false` response. The session can continue with the
next line. Here a second forward step asks for tick two in a trace with
just one event. The following `state` request checks that the cursor
stayed at the end.

```bash
set -euo pipefail
ctl="$PWD/target/release/frankenctl"
trace=./examples/05_replay_demo/sample_trace.json
printf '%s\n' '{"cmd":"step"}' '{"cmd":"step"}' '{"cmd":"state"}' |
  "$ctl" replay debug --trace "$trace" --mode strict |
  jq -se 'map(.ok) == [true,false,true] and
          (.[1].error | contains("out of range")) and
          .[2].payload.state.tick == 1 and
          .[2].payload.state.at_end == true'
```

The [README smoke test](scripts/e2e/readme_cli_workflow_smoke.sh) checks
all five replies in the navigation example. Its separate strict replay
step uses the run report it just produced from `demo.js`. The one-event
fixture illustrates navigation independently of that execution.

### Inspect a real interpreter boundary

A cursor checkpoint stores replay progress. Displaying registers and
heap objects requires interpreter state. The
[debugger](crates/franken-engine/src/time_travel_debugger.rs) can read
supplied `--state-snapshots` or use `--input` to run a program with
capture armed at a requested tick. With neither source of state,
`inspect` returns a diagnostic.

The example below produces its own trace from a short script. Keep the
original run report. Use Python to extract the nested object so that
large integer witness fields survive a JSON round trip exactly. The
final command displays counts to avoid dumping the guest's heap.

```bash
set -euo pipefail
ctl="$PWD/target/release/frankenctl"
session=$(mktemp -d)
printf '%s\n' 'const n = 6 * 7; console.log(n);' | tee "$session/input.js"
"$ctl" run --input "$session/input.js" --extension-id inspect-demo \
  --out "$session/run.json" |
  jq -e '(.console_output | map(.message)) == ["42"]'

python3 - "$session" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
run = json.loads((directory / "run.json").read_bytes())
trace = run["replay_input"]["randomness_transcript"]
with (directory / "events.json").open("x") as out:
    json.dump(trace, out)
print(run["instructions_executed"], "instructions,", len(trace["events"]), "events")
PY

printf '%s\n' '{"cmd":"state"}' '{"cmd":"inspect","tick":0}' |
  "$ctl" replay debug --trace "$session/events.json" \
    --input "$session/input.js" --input-goal script --mode strict |
  jq -se 'if length == 2 and all(.[]; .ok == true) and
             .[1].payload.snapshot.tick == 0 then
            {cursor: .[0].payload.state,
             registers: (.[1].payload.snapshot.registers | length),
             heap_objects: (.[1].payload.snapshot.heap | length)}
          else error("missing interpreter snapshot") end'
```

A deterministic calculation can print `42` while the cursor is already
at the end at tick zero. Several instructions can share that tick. An
inspection reports a captured instruction boundary, so it need not show
the final value of every variable.

For on-demand inspection the state producer compares the number of
events and each ordered pair of source and value before returning the
snapshot. This check has a precise limit. Two different programs that
consume no recorded events both satisfy an empty event sequence. Keep
the source digest, policy and original run report for identity checks.
Use [authenticated strict replay](#replay-the-signed-run) when the
question is whether a particular signed run reproduces.

---

## About Contributions

> *About Contributions:* Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

---

## License

`LicenseRef-MIT-OpenAI-Anthropic-Rider` — MIT License with OpenAI/Anthropic Rider, see [LICENSE](./LICENSE).
