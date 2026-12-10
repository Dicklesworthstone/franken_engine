# AGENTS.md — franken_engine

> Guidelines for AI coding agents working in this Rust codebase.

---

## RULE 0 - THE FUNDAMENTAL OVERRIDE PREROGATIVE

If the user tells you to do something, even if it conflicts with guidance below, follow the user.

---

## RULE 0.5 - SUITE-WIDE RULES LIVE IN /data/projects/AGENTS.md

The suite-wide rules in **`/data/projects/AGENTS.md`** bind you here too. Read it. Two sections
are load-bearing for perf work and are NOT duplicated below, so they cannot drift out of sync:

- **`## Named Reward-Hacking Patterns (ALL FORBIDDEN)`** — 12 named patterns, several already
  observed in this suite: gate self-weakening (and the exact price of a legitimate gate fix),
  proof-class inflation, golden regeneration reflex, commit-stream pumping, tautological tests,
  easy-lever cherry-picking, close-pump abuse, scope-splitting, spec-editing as progress,
  conformance metastasis, dependency smuggling, bench-path hardcoding.
- **`### Work-Graph Discipline`** — JSONL is truth and `beads.db` is disposable, `br sync
  --import-only` after every pull, single-writer on graph structure, closure on cited evidence
  with blocker beads gated on their named probe, `br dep cycles` stays empty.

The three that most often decide whether a number here is real: a **self-speedup is
MAINTENANCE, not a win** — a win needs the incumbent live in the SAME invocation; **never
weaken a gate to land a change**, and if a gate is genuinely defective, meet the evidence
standard and publish the win/lose split of what the fix admits; and **reporting a loss is a
success** — one line, revert, next lever, no retraction narrative.

---

## RULE NUMBER 1: NO FILE DELETION

**NEVER delete a file or folder without explicit written user permission.**

- This includes files you created during the current session.
- If deletion is required, ask first with exact paths and wait for explicit approval.

---

## Irreversible Git & Filesystem Actions — DO NOT EVER BREAK GLASS

1. Forbidden without explicit user authorization in the same message:
   - `git reset --hard`
   - `git clean -fd`
   - `rm -rf`
   - any command that can overwrite/delete user data
2. No guessing: if unsure what a command affects, stop and ask.
3. Prefer safe alternatives (`git status`, `git diff`, backups, non-destructive moves).
4. If approved, restate exact command + affected paths before running.
5. Record in final response: user authorization text, command run, execution time.

---

## Git Branch: ONLY `main`, NEVER `master`

- Always commit and push directly on `main` — never work on side/feature branches.
- Default branch is `main`.
- Never introduce `master` references in docs/scripts/workflows.
- Keep the mirror branch synced explicitly from `main` so local `main`, `origin/main`, local `master`, and `origin/master` all point to the same canonical commit.

---

## Git Worktrees: ABSOLUTELY FORBIDDEN

**NEVER create or use git worktrees in this project for ANY reason.**

- Do NOT run `git worktree add`, do NOT create worktrees under `.claude/worktrees/`, and do NOT use sibling worktree checkouts or worktree-based agent isolation.
- All edits, builds, tests, commits, and pushes must happen directly in the canonical checkout on `main` (`/data/projects/franken_engine`).

---

## CI / Releases / Automation: NEVER GitHub Actions — ONLY `/dsr`

**NEVER use GitHub Actions (`gh` workflow triggers, `.github/workflows/*.yml`, or any GitHub Actions runners) for CI, releases, builds, or ANYTHING ELSE in this project.**

- **ONLY ever use `/dsr`** (Doodlestein Self-hosted Runner / release automation) for CI, multi-platform builds, release packaging, and verification workflows.
- Do NOT create, edit, enable, trigger (`gh workflow run`), or rely on GitHub Actions workflows for any task.
- Do NOT propose GitHub Actions workflows in plans, beads, or documentation.

---

### Toolchain: Rust & Cargo

Use Cargo only.

- Edition: Rust 2024
- Unsafe code: forbidden in repository code (`#![forbid(unsafe_code)]`)
- Configuration source of truth: `Cargo.toml`
- Toolchain: pinned by `rust-toolchain.toml` (currently `nightly-2026-09-21`). Gate verdicts (`cargo fmt --check`, `cargo clippy -- -D warnings`) are only reproducible under the pinned toolchain; bump the pin only with a fresh full-gate run (check, clippy, fmt, test) recorded in the commit message.

### Workspace Structure

All ten members of the root workspace:

- `crates/dp` (`dp`): QQ-track secure-aggregation primitive (Bonawitz et al. 2017) and protocol layer (`bd-cixqu.43.2`)
- `crates/franken-core` (`frankenengine-core`): extracted runtime core — parser, lowering, baseline interpreter substrate
- `crates/franken-engine` (`frankenengine-engine`): core runtime engine substrate
- `crates/franken-engine-control-plane-integration-tests` (`frankenengine-control-plane-integration-tests`): control-plane integration tests and the public Buffer API target; test-only support and mock TEE stay outside the engine's dev graph
- `crates/franken-engine-deterministic-derive` (`franken-engine-deterministic-derive`): derive macro for the `Deterministic` marker trait
- `crates/franken-engine-deterministic-trait` (`franken-engine-deterministic-trait`): `Deterministic` marker trait definition
- `crates/franken-engine-fixed-layout-derive` (`franken-engine-fixed-layout-derive`): derive macro for the `FixedLayout` trait
- `crates/franken-engine-test-support` (`frankenengine-test-support`): mock control-plane adapters + latency/failure injection helpers
- `crates/franken-extension-host` (`frankenengine-extension-host`): extension-host core and policy/runtime-defense surfaces
- `crates/franken-metamorphic` (`frankenengine-metamorphic`): metamorphic-relation runner (whitespace, roundtrip, equivalence)

### Repository Split Contract (Critical)

- `/dp/franken_engine` is the canonical engine repository.
- `/dp/franken_node` is the compatibility/product repository.
- Dependency direction is one-way:
  - `franken_node` -> `franken_engine`
- Do not reintroduce forked engine crates inside `franken_node`.

### Sibling Repo Reuse Policy (Binding)

- For advanced console/TUI surfaces relevant to this project, use `/dp/frankentui`.
- For SQLite-backed persistence, use `/dp/frankensqlite`; use `/dp/sqlmodel_rust` when typed model/schema layers are beneficial.
  - Local engine adapter traits are allowed only as narrow call-shape seams to `/dp/frankensqlite`; WAL, PRAGMA, journal-mode, and migration policy must be applied by the frankensqlite-backed implementation, not hard-coded in `franken_engine`.
- For service/API control surfaces, prefer reuse from `/dp/fastapi_rust` when relevant.
- Do not build parallel local replacements without explicit user approval.

### Current Deviations (Requiring Follow-up)

**DEVIATION RESOLVED** (2026-05-21; `PlasWitness` & `FleetTrustState` reconciled under `bd-rc-2026-11-11-epic-g2vrp.13`): Typed-heavy persistence stores routing through generic `storage_adapter` - **RESOLVED** via `bd-cixqu.12.1` audit and `50254d7ee`.

**Current 10-Store Classification** (`crates/franken-engine/src/storage_adapter.rs`, matching `docs/adr/ADR-0004-frankensqlite-reuse-scope.md` and `docs/FRANKENSQLITE_PERSISTENCE_INVENTORY.md`):
- Raw `/dp/frankensqlite` stores (4):
  - `ReplayIndex` → `frankensqlite::control_plane::replay_index`
  - `EvidenceIndex` → `frankensqlite::control_plane::evidence_index`
  - `BenchmarkLedger` → `frankensqlite::benchmark::ledger`
  - `PolicyCache` → `frankensqlite::control_plane::policy_cache`
- Typed `/dp/sqlmodel_rust` stores (6, validated via `typed_persistence_models.rs::TypedStoreRecord` with fail-closed policy enforcement):
  - `ShadowEvidenceJournal` → `sqlmodel_rust::ShadowEvidenceJournalEntry`
  - `PlasWitness` → `sqlmodel_rust::PlasWitnessEntry`
  - `ReplacementLineage` → `sqlmodel_rust::ReplacementLineageEntry`
  - `IfcProvenance` → `sqlmodel_rust::IfcProvenanceEntry`
  - `SpecializationIndex` → `sqlmodel_rust::SpecializationIndexEntry`
  - `FleetTrustState` → `sqlmodel_rust::FleetTrustStateEntry` (isolated CAS via `FleetTrustStateFrankensqliteStorageAdapter`)

**Reference**: See audit report at `crates/franken-engine/src/storage_adapter_audit_report.md` (`bd-cixqu.12.1`) and `docs/FRANKENSQLITE_PERSISTENCE_INVENTORY.md`.

---

## Code Editing Discipline

### No Script-Based Code Rewrites

- Do not run broad regex/scripts to rewrite many source files.
- Make targeted, manual edits.

### No File Proliferation

- Prefer modifying existing files.
- Do not create suffix variants like `*_v2.rs`, `*_new.rs`, `*_improved.rs`.

### Backwards Compatibility

- Do not add temporary compatibility shims that create long-term debt.
- Implement correct semantics directly unless user requests compatibility-only behavior.

---

## Compiler Checks (CRITICAL)

After substantive code changes, run:

```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

If any step fails, fix properly before finishing.

---

## Testing

### Baseline

```bash
cargo test
```

### Policy

- Add/maintain focused unit tests alongside changed logic.
- Prefer deterministic tests and replay-friendly fixtures.
- For concurrency-sensitive logic, include cancellation/race/regression coverage.

---

## Project Mission (franken_engine)

FrankenEngine is the native runtime heart for `franken_node`, with goals:

- de novo Rust-native execution lanes (no engine bindings for core execution)
- mathematically explicit runtime security models for untrusted extension code,
  with current proof state bounded by `docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md`,
  the claim-to-proof matrix, and executable IFC/capability invariant tests
- deterministic replay and auditable decision artifacts
- high-performance runtime with mathematically explicit security guarantees

### Non-Negotiable Architectural Constraints

- No `rusty_v8`, `rquickjs`, or equivalent binding-led core execution path.
- `legacy_quickjs/` and `legacy_v8/` are reference corpora only.
- Adaptive systems require deterministic safe-mode fallback.
- Significant claims require reproducible artifacts (see `scripts/reproduce.sh`).

---

## Working With Plans and Artifacts

- Plan authority for this program lives in:
  - `/dp/franken_engine/docs/plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md`
- Keep plan updates coherent with actual repository topology.
- When changing architecture-level decisions, update split-contract docs in both repos.

---

## Honest Work and Anti-Ceremony (binding for agents and humans alike)

The purpose of agent work here is working, deployable capability. Process
serves that outcome and never becomes the product.

- A process artifact (certificate, ledger, dashboard, matrix, meta-report,
  speculative check) may be created only if it names a concrete consumer,
  the named feature it gates, the observed defect class justifying it, and
  its deletion condition. Otherwise it does not get created. Boundary test:
  if running code branches on it, it is product; if only humans and status
  reports read it, it is process and the creation-gate rule above applies;
  code written just to flip this answer counts as the pathology, not as a
  consumer. Sole exception: a minimal
  integrity/recovery control (crash-recovery state, provenance snapshot) is
  legitimate when it prevents a named evidence-loss or corruption mode and
  is necessary and minimal.
- Real code + real tests in the same unit of work. Forbidden: faked tests,
  fixtures/mocks presented as live proof, weakened assertions, golden
  regeneration to force green, hard-coded success paths, placeholder macros
  in commits, editing the spec instead of implementing it, narrowing scope
  while claiming full success.
- No self-certification: work is closed by an independent verifier citing
  evidence at an exact revision. Solo sessions re-verify by re-execution and
  state what was not independently verified.
- A typed refusal beats a fabricated result and is less valuable than the
  real capability; refusal-only work stays open and says so.
- Truthful null results ("checked X, found no material increment") are
  successful outcomes. Unsupported claims are worse than silence.
- Metrics predeclare denominator and countermetric; agreement between
  agents may raise confidence but is never independent evidence; never
  silence stderr in evidence-bearing commands.
- Name these pathologies when they occur (gate self-weakening, proof-class
  inflation, golden regeneration, tolerance widening, suppression-pragma
  laundering, refusal farming, follow-up laundering); the names are the
  deterrent. The full catalog with countermeasures lives in the
  just-say-no-to-process-porn-and-ceremony skill; ask the operator for it if
  you cannot resolve that reference.

---

## Session Completion Checklist

Before ending a substantial coding session:

1. Run compiler/lint/format gates.
2. Run relevant tests.
3. Summarize exactly what changed and why.
4. Call out any unverified or deferred items clearly.

If destructive commands were run under approval, include the mandatory audit record.

For any web requests you must make with curl or otherwise, identify yourself honestly: use a User-Agent that names this project, e.g. "franken_engine-agent (+https://github.com/Dicklesworthstone/franken_engine)". Never borrow another product's or company's crawler or client User-Agent, and never spoof a client to get past a block.
