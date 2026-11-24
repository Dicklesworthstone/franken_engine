# RGC Engine-Product Blocker Ledger V1

## Purpose

`bd-1lsy.5.10.2` turns the engine-side blocker model into a deterministic
artifact program that downstream `franken_node` and rollout work can consume
without reading source code or hand-assembling status from beads.

This acceptance layer is intentionally a wrapper around the existing
`engine_product_blocker_ledger` module, not a replacement for it. The core Rust
model stays in:

- `crates/franken-engine/src/engine_product_blocker_ledger.rs`

The acceptance layer adds:

- a small emission binary
- deterministic runner and replay wrappers
- a machine-readable contract for required outputs and failure modes
- focused integration tests for artifact generation and fail-closed behavior

## Inputs

The blocker-ledger bundle consumes four authoritative truth sources (no synthetic
seed blockers are reachable from the emitter binary; see `bd-9vouw.22`):

1. `crates/franken-engine/src/engine_product_blocker_ledger.rs`
   The canonical engine-side blocker and cohort model, compatibility-corpus
   classifier/derivation logic, and default gate logic.
2. `docs/support_surface_contract.json`
   The engine-owned support boundary and downstream product-ready delegation
   rule.
3. `br list --all --json`
   A live bead snapshot used to enrich blocker routing with real assignees and
   current bead status.
4. `franken_node/artifacts/13/compatibility_corpus_results.json`
   (configured via `RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_CORPUS_RESULTS_PATH` /
   `--corpus-results-json`): the measured lockstep compatibility-corpus results
   from which blocker rows (keyed by corpus `test_id`), band/cluster rollups,
   `franken_node` commit SHA, and corpus artifact SHA-256 are derived. The
   emitter fails closed if this file is missing, malformed, or older than the
   engine commit timestamp (`--engine-commit-timestamp-utc`).

The emission path is:

- `crates/franken-engine/src/bin/franken_engine_product_blocker_ledger.rs`

## Bundle Artifacts

The bundle emitted under `artifacts/rgc_engine_product_blocker_ledger/<timestamp>/`
must contain:

- `engine_product_blocker_ledger.json`
- `cohort_readiness_rollup.json`
- `owner_routing_report.json`
- `gate_report.json`
- `support_surface_contract.json`
- `compatibility_corpus_results.json`
- `beads_snapshot.json`
- `run_manifest.json`
- `events.jsonl`
- `commands.txt`
- `trace_ids.json`
- `step_logs/`

The top-level ledger file stays compatible with downstream consumers that expect
plain `.version`, `.blockers`, and `.cohort_rollups` keys at the root. The
adjacent rollup and routing reports provide operator-facing summaries without
changing that root artifact shape.

## Gate Runner

Use the `rch`-backed gate runner:

```bash
./scripts/run_rgc_engine_product_blocker_ledger.sh ci
```

Supported modes:

- `bundle`
- `check`
- `test`
- `clippy`
- `ci`

Every CPU-intensive cargo step in this lane is executed through `rch`,
including the `cargo run` emission step. A successful `check`, `test`,
`clippy`, or `ci` invocation must still emit the full blocker-ledger bundle so
operators can replay and inspect the exact run that satisfied that mode.

## Failure Semantics

The lane fails closed when any of the following are true:

- `docs/support_surface_contract.json` is missing or invalid
- the support contract no longer delegates product-ready state to the
  franken-node handoff workflow
- the live bead snapshot is missing tracked blockers referenced by unresolved
  blocking or degraded entries
- unresolved blocking or degraded entries lose both owner and tracking-bead
  routing
- the emitted bundle is missing any required artifact

## Operator Verification

Representative verification commands:

```bash
jq empty docs/engine_product_blocker_ledger_v1.json

jq '.version, (.blockers | length), (.cohort_rollups | length)' \
  artifacts/.../engine_product_blocker_ledger.json

jq '.ready_or_advisory_count, .blocked_or_partial_count' \
  artifacts/.../cohort_readiness_rollup.json

jq '.orphaned_unresolved_count, (.routes | length)' \
  artifacts/.../owner_routing_report.json

jq '.verdict, .release_blocker_count, .ready_cohort_count' \
  artifacts/.../gate_report.json
```

## Replay Workflow

Use the replay wrapper in one of two modes:

```bash
./scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh show
```

The `show` mode prints the latest complete bundle without rerunning cargo.

To rerun the lane and then print the selected bundle, use:

```bash
./scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh ci
```

To inspect an exact preserved bundle without rerunning the gate, use:

```bash
RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_REPLAY_RUN_DIR=artifacts/rgc_engine_product_blocker_ledger/<timestamp> \
  ./scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh ci
```

The replay wrapper fails closed on incomplete explicit run directories. When no
explicit directory is provided, it refuses incomplete newest directories and
falls back to the latest complete run directory instead. If a rerun fails, the
wrapper also warns whether the printed output reflects the current run
directory, the previous latest complete bundle, or an older latest-complete
bundle chosen because the newest directory is incomplete. A complete replayable
bundle now requires:

- `run_manifest.json`
- `events.jsonl`
- `commands.txt`
- `trace_ids.json`
- `engine_product_blocker_ledger.json`
- `cohort_readiness_rollup.json`
- `owner_routing_report.json`
- `gate_report.json`
- `support_surface_contract.json`
- `compatibility_corpus_results.json`
- `beads_snapshot.json`
- at least one `step_logs/step_*.log`

The wrapper prints the manifest, trace IDs, command transcript, gate report,
ledger, cohort rollup, owner-routing report, and the first step log so
operators can triage the latest valid run without manually spelunking the
artifact directory.
