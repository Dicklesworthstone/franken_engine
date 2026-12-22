# Runtime Comparison Benchmarks

This directory contains the official FrankenEngine runtime-comparison corpus used for
publishable performance evidence. The manifest runs the same JavaScript workload files
through FrankenEngine, Node.js LTS, and Bun stable, then records raw timings,
environment metadata, command transcripts, and behavioral parity evidence.

## Operator Workflow

Run the artifact-producing comparison suite with:

```bash
frankenctl benchmark compare \
  --manifest benchmarks/runtime_comparison/manifest.json \
  --run-id runtime-comparison-$(date -u +%Y%m%dT%H%M%SZ) \
  --run-date $(date -u +%F) \
  --out-dir artifacts/runtime_comparison
```

Build the `frankenctl` binary into a shared target directory, then run the
focused Cargo bench wrappers for subprocess timing:

```bash
env -u CARGO_ENCODED_RUSTFLAGS rch exec -- env -u CARGO_ENCODED_RUSTFLAGS \
  CARGO_TARGET_DIR=/data/tmp/franken_engine_runtime_comparison_target \
  CARGO_INCREMENTAL=0 RUSTFLAGS='-C linker=cc -Clinker-features=-lld' \
  cargo build -p frankenengine-engine --bin frankenctl --release

env -u CARGO_ENCODED_RUSTFLAGS rch exec -- env -u CARGO_ENCODED_RUSTFLAGS \
  CARGO_TARGET_DIR=/data/tmp/franken_engine_runtime_comparison_target \
  CARGO_INCREMENTAL=0 RUSTFLAGS='-C linker=cc -Clinker-features=-lld' \
  cargo bench -p frankenengine-engine --bench comparative_node -- --noplot

env -u CARGO_ENCODED_RUSTFLAGS rch exec -- env -u CARGO_ENCODED_RUSTFLAGS \
  CARGO_TARGET_DIR=/data/tmp/franken_engine_runtime_comparison_target \
  CARGO_INCREMENTAL=0 RUSTFLAGS='-C linker=cc -Clinker-features=-lld' \
  cargo bench -p frankenengine-engine --bench comparative_bun -- --noplot
```

The Node Cargo bench materializes numeric-loop, basic-arithmetic, and JSON
round-trip workloads. The Bun Cargo bench materializes numeric-loop,
JSON-round-trip, and array-indexing workloads. Each bench executes the workload
through `frankenctl run` and the peer runtime, verifies matching observable
output before timing, and lets Criterion report per-runtime wall-clock
distributions inside the same benchmark group.

## Drift Gate Inputs

Broad performance claims must be paired with fresh operator workload evidence.
The drift gate accepts this benchmark manifest shape:

```json
{
  "schema_version": "franken-engine.benchmark-comparison-manifest.v1",
  "runtime_pins": {
    "franken_engine": "franken-engine-local",
    "node_lts": "22.13.1",
    "bun_stable": "1.1.43"
  },
  "runtime_commands": {
    "frankenctl": "frankenctl",
    "node": "node",
    "bun": "bun"
  },
  "fairness_policy": {
    "warmup_runs": 2,
    "sample_count": 30,
    "case_timeout_ms": 30000
  },
  "cases": [
    {
      "benchmark_id": "micro-arithmetic-loop",
      "category": "micro",
      "program_path": "programs/micro_arithmetic_loop.js",
      "args": []
    }
  ]
}
```

It is compared to a live/operator summary where `workload_id` matches a
benchmark `benchmark_id`, `category` uses the same lower-case category labels,
and `generated_at_epoch_seconds` must be inside the accepted freshness window:

```json
{
  "schema_version": "franken-engine.live-operator-workload-summary.v1",
  "generated_at_epoch_seconds": 1700000000,
  "observation_window_seconds": 86400,
  "workloads": [
    {
      "workload_id": "micro-arithmetic-loop",
      "category": "micro",
      "sample_count": 120
    }
  ]
}
```

## Methodology

- Workloads are standalone JavaScript programs so each runtime receives the same
  source file.
- FrankenEngine is invoked through `frankenctl run --input <workload>` to include
  the operator-visible CLI/orchestrator path.
- Node.js is invoked through the configured `node` binary with the same workload
  path; Bun is invoked through the configured `bun` binary with the same
  workload path.
- The artifact suite uses the manifest fairness policy: two warmups, thirty
  measured samples, and a thirty-second per-case timeout.
- The Cargo bench uses Criterion with ten samples per runtime/workload to keep
  local iteration practical; use the artifact suite for release evidence.
- `frankenctl` is resolved from `FRANKENCTL`, Cargo's bin env var, the shared
  target directory, or PATH. The peer runtimes can be overridden with `NODE` and
  `BUN`.
- Runtime ratios are valid for this subprocess methodology only. They must not be
  presented as broad VM throughput claims without the emitted artifact bundle.

### Did a change make ordinary programs faster?

The programs in `manifest.json` are also what the interpreter was optimized on,
so a gain on them alone says little about other code. To judge a change, run

```bash
python3 scripts/benchmarks/compare_change.py \
  --before "$OLD_FRANKENCTL" --after "$NEW_FRANKENCTL" --out "$OUT"
```

It compares both builds with live Node and Bun on three sets and never averages
them together: these programs, a seeded variant of each, and `held_out/`, whose
author had not seen the interpreter. Exit 0 means the held-out programs and the
variants became faster and the tuned ones did not become slower. The other
decisions, and why a set needs at least 10 programs, are described at the top of
the script.

It times whole processes, startup included. That is fair between two builds of
FrankenEngine, but Node spends most of a short run starting up, so the ratios to
Node and Bun look better than they would in a process that is already warm.

If you profile a held-out program to optimize it, it stops being held out. Move
it to the tuned programs and write a new one. `held_out/manifest.json` names the
author.

### Matched cold CLI diagnostic

Use the manifest's exact Node and Bun versions, Python with NumPy and SciPy,
and SHA-256 pins obtained separately for all three binaries. Choose a fresh
output path for each run.

```bash
python3 scripts/benchmarks/compare_external_runtimes.py --paired-cold \
  --manifest benchmarks/runtime_comparison/manifest.json --out "$OUT" \
  --frankenengine "$FRANKENCTL_BIN" --frankenengine-sha256 "$FRANKENCTL_SHA256" \
  --node "$NODE" --node-sha256 "$NODE_SHA256" \
  --bun "$BUN" --bun-sha256 "$BUN_SHA256" \
  --warmups 2 --samples 30 --order-seed 42 --timeout 30
```

Each round shuffles three fresh processes. One preflight and the warmups
check console streams and exit status but contribute no timings to the
estimates. Each pair uses the same case and round. A ratio below one means
the FrankenEngine CLI was slower. The interval resamples paired log ratios
and includes startup, policy and output serialization in the measurement.
The comparison only covers the observed output streams and exit status.

Inspect `samples.jsonl` for the individual processes and `report.json` for
the complete selection and per-case decisions. Exit 2 flags missing peers,
failed executions, output differences or a sample coefficient of variation
above 15% for any runtime. Noisy estimates are diagnostic only. This mode
never computes a suite speedup or qualifies a Section 14 claim.

To inspect collection pauses, add `--gc-probes 3` to the paired command.
Use `--case memory-allocation-pressure` to focus on allocation. After all
timed rounds finish, the runner starts three additional FrankenEngine
processes per successful case with the same input, limits and witness mode.
Each uses `--emit-profile`, which forces Tier R. These runs contribute
neither timing nor RSS samples to the comparison. They cannot establish
pause times for the compact interpreter, Node or Bun.

Read `cases[].gc_probes` in `report.json` for the total cycles, cumulative
collection time and longest individual pause across the requested profiles.
Times are nanoseconds. A null maximum means no collection completed.
Raw profiles are in `gc-profiles/<case-index>/<probe-index>.json` with
zero-based indices. A missing or invalid profile, failed probe, or difference
in console output, execution lane, containment, instruction count or replay
witness makes the case non-comparable and returns exit 2. A failed timed
case skips profiling. Omit the option for the original launch count.
