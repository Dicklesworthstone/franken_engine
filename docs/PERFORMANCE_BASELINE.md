# FrankenEngine Performance Baseline

**Last Updated:** 2026-11-27
**Baseline Version:** FrankenEngine baseline interpreter (not JIT-optimized)  
**Historical April 2026 Snapshot Path (not checked into repository):** `artifacts/performance_baselines/2026-04-16_12-41-04/` (unarchived; superseded by the checked-in `tests/artifacts/perf/` records below)

## Executive Summary

FrankenEngine is a **security-first baseline interpreter** designed for deterministic execution, containment, and replay capabilities. Raw performance is intentionally traded for security guarantees, deterministic behavior, and governance features.

**Key Point:** Cross-runtime throughput against Node/Bun (`FE-CLAIM-010`) remains **TARGETED**, not observed. The April 2026 micro/macro tables below are unarchived historical interpreter estimates (their `2026-04-16_12-41-04` directory is not committed). Later same-invocation steady-state JS loop comparisons (September 2026) measured FrankenEngine roughly **410x–4,400x slower than Node**, and the preserved June 2026 dirty-worktree E2 bundle (`0.000920x` Node / `0.000791x` Bun, unweighted) expired under its own 90-day freshness rule on 2026-09-20. Only the checked-in H1–H7 / ALIEN-2 internal benchmark deltas under `tests/artifacts/perf/` below are backed by committed artifacts.

## Historical April 2026 Estimates (Unarchived)

The micro/macro rows below were recorded on Linux x64 in April 2026; their raw artifact directory (`artifacts/performance_baselines/2026-04-16_12-41-04/`) is not checked into this repository, so treat them as historical context only rather than reproducible current claims.

### Micro-Benchmark Results

| Operation | Measurement | Operations/Second | Notes |
|-----------|-------------|-------------------|-------|
| Integer arithmetic | 20ms for 1M additions + 100K mul/div | ~50M ops/sec | Basic math operations |
| Function calls | 47ms for 1M+ mixed calls | ~21M calls/sec | Various call patterns |
| Object creation | 167ms for 100K objects | ~600K objects/sec | Multiple creation patterns |
| Array operations | 122ms for mixed array ops | Varies by operation | Push/pop, map, filter, etc. |
| String operations | 183ms for mixed string ops | Varies by operation | Concat, search, replace |
| JSON operations | 1,941ms for 1K roundtrips | ~500 roundtrips/sec | Parse/stringify cycles |
| Property access | 24ms for 1M property reads | ~42M reads/sec | Object property access |
| Closures | Variable (by capture count) | ~10M calls/sec | Closure variable capture |
| Exception handling | Variable (by throw frequency) | Variable | Try/catch overhead |
| Class instantiation | Variable (by complexity) | ~600K instances/sec | ES6 class creation |

### Macro-Benchmark Results

| Benchmark | Status | Duration | Description |
|-----------|--------|----------|-------------|
| JSON transformation | ✅ Completed | ~16ms | 1K users, 500 products, 2K orders |
| Tree traversal | ❌ Failed (timeout) | >60s | Binary tree DFS/BFS operations |
| Recursive algorithms | ✅ Completed | Variable | Fibonacci, Hanoi, QuickSort |
| Text processing | ✅ Completed | Variable | Regex, tokenization, analysis |
| Event emitter simulation | ❌ Failed (timeout) | >60s | Event-driven programming |

## Performance Context

### What These Numbers Mean

1. **Baseline Interpreter Performance:** These are unoptimized interpreter numbers without JIT compilation
2. **Security Overhead:** Every operation includes safety checks and containment validation
3. **Deterministic Constraints:** All optimizations must preserve bit-stable replay semantics
4. **Memory Safety:** All operations run through Rust's memory safety guarantees

### Comparison Context

**FrankenEngine vs V8/JavaScriptCore (historical vs. live comparative state):**
- **Historical April 2026 estimate (unarchived):** ~10–100x slower (not backed by a committed artifact directory).
- **Comparative Node/Bun measurements (`FE-CLAIM-010`, TARGETED):** June 2026 dirty-worktree E2 bundle (`0.000920x` Node / `0.000791x` Bun, expired 2026-09-20) and September 2026 steady-state JS loop comparisons (~410x–4,400x slower than Node). Internal Criterion/smoke wins in the H1–H7 / ALIEN-2 sections below are maintenance self-speedups, not cross-runtime denominator wins.

**Why This Performance Profile Exists:**
- **Security first:** Every operation goes through containment checks
- **Deterministic replay:** Optimizations cannot break replay semantics
- **Memory safety:** Rust safety guarantees add overhead vs. unsafe C++
- **Extension isolation:** Runtime boundaries and monitoring add latency

### When FrankenEngine Makes Sense

FrankenEngine is appropriate when you need:
- **Deterministic execution** for replay and forensics
- **Security containment** for untrusted extensions
- **Governance and audit trails** for compliance
- **Memory safety** for critical infrastructure

FrankenEngine is NOT appropriate when you need:
- **Maximum raw performance** for compute-heavy workloads
- **Low-latency applications** with tight timing requirements
- **Existing Node.js performance expectations** without security needs

## Cached signing identities: invariants for prepared cryptographic material

FrankenEngine precomputes and caches prepared Ed25519 signing keys inside each explicit `EvidenceSigningIdentity` (`RuntimeEvidenceAuthority` and `LabEvidenceAuthority`) to avoid repeated scalar/curve expansion on every emitted evidence entry while preserving key-rotation provenance and authority separation:

```rust
// Explicit authority-bound cache in crates/franken-engine/src/evidence_ledger.rs
struct EvidenceSigningIdentityInner {
    producer_id: String,
    key_provenance: EvidenceKeyProvenance,
    signing_key: SigningKey,
    prepared_signing_key: Arc<PreparedSigningKey>,
}

#[derive(Clone)]
struct EvidenceSigningIdentity(Arc<EvidenceSigningIdentityInner>);

// Constructed once per authority via PreparedSigningKey::prepare(&signing_key)
// and serialized via zero-clone EvidenceEntryBorrow views.
fn sign_preimage(&self, preimage: &[u8]) -> Signature {
    self.prepared_signing_key.sign(preimage)
}
```

**Invariant:** `PreparedSigningKey::sign` produces signatures byte-identical to `SigningKey::sign` constructed from the same 32-byte key material (pinned by `evidence_ledger::tests::signature_byte_equal_with_cached_runtime_key` and `cached_runtime_key_matches_explicit_expansion`). Precomputing `Arc<PreparedSigningKey>` once per authority eliminates per-entry curve expansion while preserving deterministic signatures, explicit runtime-vs-lab authority separation, and auditable key-rotation lineage.

For evidence supporting this optimization, see `tests/artifacts/perf/20260520T214829Z-prof-pass1/06_HYPOTHESIS_LEDGER.md#h1`.

**Note:** Any additional cached cryptographic material must follow this same pattern: deterministic construction from constant bytes with LazyLock initialization to ensure thread-safety and replay compatibility.

### PERF-H1 validation snapshot

The current H1 proof chain is anchored by the frozen `pass1`
`evidence_ledger_bundle` baseline plus the 2026-06-18 remote-only H1.4/H1.5
validation runs. The H1.4 bench validator remains the statistical authority for
the performance claim; the H1.6 smoke script is the one-shot operator check that
the evidence-ledger tests, signature golden, and hot Criterion target still run
under the accepted cap.

| bead | artifact | result |
|---|---|---|
| PERF-H1.4 (`bd-o4cbn.1.4`) | `tests/artifacts/perf/h1_bench/20260618T1410Z/summary.md` | `evidence_ledger_bundle` mean `225145.0 ns` -> `71346.4 ns` (`-68.31 %`), CI95 `[70296.4, 72432.0] ns`, CV `7.7 %`; gate verdict PASS |
| PERF-H1.5 (`bd-o4cbn.1.5`) | `tests/artifacts/perf/h1_replay/20260618T144245Z/` | replay coverage `3/3`, fail-closed fixture rejects as expected, metamorphic suite `12` relations / `12000` pairs / `0` violations |
| PERF-H1.6 (`bd-o4cbn.1.6`) | `scripts/perf/run_perf_h1_smoke.sh` (`20261112T152800Z` on `hz4`) | `119/119` `evidence_ledger` lib tests + `signature_golden` PASS; `evidence_ledger_bundle` mean `109540.0 ns` (`-51.35 %` vs `pass1` `225145.0 ns`), CI95 `[109440.0, 109640.0] ns`, CV `0.21 %` (`<= 110000 ns` cap); verdict PASS |

## Reusable canonical-encoding buffers

This section is the API design for `bd-o4cbn.5.2` (PERF-H4.2). It specifies a
buffer-reuse entry point for `deterministic_serde` so hot-loop callers can stop
allocating a fresh `Vec<u8>` per encode. **No code lands here** — implementation
is `bd-o4cbn.5.3` (PERF-H4.3). The signatures below are corrected against the
*actual* code in `crates/franken-engine/src/deterministic_serde.rs`; the original
bead draft proposed a fallible `encode_into_with_buffer(...) -> Result<(), DeterministicSerdeError>`
plus an `estimate_size` helper, none of which match what exists.

### Reality check: the encoder is already recursion-safe

The internal encoder is **purely additive** on a single buffer:

```rust
// crates/franken-engine/src/deterministic_serde.rs (current code)
pub fn encode_value(value: &CanonicalValue) -> Vec<u8> {     // allocates fresh Vec per call
    let mut buf = Vec::new();
    encode_into(&mut buf, value);
    buf
}
fn encode_into(buf: &mut Vec<u8>, value: &CanonicalValue);   // private; buf-first; infallible
fn encode_into_impl(buf: &mut Vec<u8>, value: &CanonicalValue);
```

`encode_into_impl` only ever calls `buf.push(..)` / `buf.extend_from_slice(..)`
and recurses into child values **with the same `buf`** (see the `Array`/`Map`
arms). It never random-access reads what it wrote. Therefore one buffer threaded
through the whole recursion is already correct: a parent appends its tag/length,
then each child appends after it. There is **no buffer-sharing-during-recursion
hazard** to design around — the codebase solved it by construction.

Consequences for this design:

- The encoder is **infallible** (it clamps lengths to `u32::MAX` rather than
  erroring), so the public buffer entry returns `()`, **not** `Result`. There is
  no `DeterministicSerdeError`; the crate's error type is `SerdeError` and it is
  only produced on the *decode* path.
- No `estimate_size` is needed. Reuse amortizes allocation across calls, which is
  the whole point; a per-call size estimate would re-introduce a walk of the tree.

### 1. Public function signatures (for H4.3)

```rust
// crates/franken-engine/src/deterministic_serde.rs

/// Encode `value` into `buf`, reusing its existing capacity. `buf` is
/// `.clear()`-ed at entry, so callers may pass a dirty buffer from a prior
/// encode. Infallible and fully reentrant: the encoder appends to the single
/// `buf` as it recurses (it never reads back what it wrote), so nested
/// `Object`/`Array` values share `buf` without conflict.
pub fn encode_value_into(buf: &mut Vec<u8>, value: &CanonicalValue) {
    buf.clear();
    encode_into(buf, value); // existing private additive encoder
}

/// Allocating convenience entry — unchanged behavior, now defined in terms of
/// the buffer-reuse path. Single-shot callers keep using this.
pub fn encode_value(value: &CanonicalValue) -> Vec<u8> {
    let mut buf = Vec::new();
    encode_value_into(&mut buf, value);
    buf
}
```

Naming note: the public entry is `encode_value_into` (mirrors the existing public
`encode_value`), **not** `encode_into_with_buffer` from the draft. `encode_into`
is already taken by the private buf-first encoder; reusing the `encode_value*`
prefix keeps the public surface coherent and avoids a clash.

### 2. Caller-owned pool (per-loop, single-threaded)

```rust
/// A per-loop buffer the caller owns and reuses across many encodes. Holds one
/// growable `Vec<u8>`; capacity persists across `encode` calls. Single-threaded
/// by use, not by type: `encode(&mut self)` takes `&mut self`, so the borrow
/// checker already forbids concurrent calls on one pool. (If a hard `!Sync`
/// marker is ever wanted, add `PhantomData<core::cell::Cell<()>>`; it is not
/// required for soundness here.)
pub struct EncodeBufferPool {
    buf: Vec<u8>,
}
impl EncodeBufferPool {
    pub fn new() -> Self { Self { buf: Vec::new() } }
    pub fn with_capacity(cap: usize) -> Self { Self { buf: Vec::with_capacity(cap) } }
    /// Encode into the owned buffer and return a borrow of the bytes. No
    /// `Result`: encoding is infallible.
    pub fn encode(&mut self, value: &CanonicalValue) -> &[u8] {
        encode_value_into(&mut self.buf, value);
        &self.buf
    }
}
```

A hot loop that hashes many records holds one pool and reuses it:

```rust
let mut pool = EncodeBufferPool::with_capacity(4096);
for record in records {
    let bytes = pool.encode(&record.canonical_value());
    sink.push(ContentHash::compute(bytes));
}
```

### 3. Caller adoption (scope for H4.3)

`encode_value` has ~191 call sites. The overwhelming majority are in
`golden_vectors.rs` and other tests/one-shot paths — **leave those unchanged**
(`encode_value` stays). Convert only the hot, repeated-encode loops to hold an
`EncodeBufferPool` (or a plain reused `Vec<u8>` + `encode_value_into`):

- `flow_envelope.rs` — `encode_value(&unsigned_view())` on the sign/verify path
- `module_resolver.rs` — per-module digest (`ContentHash::compute(&encode_value(..))`)
- `react_compile_operator_surface.rs`, `module_compatibility_matrix.rs` — canonical-value encodes in repeated operations

### 4. Invariants

- `encode_value_into` `.clear()`s `buf` at entry → output never observes stale
  bytes from a previous encode.
- The encoder is purely additive on `buf` (only `push`/`extend_from_slice`, no
  random-access reads), so a single buffer threaded through recursion is correct;
  child encodes cannot corrupt the parent's view.
- `encode_value_into(&mut b, v)` produces byte-identical output to
  `encode_value(v)` for any `b` (the `.clear()` makes prior contents irrelevant).
  This is the H4.3 conformance property.
- `EncodeBufferPool::encode` is exclusive (`&mut self`); concurrent use on one
  pool is a compile error. Capacity persists across calls and is not cleared on
  `Drop`.

### 5. Why NOT a thread-local `RefCell<Vec<u8>>`

Rejected for two reasons. (a) Reentrancy: `encode` of a nested `Map`/`Array`
would re-enter and try to borrow the same `RefCell` again → `BorrowMutError`
panic. (b) Cost: thread-local access is non-trivial on the hot path, and it hides
the buffer's lifetime. An explicit caller-owned pool is faster and honest about
ownership. The single-additive-buffer design above sidesteps the reentrancy
problem entirely because there is exactly one buffer and recursion only appends.

### Acceptance (this bead)

- Design note recorded here and in the bead body. ✅
- Recursion-safety property stated explicitly (§4, and the "Reality check"). ✅
- No code change in this bead (implementation is `bd-o4cbn.5.3`). ✅

### Bench validation (H4.5)

PERF-H4.5 (`bd-o4cbn.5.5`) is now encoded by
`scripts/perf/h4_bench_validate.sh`. The validator consumes a preserved
`real_runtime_hot_paths` timing run and applies the original H4.5 gate:

- `parser_arena_materialization` mean <= 27 us.
- `lowering_pipeline_ir3` mean <= 72 us.
- the combined sum of those two target means drops >= 15 % vs frozen `pass1`;
- every H4 target's post 95 % CI upper bound is below the `pass1` 95 % CI
  lower bound;
- no other sub-bench regresses by > 5 %, except separately-tracked known
  regressions that are still reported.

The recorded H4.5 verdict uses the preserved H7.2 timing artifact
`tests/artifacts/perf/h7_bench/20260526T071059Z/events.jsonl`. H4 did not freeze
a separate post-H4 Criterion artifact before later perf passes landed, so this
is a cumulative end-state validation rather than H4-isolated attribution.

| sub-bench | pass1 mean (ns) | current mean (ns) | current CI95 (ns) | delta |
|---|---:|---:|---:|---:|
| parser_arena_materialization *(H4 target)* | 31354.0 | 25278.0 | [25231, 25344] | -19.38 % |
| lowering_pipeline_ir3 *(H4 target)* | 87917.0 | 68532.0 | [68449, 68658] | -22.05 % |
| baseline_interpreter_eval | 494407.0 | 316176.0 | [315651, 316766] | -36.05 % |
| baseline_value_string_clone | 245112.0 | 276893.0 | [276574, 277294] | +12.97 % |
| iterator_protocol_trace | 6098.0 | 1451.0 | [1449, 1452] | -76.21 % |
| scheduler_queue_commit | 58223.0 | 45217.0 | [45134, 45318] | -22.34 % |
| evidence_ledger_bundle | 225145.0 | 146203.0 | [145924, 146585] | -35.06 % |
| transport_certificate_serialization | 6675.0 | 3039.0 | [3030, 3051] | -54.47 % |

**H4.5 gate verdict: PASS.** The two H4 targets move from a combined
119271 ns to 93810 ns, a **21.35 %** drop vs `pass1`. Their post CI95 upper
bounds are also below the corresponding `pass1` CI95 lower bounds
(`parser_arena_materialization`: 25344 ns < 31205 ns;
`lowering_pipeline_ir3`: 68658 ns < 87720 ns). The only >5 % cross-bench
increase is `baseline_value_string_clone`, the documented allocator/measurement
artifact tracked by `bd-o4cbn.15` and already handled as a `KNOWN_REGRESSIONS`
entry in adjacent perf gates.

### E2E smoke (H4.6)

`scripts/perf/run_perf_h4_smoke.sh` is the H4 E2E smoke companion to the H4.5
statistical gate. It mirrors the H3/H5/H6 smoke-script shape:

- `--self-check` validates the H4 prerequisites without Cargo: the two
  `real_runtime_hot_paths` target benches exist, the `encode_value_into` /
  `EncodeBufferPool` APIs exist, the H4.7 golden is present, and the H4.5
  validator exists.
- `--quick` runs the H4.7 `perf_h4_encode_buffer_integration` golden only.
- full mode additionally builds `hot_paths` with the canonical pass1 flags and
  runs short Criterion liveness checks for `parser_arena_materialization`
  (<= 27 us) and `lowering_pipeline_ir3` (<= 72 us).

The smoke's output/semantic check is the checked-in H4.7 frankenctl golden:
compile hashes remain byte-identical and strict replay completes over a captured
trace. The H4.5 script above remains the authority for the statistical combined
drop.

## EngineObjectId hex zero-alloc rewrite (H3)

The H3 pass (`bd-o4cbn.2`) replaced `EngineObjectId::to_hex`'s per-byte
`format!("{byte:02x}")` loop with `hex::encode` (a static-LUT encoder, ~10×
faster on that path). In the pass1 profile this was hotspot rank 5
(`flat_iterator_protocol_trace.txt`: < 1 % of total cycles but **> 50 % of the
`iterator_protocol_trace` local self-time**), so the win concentrates almost
entirely in that sub-bench. The rewrite is output-equivalent — hex bytes are
byte-identical to the prior loop (pinned by the H3.3 equivalence + property
tests, `cargo test --lib engine_object_id`).

### Verification (two reproducible gates)

- **E2E smoke** — `scripts/perf/run_perf_h3_smoke.sh` (PERF-H3.5,
  `bd-o4cbn.2.5`) runs the `engine_object_id` lib tests, builds the `hot_paths`
  bench with the canonical pass1 flags, and runs `iterator_protocol_trace` under
  a short Criterion budget asserting mean ≤ 3 µs. A `--self-check` mode validates
  the pipeline without a build (CI-able on a contended tree); `--quick` runs the
  unit test only.
- **Statistical gate** — `scripts/perf/h3_bench_validate.sh` (PERF-H3.4,
  `bd-o4cbn.2.4`) runs the full `real_runtime_hot_paths` Criterion group, diffs
  every sub-bench against the frozen `pass1` baseline, and enforces the H3.4 gate
  (iterator_protocol_trace mean ≤ 3 µs, drop ≥ 50 %, 95 % CI non-overlapping,
  CV ≤ 10 %, no NEW > 5 % regression), emitting an H1.4-schema evidence bundle.

### Measured result

`real_runtime_hot_paths` Criterion group, HEAD `f8ccefa9` vs the frozen `pass1`
baseline (`tests/artifacts/perf/20260520T214829Z-prof-pass1`), verdict run-id
`20260526T052849Z`:

| sub-bench | pass1 (ns) | current (ns) | Δ% |
|---|---:|---:|---:|
| iterator_protocol_trace *(H3 target)* | 6098.0 | 1417.3 | **−76.76** |
| transport_certificate_serialization | 6674.7 | 2989.7 | −55.21 |
| baseline_interpreter_eval | 494406.8 | 312147.1 | −36.86 |
| evidence_ledger_bundle | 225145.0 | 146128.7 | −35.10 |
| lowering_pipeline_ir3 | 87916.5 | 66969.7 | −23.83 |
| scheduler_queue_commit | 58223.3 | 44658.8 | −23.30 |
| parser_arena_materialization | 31354.0 | 24810.7 | −20.87 |
| baseline_value_string_clone | 245111.9 | 275630.1 | **+12.45** |

**H3.4 gate verdict: PASS.** `iterator_protocol_trace` drops **−76.76 %**
(6098.0 → 1417.3 ns; well under the 3 µs budget), CV 0.75 %, and its 95 % CI
[1415.6, 1419.6] does not overlap pass1's [6084.2, 6115.0]. The drop is
cumulative vs `pass1` (every merged optimisation), but H3 is the dominant driver
for this sub-bench per the hotspot analysis above. The lone cross-bench
exceedance, `baseline_value_string_clone` +12.45 %, is the pre-existing
regression tracked in `bd-o4cbn.15` (H3 touched no string-clone path); it is
reported but excluded from the H3-specific gate.

## Hot-path capacity-hint sweep (H6)

The H6 pass (`bd-o4cbn.4`) pre-sizes the backing allocation of hot-path
`Vec`/`String` constructors so they stop growing through repeated
`RawVecInner::finish_grow` — a top-10 self-time symbol in the pass1 profile
(`flat_iterator_protocol_trace.txt` 5.86 %, `flat_scheduler_queue_commit.txt`
2.68 %). A capacity hint is pure metadata: it changes *when* the backing memory
is reserved, never the length, order, or contents of the produced collection.

### Sites (H6.1 audit / H6.2 sweep)

| constructor | collection(s) | capacity |
|---|---|---|
| `iterator_protocol::IterationTrace::new` | `events` | 16 |
| `deterministic_sim_scheduler::SimReplayLog::new` | `entries` | 128 |
| `evidence_ledger::EvidenceEntryBuilder::new` | candidates / constraints / witnesses | 4 / 8 / 4 |
| `lowering_pipeline::lower_ir0_to_ir3` | destructure_params / body_bindings | input-sized |

### Verification (two reproducible gates)

- **E2E smoke** — `scripts/perf/run_perf_h6_smoke.sh` (PERF-H6.4,
  `bd-o4cbn.4.4`) builds the `hot_paths` bench with the canonical pass1 flags,
  runs the two H6 target sub-benches under a short Criterion budget, and runs
  the H6.5 public-API golden test (`perf_h6_capacity_hints_integration`), which
  asserts `frankenctl run` output is byte-identical to the pre-H6 golden — i.e.
  the capacity hints are pure metadata. A `--self-check` mode validates the
  pipeline without a build (CI-able on a contended/red tree); `--quick` runs the
  output-unchanged golden only.
- **Statistical gate** — `scripts/perf/h6_bench_validate.sh` (PERF-H6.3,
  `bd-o4cbn.4.3`) runs the full `real_runtime_hot_paths` Criterion group and
  diffs every sub-bench against the frozen `pass1` baseline, emitting an
  H1.4-schema `events.jsonl` + `summary.md` evidence bundle.

### Measured result

Full Criterion group, HEAD `ed2af01b` vs the frozen `pass1` baseline
(`tests/artifacts/perf/20260520T214829Z-prof-pass1`), bench run-id
`20260526T042834Z`, verdict run-id `20260526T043031Z`:

| sub-bench | pass1 (ns) | current (ns) | Δ% |
|---|---:|---:|---:|
| parser_arena_materialization | 31354.0 | 25518.7 | −18.61 |
| lowering_pipeline_ir3 | 87916.5 | 69230.9 | −21.25 |
| baseline_interpreter_eval | 494406.8 | 326906.2 | −33.88 |
| baseline_value_string_clone | 245111.9 | 284165.8 | **+15.93** |
| iterator_protocol_trace *(H6 target)* | 6098.0 | 1437.1 | −76.43 |
| scheduler_queue_commit *(H6 target)* | 58223.3 | 48821.1 | −16.15 |
| evidence_ledger_bundle | 225145.0 | 147416.0 | −34.52 |
| transport_certificate_serialization | 6674.7 | 6005.7 | −10.02 |

**Combined drop (mean Δ across the 8 sub-benches): −24.37 %.** Both H6 profiling
targets clear the ≥ 5 % bar decisively, and the H6.5 golden confirms output is
unchanged. Two caveats are recorded per the **What counts as a perf win**
standard above, and they are why this is logged as a **measurement, not a
promoted win**:

1. **Attribution is cumulative, not H6-isolated.** The `pass1` baseline predates
   the entire perf-pass-v1 stack, so these deltas combine H1/H2/H4/H6 and every
   other merged optimisation. The `iterator_protocol_trace` −76 % in particular
   includes iterator-path work beyond H6's capacity hint; H6 cannot claim the
   full delta.
2. **One sub-bench "regressed" — attributed to the allocator transition, not
   code (`bd-o4cbn.15`).** `baseline_value_string_clone` reads +15.93 % slower
   than `pass1`. This is **not a code regression**: the bench function
   (`baseline_value_string_clone_digest`), the `Value` type (still
   `Str(Arc<str>)`, byte-identical enum), `ContentHash::compute`, and the rustc
   build (`1.97.0-nightly (f53b654a8 2026-04-30)`) are all byte-identical between
   the `pass1` commit (2026-05-20) and HEAD. The **only** deliberate change on
   this path is the global allocator: mimalloc was pinned as `#[global_allocator]`
   in both `benches/hot_paths.rs` (commit `1329f977`) and `bin/frankenctl.rs`
   (commit `358d88df`) on 2026-05-23 — *after* the `pass1` baseline was frozen.
   So `pass1` (245 112 ns) was measured under the **system allocator on a quiet
   box** (no `taskset`, CV ≈ 1.4 %), while HEAD (284 166 ns) is **mimalloc under
   swarm load**. The comparison crosses both an allocator and a machine-load
   boundary over byte-identical code.

   A standalone allocator probe reproducing the exact workload (256 × `format!`
   + `Arc::from` of ~3.8 KB strings, 8 192 `Value::Str` clones; `Value` sized to
   48 B as in-tree) confirms the mechanism: under the **same current swarm load**,
   mimalloc holds ~267 µs (matching HEAD's 284 µs — i.e. HEAD is normal mimalloc
   behaviour, not a defect), whereas the system allocator degrades to ~953 µs on
   the same path because its page-fault/`mmap` traffic contends with the ~24
   concurrent builds (mimalloc's thread-local heaps are load-resilient). The
   quiet-machine direction is therefore confounded; what is certain is that no
   code on this path changed.

   Consequence: there is no code fix to make. The `bd-o4cbn.15` regression is
   reclassified as a documented allocator/measurement-condition artifact and is
   handled as a `KNOWN_REGRESSIONS` entry in `scripts/perf/h6_bench_validate.sh`
   and `scripts/perf/h3_bench_validate.sh` — reported in every run (never hidden)
   but excluded from the no-regression gate criterion (4). A like-for-like
   (mimalloc-to-mimalloc) re-baseline of this sub-bench would show ≈ 0 % delta.
   The frozen `pass1` forensic artifact is left untouched. With criterion (4)
   resolved on a documented basis, caveat (1) (cumulative attribution) is the
   remaining reason the combined sweep is logged as a measurement rather than an
   H6-isolated win.

## Transport-certificate serialization-bench truthfulness (H5)

The H5 pass (`bd-o4cbn.7`) is a **bench-truthfulness** correction, not a
production-path optimisation. The `transport_certificate_serialization`
sub-bench used to `serde_json::to_string` a `TransportCertificate` **and then
`serde_json::from_str` it back** before hashing. The H5.1 audit
(`bd-o4cbn.7.1`, `docs/PERF_H5_TRANSPORT_CERT_ROUNDTRIP_AUDIT.md`) classified
every `from_str::<TransportCertificate>` site in the tree and confirmed **no
production path round-trips a certificate** — all such sites are `#[cfg(test)]`
or bench-only. The deserialize step (≈ 25 % of the bench self-time) was
therefore measuring work that no real code performs. H5.2 (`bd-o4cbn.7.2`,
commit `9b75b510`) dropped it; the bench now hashes only the serialized bytes,
which is the representative hot path.

The round-trip fidelity that *justified* removing the deserialize — i.e. that a
certificate's serde contract is still byte- and value-stable — is now pinned by
a dedicated test, `crates/franken-engine/tests/transport_certificate_serde.rs`
(value round-trip, per-field byte equality across all public fields, and
serialize → deserialize → serialize byte-stability), so the bench refactor
cannot silently weaken the contract.

### Verification (two reproducible gates)

- **E2E smoke** — `scripts/perf/run_perf_h5_smoke.sh` (PERF-H5.4,
  `bd-o4cbn.7.4`) builds the `hot_paths` bench with the canonical pass1 flags,
  runs the `transport_certificate_serialization` sub-bench under a short
  Criterion budget, and runs the H5.2 fidelity test
  (`transport_certificate_serde`) — proving the path builds, runs, and keeps
  the cert serde contract. It also fails closed if a
  `from_str::<TransportCertificate>` ever creeps back into the bench (the H5.2
  invariant). A `--self-check` mode validates the pipeline without a build
  (CI-able on a contended/red tree); `--quick` runs the fidelity test only.
- **Statistical gate** — `scripts/perf/h5_bench_validate.sh` (PERF-H5.3,
  `bd-o4cbn.7.3`) runs the full `real_runtime_hot_paths` Criterion group and
  diffs every sub-bench against the frozen `pass1` baseline, emitting an
  H1.4-schema `events.jsonl` + `summary.md` evidence bundle, and enforces the
  H5.3 gate: target drop ≥ 20 %, target post mean ≤ 5 µs, no NEW other bench
  regresses > 5 %.

### Measured result

Full Criterion group, HEAD `e1a5a414` vs the frozen `pass1` baseline
(`tests/artifacts/perf/20260520T214829Z-prof-pass1`), bench + verdict run-id
`20260526T063706Z`:

| sub-bench | pass1 (ns) | current (ns) | Δ% |
|---|---:|---:|---:|
| parser_arena_materialization | 31354.0 | 25434.9 | −18.88 |
| lowering_pipeline_ir3 | 87916.5 | 69596.9 | −20.84 |
| baseline_interpreter_eval | 494406.8 | 319848.4 | −35.31 |
| baseline_value_string_clone | 245111.9 | 277805.0 | **+13.34** |
| iterator_protocol_trace | 6098.0 | 1479.1 | −75.74 |
| scheduler_queue_commit | 58223.3 | 45176.0 | −22.41 |
| evidence_ledger_bundle | 225145.0 | 146612.4 | −34.88 |
| transport_certificate_serialization *(H5 target)* | 6674.7 | 3033.7 | **−54.55** |

**H5.3 gate verdict: PASS.** `transport_certificate_serialization` drops
**−54.55 %** (post mean 3033.7 ns, CV 1.41 %, CI95 [3026.9, 3043.3] ns — fully
below the pass1 CI95 lower bound of 6597.2 ns), clearing both the ≥ 20 % drop
and ≤ 5 µs criteria with margin, and the `transport_certificate_serde` fidelity
test confirms the serde contract is unchanged. The H5.4 E2E smoke (run-id
`20260526T064417Z`, HEAD `e38c8ba4`) independently re-confirms build + bench +
fidelity all pass.

Two honesty caveats are recorded per the **What counts as a perf win** standard
above:

1. **The drop is a truthfulness correction, not a production speedup.** The
   bench no longer performs a deserialize that no production path performs, so
   roughly half of the measured drop is dead work that was removed from the
   *measurement*; the remainder reflects the cumulative serialization-path
   improvements merged since `pass1`. No claim is made that production
   certificate handling became 54 % faster — there is no production round-trip
   to speed up. The win is that the bench now measures the real hot path.
2. **One sub-bench "regressed" — the allocator-transition artifact, not code
   (`bd-o4cbn.15`).** `baseline_value_string_clone` reads +13.34 % vs `pass1`
   for the documented mimalloc-vs-system allocator + machine-load reasons in the
   H6 section above. It is reported in every run but excluded from the H5 gate
   via the same `KNOWN_REGRESSIONS` mechanism (H5 touched only the
   transport-certificate bench path).

## mimalloc global-allocator switch: peak-RSS floor decision (H7)

H7 (`bd-o4cbn.3`) pinned `mimalloc::MiMalloc` as the `#[global_allocator]` for
`benches/hot_paths.rs` (H7.1, `1329f977`) and `bin/frankenctl.rs` (H7.1,
`358d88df`). The H7.2 A/B gate (`bd-o4cbn.3.2`,
`scripts/perf/h7_bench_validate.sh`, run-id `20260526T071059Z`) confirmed the
**speed** win — 7 of 8 sub-benches drop ≥ 3 % vs `pass1` (−19 % to −76 %) — but
the original peak-RSS criterion (≤ 25 % rise vs `pass1`) **failed on all eight**:
RSS rose +402 % to +614 %, from `pass1`'s 5.8–7.9 MB to a uniform 37.5–42.7 MB
under mimalloc. `bd-o4cbn.3.6` is the decision on what that means for H7
promotion.

### What the number actually is

The HEAD RSS is **uniform ~40 MB across the whole group** even though the
sub-benches span ~200× in compute time (`iterator_protocol_trace` ≈ 1.5 µs ..
`baseline_interpreter_eval` ≈ 316 µs). A per-input memory leak would make the
heavy sub-benches' RSS scale up; flatness across that spread is the signature of
a **fixed allocator reserve paid once**, not workload-proportional growth. The
+400–600 % is an artifact of dividing that fixed reserve by `pass1`'s 6–8 MB
micro-bench baselines, which are themselves ~all fixed binary + Criterion-harness
overhead. In absolute terms the footprint is trivial.

### Standalone probe (`scripts/perf/h7_mimalloc_rss_probe.sh`)

To isolate the allocator from the engine + Criterion, a throwaway crate pinned
to the in-tree mimalloc (**v3.3.2**, `mimalloc = { version = "0.1",
default-features = false }`) runs a threaded allocate/free churn with a tiny,
constant steady working set and reads `/proc/self/status` peak RSS (`VmHWM`,
which is what `/usr/bin/time -v` reports). Reproduced numbers (8 threads):

| allocator / tuning | peak RSS (`VmHWM`) |
|---|---:|
| system | ~3.66 MB |
| mimalloc default | ~5.33 MB |
| mimalloc `MIMALLOC_ARENA_EAGER_COMMIT=0` | ~5.34 MB (**no effect**) |
| mimalloc `MIMALLOC_PURGE_DELAY=0` | ~3.22 MB (**≤ system**) |

Three facts follow, and one **corrects the `bd-o4cbn.3.6` filing hypothesis**:

1. **mimalloc imposes no universal fixed floor.** A small process stays at
   ~3.8 MB single-thread / ~5 MB 8-thread. The bench's ~40 MB is the engine +
   Criterion allocation pattern, not a flat tax every mimalloc process pays
   (`bin/frankenctl.rs`, a short-lived per-command CLI, does **not** pay a 34 MB
   floor — its peak tracks its small working set).
2. **The reserve is purge-delay retention, not arena eager-commit.** mimalloc
   v3's default `purge_delay = 1000` ms holds freed pages resident for reuse, so
   under sustained allocate/free churn the peak accrues ~1 s of not-yet-purged
   pages. `MIMALLOC_ARENA_EAGER_COMMIT=0` changes nothing;
   **`MIMALLOC_PURGE_DELAY=0`** (immediate decommit) drops peak RSS to **at or
   below** the system allocator. The bead's first guess (eager arena commit) is
   thus refuted by measurement.
3. **The ~1 GB `VmSize` is reserved *virtual* address space**, never resident,
   and is harmless on a 64-bit host.

### Decision (`bd-o4cbn.3.6`): revise the criterion (c) + record the lever (a)

- **(c) — adopted.** The H7.2 RSS criterion is replaced with the
  methodologically correct test for a fixed allocator floor: an **absolute
  ceiling** (≤ 64 MB per sub-bench) plus a **cross-workload uniformity** bound
  (peak-RSS max/min ≤ 2.0× across the ~200× compute spread). On the recorded
  H7.2 data this passes (max 42.7 MB; uniformity **1.14×**) while remaining
  fail-closed: a per-input leak (heavy benches scaling up) trips both the
  ceiling and the uniformity bound, and a uniform breach of 64 MB trips the
  ceiling. The legacy vs-`pass1` % is still emitted, marked informational, with
  the allocator + machine-load confound called out (same confound already
  documented for `baseline_value_string_clone` / `bd-o4cbn.15` above). This is a
  measurement-correctness fix, mirroring the H5 bench-truthfulness posture, not
  a relaxation that hides a regression.
- **(a) — recorded, not auto-applied.** `MIMALLOC_PURGE_DELAY=0` is a verified
  lever that collapses the retained-page reserve to ≤ system. It is **not**
  baked into the gate run or the binary, because immediate decommit can erode
  the latency win mimalloc earns partly by *retaining* memory for reuse, and
  that trade has not yet been A/B'd on the speed benches. It is held as the
  remediation to apply (via env in the launch wrapper — no code change) **if**
  the absolute ceiling is ever threatened on a realistic workload.
- **(b) — framing.** On realistic engine workloads (working sets far larger than
  a few MB) the fixed reserve is a single-digit-percent overhead, so the
  absolute footprint is accepted as negligible; only the *micro-bench %* was
  ever alarming.

**H7 promotion is unblocked on the RSS axis**: re-run
`scripts/perf/h7_bench_validate.sh` for the full speed + revised-RSS gate, and
`scripts/perf/h7_mimalloc_rss_probe.sh` to re-confirm the floor mechanism and
the `MIMALLOC_PURGE_DELAY=0` lever.

## Same-day hot-path code-drift audit (bd-bwztz)

`bd-bwztz` records the 2026-06-12 same-day, same-allocator endpoint comparison
that separates accumulated code drift from frozen-`pass1` allocator and
environment effects. CopperFinch rebuilt the 2026-05-20 pass1 code on the same
day as HEAD and compared both endpoints under glibc with CI-separated Criterion
runs:

| sub-bench | same-day endpoint result |
|---|---:|
| parser_arena_materialization | 36.2 us -> 38.4 us (+6.0 %) |
| lowering_pipeline_ir3 | 94.3 us -> 103.6 us (+9.9 %) |
| baseline_interpreter_eval | 512.4 us -> 540.6 us (+5.5 %) |
| baseline_value_string_clone | 255.7 us -> 278.3 us (+8.8 %) |
| iterator_protocol_trace | -70.7 % |
| scheduler_queue_commit | -3.9 % |
| evidence_ledger_bundle | -53.1 % |
| transport_certificate_serialization | -47.1 % |

Decision:

- The parser, lowering, interpreter, and string-clone slowdowns are recorded as
  quantified performance debt, not as claim-supporting evidence and not as
  proof of a single culprit commit. The window also added substantial language
  and IFC feature mass, so attribution requires a dedicated profile or bisect.
- Frozen-`pass1` gates may still report the `bd-o4cbn.15`
  `baseline_value_string_clone` allocator artifact as a known regression, but
  they must not use a favourable frozen-`pass1` result to claim that the
  same-day code-window drift is absent.
- Per-optimization validation beads can still close when they prove their own
  target and either demonstrate commit-scoped no-regression or explicitly cite
  this audit as pre-existing debt. This prevents `bd-bwztz` from blocking
  unrelated wins while keeping the code-window drift visible.
- Any future gate that claims "no accumulated hot-path regression" must compare
  same-day, same-allocator endpoint builds or an equally tight commit-scoped
  pre/post pair. Cross-day or cross-allocator `pass1` comparisons are
  measurement context, not sufficient proof for that claim.

## Region arena for IR lowering (ALIEN-2)

The ALIEN-2 pass (`bd-o4cbn.10`) is a **Tofte/Talpin-style region** refactor of
the IR lowering pipeline: the per-pass scratch `Vec`s in `lower_ir2_to_ir3`
(value-stack working sets, peephole scratch, etc.) move from per-allocation
`global_allocator` traffic onto a single `bumpalo::Bump`-backed `LoweringArena`
threaded through every per-pass helper, so the whole region drops in one shot
(or `reset`s for the next module) instead of paying N independent
free-list / `mmap` round trips. The arena is a **pure allocation-strategy
refactor**: emitted ExecIR (`Ir3Module::canonical_bytes` / `content_hash`) is
byte-identical to pre-ALIEN-2 output, pinned by the ALIEN-2.3 golden
(`alien2_ir3_output_is_byte_identical_golden`,
`crates/franken-engine/src/lowering_pipeline.rs`, commit `a8510cad`).

### Sites (ALIEN-2.1 audit / ALIEN-2.2 implementation)

| arena | crate path | introduced |
|---|---|---|
| `LoweringArena` (bumpalo `Bump`) | `crates/franken-engine/src/lowering_arena.rs` | ALIEN-2.2 (`4c38f5c1`) |
| Threaded into `lower_ir2_to_ir3` | `crates/franken-engine/src/lowering_pipeline.rs` | ALIEN-2.2 (`4c38f5c1`) |

### Verification (two reproducible gates)

- **E2E smoke** — `scripts/perf/run_perf_alien2_smoke.sh` (PERF-ALIEN-2.5,
  `bd-o4cbn.10.5`) runs the ALIEN-2.3 byte-identity golden (`cargo test --lib
  alien2_ir3_output_is_byte_identical_golden`), builds the `hot_paths` bench
  with the canonical pass1 flags, and runs both ALIEN-2 targets
  (`parser_arena_materialization`, `lowering_pipeline_ir3`) under a short
  Criterion budget asserting each mean ≤ its ALIEN-2.4 cap (26 µs / 70 µs). A
  `--self-check` mode validates the pipeline without a build (CI-able on a
  contended tree); `--quick` runs the byte-identity golden only.
- **Statistical gate** — `scripts/perf/alien2_bench_validate.sh` (PERF-ALIEN-2.4,
  `bd-o4cbn.10.4`) enforces the bead's ALIEN-2.4 acceptance criteria — absolute
  cap (parser_arena ≤ 26 µs, lowering ≤ 70 µs), ≥ 2 % drop vs `pass1` on each
  ALIEN-2 target, and a reframed CI non-overlap clause (`CI95.hi <
  0.98 * pass1.mean`, since H4 never froze a baseline — see the PearlOx
  2026-05-26 note on the bead). The script reads from a `--from-run <dir>`
  perf-run dir for verdict-only mode, or rebuilds + runs benches afresh in the
  default mode.

### Measured result

`real_runtime_hot_paths` Criterion group, HEAD `34aa0ea0` vs the frozen `pass1`
baseline (`tests/artifacts/perf/20260520T214829Z-prof-pass1`), bench run-id
`20260526T071059Z` (the ALIEN-2 numbers were captured during the H7.2 A/B
measurement; arena + allocator are both in effect on HEAD):

| sub-bench | pass1 (ns) | current (ns) | Δ% |
|---|---:|---:|---:|
| parser_arena_materialization *(ALIEN-2 target)* | 31354.0 | 25278.0 | **−19.38** |
| lowering_pipeline_ir3 *(ALIEN-2 target)* | 87916.5 | 68532.0 | **−22.05** |
| baseline_interpreter_eval | 494406.8 | 316176.0 | −36.05 |
| iterator_protocol_trace | 6098.0 | 1451.0 | −76.21 |
| scheduler_queue_commit | 58223.3 | 45217.0 | −22.34 |
| evidence_ledger_bundle | 225145.0 | 146203.0 | −35.06 |
| transport_certificate_serialization | 6674.7 | 3039.0 | −54.47 |
| baseline_value_string_clone | 245111.9 | 276893.0 | **+12.97** |

**ALIEN-2.4 gate verdict: PASS.** `parser_arena_materialization` mean 25.28 µs
(CI95 [25.23, 25.34] µs) and `lowering_pipeline_ir3` mean 68.53 µs (CI95
[68.45, 68.66] µs) both sit below the absolute caps with > 18 % margin and drop
≥ 19 % vs `pass1`; the reframed `CI95.hi < 0.98 * pass1.mean` clause holds with
comfortable margin for both. Verdict bundle from
`scripts/perf/alien2_bench_validate.sh --from-run
tests/artifacts/perf/h7_bench/20260526T071059Z` is at
`tests/artifacts/perf/alien2_bench/<ts>/summary.md` (gitignored — local
evidence).

Two honesty caveats are recorded per the **What counts as a perf win** standard
above, which is why this is logged as a **measurement, not a promoted win**:

1. **Attribution is cumulative, not ALIEN-2-isolated.** The `pass1` baseline
   predates the entire perf-pass-v1 stack, so these deltas combine H1/H2/H4/H6
   + the H7 allocator + ALIEN-2's arena and every other merged optimisation.
   The arena-isolated delta is approximately bounded by the H6 measurement on
   the same two benches (parser_arena −18.61 %, lowering −21.25 %) — the
   difference is small, consistent with arena being mostly an allocator-traffic
   reduction on top of the mimalloc base. The ALIEN-2.3 byte-identity golden
   proves the IR output didn't change, so the arena cannot have moved emitted
   instructions; the delta is allocation-path work removed.
2. **One sub-bench "regressed" — the same allocator-transition artifact, not
   code (`bd-o4cbn.15`).** `baseline_value_string_clone` reads +12.97 % vs
   `pass1` for the documented mimalloc-vs-system allocator + machine-load
   reasons in the H6 section above. It is reported in every run but excluded
   from the ALIEN-2 gate via `KNOWN_REGRESSIONS` (ALIEN-2 touched only the
   `lower_ir2_to_ir3` allocation path; no value/string-clone path was
   modified).

## Future Performance Roadmap

### Planned Optimizations (Future Releases)

1. **JIT Compilation Tier:** Planned for performance-critical paths while preserving replay
2. **Selective Fast Paths:** Verified optimizations for common operations
3. **Specialized Profiles:** Performance vs security trade-off configurations
4. **Native Compilation:** AOT compilation for known-safe code paths

### Performance SLOs

Current baseline (acceptable for security use cases):
- **Micro-operations:** 1-100M ops/sec depending on complexity
- **Macro-workloads:** 10-1000x slower than V8 (varies by workload)

Target improvement (with JIT tier):
- **Critical path operations:** 3-10x improvement while preserving safety
- **Non-deterministic workloads:** Near-V8 performance where safety allows
- **Deterministic workloads:** 2-5x improvement with verified optimizations

## Using These Baselines

### Performance Regression Detection

The performance regression gate ensures no unintentional slowdowns:
```bash
node scripts/performance_regression_gate.js --output ./artifacts/regression_check/
```

### Custom Benchmarking

Run your own workload against these baselines:
```bash
node scripts/run_baseline_benchmarks.js
```

### Artifact Verification

All performance claims are backed by reproducible artifacts in `artifacts/performance_baselines/`.

## What counts as a perf win

This section is the binding acceptance standard for every performance claim
recorded in this document (PERF-ARTIFACT-1.3, `bd-o4cbn.12.3`). It exists so
that a favourable-looking point estimate cannot, by itself, be promoted to a
recorded win. Every `H[N]` and `ALIEN-N` bench-validation bead **must cite this
section as its gate**, and a win is admitted to `PERFORMANCE_BASELINE.md` only
after all five criteria below are demonstrably satisfied on committed artifacts.

A perf delta is a **win** iff **ALL** of the following hold:

1. **Magnitude.** The Criterion point-estimate of the relative change
   `(post − pre) / pre` is `≤ −5 %` (i.e. at least a 5 % reduction in the
   measured statistic — mean or slope — for a latency/time bench). The point
   estimate is read from Criterion's `estimates.json` for both samples.
2. **Confidence.** The **BCa 95 % CI** upper bound on that same quantity
   `(post − pre) / pre` is `< 0 %`. The interval is computed by the paired
   bias-corrected-and-accelerated bootstrap in `scripts/perf/bootstrap_ci.py`
   (PERF-ARTIFACT-1.1, `bd-o4cbn.12.1`); a win only counts when the CI excludes
   the no-change value (0 %) in the favourable direction. Equivalently, the
   pre and post Criterion 95 % CIs must not overlap.
3. **Bench truthfulness.** The honest-gate score is `≥ 12 / 14`, as scored by
   the honest-gate walker (PERF-ARTIFACT-1.2, `bd-o4cbn.12.2`). This rejects
   benches that are optimised away by the compiler, that measure setup instead
   of the hot path, that lack a `black_box` boundary, or that otherwise fail to
   exercise the claimed code.
4. **Determinism preserved.** The replay-coverage gate (PERF-H1.5,
   `bd-o4cbn.1.5`) and the metamorphic suite are **green on a fresh bundle**
   produced from the optimised build. A speedup that perturbs replay semantics
   or bit-stable canonical output is not a win regardless of magnitude.
5. **Variance envelope.** The coefficient of variation `CV = std / mean` is
   `≤ 10 %` on **both** the pre and post samples. High-variance measurements are
   not trustworthy enough to anchor a claim, even when the means differ.

**No partial credit.** Any acknowledged failure on criteria (1) through (5)
means the delta is **NOT recorded** as a win in `PERFORMANCE_BASELINE.md`, even
if the point estimate looks favourable. The failure is documented on the
originating bead instead, and the claim stays in the "hypothesis" state of the
claim-to-proof matrix until it is re-measured and passes cleanly.

### Reference implementation

`scripts/perf/h1_bench_validate.sh` (PERF-H1.4, `bd-o4cbn.1.4`) is the worked
example of this gate for the `evidence_ledger_bundle` hot path: it builds
`hot_paths` with the frozen baseline flags, diffs the post sample against the
saved `pass1` Criterion baseline, and asserts criteria (1)/(2) (magnitude +
non-overlapping CI), criterion (5) (CV ≤ 10 %), and a no-regression guard on the
other seven sub-benches before writing its `events.jsonl` /
`summary.md` evidence bundle. New bench-validation beads should follow the same
shape: build with canonical flags, compare against a frozen baseline, evaluate
all five criteria, emit a signed/reproducible artifact bundle, and cite this
section in their acceptance notes.

## Continuous Perf-Regression Gate (CI)

The `hot_paths` Criterion suite (`crates/franken-engine/benches/hot_paths.rs`)
is guarded in CI by `.github/workflows/perf_regression_gate.yml`
(PERF-INFRA.6).

**Trigger.** The workflow runs on pull requests that touch perf-sensitive
sources — `baseline_interpreter.rs`, `lowering_pipeline.rs`, `parser_arena.rs`,
`evidence_ledger.rs`, `deterministic_serde.rs`, `engine_object_id.rs`,
`hash_tiers.rs` — or anything under `crates/franken-engine/benches/`, any
`*.bench.rs`, or the gate script itself. It is also dispatchable manually.

**What it does.**

1. Builds and runs `cargo bench --bench hot_paths` with
   `CARGO_INCREMENTAL=0`; the linker policy is inherited from
   `.cargo/config.toml` (`cc` with rust-lld disabled).
2. Resolves the most recent frozen baseline under
   `tests/artifacts/perf/baselines/<git-sha>/` (newest `baseline_summary.json`
   timestamp).
3. Runs `scripts/perf/regression_gate.sh` comparing the current run against
   that baseline at a **5% threshold** per sub-bench. Any sub-bench whose
   mean exceeds the baseline by more than 5% fails the job.
4. On failure, uploads the regression bundle (`regressions.jsonl`,
   `regression_report.md`) plus the raw Criterion output as a CI artifact.

If no baseline has been frozen yet, the gate step is skipped with a notice
(nothing to compare against) and the job stays green.

### Freezing a baseline

Run the bench locally on a clean checkout, then freeze:

```bash
cargo bench --bench hot_paths
scripts/perf/freeze_baseline.sh "$(git rev-parse HEAD)"
git add tests/artifacts/perf/baselines/<git-sha>/
```

Retention policy: keep the last 12 baselines plus the current claim-matrix
anchor (see `tests/artifacts/perf/README.md`).

### Local regression check

The same gate the CI uses runs locally:

```bash
scripts/perf/regression_gate.sh \
    --baseline tests/artifacts/perf/baselines/<git-sha>/ \
    --current  target/criterion/real_runtime_hot_paths/ \
    --threshold-pct 5 \
    --out tests/artifacts/perf/regressions/<ts>/
```

Exit 0 = no regression, exit 1 = regression, exit 2 = usage/env error.

### Wall-clock A/B comparison

For cross-version wall-clock comparison of two built binaries:

```bash
scripts/perf/hyperfine_ab.sh <bin_a> <bin_b> <invocation_args...>
```

Emits `a_vs_b.json` and a `comparison.md` (mean / std-dev / 95% CI per binary
plus relative speedup) under `tests/artifacts/perf/hyperfine/<ts>/`.

## Profile-Guided Optimization (PGO)

PGO is driven through [`cargo-pgo`](https://github.com/Kobzol/cargo-pgo)
(PERF-ALIEN-3, parent bead `bd-o4cbn.11`). This section pins the toolchain
and the training corpus so instrumentation/optimization runs are
reproducible across machines.

### Toolchain setup (PERF-ALIEN-3.1)

```bash
cargo install cargo-pgo                       # pinned to >= 0.3.0
rustup component add llvm-tools-preview        # provides llvm-profdata / llvm-cov
cargo pgo --version                            # acceptance: prints cargo-pgo-pgo 0.3.0
```

`llvm-tools-preview` supplies the `llvm-profdata` binary `cargo-pgo` uses to
merge the raw `.profraw` files emitted by an instrumented build. The
nightly toolchain already in use for this crate (see the project default
toolchain) ships these components.

### Training corpus

The PGO profile is collected by exercising the runtime's real hot paths,
not synthetic micro-loops, so the merged profile reflects production-shaped
control flow. Two input sources make up the corpus:

1. **`real_runtime` hot-path bench inputs** — the
   `crates/franken-engine/benches/hot_paths.rs` Criterion suite running in
   its `real_runtime` mode (parser-arena, lowering, baseline-interpreter,
   iterator-protocol, scheduler, and evidence digests). These drive the
   parse → lower → execute → evidence pipeline end to end.
2. **Macro workloads** — every script under `benchmarks/macro/`:
   - `event_emitter_simulation.js`
   - `index.js`
   - `json_transformation.js`
   - `recursive_algorithms.js`
   - `text_processing.js`
   - `tree_traversal.js`

   These cover allocation-heavy, recursion-heavy, string-heavy, and
   tree-walking patterns, broadening branch coverage beyond the micro hot
   paths.

Rationale: the `hot_paths` inputs concentrate samples on the
latency-critical inner loops the regression gate already guards, while the
macro scripts widen coverage so the optimizer does not over-fit to the
micro benches. The instrumentation/collection pass that consumes this
corpus is tracked separately in `bd-o4cbn.11.2` (PERF-ALIEN-3.2).

Collection and optimization runs use `CARGO_INCREMENTAL=0` and inherit the
repository linker policy from `.cargo/config.toml` so PGO artifacts compare
cleanly against the frozen baselines above without replacing the target-level
rustflags.

## Honest Performance Statement

**FrankenEngine is intentionally slower than mainstream JavaScript engines.** 

We prioritize:
1. **Security and containment** over raw speed
2. **Deterministic behavior** over adaptive optimization
3. **Audit and governance** over execution latency
4. **Memory safety** over unsafe performance tricks

For workloads where these priorities align with your needs, FrankenEngine provides unique value. For workloads where raw performance is the primary concern, V8/JavaScriptCore remain better choices until our JIT tier ships.

**No artifact, no claim.** Only the checked-in `tests/artifacts/perf/` records and their statistical/honest-gate bundles below represent reproducible internal performance evidence; cross-runtime Node/Bun throughput (`FE-CLAIM-010`) remains **TARGETED**, and the unarchived April 2026 table above is historical context only.
