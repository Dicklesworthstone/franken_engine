# Conformal Calibration Drift Operator Surface

Operator runbook for inspecting Track GG sequential-validity conformal
calibration drift warnings, enforcing safe-mode fallback, and deciding when to
hold warm-up versus retrain or quarantine the calibration window.

## Bead and Engine Anchors

- Track parent: **`bd-cixqu.33`** (Track GG — Sequential-validity conformal
  calibration on the guardplane).
- This runbook and CLI surface: **`bd-cixqu.33.5`** (GG.5 operator surface).
- Substrate & freshness gate: `crates/franken-engine/src/conformal_calibration.rs`
  (GG.1 `ConformalCalibrator`, `calibrate_over_ledger`; GG.2 `CalibrationFreshnessPolicy`,
  `ConformalCalibrator::gate`).
- Split-independence gate: `crates/franken-engine/src/conformal_split_independence.rs`
  (GG.4 `SplitProvenance`, `verify_split_independence`, `gate_publish`).
- Sequential e-process monitor: `crates/franken-engine/src/runtime_decision_theory.rs`
  (`ConformalCalibrator`, `CalibrationStatus`, CEI-E.1 fail-closed warm-up).
- Operator evaluator & panel view: `crates/franken-engine/src/conformal_calibration_operator.rs`
  (`assess_conformal_drift`, `ConformalDriftPanelView`, `verify_track_gg_invariants`).
- Fuzz target: `crates/franken-engine/fuzz/fuzz_targets/conformal_calibration.rs`
  (GG.3 `bd-cixqu.33.3`).

## Running the Shipped CLI

```bash
# Evaluate a calibration snapshot and emit the full content-addressed JSON report
frankenctl runtime conformal-drift --input snapshot.json

# Print a plain-English operator triage summary and persist the JSON report
frankenctl runtime conformal-drift --input snapshot.json \
    --summary \
    --output artifacts/conformal_drift/report.json
```

### Exit Codes (Fail-Closed)

| Exit code | `action` | Guardplane posture |
|---|---|---|
| `0` | `continue_certified` | Fresh, disjoint held-out split, non-saturated order statistic, sequential coverage `>= 1 - α`, and e-value below Ville's stopping threshold. Guardplane may publish `certified_bound`. |
| `2` | `hold_warmup_safe_mode` | Guardplane **must** hold safe-mode evidence-only (no confidence bound). Do **not** purge the calibration window; accumulate more held-out observations. |
| `2` | `retrain_calibration` | Guardplane **must** hold safe-mode evidence-only. Purge the drifted/stale window and retrain on fresh held-out observations at `decision_epoch`. |
| `2` | `quarantine_split_leakage` | Highest severity. Guardplane **must** halt confidence claims, purge the contaminated calibration window, and audit the causal split boundary before retraining. |
| `1` | CLI / input validation error | Malformed snapshot JSON, invalid `α ∉ (0, 1)`, invalid threshold, or I/O error. |

## How to Interpret Calibration-Drift Warnings

Warnings carry stable diagnostic codes (`FE-GG-DRIFT-0001` through `FE-GG-DRIFT-0007`),
exact observed vs. threshold quantities in integer millionths (`1_000_000 = 1.0`),
and an actionable `operator_action`.

| Code | Severity | Meaning | Retrain? |
|---|---|---|---|
| `FE-GG-DRIFT-0001` | `critical` | **Split leakage** (`overlap > 0` between `calibration_digests` and `test_digests`). The bound saw its own answer, so `1 - α` coverage is mathematically invalid. | **Emergency purge + audit**, then collect a strictly disjoint held-out sample. |
| `FE-GG-DRIFT-0002` | `critical` | **Stale calibration window** (`decision_epoch - calibration_epoch > max_staleness_epochs`). Exchangeability across epochs can no longer be assumed. | **Yes — immediate retrain** at `decision_epoch` (`must_purge_existing_calibration = true`). |
| `FE-GG-DRIFT-0003` | `critical` | **Ville e-value crossed** (`e_value_millionths >= ceil(1 / α)` in millionths, e.g. `20_000_000` at `α = 0.05`, `10_000_000` at `α = 0.10`). Anytime-valid test rejected the coverage null hypothesis, even if cumulative average coverage still looks above `1 - α`. | **Yes — immediate retrain** and reset the sequential e-process on fresh post-shift data. |
| `FE-GG-DRIFT-0004` | `critical` | **Consecutive miscoverage streak** reached `max_consecutive_violations` (after warm-up). Signals abrupt regime shift or model failure. | **Yes — immediate retrain** after inspecting the shift trigger. |
| `FE-GG-DRIFT-0005` | `critical` | **Empirical coverage below target** (`covered / total < 1 - α`, `CalibrationStatus::OutOfTolerance`). | **Yes — immediate retrain** with fresh held-out observations. |
| `FE-GG-DRIFT-0006` | `warning` | **Warm-up / saturated bound / missing provenance** (`n < min_calibration_size`, `ceil((n+1)(1-α)) > n`, empty calibration/test digests, or sequential `InsufficientData`). | **No — hold safe-mode** and accumulate `additional_samples_needed` held-out observations. Do **not** purge valid warm-up data. |
| `FE-GG-DRIFT-0007` | `info` | **Proactive advisory watermark** (`lag >= staleness_advisory_pct%` of `max_staleness_epochs`, or `e_value >= e_value_advisory_pct%` of Ville threshold) while still `continue_certified`. | **Scheduled** — stage a fresh held-out window before hitting the hard cliff. |

## Exact Mathematical Rules: When to Retrain vs. Hold Warm-Up

1. **Minimum non-saturated calibration size**:
   The split-conformal quantile rank `k = ceil((n + 1)(1 - α))` is certifiable
   (`k <= n`) if and only if:
   ```text
   n >= min_certifiable_sample_size(α) = ceil((1 - α) / α)
   ```
   Concrete values:
   - `α = 0.10` (90% coverage) → `n >= 9`
   - `α = 0.05` (95% coverage) → `n >= 19`
   - `α = 0.01` (99% coverage) → `n >= 99`
   The operator surface sets `recommended_calibration_size = max(min_calibration_size, ceil((1 - α) / α))`.

2. **Never retrain prematurely during warm-up (`hold_warmup_safe_mode`)**:
   If `FE-GG-DRIFT-0006` is the only warning and neither staleness, drift, nor
   leakage fired, purging the calibration window resets progress to zero and
   extends safe-mode downtime. Hold safe-mode evidence-only and let strictly
   causal past observations accumulate until `n >= recommended_calibration_size`
   and sequential observations reach `min_sequential_observations`.

3. **Always purge and retrain on `retrain_calibration`**:
   Triggered by any of `FE-GG-DRIFT-0002` (staleness), `FE-GG-DRIFT-0003`
   (Ville e-value `>= ceil(1 / α)`), `FE-GG-DRIFT-0004` (consecutive
   violations), or `FE-GG-DRIFT-0005` (`OutOfTolerance`). Mixing stale or
   pre-shift scores with post-shift scores violates exchangeability; replace
   the window cleanly at `target_calibration_epoch = decision_epoch` with at
   least `recommended_calibration_size` strictly held-out observations and reset
   the sequential calibrator.

4. **Quarantine and audit before retraining on `quarantine_split_leakage`**:
   `FE-GG-DRIFT-0001` dominates all other conditions. Inspect
   `independence_verdict.leaking_digests`, verify that `calibrate_over_ledger`
   (or the caller's split builder) feeds only strictly earlier observations into
   the calibration set, purge the contaminated window, and re-run
   `frankenctl runtime conformal-drift` to confirm exit code `0` before
   re-enabling confidence-bounded claims.

5. **Static split-only audits (no online sequential stream)**:
   By default (CEI-E.1 fail-closed), an empty `sequential_observations` array
   yields `CalibrationStatus::InsufficientData` and holds safe-mode. For an
   offline static-split audit that deliberately omits online sequential
   observations, set `thresholds.min_sequential_observations = 0` explicitly in
   the input snapshot.

## Verification Commands

```bash
# Unit & integration tests (via rch)
rch exec --require-remote --base HEAD --clean-overlay -- \
  cargo test -p frankenengine-engine --no-default-features \
  --lib --test conformal_calibration_operator_integration --test frankenctl_cli -- \
  conformal_calibration conformal_split_independence conformal_drift gg5_ gg3_

# Fuzz target compile/lint check (via rch)
rch exec --require-remote --base HEAD --clean-overlay -- \
  cargo clippy --no-deps --manifest-path crates/franken-engine/fuzz/Cargo.toml \
  --bin conformal_calibration -- -D warnings
```
