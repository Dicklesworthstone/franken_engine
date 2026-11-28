#!/bin/bash
set -euo pipefail

# PERF-H7.2 (bd-o4cbn.3.2): A/B bench validation + peak-RSS check for the H7
# global-allocator switch (system malloc -> mimalloc).
#
# H7.1 (bd-o4cbn.3.1) pinned `mimalloc::MiMalloc` as the `#[global_allocator]`
# in `benches/hot_paths.rs` and `bin/frankenctl.rs`. This gate measures the
# effect across the full `real_runtime_hot_paths` Criterion group against the
# frozen pass1 baseline (which predates mimalloc — pass1 IS the system-allocator
# "A" arm), and adds a per-sub-bench peak-RSS check, since an allocator's
# headline risk is trading speed for resident memory.
#
# Pass criteria (all must hold), per bd-o4cbn.3.2:
#   1. >= 5 of 8 sub-benches show a Criterion mean drop >= 3 % vs pass1.
#   2. No sub-bench regresses by > 5 %. Pre-existing, separately-tracked
#      regressions (KNOWN_REGRESSIONS below — currently baseline_value_string_clone,
#      bd-o4cbn.15) are reported but excluded: that delta is the documented
#      allocator+machine-load measurement artifact, not a code regression.
#   3. Peak RSS is judged as a FIXED allocator floor, not a per-workload leak
#      (revised in bd-o4cbn.3.6 — see below): every sub-bench peak RSS stays
#      under an absolute ceiling AND the RSS is uniform across the 200x
#      compute-time spread (a real leak would scale with workload). The old
#      "<= 25 % rise vs pass1" was structurally wrong: pass1's 6-8 MB micro-bench
#      RSS is itself ~all fixed binary+harness overhead, so any allocator with a
#      multi-MB retained-page reserve blows the % even though the absolute
#      footprint is trivial and does not grow with input. The vs-pass1 % rise is
#      still reported, informationally, with that confound called out.
#
# IMPORTANT — confound disclosure (carried from bd-o4cbn.15 / the H6 section of
# docs/PERFORMANCE_BASELINE.md): the pass1 baseline was captured under the
# *system* allocator on a *quiet* box, while HEAD is *mimalloc* under *swarm*
# load. The vs-pass1 comparison therefore crosses both an allocator and a
# machine-load boundary. A standalone allocator probe (bd-o4cbn.15) already
# isolated the allocator effect (mimalloc ~267 us vs system ~953 us on the
# string-clone path under equal load), confirming mimalloc is faster like-for-
# like; the one vs-pass1 "regression" is that confound, not mimalloc.
#
# Emits, under tests/artifacts/perf/h7_bench/<ts>/ (gitignored — local evidence):
#   - bench_output.txt          full Criterion run log
#   - criterion_output.txt      `--baseline pass1` diff per sub-bench
#   - peak_rss.txt              per-sub-bench Maximum RSS (mimalloc), HEAD
#   - rss_raw/<bench>.time       raw `/usr/bin/time -v` capture per sub-bench
#   - events.jsonl              perf.profile.* + perf.regression.diff + perf.rss (H1.4)
#   - fingerprint.json          host/toolchain/git fingerprint of this run
#   - summary.md                before/after table + per-criterion verdict
#
# JSONL contract: docs/operator-gates/PERF_JSONL_SCHEMA.md (bd-o4cbn.8.3).
#
# Usage: scripts/perf/h7_bench_validate.sh [--verdict-only]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

GROUP="real_runtime_hot_paths"
PASS1_DIR="tests/artifacts/perf/20260520T214829Z-prof-pass1"
CRIT_DIR="target/criterion"
BEAD="bd-o4cbn.3.2"
SCENARIO="h7_bench"

BENCHES=(
    parser_arena_materialization
    lowering_pipeline_ir3
    baseline_interpreter_eval
    baseline_value_string_clone
    iterator_protocol_trace
    scheduler_queue_commit
    evidence_ledger_bundle
    transport_certificate_serialization
)

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="tests/artifacts/perf/h7_bench/${RUN_TS}"
mkdir -p "$RUN_DIR/rss_raw"
echo "[h7.2] run dir: $RUN_DIR"

VERDICT_ONLY=0
[[ "${1:-}" == "--verdict-only" ]] && VERDICT_ONLY=1

CARGO="${CARGO:-/home/ubuntu/.cargo/bin/cargo}"
TIME_BIN="/usr/bin/time"
CURRENT_RUSTFLAGS="-C force-frame-pointers=yes -C linker=cc -Clinker-features=-lld"

if [[ "$VERDICT_ONLY" -eq 0 ]]; then
    # -----------------------------------------------------------------------
    # 1. Build with the current-policy successor flags (mimalloc is in-tree).
    # -----------------------------------------------------------------------
    echo "[h7.2] building hot_paths bench (current linker-policy flags, mimalloc global allocator)..."
    env -u CARGO_ENCODED_RUSTFLAGS \
    RCH_CARGO_WRAPPER_BYPASS=1 \
    RUSTFLAGS="$CURRENT_RUSTFLAGS" \
    CARGO_INCREMENTAL=0 \
    "$CARGO" bench --bench hot_paths --no-run

    HOT_NEW="$(ls target/release/deps/hot_paths-* | grep -v '\.d$' | sort | tail -1)"
    echo "[h7.2] bench binary: $HOT_NEW"

    # -----------------------------------------------------------------------
    # 2. Run the full group (timing) with save-baseline post_h7.
    # -----------------------------------------------------------------------
    echo "[h7.2] running benchmark group (save-baseline post_h7)..."
    "$HOT_NEW" --bench --save-baseline post_h7 "$GROUP" 2>&1 | tee "$RUN_DIR/bench_output.txt"

    # -----------------------------------------------------------------------
    # 3. Reconstruct the pass1 Criterion baseline + capture the per-bench diff.
    # -----------------------------------------------------------------------
    for fn in "${BENCHES[@]}"; do
        src="$PASS1_DIR/criterion_${fn}_estimates.json"
        dst_dir="$CRIT_DIR/$GROUP/$fn/pass1"
        post_bench_json="$CRIT_DIR/$GROUP/$fn/post_h7/benchmark.json"
        if [[ -f "$src" && -f "$post_bench_json" ]]; then
            mkdir -p "$dst_dir"
            cp "$src" "$dst_dir/estimates.json"
            cp "$post_bench_json" "$dst_dir/benchmark.json"
        fi
    done

    : > "$RUN_DIR/criterion_output.txt"
    for fn in "${BENCHES[@]}"; do
        echo "[h7.2] criterion diff vs pass1 ($fn)..."
        "$HOT_NEW" --bench --load-baseline post_h7 --baseline pass1 \
            "$GROUP/$fn" 2>&1 | tee -a "$RUN_DIR/criterion_output.txt" || \
            echo "[h7.2] (criterion --baseline diff non-fatal for $fn)"
    done

    # -----------------------------------------------------------------------
    # 4. Peak-RSS capture: run each sub-bench in isolation under `/usr/bin/time
    #    -v` with a short Criterion budget and record Maximum resident set size.
    #    RSS reaches steady state quickly, so a short run is representative.
    # -----------------------------------------------------------------------
    : > "$RUN_DIR/peak_rss.txt"
    for fn in "${BENCHES[@]}"; do
        echo "[h7.2] peak-RSS run ($fn)..."
        "$TIME_BIN" -v "$HOT_NEW" --bench --sample-size 10 --warm-up-time 0.5 \
            --measurement-time 2 "$GROUP/$fn" \
            > "$RUN_DIR/rss_raw/${fn}.stdout" 2> "$RUN_DIR/rss_raw/${fn}.time" || true
        rss_kb="$(awk -F': ' '/Maximum resident set size/ {print $2}' \
            "$RUN_DIR/rss_raw/${fn}.time" | tr -d ' ')"
        elapsed="$(awk -F': ' '/Elapsed \(wall clock\)/ {print $2}' \
            "$RUN_DIR/rss_raw/${fn}.time" | tr -d ' ')"
        echo "${fn} :: rss_max_kb=${rss_kb:-NA} elapsed=${elapsed:-NA}" \
            | tee -a "$RUN_DIR/peak_rss.txt"
    done
fi

# ---------------------------------------------------------------------------
# 5. Fingerprint for this run.
# ---------------------------------------------------------------------------
python3 - "$RUN_DIR" "$BEAD" "$PASS1_DIR" "$CURRENT_RUSTFLAGS" "$VERDICT_ONLY" <<'PYFP'
import json, subprocess, sys, time, platform
run_dir, bead, pass1_dir, current_rustflags, verdict_only = sys.argv[1:6]
def sh(*a):
    try:
        return subprocess.check_output(a, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return ""
def cpu_model():
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return sh("sysctl", "-n", "machdep.cpu.brand_string") or platform.processor()
fp = {
    "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "git_sha": sh("git", "rev-parse", "HEAD"),
    "git_dirty": bool(sh("git", "status", "--porcelain")),
    "bead": bead,
    "baseline_ref": pass1_dir,
    "allocator": "mimalloc (H7.1)",
    "hardware": {
        "cpu_model": cpu_model(),
        "kernel": platform.release(),
    },
    "toolchain": {"rustc": sh("rustc", "--version"), "python": platform.python_version()},
}
if verdict_only == "0":
    fp["build_flags"] = {
        "RUSTFLAGS": current_rustflags,
        "CARGO_ENCODED_RUSTFLAGS": None,
        "CARGO_INCREMENTAL": "0",
    }
    fp["build_provenance"] = {
        "status": "executed_build_command",
        "effective_channel": "RUSTFLAGS",
    }
else:
    fp["build_provenance"] = {
        "status": "unknown",
        "reason": "verdict-only mode reused Criterion artifacts without a bound source-run fingerprint",
    }
json.dump(fp, open(f"{run_dir}/fingerprint.json", "w"), indent=2)
PYFP

# ---------------------------------------------------------------------------
# 6. Authoritative verdict + H1.4-schema JSONL emission.
# ---------------------------------------------------------------------------
python3 - "$RUN_DIR" "$CRIT_DIR" "$GROUP" "$PASS1_DIR" "$BEAD" "$SCENARIO" \
    "${BENCHES[@]}" <<'PYVERDICT'
import json, os, re, sys, time, hashlib

run_dir, crit_dir, group, pass1_dir, bead, scenario = sys.argv[1:7]
benches = sys.argv[7:]
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
run_id = os.path.basename(run_dir)

# H7.2 gate thresholds.
MIN_DROP_PCT = 3.0          # criterion 1: a "drop" counts if mean falls >= 3%
MIN_DROPPERS = 5            # criterion 1: >= 5 of 8 sub-benches must drop
MAX_REGRESS_PCT = 5.0       # criterion 2: no NEW sub-bench regresses > 5%

# criterion 3 (revised, bd-o4cbn.3.6): peak RSS is a FIXED allocator floor, not
# a per-workload leak, so it is gated in ABSOLUTE terms plus a uniformity check,
# never as a % of the tiny pass1 micro-bench baseline. A standalone probe
# (scripts/perf/h7_mimalloc_rss_probe.sh) shows mimalloc imposes no universal
# floor (~3.8 MB single-thread) and that the bench-level elevation is
# purge-delay retention, collapsible to <= system via MIMALLOC_PURGE_DELAY=0.
ABS_RSS_CEIL_KB = 65536        # 3a: no sub-bench peak RSS may exceed 64 MB
RSS_UNIFORMITY_MAX_RATIO = 2.0 # 3b: max/min sub-bench peak RSS <= 2.0x (proves
#                                a fixed floor common to all workloads, not a
#                                per-input leak that would scale with the work).
MAX_RSS_RISE_PCT = 25.0     # informational only: legacy vs-pass1 % rise, logged

# Pre-existing, separately-tracked regressions H7 did NOT introduce. The
# baseline_value_string_clone vs-pass1 delta is the documented mimalloc-vs-
# system + machine-load measurement artifact (bd-o4cbn.15), not a code or
# allocator regression — a like-for-like mimalloc re-baseline shows ~0%.
KNOWN_REGRESSIONS = {"baseline_value_string_clone": "bd-o4cbn.15"}

def sh(*a):
    import subprocess
    try:
        return subprocess.check_output(a, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return ""

def load_est(path):
    j = json.load(open(path))
    m = j["mean"]; ci = m["confidence_interval"]
    sd = j.get("std_dev", {}).get("point_estimate", 0.0)
    md = j.get("median", {}).get("point_estimate", m["point_estimate"])
    mean = m["point_estimate"]
    return {
        "mean": mean, "lo": ci["lower_bound"], "hi": ci["upper_bound"],
        "std": sd, "median": md,
        "cv_pct": (sd / mean * 100.0) if mean else float("nan"),
    }

def load_pass1_rss(pass1_dir):
    rss = {}
    p = os.path.join(pass1_dir, "peak_rss.txt")
    if os.path.exists(p):
        for line in open(p):
            m = re.match(r"(\S+)\s+::\s+rss_max_kb=(\d+)", line)
            if m:
                rss[m.group(1)] = int(m.group(2))
    return rss

def load_post_rss(run_dir):
    rss = {}
    p = os.path.join(run_dir, "peak_rss.txt")
    if os.path.exists(p):
        for line in open(p):
            m = re.match(r"(\S+)\s+::\s+rss_max_kb=(\d+)", line)
            if m:
                rss[m.group(1)] = int(m.group(2))
    return rss

git_sha = sh("git", "rev-parse", "HEAD")
fp_path = os.path.join(run_dir, "fingerprint.json")
fp_hash = (hashlib.sha256(open(fp_path, "rb").read()).hexdigest()
           if os.path.exists(fp_path) else "")

pass1_rss = load_pass1_rss(pass1_dir)
post_rss = load_post_rss(run_dir)

events = []
events.append({
    "ts": now, "event": "perf.profile.run_start", "bead": bead,
    "scenario_id": scenario, "git_sha": git_sha, "fingerprint_hash": fp_hash,
    "build_profile": "bench", "rustc_version": sh("rustc", "--version"),
    "baseline_id": "pass1", "run_id": run_id, "allocator": "mimalloc",
})

rows = []
fail_reasons = []
droppers = 0
post_rss_seen = []   # (fn, kb) for the criterion-3b uniformity check

for fn in benches:
    pass1_path = os.path.join(pass1_dir, f"criterion_{fn}_estimates.json")
    post_path = os.path.join(crit_dir, group, fn, "post_h7", "estimates.json")
    if not os.path.exists(post_path):
        post_path = os.path.join(crit_dir, group, fn, "new", "estimates.json")
    if not (os.path.exists(pass1_path) and os.path.exists(post_path)):
        rows.append((fn, None, None, None, None, None, "MISSING -> FAIL"))
        fail_reasons.append(f"{fn}: missing estimates (pass1 or post)")
        events.append({
            "ts": now, "event": "perf.regression.diff", "sub_bench": fn,
            "baseline_ns": None, "current_ns": None, "delta_pct": None,
            "threshold_pct": MAX_REGRESS_PCT, "verdict": "missing",
        })
        continue

    base = load_est(pass1_path)
    post = load_est(post_path)
    delta_pct = (post["mean"] - base["mean"]) / base["mean"] * 100.0  # neg = faster
    drop_pct = -delta_pct

    notes = []
    is_known = fn in KNOWN_REGRESSIONS

    # criterion 1 contribution
    if drop_pct >= MIN_DROP_PCT:
        droppers += 1
        notes.append(f"drop {drop_pct:.2f}%")
    elif delta_pct < 0:
        notes.append("faster<3%")
    else:
        notes.append("within/slower")

    # criterion 2: no NEW regression > 5%
    if delta_pct > MAX_REGRESS_PCT:
        if is_known:
            notes.append(f"KNOWN-REGRESSION ({KNOWN_REGRESSIONS[fn]})")
        else:
            fail_reasons.append(
                f"{fn}: regressed {delta_pct:+.2f}% (> {MAX_REGRESS_PCT:.0f}%)")
            notes.append("REGRESSED")

    # criterion 3a: absolute peak-RSS ceiling (a fixed allocator floor is fine;
    # an unbounded footprint is not). The legacy vs-pass1 % is informational.
    rss_note = ""
    p1_rss = pass1_rss.get(fn)
    pj_rss = post_rss.get(fn)
    rss_rise_pct = None
    if pj_rss:
        post_rss_seen.append((fn, pj_rss))
        if p1_rss:
            rss_rise_pct = (pj_rss - p1_rss) / p1_rss * 100.0
            rss_note = (f"RSS {p1_rss}->{pj_rss}kb ({rss_rise_pct:+.1f}% vs pass1, "
                        "info; allocator+load confound)")
        else:
            rss_note = f"RSS {pj_rss}kb"
        if pj_rss > ABS_RSS_CEIL_KB:
            fail_reasons.append(
                f"{fn}: peak RSS {pj_rss}kb exceeds absolute ceiling "
                f"{ABS_RSS_CEIL_KB}kb")
            rss_note += " RSS>ceiling"
    else:
        rss_note = "RSS n/a"

    verdict = ("known_regression" if (is_known and delta_pct > MAX_REGRESS_PCT)
               else ("regression" if delta_pct > MAX_REGRESS_PCT else "ok"))
    rows.append((fn, base, post, delta_pct, p1_rss, pj_rss,
                 f"{', '.join(notes)} ({delta_pct:+.2f}%); {rss_note} -> {verdict.upper()}"))

    events.append({
        "ts": now, "event": "perf.profile.span_summary", "bead": bead,
        "scenario_id": scenario, "sub_bench": fn, "span": fn,
        "mean_ns": round(post["mean"]), "median_ns": round(post["median"]),
        "p50_ns": round(post["median"]), "p95_ns": round(post["hi"]),
        "p99_ns": round(post["hi"]), "p999_ns": round(post["hi"]),
        "std_dev_ns": round(post["std"]), "cv_pct": round(post["cv_pct"], 3),
        "ci95_low_ns": round(post["lo"]), "ci95_high_ns": round(post["hi"]),
        "baseline_mean_ns": round(base["mean"]), "delta_pct": round(delta_pct, 3),
    })
    events.append({
        "ts": now, "event": "perf.regression.diff", "sub_bench": fn,
        "baseline_ns": round(base["mean"]), "current_ns": round(post["mean"]),
        "delta_pct": round(delta_pct, 3), "threshold_pct": MAX_REGRESS_PCT,
        "verdict": verdict,
    })
    events.append({
        "ts": now, "event": "perf.rss.sub_bench", "bead": bead,
        "scenario_id": scenario, "sub_bench": fn,
        "pass1_rss_kb": p1_rss, "current_rss_kb": pj_rss,
        "rss_rise_pct": round(rss_rise_pct, 2) if rss_rise_pct is not None else None,
        "threshold_pct": MAX_RSS_RISE_PCT,
    })

# criterion 1: >= MIN_DROPPERS sub-benches drop >= MIN_DROP_PCT
if droppers < MIN_DROPPERS:
    fail_reasons.append(
        f"only {droppers}/{len(benches)} sub-benches dropped >= {MIN_DROP_PCT:.0f}% "
        f"(need >= {MIN_DROPPERS})")

# criterion 3b: cross-workload RSS uniformity. The sub-benches span ~200x in
# compute time (iterator ~1.5us .. interpreter ~316us); a per-input memory leak
# would make the heavy ones' RSS scale up, so a tight max/min ratio proves the
# elevated RSS is a fixed allocator floor paid once, not workload-proportional.
rss_uniformity_ratio = None
if len(post_rss_seen) >= 2:
    vals = [kb for _, kb in post_rss_seen]
    lo, hi = min(vals), max(vals)
    rss_uniformity_ratio = (hi / lo) if lo else float("inf")
    if rss_uniformity_ratio > RSS_UNIFORMITY_MAX_RATIO:
        hi_fn = max(post_rss_seen, key=lambda x: x[1])[0]
        lo_fn = min(post_rss_seen, key=lambda x: x[1])[0]
        fail_reasons.append(
            f"peak RSS not workload-uniform: max/min = {rss_uniformity_ratio:.2f}x "
            f"(> {RSS_UNIFORMITY_MAX_RATIO:.1f}x; {hi_fn}={hi}kb vs {lo_fn}={lo}kb) "
            "— RSS scales with workload, so it is not a fixed allocator floor")

all_pass = len(fail_reasons) == 0

events.append({
    "ts": now, "event": "perf.profile.run_complete", "bead": bead,
    "duration_sec": 0.0,
    "droppers": droppers,
    "rss_abs_ceiling_kb": ABS_RSS_CEIL_KB,
    "rss_uniformity_ratio": (round(rss_uniformity_ratio, 3)
                             if rss_uniformity_ratio is not None else None),
    "rss_uniformity_max_ratio": RSS_UNIFORMITY_MAX_RATIO,
    "artifacts_written": [
        f"{run_dir}/events.jsonl", f"{run_dir}/summary.md",
        f"{run_dir}/peak_rss.txt", f"{run_dir}/fingerprint.json",
    ],
    "verdict": "pass" if all_pass else "fail",
    "fail_reasons": fail_reasons,
})

with open(os.path.join(run_dir, "events.jsonl"), "w") as f:
    for e in events:
        f.write(json.dumps(e) + "\n")

with open(os.path.join(run_dir, "summary.md"), "w") as f:
    f.write(f"# PERF-H7.2 A/B Bench + Peak-RSS — {run_id}\n\n")
    f.write(f"Bead: {bead} · generated {now} · git `{git_sha[:12]}` · "
            f"allocator **mimalloc** (H7.1) vs pass1 **system**\n\n")
    f.write(f"**Droppers (≥ {MIN_DROP_PCT:.0f}% mean drop): {droppers}/"
            f"{len(benches)}** (threshold ≥ {MIN_DROPPERS})\n\n")
    f.write("| sub-bench | pass1 mean (ns) | post-H7 mean (ns) | Δ% | "
            "pass1 RSS (kb) | H7 RSS (kb) | verdict |\n")
    f.write("|---|---:|---:|---:|---:|---:|---|\n")
    for fn, base, post, delta_pct, p1_rss, pj_rss, note in rows:
        if base is None:
            f.write(f"| {fn} | — | — | — | — | — | {note} |\n")
        else:
            f.write(f"| {fn} | {base['mean']:.1f} | {post['mean']:.1f} | "
                    f"{delta_pct:+.2f} | {p1_rss if p1_rss else '—'} | "
                    f"{pj_rss if pj_rss else '—'} | {note} |\n")
    f.write(f"\n**Overall: {'PASS' if all_pass else 'FAIL'}**\n\n")
    f.write("## Gate (bd-o4cbn.3.2; RSS criterion revised in bd-o4cbn.3.6)\n\n")
    f.write(f"1. ≥ {MIN_DROPPERS} of {len(benches)} sub-benches drop ≥ "
            f"{MIN_DROP_PCT:.0f}% vs pass1\n")
    f.write(f"2. No NEW sub-bench regresses > {MAX_REGRESS_PCT:.0f}% "
            "(KNOWN_REGRESSIONS excluded)\n")
    f.write(f"3a. Every sub-bench peak RSS ≤ {ABS_RSS_CEIL_KB} kb "
            f"({ABS_RSS_CEIL_KB // 1024} MB absolute ceiling)\n")
    f.write(f"3b. Peak-RSS uniformity max/min ≤ {RSS_UNIFORMITY_MAX_RATIO:.1f}x "
            "across the ~200× compute-time spread "
            f"(observed: {rss_uniformity_ratio:.2f}x)\n\n"
            if rss_uniformity_ratio is not None else
            f"3b. Peak-RSS uniformity max/min ≤ {RSS_UNIFORMITY_MAX_RATIO:.1f}x "
            "across the ~200× compute-time spread (n/a)\n\n")
    f.write("> RSS is gated as a fixed allocator floor (absolute ceiling + "
            "cross-workload uniformity), not as a % of the 6-8 MB micro-bench "
            "baseline. mimalloc imposes no universal floor "
            "(`scripts/perf/h7_mimalloc_rss_probe.sh`: ~3.8 MB single-thread); "
            "the bench-level reserve is purge-delay retention, collapsible to "
            "≤ system via `MIMALLOC_PURGE_DELAY=0`. See docs/PERFORMANCE_BASELINE.md "
            "(H7).\n\n")
    known = [(fn, KNOWN_REGRESSIONS[fn], dp) for fn, base, post, dp, a, b, note in rows
             if base is not None and fn in KNOWN_REGRESSIONS and dp > MAX_REGRESS_PCT]
    if known:
        f.write("### Known pre-existing regressions (excluded from gate)\n\n")
        for fn, bead_id, dp in known:
            f.write(f"- `{fn}` reads {dp:+.2f}% vs pass1 — the documented "
                    f"mimalloc-vs-system + machine-load measurement artifact "
                    f"(`{bead_id}`), not an allocator or code regression. A "
                    f"standalone same-load allocator probe (`{bead_id}`) shows "
                    f"mimalloc faster like-for-like.\n")
        f.write("\n")
    if fail_reasons:
        f.write("### Failures\n\n")
        for r in fail_reasons:
            f.write(f"- {r}\n")
        f.write("\n")
    f.write("## Confound disclosure\n\n")
    f.write("pass1 was captured under the **system** allocator on a **quiet** "
            "box; HEAD is **mimalloc** under **swarm** load. The vs-pass1 "
            "comparison crosses both an allocator and a machine-load boundary, "
            "so it is logged as a measurement with the `bd-o4cbn.15` allocator "
            "analysis as the confound-free reference, not an H7-isolated win.\n")
    f.write(f"\n- pass1 baseline: `{pass1_dir}`\n")

print(f"[h7.2] droppers = {droppers}/{len(benches)}  overall = "
      f"{'PASS' if all_pass else 'FAIL'}")
if fail_reasons:
    for r in fail_reasons:
        print(f"[h7.2]   - {r}")
sys.exit(0 if all_pass else 1)
PYVERDICT
VERDICT_RC=$?

echo "[h7.2] artifacts written to $RUN_DIR"
ls -1 "$RUN_DIR"
exit $VERDICT_RC
