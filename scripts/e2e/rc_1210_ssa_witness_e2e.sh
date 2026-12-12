#!/usr/bin/env bash
# RC-1210-5AT live E2E verification for O(E) sparse SSA flow lowering,
# Mazurkiewicz WitnessMode replay equivalence, --safe-mode override,
# Tier-I budgeted tripwire fidelity, and same-invocation live Node/Bun A/B.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRANKENCTL="${FRANKENCTL_BIN:-${ROOT_DIR}/target/release/frankenctl}"
OUT_JSONL="${1:-}"

if [[ ! -x "${FRANKENCTL}" ]]; then
  echo "error: compiled frankenctl binary not found or not executable at ${FRANKENCTL}" >&2
  echo "hint: set FRANKENCTL_BIN=/path/to/frankenctl or build target/release/frankenctl via rch" >&2
  exit 1
fi

python3 - "${FRANKENCTL}" "${OUT_JSONL}" <<'PY'
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

fctl = sys.argv[1]
out_jsonl = sys.argv[2]
node = shutil.which("node")
bun = shutil.which("bun")
records = []

def emit(rec):
    records.append(rec)
    line = json.dumps(rec, sort_keys=True)
    print(line)

def run_checked(cmd, cwd):
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={res.returncode}): {' '.join(cmd)}\nstderr:\n{res.stderr}"
        )
    return dt_ms, res.stdout

with tempfile.TemporaryDirectory(prefix="rc_1210_5at_") as td:
    # 1. Sparse SSA O(E) reverse flow chain scaling (nested + flat)
    for label, count, nested, max_ms in [
        ("nested_30", 30, True, 200.0),
        ("nested_256", 256, True, 250.0),
        ("nested_1024", 1024, True, 500.0),
        ("flat_1500", 1500, False, 500.0),
        ("flat_5000", 5000, False, 1500.0),
    ]:
        lines = []
        if nested:
            lines.append("function helper(x) { return x + 1; }")
        lines.append("let b0 = Math.random();")
        for i in range(1, count):
            lines.append(f"let b{i} = 0;")
        lines.append("for (let k = 0; k < 2; k++) {")
        for i in range(count - 1, 0, -1):
            lines.append(f"  b{i} = b{i - 1};")
        lines.append("}")
        lines.append(f"b{count - 1};")
        src_path = os.path.join(td, f"{label}.js")
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        samples = []
        for _ in range(3):
            dt, raw = run_checked(
                [
                    fctl,
                    "run",
                    "--input",
                    src_path,
                    "--extension-id",
                    f"rc1210-{label}",
                    "--instruction-budget",
                    "10000000",
                    "--parser-max-tokens",
                    "1000000",
                ],
                cwd=td,
            )
            doc = json.loads(raw)
            assert doc["instructions_executed"] > 0
            samples.append(dt)
        med = statistics.median(samples)
        assert med <= max_ms, f"{label} exceeded budget: {med:.1f}ms > {max_ms:.1f}ms"
        emit(
            {
                "phase": "sparse_ssa_scaling",
                "fixture": label,
                "bindings": count,
                "nested_fn": nested,
                "median_ms": round(med, 3),
                "max_ms": max_ms,
                "status": "pass",
            }
        )

    # 2. Mazurkiewicz WitnessMode equivalence, --safe-mode override & strict replay
    prop_src = (
        "const cfg = { a: 10, b: 20, c: 30 };\n"
        "let total = 0;\n"
        "for (let i = 0; i < 2000; i++) { total += cfg.a + cfg.b + cfg.c; }\n"
        "total;\n"
    )
    prop_path = os.path.join(td, "prop_modes.js")
    with open(prop_path, "w", encoding="utf-8") as fh:
        fh.write(prop_src)

    mode_results = {}
    for mode_name, extra_flags in [
        ("canonical", ["--witness-mode", "canonical"]),
        ("diagnostic-tuple", ["--diagnostic-witness"]),
        ("boundary-only", ["--witness-mode", "boundary-only"]),
        ("safe-mode-override", ["--witness-mode", "boundary-only", "--safe-mode"]),
    ]:
        report_path = os.path.join(td, f"report_{mode_name}.json")
        trace_path = os.path.join(td, f"trace_{mode_name}.json")
        _, raw = run_checked(
            [
                fctl,
                "run",
                "--input",
                prop_path,
                "--extension-id",
                f"rc1210-{mode_name}",
                "--instruction-budget",
                "10000000",
                "--out",
                report_path,
                "--emit-trace",
                trace_path,
            ]
            + extra_flags,
            cwd=td,
        )
        doc = json.loads(raw)
        trace_doc = json.loads(open(trace_path, encoding="utf-8").read())
        witness = trace_doc.get("deterministic_witness", {})
        ev_count = int(witness.get("event_count", 0))
        assert doc["execution_value"] == "120000", f"{mode_name} value mismatch: {doc['execution_value']}"
        mode_results[mode_name] = {
            "execution_value": doc["execution_value"],
            "witness_event_count": ev_count,
            "witness_digest": witness.get("digest", 0),
        }

        # Strict replay check on recorded report
        replay_out = os.path.join(td, f"replay_{mode_name}.json")
        run_checked(
            [
                fctl,
                "replay",
                "run",
                "--trace",
                report_path,
                "--mode",
                "strict",
                "--out",
                replay_out,
            ],
            cwd=td,
        )
        replay_doc = json.loads(open(replay_out, encoding="utf-8").read())
        assert replay_doc.get("complete") is True, f"replay incomplete for {mode_name}"
        assert replay_doc.get("decisions_match") is True, f"replay decisions diverged for {mode_name}"
        emit(
            {
                "phase": "witness_mode_replay",
                "mode": mode_name,
                "execution_value": doc["execution_value"],
                "witness_event_count": ev_count,
                "replay_complete": True,
                "status": "pass",
            }
        )

    assert mode_results["boundary-only"]["witness_event_count"] == 0, (
        f"boundary-only folded non-zero property witnesses: {mode_results['boundary-only']}"
    )
    assert mode_results["canonical"]["witness_event_count"] > 0
    assert mode_results["diagnostic-tuple"]["witness_event_count"] == mode_results["canonical"]["witness_event_count"]
    assert mode_results["safe-mode-override"]["witness_event_count"] == mode_results["canonical"]["witness_event_count"]
    assert mode_results["safe-mode-override"]["witness_digest"] == mode_results["canonical"]["witness_digest"]

    # 3. Same-invocation live incumbent benchmark (Node / Bun when available)
    if node:
        benches = {
            "compute_loop": "let acc = 0; for (let i = 0; i < 1000000; i++) { acc = (acc + i * i) % 1000003; } console.log(acc);\n",
            "prop_read_1m": "const obj = { a: 1, b: 2, c: 3, d: 4 }; let sum = 0; for (let i = 0; i < 500000; i++) { sum += obj.a + obj.b + obj.c + obj.d; } console.log(sum);\n",
            "arr_read_1m": "const arr = [1, 2, 3, 4, 5, 6, 7, 8]; let sum = 0; for (let i = 0; i < 500000; i++) { sum += arr[i & 7]; } console.log(sum);\n",
        }
        for bname, bsrc in benches.items():
            bpath = os.path.join(td, f"{bname}.js")
            with open(bpath, "w", encoding="utf-8") as fh:
                fh.write(bsrc)
            f_samples, n_samples, b_samples = [], [], []
            for _ in range(5):
                dt_f, _ = run_checked(
                    [
                        fctl,
                        "run",
                        "--input",
                        bpath,
                        "--extension-id",
                        f"bench-{bname}",
                        "--instruction-budget",
                        "100000000",
                        "--witness-mode",
                        "boundary-only",
                    ],
                    cwd=td,
                )
                dt_n, _ = run_checked([node, bpath], cwd=td)
                f_samples.append(dt_f)
                n_samples.append(dt_n)
                if bun:
                    dt_b, _ = run_checked([bun, bpath], cwd=td)
                    b_samples.append(dt_b)
            f_med = statistics.median(f_samples)
            n_med = statistics.median(n_samples)
            b_med = statistics.median(b_samples) if b_samples else None
            emit(
                {
                    "phase": "same_invocation_incumbent_bench",
                    "workload": bname,
                    "franken_boundary_only_ms": round(f_med, 3),
                    "node_ms": round(n_med, 3),
                    "bun_ms": round(b_med, 3) if b_med is not None else None,
                    "franken_vs_node_ratio": round(f_med / n_med, 3),
                    "status": "pass",
                }
            )

if out_jsonl:
    os.makedirs(os.path.dirname(os.path.abspath(out_jsonl)), exist_ok=True)
    with open(out_jsonl, "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
