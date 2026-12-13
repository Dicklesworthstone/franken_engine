#!/usr/bin/env bash
# RC-1210-4AT live E2E & same-invocation Node/Bun benchmark for Lever 4A:
# 8-byte TaggedVal(u64), contiguous pre-allocated value stack, 1-bit Public
# taint bitset, and bit-exact Guardplane tripwire batching.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRANKENCTL="${FRANKENCTL_BIN:-${ROOT_DIR}/target/release/frankenctl}"
OUT_JSONL="${1:-}"

if [[ ! -x "${FRANKENCTL}" ]]; then
  echo "error: compiled frankenctl binary not found or not executable at ${FRANKENCTL}" >&2
  echo "hint: build target/release/frankenctl via rch first" >&2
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
    print(json.dumps(rec, sort_keys=True), flush=True)

def bench(cmd, cwd, warmup=1, runs=5):
    samples = []
    last_out = ""
    for i in range(warmup + runs):
        t0 = time.perf_counter()
        res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if res.returncode != 0:
            raise RuntimeError(
                f"command failed (rc={res.returncode}): {' '.join(cmd)}\nstderr:\n{res.stderr}"
            )
        last_out = res.stdout
        if i >= warmup:
            samples.append(dt_ms)
    return statistics.median(samples), min(samples), max(samples), last_out

WORKLOADS = [
    ("startup_noop", "0;\n", "console.log(0);\n", "0", 1_000_000),
    (
        "fib_rec_28",
        "function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }\nfib(28);\n",
        "function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }\nconsole.log(fib(28));\n",
        "317811",
        50_000_000,
    ),
    (
        "closure_call_500k",
        "function makeAdder(k) { return function(x) { return x + k; }; }\n"
        "const add1 = makeAdder(1);\n"
        "let acc = 0;\n"
        "for (let i = 0; i < 500000; i++) { acc = add1(acc); }\n"
        "acc;\n",
        "function makeAdder(k) { return function(x) { return x + k; }; }\n"
        "const add1 = makeAdder(1);\n"
        "let acc = 0;\n"
        "for (let i = 0; i < 500000; i++) { acc = add1(acc); }\n"
        "console.log(acc);\n",
        "500000",
        50_000_000,
    ),
    (
        "int_loop_5M",
        "let acc = 0;\nfor (let i = 0; i < 5000000; i++) { acc = (acc + i) | 0; }\nacc;\n",
        "let acc = 0;\nfor (let i = 0; i < 5000000; i++) { acc = (acc + i) | 0; }\nconsole.log(acc);\n",
        "1642668640",
        50_000_000,
    ),
]

with tempfile.TemporaryDirectory(prefix="rc_1210_4at_") as td:
    node_ver = subprocess.check_output([node, "--version"], text=True).strip() if node else None
    bun_ver = subprocess.check_output([bun, "--version"], text=True).strip() if bun else None

    for name, fe_src, inc_src, expected, budget in WORKLOADS:
        fe_path = os.path.join(td, f"{name}_fe.js")
        inc_path = os.path.join(td, f"{name}_inc.js")
        out_path = os.path.join(td, f"{name}_report.json")
        with open(fe_path, "w", encoding="utf-8") as fh:
            fh.write(fe_src)
        with open(inc_path, "w", encoding="utf-8") as fh:
            fh.write(inc_src)

        fe_med, fe_min, fe_max, fe_raw = bench(
            [
                fctl,
                "run",
                "--input",
                fe_path,
                "--extension-id",
                f"rc1210-4a-{name}",
                "--instruction-budget",
                str(budget),
                "--out",
                out_path,
            ],
            cwd=td,
        )
        fe_doc = json.loads(fe_raw)
        assert fe_doc["execution_value"] == expected, f"{name}: got {fe_doc['execution_value']} != {expected}"

        node_med = None
        if node:
            node_med, _, _, node_out = bench([node, inc_path], cwd=td)
            assert node_out.strip() == expected, f"{name} node mismatch: {node_out!r}"

        bun_med = None
        if bun:
            bun_med, _, _, bun_out = bench([bun, inc_path], cwd=td)
            assert bun_out.strip() == expected, f"{name} bun mismatch: {bun_out!r}"

        rec = {
            "phase": "benchmark_lever_4a",
            "workload": name,
            "expected_value": expected,
            "instructions_executed": fe_doc["instructions_executed"],
            "franken_median_ms": round(fe_med, 2),
            "franken_min_ms": round(fe_min, 2),
            "franken_max_ms": round(fe_max, 2),
            "node_version": node_ver,
            "node_median_ms": round(node_med, 2) if node_med is not None else None,
            "bun_version": bun_ver,
            "bun_median_ms": round(bun_med, 2) if bun_med is not None else None,
            "franken_over_node": round(fe_med / node_med, 3) if node_med else None,
        }
        emit(rec)
        if name == "fib_rec_28":
            assert fe_med <= 150.0, f"fib_rec_28 exceeded 150ms AC: {fe_med:.2f}ms"

    # --safe-mode Tier-R parity & strict replay on fib(20)
    fib20_path = os.path.join(td, "fib20.js")
    with open(fib20_path, "w", encoding="utf-8") as fh:
        fh.write("function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }\nfib(20);\n")
    fast_rep = os.path.join(td, "fib20_fast.json")
    safe_rep = os.path.join(td, "fib20_safe.json")
    subprocess.run(
        [fctl, "run", "--input", fib20_path, "--extension-id", "rc1210-4a-parity", "--instruction-budget", "5000000", "--out", fast_rep],
        cwd=td,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [fctl, "run", "--input", fib20_path, "--extension-id", "rc1210-4a-parity", "--instruction-budget", "5000000", "--safe-mode", "--out", safe_rep],
        cwd=td,
        check=True,
        capture_output=True,
    )
    with open(fast_rep, encoding="utf-8") as fh:
        fd = json.load(fh)
    with open(safe_rep, encoding="utf-8") as fh:
        sd = json.load(fh)
    assert fd["execution_value"] == sd["execution_value"] == "6765"
    assert fd["instructions_executed"] == sd["instructions_executed"]
    assert fd["containment_action"] == sd["containment_action"] == "allow"
    assert fd["expected_loss_millionths"] == sd["expected_loss_millionths"]
    assert fd["ir4_witness_hash"] == sd["ir4_witness_hash"]
    assert (
        fd["replay_input"]["randomness_transcript"]["deterministic_witness"]
        == sd["replay_input"]["randomness_transcript"]["deterministic_witness"]
    )
    subprocess.run(
        [fctl, "replay", "run", "--trace", fast_rep, "--mode", "strict"],
        cwd=td,
        check=True,
        capture_output=True,
    )
    emit(
        {
            "phase": "safe_mode_and_strict_replay_parity",
            "workload": "fib_20",
            "instructions_executed": fd["instructions_executed"],
            "status": "pass",
        }
    )

if out_jsonl:
    with open(out_jsonl, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
print("[rc-1210-4a-e2e] ALL PHASES PASSED", flush=True)
PY
