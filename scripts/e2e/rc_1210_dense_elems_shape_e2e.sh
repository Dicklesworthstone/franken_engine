#!/usr/bin/env bash
# RC-1210-4BT live E2E & same-invocation Node/Bun benchmark for Lever 4B:
# Monotone lattice DenseElems (Empty->PackedSmi->PackedF64->PackedVal->Sparse)
# and hash-consed out-of-line ShapeSlots (8 B/prop, zero unsafe).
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
    (
        "array_1M",
        "const arr = [];\n"
        "for (let i = 0; i < 1000000; i++) { arr.push(i); }\n"
        "let sum = 0;\n"
        "for (let i = 0; i < arr.length; i++) { sum += arr[i]; }\n"
        "arr.length + ':' + sum;\n",
        "const arr = [];\n"
        "for (let i = 0; i < 1000000; i++) { arr.push(i); }\n"
        "let sum = 0;\n"
        "for (let i = 0; i < arr.length; i++) { sum += arr[i]; }\n"
        "console.log(arr.length + ':' + sum);\n",
        "1000000:499999500000",
        50_000_000,
        ["--max-heap-bytes", str(8 * 1024 * 1024)],
    ),
    (
        "obj_prop_2M",
        "const o = { a: 1, b: 2, c: 3, d: 4 };\n"
        "let sum = 0;\n"
        "for (let i = 0; i < 2000000; i++) { o.a = i; sum += o.a + o.b + o.c + o.d; }\n"
        "sum;\n",
        "const o = { a: 1, b: 2, c: 3, d: 4 };\n"
        "let sum = 0;\n"
        "for (let i = 0; i < 2000000; i++) { o.a = i; sum += o.a + o.b + o.c + o.d; }\n"
        "console.log(sum);\n",
        "2000017000000",
        100_000_000,
        ["--witness-mode", "boundary-only"],
    ),
    (
        "obj_prop_2M_diagnostic",
        "const o = { a: 1, b: 2, c: 3, d: 4 };\n"
        "let sum = 0;\n"
        "for (let i = 0; i < 2000000; i++) { o.a = i; sum += o.a + o.b + o.c + o.d; }\n"
        "sum;\n",
        "const o = { a: 1, b: 2, c: 3, d: 4 };\n"
        "let sum = 0;\n"
        "for (let i = 0; i < 2000000; i++) { o.a = i; sum += o.a + o.b + o.c + o.d; }\n"
        "console.log(sum);\n",
        "2000017000000",
        100_000_000,
        ["--diagnostic-witness"],
    ),
    (
        "obj_prop_2M_canonical",
        "const o = { a: 1, b: 2, c: 3, d: 4 };\n"
        "let sum = 0;\n"
        "for (let i = 0; i < 2000000; i++) { o.a = i; sum += o.a + o.b + o.c + o.d; }\n"
        "sum;\n",
        "const o = { a: 1, b: 2, c: 3, d: 4 };\n"
        "let sum = 0;\n"
        "for (let i = 0; i < 2000000; i++) { o.a = i; sum += o.a + o.b + o.c + o.d; }\n"
        "console.log(sum);\n",
        "2000017000000",
        100_000_000,
        [],
    ),
    (
        "obj_alloc_50k",
        "const objs = [];\n"
        "for (let i = 0; i < 50000; i++) { objs.push({ a: i, b: i + 1, c: i + 2 }); }\n"
        "let sum = 0;\n"
        "for (let i = 0; i < objs.length; i++) { const o = objs[i]; sum += o.a + o.b + o.c; }\n"
        "objs.length + ':' + sum;\n",
        "const objs = [];\n"
        "for (let i = 0; i < 50000; i++) { objs.push({ a: i, b: i + 1, c: i + 2 }); }\n"
        "let sum = 0;\n"
        "for (let i = 0; i < objs.length; i++) { const o = objs[i]; sum += o.a + o.b + o.c; }\n"
        "console.log(objs.length + ':' + sum);\n",
        "50000:3750075000",
        50_000_000,
        ["--max-heap-bytes", str(16 * 1024 * 1024)],
    ),
    (
        "method_poly_500k",
        "function A(v) { return { v: v, get() { return this.v + 1; } }; }\n"
        "function B(v) { return { pad: 0, v: v, get() { return this.v + 2; } }; }\n"
        "function C(v) { return { p1: 0, p2: 0, v: v, get() { return this.v + 3; } }; }\n"
        "function D(v) { return { p1: 0, p2: 0, p3: 0, v: v, get() { return this.v + 4; } }; }\n"
        "const xs = [A(1), B(2), C(3), D(4)];\n"
        "let acc = 0;\n"
        "for (let i = 0; i < 500000; i++) { acc += xs[i & 3].get(); }\n"
        "acc;\n",
        "function A(v) { return { v: v, get() { return this.v + 1; } }; }\n"
        "function B(v) { return { pad: 0, v: v, get() { return this.v + 2; } }; }\n"
        "function C(v) { return { p1: 0, p2: 0, v: v, get() { return this.v + 3; } }; }\n"
        "function D(v) { return { p1: 0, p2: 0, p3: 0, v: v, get() { return this.v + 4; } }; }\n"
        "const xs = [A(1), B(2), C(3), D(4)];\n"
        "let acc = 0;\n"
        "for (let i = 0; i < 500000; i++) { acc += xs[i & 3].get(); }\n"
        "console.log(acc);\n",
        "2500000",
        50_000_000,
        [],
    ),
    (
        "json_roundtrip_5k",
        "const src = JSON.stringify({ id: 7, name: 'franken', tags: ['a', 'b', 'c'], nums: [1, 2, 3, 4, 5], nested: { ok: true, n: 99 } });\n"
        "let total = 0;\n"
        "for (let i = 0; i < 5000; i++) {\n"
        "  const obj = JSON.parse(src);\n"
        "  total += obj.nums[4] + obj.nested.n + JSON.stringify(obj).length;\n"
        "}\n"
        "total;\n",
        "const src = JSON.stringify({ id: 7, name: 'franken', tags: ['a', 'b', 'c'], nums: [1, 2, 3, 4, 5], nested: { ok: true, n: 99 } });\n"
        "let total = 0;\n"
        "for (let i = 0; i < 5000; i++) {\n"
        "  const obj = JSON.parse(src);\n"
        "  total += obj.nums[4] + obj.nested.n + JSON.stringify(obj).length;\n"
        "}\n"
        "console.log(total);\n",
        "985000",
        50_000_000,
        [],
    ),
]

with tempfile.TemporaryDirectory(prefix="rc_1210_4bt_") as td:
    node_ver = subprocess.check_output([node, "--version"], text=True).strip() if node else None
    bun_ver = subprocess.check_output([bun, "--version"], text=True).strip() if bun else None

    for name, fe_src, inc_src, expected, budget, extra_args in WORKLOADS:
        fe_path = os.path.join(td, f"{name}_fe.js")
        inc_path = os.path.join(td, f"{name}_inc.js")
        out_path = os.path.join(td, f"{name}_report.json")
        with open(fe_path, "w", encoding="utf-8") as fh:
            fh.write(fe_src)
        with open(inc_path, "w", encoding="utf-8") as fh:
            fh.write(inc_src)

        fe_cmd = [
            fctl,
            "run",
            "--input",
            fe_path,
            "--extension-id",
            f"rc1210-4b-{name}",
            "--instruction-budget",
            str(budget),
            "--out",
            out_path,
            *extra_args,
        ]
        fe_med, fe_min, fe_max, fe_raw = bench(fe_cmd, cwd=td)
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
            "phase": "benchmark_lever_4b",
            "workload": name,
            "expected_value": expected,
            "instructions_executed": fe_doc["instructions_executed"],
            "extra_args": extra_args,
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
        if name in ("obj_prop_2M", "obj_prop_2M_diagnostic"):
            assert fe_med <= 103.1, f"{name} did not achieve >= 2x vs 206.2ms baseline: {fe_med:.2f}ms"

    # --safe-mode Tier-R parity & strict replay on dense array + shaped objects
    parity_path = os.path.join(td, "parity_4b.js")
    with open(parity_path, "w", encoding="utf-8") as fh:
        fh.write(
            "const a = [];\n"
            "for (let i = 0; i < 2000; i++) a.push(i);\n"
            "const o = { b: 1, a: 2, '10': 3, '2': 4 };\n"
            "delete o.b; o.b = 9;\n"
            "a.length + ':' + a[1999] + ':' + Object.keys(o).join(',');\n"
        )
    fast_rep = os.path.join(td, "parity_4b_fast.json")
    safe_rep = os.path.join(td, "parity_4b_safe.json")
    subprocess.run(
        [fctl, "run", "--input", parity_path, "--extension-id", "rc1210-4b-parity", "--instruction-budget", "5000000", "--out", fast_rep],
        cwd=td,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [fctl, "run", "--input", parity_path, "--extension-id", "rc1210-4b-parity", "--instruction-budget", "5000000", "--safe-mode", "--out", safe_rep],
        cwd=td,
        check=True,
        capture_output=True,
    )
    with open(fast_rep, encoding="utf-8") as fh:
        fd = json.load(fh)
    with open(safe_rep, encoding="utf-8") as fh:
        sd = json.load(fh)
    assert fd["execution_value"] == sd["execution_value"] == "2000:1999:2,10,a,b"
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
            "workload": "dense_array_and_disc013",
            "instructions_executed": fd["instructions_executed"],
            "status": "pass",
        }
    )

if out_jsonl:
    with open(out_jsonl, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
print("[rc-1210-4b-e2e] ALL PHASES PASSED", flush=True)
PY
