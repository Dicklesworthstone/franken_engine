#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification & live benchmark harness for [RC-1210-5B]
# (bd-rc-2026-12-10-epic-jjbob.18 / .19):
#   1. Live same-invocation benchmark of precompiled native builtin facade IR3
#      cache (req_fs, req_stream, req_events, req_buffer, req_path) + live
#      sandboxed fs.readFileSync vs live Node and Bun.
#   2. Cross-mode strict replay parity (warm L2 cache <-> FRANKEN_NATIVE_CACHE=0
#      cold lowering, plus --safe-mode L2 bypass).
#   3. Fail-closed L2 disk cache tamper rejection (1-bit corruption in .frkncir3
#      envelope falls back cleanly to live lowering with identical output and
#      instruction count).
#   4. Cargo dependency tree verification: asupersync 0.7.0 + franken-kernel /
#      franken-decision / franken-evidence 0.7.0 with zero 0.5.0 split under
#      `--no-default-features --features asupersync-integration,sibling-lab`.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRANKENCTL="${FRANKENCTL:-${ROOT}/target/release/frankenctl}"
LOG_OUT="${RC_1210_5B_JSONL_OUT:-}"

if [[ ! -x "${FRANKENCTL}" ]]; then
  echo "ERROR: release frankenctl binary not found at ${FRANKENCTL}" >&2
  echo "Build it via RCH first: rch exec -- cargo build --release -p frankenengine-engine --no-default-features --bin frankenctl" >&2
  exit 2
fi

if ! command -v node >/dev/null 2>&1; then
  echo "ERROR: node binary required for live incumbent comparison" >&2
  exit 2
fi

NODE_VER="$(node -v)"
BUN_VER="unavailable"
if command -v bun >/dev/null 2>&1; then
  BUN_VER="$(bun -v)"
fi

echo "[rc-1210-5b-e2e] frankenctl=${FRANKENCTL} node=${NODE_VER} bun=${BUN_VER}"

# Phase 1: Dependency graph verification (asupersync 0.7.0 unified under integration + lab features)
echo "[rc-1210-5b-e2e] phase 1: verifying asupersync 0.7.0 + franken-* 0.7.0 dependency tree..."
TREE_OUT="$(cd "${ROOT}" && cargo tree -p frankenengine-engine --no-default-features --features asupersync-integration,sibling-lab --depth 2)"
for required in "asupersync v0.7.0" "franken-kernel v0.7.0" "franken-decision v0.7.0" "franken-evidence v0.7.0"; do
  if ! grep -q "${required}" <<<"${TREE_OUT}"; then
    echo "ERROR: missing required dependency in integration/lab tree: ${required}" >&2
    exit 1
  fi
done
if grep -q "asupersync v0.5.0" <<<"${TREE_OUT}"; then
  echo "ERROR: unexpected asupersync v0.5.0 split in integration/lab tree" >&2
  exit 1
fi
echo "[rc-1210-5b-e2e] phase 1 PASS: zero asupersync 0.5.0 split under asupersync-integration,sibling-lab"

# Phase 2-4: Live benchmark, strict replay cross-parity, tamper fallback, JSONL emission
ROOT="${ROOT}" FRANKENCTL="${FRANKENCTL}" NODE_VER="${NODE_VER}" BUN_VER="${BUN_VER}" LOG_OUT="${LOG_OUT}" python3 - <<'PY'
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

franken = os.environ["FRANKENCTL"]
node_ver = os.environ["NODE_VER"]
bun_ver = os.environ["BUN_VER"]
has_bun = shutil.which("bun") is not None
log_out = os.environ.get("LOG_OUT", "")

events = []

def emit(event: dict) -> None:
    events.append(event)
    print(json.dumps(event, sort_keys=True))

def bench(cmd: list[str], env: dict[str, str] | None, cwd: str, runs: int, warmup: int):
    for _ in range(warmup):
        r = subprocess.run(cmd, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode != 0:
            raise RuntimeError(f"warmup failed ({cmd}): rc={r.returncode}\n{r.stderr.decode()}")
    samples = []
    last_out = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"run failed ({cmd}): rc={r.returncode}\n{r.stderr.decode()}")
        samples.append(dt_ms)
        last_out = r.stdout.decode()
    return statistics.median(samples), min(samples), max(samples), last_out

with tempfile.TemporaryDirectory(prefix="rc_1210_5b_") as td:
    td_path = Path(td)
    cache_dir = td_path / "cache"
    env_warm = dict(os.environ, FRANKEN_NATIVE_CACHE_DIR=str(cache_dir))
    env_cold = dict(os.environ, FRANKEN_NATIVE_CACHE="0")

    workloads = {
        "req_fs": "const fs = require('fs'); console.log(typeof fs.readFileSync);\n",
        "req_stream": "const s = require('stream'); console.log(typeof s.Readable);\n",
        "req_events": "const e = require('events'); console.log(typeof e.EventEmitter);\n",
        "req_buffer": "const b = require('buffer'); console.log(typeof b.Buffer);\n",
        "req_path": "const p = require('path'); console.log(p.join('a', 'b'));\n",
    }

    for name, src in workloads.items():
        script = td_path / f"{name}.cjs"
        script.write_text(src)
        fcmd = [
            franken, "run",
            "--input", str(script),
            "--extension-id", f"rc1210-5b:{name}",
            "--goal", "commonjs",
            "--module-root", str(td_path),
            "--instruction-budget", "5000000",
        ]
        c_med, _, _, c_out = bench(fcmd, env=env_cold, cwd=td, runs=2, warmup=0)
        w_med, w_min, w_max, w_out = bench(fcmd, env=env_warm, cwd=td, runs=7, warmup=1)
        n_med, n_min, _, n_out = bench(["node", str(script)], env=None, cwd=td, runs=7, warmup=1)
        b_med = None
        if has_bun:
            b_med, _, _, b_out = bench(["bun", str(script)], env=None, cwd=td, runs=7, warmup=1)
            assert b_out.strip() == n_out.strip(), f"bun vs node mismatch on {name}"

        cj, wj = json.loads(c_out), json.loads(w_out)
        assert cj["execution_value"] == wj["execution_value"], f"cold vs warm value mismatch on {name}"
        assert cj["instructions_executed"] == wj["instructions_executed"], (
            f"cold vs warm instruction count mismatch on {name}: "
            f"cold={cj['instructions_executed']} warm={wj['instructions_executed']}"
        )
        ratio_node = w_med / n_med
        speedup = c_med / w_med
        emit({
            "phase": "benchmark_facade_cache",
            "workload": name,
            "cold_median_ms": round(c_med, 2),
            "warm_median_ms": round(w_med, 2),
            "warm_min_ms": round(w_min, 2),
            "warm_max_ms": round(w_max, 2),
            "node_median_ms": round(n_med, 2),
            "bun_median_ms": round(b_med, 2) if b_med is not None else None,
            "warm_over_node": round(ratio_node, 3),
            "cold_over_warm_speedup": round(speedup, 2),
            "instructions_executed": wj["instructions_executed"],
            "node_version": node_ver,
            "bun_version": bun_ver,
        })
        if ratio_node > 2.0:
            raise AssertionError(
                f"{name} warm/node ratio {ratio_node:.3f}x exceeded 2.0x ceiling "
                f"(warm={w_med:.2f}ms, node={n_med:.2f}ms)"
            )

    # Phase 2b: Live sandboxed fs.readFileSync (4 KiB) via agent-sandbox vs Node
    sb_root = td_path / "sandbox_root"
    sb_root.mkdir()
    (sb_root / "payload.txt").write_bytes(b"z" * 4096)
    sb_script = sb_root / "fs_read_live.js"
    sb_script.write_text(
        "const fs = require('fs');\n"
        "const data = fs.readFileSync('payload.txt', 'utf8');\n"
        "console.log(data.length);\n"
    )
    sb_manifest = td_path / "manifest.json"
    sb_manifest.write_text(json.dumps({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "rc-1210-5b-fs-read-e2e",
        "tool_grants": [
            {"tool_name": "read_file", "capability_tag": "fs_read"},
            {"tool_name": "js_builtins", "capability_tag": "builtin"},
            {"tool_name": "module_load", "capability_tag": "module_load"},
        ],
        "host_io_root": str(sb_root),
        "instruction_budget": 5000000,
    }))
    sb_cmd = [franken, "agent-sandbox", "--manifest", str(sb_manifest), "--input", str(sb_script)]
    sb_med, sb_min, _, _ = bench(sb_cmd, env=env_warm, cwd=str(sb_root), runs=7, warmup=1)
    sb_node_med, _, _, sb_node_out = bench(["node", str(sb_script)], env=None, cwd=str(sb_root), runs=7, warmup=1)
    assert sb_node_out.strip() == "4096"
    sb_ratio = sb_med / sb_node_med
    emit({
        "phase": "benchmark_sandbox_fs_read",
        "workload": "sandbox_fs_read_4kib",
        "franken_median_ms": round(sb_med, 2),
        "franken_min_ms": round(sb_min, 2),
        "node_median_ms": round(sb_node_med, 2),
        "ratio_over_node": round(sb_ratio, 3),
    })
    assert sb_ratio <= 2.0, f"sandbox fs_read ratio {sb_ratio:.3f}x exceeded 2.0x"

    # Phase 3: Cross-mode strict replay parity (warm->cold, cold->warm, --safe-mode)
    fs_script = td_path / "req_fs.cjs"
    rep_warm = td_path / "rep_warm.json"
    rep_cold = td_path / "rep_cold.json"
    rep_safe = td_path / "rep_safe.json"
    for rep, env, extra in [
        (rep_warm, env_warm, []),
        (rep_cold, env_cold, []),
        (rep_safe, env_warm, ["--safe-mode"]),
    ]:
        r = subprocess.run(
            [franken, "run", "--input", str(fs_script), "--extension-id", "rc1210-5b:replay",
             "--goal", "commonjs", "--module-root", str(td_path), "--instruction-budget", "5000000",
             "--out", str(rep)] + extra,
            env=env, cwd=td, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert r.returncode == 0, r.stderr.decode()

    for label, rep, env in [
        ("warm_report_replayed_cold", rep_warm, env_cold),
        ("cold_report_replayed_warm", rep_cold, env_warm),
        ("safe_mode_report_replayed_strict", rep_safe, env_warm),
    ]:
        rr = subprocess.run(
            [franken, "replay", "run", "--trace", str(rep), "--mode", "strict"],
            env=env, cwd=td, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert rr.returncode == 0, f"{label} failed: {rr.stderr.decode()}"
    emit({"phase": "strict_replay_cross_parity", "status": "pass", "checks": 3})

    # Phase 4: Fail-closed L2 disk cache tamper fallback
    cache_files = sorted(cache_dir.glob("*.frkncir3"))
    assert cache_files, "expected persisted .frkncir3 cache files in cache_dir"
    for cf in cache_files:
        raw = bytearray(cf.read_bytes())
        raw[-1] ^= 0x01
        cf.write_bytes(bytes(raw))
    r_tampered = subprocess.run(
        [franken, "run", "--input", str(fs_script), "--extension-id", "rc1210-5b:tamper",
         "--goal", "commonjs", "--module-root", str(td_path), "--instruction-budget", "5000000"],
        env=env_warm, cwd=td, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    assert r_tampered.returncode == 0, f"tampered cache failed to fall back cleanly: {r_tampered.stderr.decode()}"
    tampered_doc = json.loads(r_tampered.stdout.decode())
    warm_doc = json.loads(rep_warm.read_text())
    assert tampered_doc["execution_value"] == warm_doc["execution_value"]
    assert tampered_doc["instructions_executed"] == warm_doc["instructions_executed"]
    emit({
        "phase": "tamper_fallback_verification",
        "tampered_files": len(cache_files),
        "instructions_executed": tampered_doc["instructions_executed"],
        "status": "pass",
    })

if log_out:
    Path(log_out).parent.mkdir(parents=True, exist_ok=True)
    with open(log_out, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

print("[rc-1210-5b-e2e] ALL PHASES PASSED")
PY
