#!/usr/bin/env bash
# RC-1210-5AT live E2E verification for O(E) sparse SSA flow lowering,
# Mazurkiewicz WitnessMode replay equivalence, --safe-mode override,
# Tier-I budgeted tripwire fidelity, and same-invocation Node and optional Bun timings.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRANKENCTL="${FRANKENCTL_BIN:-${ROOT_DIR}/target/release/frankenctl}"
OUT_JSONL="${1:-}"

if [[ ! -x "${FRANKENCTL}" ]]; then
  echo "error: compiled frankenctl binary not found or not executable at ${FRANKENCTL}" >&2
  echo "hint: set FRANKENCTL_BIN=/path/to/frankenctl or build target/release/frankenctl via rch" >&2
  exit 1
fi

python3 -B -E - "${FRANKENCTL}" "${OUT_JSONL}" "${ROOT_DIR}/scripts/benchmarks" <<'PY'
from contextlib import chdir, contextmanager
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import sys
import tempfile

sys.path.insert(0, sys.argv[3])
import compare_external_runtimes as peers

fctl = str(Path(sys.argv[1]).resolve(strict=True))
out_jsonl = sys.argv[2]
node = shutil.which("node")
bun = shutil.which("bun")
if not node:
    raise SystemExit("Node/V8 is required for the live comparison")

@contextmanager
def optional_log(path):
    if not path:
        yield None
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "x", encoding="utf-8") as stream:
        yield stream

def emit(rec):
    line = json.dumps(rec, sort_keys=True)
    print(line, flush=True)
    if output is not None:
        print(line, file=output, flush=True)

def reverse_chain(count, nested):
    if nested:
        yield "function helper(x) { return x + 1; }"
    yield "let b0 = Math.random();"
    for i in range(1, count):
        yield f"let b{i} = 0;"
    yield "for (let k = 0; k < 2; k++) {"
    for i in range(count - 1, 0, -1):
        yield f"  b{i} = b{i - 1};"
    yield "}"
    yield f"b{count - 1};"

def run_checked(cmd):
    res = peers.execute(cmd, timeout=90)
    if res["status"] != "ok":
        raise RuntimeError(f"command failed: {res}")
    if res["stderr"]:
        raise RuntimeError(f"{cmd}: unexpected stderr: {res['stderr']!r}")
    return res["elapsed_ns"] / 1e6, res["stdout"]

with (
    optional_log(out_jsonl) as output,
    tempfile.TemporaryDirectory(prefix="rc_1210_5at_") as td,
    chdir(td),
):
    # 1. Sparse SSA O(E) reverse flow chain scaling (nested + flat)
    for label, count, nested, max_ms in [
        ("nested_30", 30, True, 200.0),
        ("nested_256", 256, True, 250.0),
        ("nested_1024", 1024, True, 500.0),
        ("flat_1000", 1000, False, 500.0),
        ("flat_1500", 1500, False, 500.0),
        ("flat_5000", 5000, False, 1500.0),
        ("flat_20000", 20000, False, 4 * 1500.0),
    ]:
        src_path = os.path.join(td, f"{label}.js")
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(reverse_chain(count, nested)) + "\n")
        source_hash = "sha256:" + peers.digest_file(Path(src_path))
        run_ms = []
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
            )
            doc = json.loads(raw)
            assert doc["source_ingestion"]["original_source_hash"] == source_hash
            assert doc["instructions_executed"] > 0
            assert doc["containment_action"] in ("allow", "challenge")
            # Two decreasing-order passes only propagate the seed to b2.
            assert doc["execution_value"] == "0", (label, doc["execution_value"])
            run_ms.append(dt)
        med = statistics.median(run_ms)
        assert med <= max_ms, f"{label} exceeded budget: {med:.1f}ms > {max_ms:.1f}ms"
        # Keep the existing end-to-end ceiling. Measure lowering separately,
        # outside process startup, parsing, execution and artifact encoding.
        _, summary = run_checked([
            fctl, "compile", "--input", src_path, "--goal", "script",
            "--parser-max-tokens", "1000000", "--profile-flow",
            "--generated-unix-ns", "1", "--out", f"{label}.compile.json",
        ])
        compiled = json.loads(summary)
        assert compiled["source_ingestion"]["original_source_hash"] == source_hash
        profile = compiled["flow_profile"]
        work = profile["sparse_flow"]
        largest = work["largest_graph_edges"]
        assert 0 < work["graphs"] and 0 < largest <= 16 * count, (label, work)
        assert count - 1 <= work["relaxations"] <= work["edges"], (label, work)
        assert work["relaxations"] <= 5 * largest, (label, work)
        assert profile["lowering_ns"] > 0
        emit(
            {
                "phase": "sparse_ssa_scaling",
                "fixture": label,
                "bindings": count,
                "nested_fn": nested,
                "source_hash": source_hash,
                "ir3_hash": compiled["hashes"]["ir3"],
                "lowering_ms": profile["lowering_ns"] / 1e6,
                "sparse_flow": work,
                "run_ms": run_ms,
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
        ("composable-v1", ["--witness-mode", "composable-v1"]),
        ("safe-composable", ["--witness-mode", "composable-v1", "--safe-mode"]),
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
                "rc1210-ssa",
                "--instruction-budget",
                "10000000",
                "--out",
                report_path,
                "--emit-trace",
                trace_path,
            ]
            + extra_flags,
        )
        doc = json.loads(raw)
        assert doc == json.loads(Path(report_path).read_bytes())
        trace_doc = json.loads(Path(trace_path).read_bytes())
        assert trace_doc == doc["replay_input"]["randomness_transcript"]
        witness = trace_doc["deterministic_witness"]
        wire_mode = {
            "diagnostic-tuple": "compact-diagnostic-tuple",
            "safe-mode-override": "boundary-only",
            "safe-composable": "composable-v1",
        }.get(mode_name, mode_name)
        assert doc["replay_input"].get("witness_mode", "canonical") == wire_mode
        ev_count = witness["event_count"]
        assert ev_count == (0 if mode_name == "boundary-only" else 6000), (mode_name, ev_count)
        assert doc["execution_value"] == "120000", f"{mode_name} value mismatch: {doc['execution_value']}"
        mode_results[mode_name] = {
            "execution_value": doc["execution_value"],
            "witness_event_count": ev_count,
            "witness_digest": witness["digest"],
            "ir4_witness_hash": doc["ir4_witness_hash"],
            "instructions": doc["instructions_executed"],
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
        )
        replay_doc = json.loads(Path(replay_out).read_bytes())
        assert replay_doc.get("complete") is True, f"replay incomplete for {mode_name}"
        assert replay_doc.get("decisions_match") is True, f"replay decisions diverged for {mode_name}"
        assert replay_doc["replay_kind"] == "reexecution"
        assert replay_doc["randomness_transcript_match"] is True
        assert replay_doc["divergence_count"] == 0
        emit(
            {
                "phase": "witness_mode_replay",
                "mode": mode_name,
                **mode_results[mode_name],
                "witness_json_bytes": len(json.dumps(witness, separators=(",", ":")).encode()),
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
    assert mode_results["safe-composable"] == mode_results["composable-v1"]
    assert len({
        mode_results[mode]["witness_digest"]
        for mode in ("canonical", "diagnostic-tuple", "composable-v1", "boundary-only")
    }) == 4, "distinct event encodings must give distinct witnesses on this fixture"
    assert len({r["ir4_witness_hash"] for r in mode_results.values()}) == 1
    assert len({r["instructions"] for r in mode_results.values()}) == 1

    # 3. Match every process output, including stderr, before comparing times.
    # The unmodified CLI command is the primary lane. Keep mode experiments
    # separate so eliding property events cannot count as a default win.
    engines = {
        "canonical": [],
        "composable-v1": ["--witness-mode", "composable-v1"],
        "boundary-only": ["--witness-mode", "boundary-only"],
    }
    binaries = {"frankenengine": fctl, "node": node}
    if bun:
        binaries["bun"] = bun
    for name, binary in binaries.items():
        spec = peers.runtime(name, binary, peers.digest_file(Path(binary)))
        if spec["status"] != "ready":
            raise RuntimeError(f"{name} probe failed: {spec}")
        emit({"phase": "live_runtime", **spec})

    benches = {
        "compute_loop": ("let acc = 0; for (let i = 0; i < 1000000; i++) { acc = (acc + i * i) % 1000003; } console.log(acc);\n", 999989),
        "prop_read_1m": ("const obj = { a: 1, b: 2, c: 3, d: 4 }; let sum = 0; for (let i = 0; i < 500000; i++) { sum += obj.a + obj.b + obj.c + obj.d; } console.log(sum);\n", 5000000),
        "arr_read_1m": ("const arr = [1, 2, 3, 4, 5, 6, 7, 8]; let sum = 0; for (let i = 0; i < 500000; i++) { sum += arr[i & 7]; } console.log(sum);\n", 2250000),
    }
    full_events = {"compute_loop": 1, "prop_read_1m": 2000001, "arr_read_1m": 500001}
    rng = random.Random(1210)
    for bname, (bsrc, result) in benches.items():
        bpath = Path(td) / f"{bname}.js"
        bpath.write_text(bsrc, encoding="utf-8")
        source_hash = peers.digest_file(bpath)
        expected = peers.output_digest(f"{result}\n".encode(), b"")
        base = [fctl, "run", "--input", str(bpath), "--extension-id", f"bench-{bname}",
                "--instruction-budget", "100000000"]
        commands = {mode: base + flags for mode, flags in engines.items()}
        commands.update({key: [path, str(bpath)] for key, path in binaries.items() if key != "frankenengine"})
        trials = {}
        digests = {}
        plan = None
        for phase, count in (("preflight", 1), ("warmup", 2), ("measured", 30)):
            for iteration in range(count):
                order = list(commands)
                rng.shuffle(order)
                for name in order:
                    raw = peers.execute(commands[name], timeout=30)
                    row = peers.decode_observable("frankenengine" if name in engines else name, raw)
                    row.update(runtime=name, phase=phase, iteration=iteration)
                    if row["status"] != "ok" or row["observable_sha256"] != expected:
                        emit({"phase": "mismatch", "workload": bname, "expected": result, "sample": row})
                        raise RuntimeError(f"{bname}: {name} failed or produced different output")
                    if name in engines:
                        doc = json.loads(raw["stdout"])
                        replay = doc["replay_input"]
                        assert replay.get("witness_mode", "canonical") == name
                        proof = replay["randomness_transcript"]["deterministic_witness"]
                        assert proof["event_count"] == (0 if name == "boundary-only" else full_events[bname])
                        assert digests.setdefault(name, proof) == proof, (bname, name, iteration)
                        current = (doc["ir4_witness_hash"], doc["instructions_executed"])
                        row.update(ir4_witness_hash=current[0], witness_mode=name,
                                   deterministic_witness=proof)
                        if plan is None:
                            plan = current
                        assert current == plan, f"{bname}: {name} changed the IR4 hash or fuel"
                    trials[name, phase, iteration] = row
        assert plan and len(trials) == 33 * len(commands)
        samples = list(trials.values())
        if peers.digest_file(bpath) != source_hash:
            raise RuntimeError(f"{bname}: input changed during comparison")
        stats = peers.summarize(samples, names=tuple(commands))
        noisy = [key for key, s in stats.items() if s["cv"] > peers.COLD_CV_LIMIT]
        med = {key: s["median_ms"] for key, s in stats.items()}
        emit({
            "phase": "same_invocation_incumbent_bench",
            "workload": bname, "source_sha256": source_hash, "observable_sha256": expected,
            "ir4_witness_hash": plan[0], "instructions": plan[1],
            "franken_canonical_ms": med["canonical"], "franken_boundary_only_ms": med["boundary-only"],
            "franken_composable_v1_ms": med["composable-v1"],
            "node_ms": med["node"], "bun_ms": med.get("bun"),
            "franken_vs_node_ratio": None if noisy else med["canonical"] / med["node"],
            "ratio_mode": "canonical", "scope": "fresh_process_diagnostic",
            "stats": stats, "witnesses": digests, "noisy": noisy, "status": "noisy" if noisy else "pass",
            "samples": samples,
        })
PY
