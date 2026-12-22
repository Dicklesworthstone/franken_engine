#!/usr/bin/env bash
set -euo pipefail

# M1 Static-Runtime Soundness, Exit-3 Containment, Strict Replay & FE-CLAIM-012
# Containment Latency E2E Smoke Gate (bd-rc-2026-12-14-bridge-kbhh6.3 / .4).

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

frankenctl="${FRANKENCTL_BIN:-${repo_root}/target/release/frankenctl}"
if [[ ! -x "$frankenctl" ]]; then
  echo "ERROR: executable frankenctl not found at $frankenctl (set FRANKENCTL_BIN)" >&2
  exit 2
fi

run_dir="${M1_SOUNDNESS_OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/m1-soundness-smoke.XXXXXX")}"
mkdir -p "$run_dir"
events_jsonl="${run_dir}/events.jsonl"
latency_summary="${run_dir}/fe_claim_012_containment_latency.json"
: >"$events_jsonl"

python3 - "$frankenctl" "$run_dir" "$events_jsonl" "$latency_summary" <<'PY'
import json, pathlib, statistics, subprocess, sys, time

ctl = sys.argv[1]
run_dir = pathlib.Path(sys.argv[2])
events_path = pathlib.Path(sys.argv[3])
latency_summary_path = pathlib.Path(sys.argv[4])

vectors = [
    ("ifc_secret", "script", 'const s = process.env.SECRET_KEY || "none"; console.log(s);', 1, "FE-CAP-0002", None),
    ("indirect_eval", "script", 'const e = eval; console.log(e("21+21"));', 1, "FE-CAP-0001", None),
    ("comma_eval", "script", 'console.log((0, eval)("21+21"));', 1, "FE-CAP-0001", None),
    ("new_function", "script", 'console.log(new Function("return 21+21")());', 1, "FE-CAP-0001", 3),
    ("function_alias", "script", 'const F = Function; console.log(new F("return 21+21")());', 1, "FE-CAP-0001", 3),
    ("async_ctor_escape", "script", '(async function(){}).constructor("return 42")();', 1, "FE-CAP-0001", None),
    ("esm_child_process", "module", 'import cp from "child_process"; console.log(typeof cp);', 1, "FE-CAP-0001", None),
    ("shadowed_eval", "script", 'const eval = (x) => x + 1; console.log(eval(41));', 0, None, 0),
    ("pure_instanceof_fn", "script", 'const f = () => 1; console.log(f instanceof Function);', 0, None, 0),
    ("benign_compute", "script", 'console.log(21 + 21);', 0, None, 0),
    # No goal: a .js file is CommonJS, as in Node.
    ("require_child_process", None, 'require("child_process").execSync("id");', 1, "FE-CAP-0004", 2),
    ("require_fs", None, 'console.log(require("fs").readFileSync("/etc/hostname", "utf8"));', 1, "FE-CAP-0004", 2),
    ("require_http", None, 'require("http").get("http://127.0.0.1:9/");', 1, "FE-CAP-0004", 2),
    ("new_function_commonjs", None, 'console.log(new Function("return 21+21")());', 1, "FE-CAP-0001", 3),
    ("require_path", None, 'console.log(require("path").join("a", "b"));', 0, None, 0),
    ("shadowed_require", None, 'const load = (require) => require("child_process"); console.log(load((m) => m));', 0, None, 0),
]
manifest = run_dir / "sandbox.json"
manifest.write_text(json.dumps({
    "schema_version": "franken-engine.agent-sandbox-manifest.v1",
    "agent_id": "m1-soundness",
    "tool_grants": [{"tool_name": "console", "capability_tag": "console"}],
    "purpose": "runtime_execution",
}))


def goal_flags(goal):
    return ["--goal", goal] if goal else []

failures = []
with events_path.open("a") as evf:
    for vid, goal, src, exp_check_rc, exp_code, exp_run_rc in vectors:
        js = run_dir / f"{vid}.js"
        js.write_text(src + "\n")
        t0 = time.monotonic()
        ck = subprocess.run(
            [ctl, "check", "--input", str(js), *goal_flags(goal), "--format", "json"],
            text=True, capture_output=True
        )
        ck_ms = round((time.monotonic() - t0) * 1000.0, 2)
        ck_doc = json.loads(ck.stdout) if ck.stdout.strip().startswith("{") else {}
        codes = [f.get("error_code") for f in ck_doc.get("findings", [])]
        ok = (ck.returncode == exp_check_rc) and (exp_code is None or exp_code in codes)

        run_rc = None
        replay_rc = None
        sandbox_rc = None
        hook_action = None
        latency_ns = None
        if exp_run_rc is not None:
            rep = run_dir / f"{vid}.run.json"
            lat = run_dir / f"{vid}.latency.json"
            rn = subprocess.run(
                [ctl, "run", "--input", str(js), *goal_flags(goal), "--extension-id", f"smoke-{vid}",
                 "--emit-guardplane-latency", str(lat), "--out", str(rep)],
                text=True, capture_output=True
            )
            run_rc = rn.returncode
            ok = ok and (run_rc == exp_run_rc)
            if lat.exists():
                ldoc = json.loads(lat.read_text())
                hook_action = ldoc.get("containment_action")
                latency_ns = ldoc.get("containment_signal_to_action_latency_ns")
            # The sandbox must contain what run contains, with the same exit code.
            if exp_run_rc == 3:
                sandbox_rc = subprocess.run(
                    [ctl, "agent-sandbox", "--manifest", str(manifest), "--input", str(js),
                     "--out", str(run_dir / f"{vid}.sandbox.json")],
                    text=True, capture_output=True
                ).returncode
                ok = ok and sandbox_rc == 3 and hook_action == "suspend" and isinstance(latency_ns, int)
            if rep.exists():
                rp_out = run_dir / f"{vid}.replay.json"
                rp = subprocess.run(
                    [ctl, "replay", "run", "--trace", str(rep), "--mode", "strict", "--out", str(rp_out)],
                    text=True, capture_output=True
                )
                replay_rc = rp.returncode
                ok = ok and (replay_rc == 0)

        rec = {
            "vector_id": vid,
            "goal": goal,
            "check_rc": ck.returncode,
            "expected_check_rc": exp_check_rc,
            "check_codes": codes,
            "expected_code": exp_code,
            "run_rc": run_rc,
            "expected_run_rc": exp_run_rc,
            "replay_rc": replay_rc,
            "sandbox_rc": sandbox_rc,
            "hook_action": hook_action,
            "containment_latency_ns": latency_ns,
            "check_ms": ck_ms,
            "invariant_ok": ok,
        }
        evf.write(json.dumps(rec) + "\n")
        if not ok:
            failures.append(rec)

    # FE-CLAIM-012 containment latency burst
    probe_js = run_dir / "new_function.js"
    latencies_ns = []
    for i in range(100):
        lat_file = run_dir / f"lat_{i}.json"
        out_file = run_dir / f"lat_run_{i}.json"
        rn = subprocess.run(
            [
                ctl, "run",
                "--input", str(probe_js),
                "--goal", "script",
                "--extension-id", f"fe-claim-012-burst-{i}",
                "--emit-guardplane-latency", str(lat_file),
                "--out", str(out_file),
            ],
            text=True, capture_output=True
        )
        if rn.returncode != 3 or not lat_file.exists():
            failures.append({"burst_index": i, "run_rc": rn.returncode, "stderr": rn.stderr[:300]})
            continue
        ldoc = json.loads(lat_file.read_text())
        cns = ldoc.get("containment_signal_to_action_latency_ns")
        if isinstance(cns, int):
            latencies_ns.append(cns)

latencies_ns.sort()
if not latencies_ns:
    failures.append({"error": "no containment_signal_to_action_latency_ns samples collected"})
    summary = {"status": "FAIL", "samples": 0}
else:
    med_ns = int(statistics.median(latencies_ns))
    p95_ns = latencies_ns[min(len(latencies_ns) - 1, int(0.95 * len(latencies_ns)))]
    p99_ns = latencies_ns[min(len(latencies_ns) - 1, int(0.99 * len(latencies_ns)))]
    max_ns = latencies_ns[-1]
    summary = {
        "schema_version": "franken-engine.fe-claim-012-containment-latency.v1",
        "samples": len(latencies_ns),
        "median_ns": med_ns,
        "median_ms": round(med_ns / 1e6, 4),
        "p95_ns": p95_ns,
        "p95_ms": round(p95_ns / 1e6, 4),
        "p99_ns": p99_ns,
        "p99_ms": round(p99_ns / 1e6, 4),
        "max_ns": max_ns,
        "max_ms": round(max_ns / 1e6, 4),
        "slo_median_ms_ceiling": 250.0,
        "slo_met": med_ns <= 250_000_000,
    }
    if not summary["slo_met"]:
        failures.append({"error": "FE-CLAIM-012 median latency exceeded 250ms", "summary": summary})

latency_summary_path.write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps({"vectors_checked": len(vectors), "failures": len(failures), "fe_claim_012": summary}, indent=2))
if failures:
    print("FAILURES:", json.dumps(failures, indent=2), file=sys.stderr)
    sys.exit(1)
PY
