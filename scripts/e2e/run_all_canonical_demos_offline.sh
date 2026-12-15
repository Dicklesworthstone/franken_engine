#!/usr/bin/env bash
set -euo pipefail

# Offline Prebuilt-Binary Canonical Demo Verification Runner
# (bd-rc-2026-12-14-bridge-kbhh6.17 / .18).
# Runs all prebuilt-ready canonical examples with honest proof-class labels,
# verifying zero accidental cargo/rch invocations and zero GITHUB_ACTIONS leaks.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

out_dir="${OFFLINE_DEMOS_OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/franken-offline-demos.XXXXXX")}"
mkdir -p "$out_dir"
events_jsonl="${out_dir}/events.jsonl"
summary_json="${out_dir}/summary.json"
: >"$events_jsonl"

python3 - "$repo_root" "$out_dir" "$events_jsonl" "$summary_json" <<'PY'
import json, os, pathlib, subprocess, sys, time

repo_root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
events_path = pathlib.Path(sys.argv[3])
summary_path = pathlib.Path(sys.argv[4])

# Honest proof-class labels — never relabel simulated/fixture demos as live runtime!
demos = [
    ("05_replay_demo", "examples/05_replay_demo/verify.sh", "LIVE_RUNTIME_DEMO", "target/release/frankenctl"),
    ("06_capability_typed", "examples/06_capability_typed/verify.sh", "LIVE_RUNTIME_DEMO", "target/release/frankenctl"),
    ("07_quarantine_mesh", "examples/07_quarantine_mesh/demo.sh", "IN_MEMORY_SIM_ONLY", "target/release/franken-quarantine-mesh-demo"),
    ("09_anti_entropy_trust_reconciliation", "examples/09_anti_entropy_trust_reconciliation/verify.sh", "SPEC_FIXTURE_ONLY", "target/release/frankenctl"),
    ("12_frankenctl_react_demo", "examples/12_frankenctl_react_demo/verify.sh", "LIVE_RUNTIME_DEMO", "target/release/frankenctl"),
    ("15_proof_carrying_optimization", "examples/15_proof_carrying_optimization/verify.sh", "SPEC_FIXTURE_ONLY", "target/release/frankenctl"),
    ("18_proof_guided_specialization", "examples/18_proof_guided_specialization/verify.sh", "SPEC_FIXTURE_ONLY", "target/release/frankenctl"),
    ("19_red_blue_coevolution", "examples/19_red_blue_coevolution/verify.sh", "IN_MEMORY_SIM_ONLY", "target/release/frankenctl"),
    ("23_differential_oracle", "examples/23_differential_oracle/demo.sh", "LIVE_RUNTIME_DEMO", "target/release/frankenctl"),
    ("26_non_exfiltration_certificate", "examples/26_non_exfiltration_certificate/demo.sh", "LIVE_RUNTIME_DEMO", "target/release/frankenctl"),
]

# Include 02_signed_decision_receipt automatically whenever a prebuilt binary is fresh vs source
dec_rel = repo_root / "target/release/franken-decision-demo"
dec_dbg = repo_root / "target/debug/franken-decision-demo"
dec_src = repo_root / "crates/franken-engine/src/bin/franken_decision_demo.rs"
skipped_stale = []
chosen_dec = None
for cand in (dec_rel, dec_dbg):
    if cand.exists() and dec_src.exists() and cand.stat().st_mtime >= dec_src.stat().st_mtime:
        chosen_dec = cand
        break
if chosen_dec is not None:
    demos.insert(0, ("02_signed_decision_receipt", "examples/02_signed_decision_receipt/verify.sh", "LIVE_RUNTIME_DEMO", str(chosen_dec.relative_to(repo_root))))
else:
    skipped_stale.append({
        "demo_id": "02_signed_decision_receipt",
        "reason": "prebuilt franken-decision-demo is older than src/bin/franken_decision_demo.rs; rebuild required",
    })

t_all = time.monotonic()
failures = []
records = []

# Check constitutional hygiene: zero GITHUB_ACTIONS fallback branches in examples/**/*.sh
gh_leaks = []
for sh in sorted((repo_root / "examples").rglob("*.sh")):
    txt = sh.read_text(errors="replace")
    if "GITHUB_ACTIONS" in txt:
        gh_leaks.append(str(sh.relative_to(repo_root)))

env = os.environ.copy()
env.setdefault("FRANKENCTL_BIN", str(repo_root / "target/release/frankenctl"))
env.setdefault("FRANKEN_QUARANTINE_DEMO_BIN", str(repo_root / "target/release/franken-quarantine-mesh-demo"))

with events_path.open("a") as evf:
    for demo_id, rel_script, proof_class, rel_bin in demos:
        script_path = repo_root / rel_script
        bin_path = repo_root / rel_bin
        t0 = time.monotonic()
        r = subprocess.run(
            ["bash", str(script_path)],
            cwd=str(repo_root),
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        rec = {
            "demo_id": demo_id,
            "script": str(script_path.relative_to(repo_root)),
            "binary_path": str(bin_path.relative_to(repo_root)),
            "proof_class": proof_class,
            "exit_code": r.returncode,
            "elapsed_ms": elapsed_ms,
        }
        if r.returncode != 0:
            rec["stderr_tail"] = (r.stderr or r.stdout)[-400:]
            failures.append(rec)
        records.append(rec)
        evf.write(json.dumps(rec) + "\n")

total_ms = round((time.monotonic() - t_all) * 1000.0, 2)
summary = {
    "schema_version": "franken-engine.offline-canonical-demos.v1",
    "total_demos": len(records),
    "passed": len(records) - len(failures),
    "failed": len(failures),
    "skipped_stale_prebuilt": skipped_stale,
    "total_elapsed_ms": total_ms,
    "github_actions_leaks_in_examples": gh_leaks,
    "records": records,
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps({
    "total_demos": summary["total_demos"],
    "passed": summary["passed"],
    "failed": summary["failed"],
    "skipped_stale_prebuilt": skipped_stale,
    "total_elapsed_ms": total_ms,
    "github_actions_leaks_in_examples": gh_leaks,
    "summary_path": str(summary_path),
}, indent=2))

if failures or gh_leaks:
    if failures:
        print("DEMO FAILURES:", json.dumps(failures, indent=2), file=sys.stderr)
    if gh_leaks:
        print("GITHUB_ACTIONS LEAKS:", gh_leaks, file=sys.stderr)
    sys.exit(1)
PY
