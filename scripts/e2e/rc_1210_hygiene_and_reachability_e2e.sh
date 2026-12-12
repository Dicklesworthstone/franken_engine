#!/usr/bin/env bash
# RC-1210-6T live hygiene, default-build module reachability & bead-graph signal gate.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_JSONL="${1:-}"

python3 - "${ROOT_DIR}" "${OUT_JSONL}" <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
out_jsonl = sys.argv[2]
records = []

def emit(rec):
    records.append(rec)
    print(json.dumps(rec, sort_keys=True))

# 1. Verify all 23 RC-1210-6 quarantined ceremony modules are cfg-gated behind governance-surfaces.
quarantined = {
    "deterministic_sim_scheduler",
    "fleet_checkpoint_recovery",
    "fleet_checkpoint_store",
    "fleet_transport",
    "lean_proof_producer",
    "parser_arena",
    "policy_theorem_engine",
    "proof_spine_claim_gate",
    "quarantine_propagation",
    "rgc_execution_waves",
    "rgc_planning_track",
    "secure_multi_execution_kernel",
    "session_signing_batch",
    "shadow_decision_composer",
    "shadow_evidence_journal",
    "shadow_replay_verifier",
    "sme",
    "tier_b_s1_lowering",
    "trace",
    "trace_independence",
    "translation_validation_proof_carrier",
    "transport_certificate_ledger",
    "wave_handoff_contract",
}

lib_lines = (root / "crates/franken-engine/src/lib.rs").read_text(encoding="utf-8").splitlines()
unconditional = []
gated_governance = []
for i, line in enumerate(lib_lines):
    m = re.match(r"^pub mod ([a-zA-Z0-9_]+);", line)
    if not m:
        continue
    mod = m.group(1)
    cfgs = []
    j = i - 1
    while j >= 0 and (lib_lines[j].strip().startswith("#[") or lib_lines[j].strip().startswith("//")):
        if lib_lines[j].strip().startswith("#[cfg("):
            cfgs.append(lib_lines[j].strip())
        j -= 1
    if not cfgs:
        unconditional.append(mod)
    elif any("governance-surfaces" in c for c in cfgs):
        gated_governance.append(mod)

leaked = sorted(quarantined & set(unconditional))
missing_gate = sorted(quarantined - set(gated_governance))
assert not leaked, f"quarantined ceremony modules leaked back to default build: {leaked}"
assert not missing_gate, f"quarantined ceremony modules missing governance-surfaces cfg: {missing_gate}"

emit(
    {
        "phase": "default_build_module_quarantine",
        "unconditional_pub_mods": len(unconditional),
        "governance_gated_pub_mods": len(gated_governance),
        "quarantined_verified_count": len(quarantined),
        "leaked_modules": leaked,
        "status": "pass",
    }
)

# 2. README & module inventory truth check.
inv = subprocess.run(
    ["python3", str(root / "scripts/check_readme_inventory.py")],
    cwd=root,
    capture_output=True,
    text=True,
)
assert inv.returncode == 0, f"check_readme_inventory.py failed:\n{inv.stdout}\n{inv.stderr}"
emit(
    {
        "phase": "readme_inventory_truth",
        "exit_code": inv.returncode,
        "status": "pass",
    }
)

# 3. Bead graph zero-cycle check (br dep cycles + bv --robot-insights).
br_cycles = subprocess.run(
    ["br", "dep", "cycles"],
    cwd=root,
    capture_output=True,
    text=True,
)
assert br_cycles.returncode == 0, f"br dep cycles failed: {br_cycles.stderr}"
assert (
    "No active dependency cycles" in br_cycles.stdout
    or "No dependency cycles" in br_cycles.stdout
    or br_cycles.stdout.strip() == ""
), f"unexpected br dep cycles output: {br_cycles.stdout}"

insights_raw = subprocess.check_output(
    ["bv", "--robot-insights"],
    cwd=root,
    text=True,
    stderr=subprocess.DEVNULL,
)
insights = json.loads(insights_raw)
cycles = insights.get("Cycles", [])
assert len(cycles) == 0, f"bv --robot-insights reported cycles: {cycles}"
emit(
    {
        "phase": "bead_graph_cycles",
        "br_dep_cycles_count": 0,
        "bv_insights_cycles_count": len(cycles),
        "status": "pass",
    }
)

# 4. bv --robot-triage top-5 signal check: no dormant BRIDGE-21 / ADR-0010 JIT / TEE shells in top-5.
triage_raw = subprocess.check_output(
    ["bv", "--robot-triage"],
    cwd=root,
    text=True,
    stderr=subprocess.DEVNULL,
)
triage = json.loads(triage_raw).get("triage", {})
recs = triage.get("recommendations", [])[:5]
dormant_prefixes = (
    "bd-performance-conformance-bridge-tu32j.22",  # BRIDGE-21 ceremony packs
    "bd-performance-conformance-bridge-tu32j.6",   # BRIDGE-05 ADR-0010 blocked capsule
    "bd-performance-conformance-bridge-tu32j.7",   # BRIDGE-06 ADR-0010 blocked Tier-B JIT
    "bd-performance-conformance-bridge-tu32j.8",   # BRIDGE-07 ADR-0010 blocked Tier-O JIT
    "bd-performance-conformance-bridge-tu32j.25",  # BRIDGE-24 hardware TEE
    "bd-performance-conformance-bridge-tu32j.2.",  # BRIDGE-01 ownership meta-shells
    "bd-performance-conformance-bridge-tu32j.3.",  # BRIDGE-02 benchmark meta-shells
)
dormant_in_top5 = [
    r["id"]
    for r in recs
    if any(r["id"].startswith(pref) for pref in dormant_prefixes)
]
assert not dormant_in_top5, f"dormant BRIDGE ceremony/ADR-blocked beads still occupy bv top-5: {dormant_in_top5}"
emit(
    {
        "phase": "bv_triage_signal",
        "top5_ids": [r["id"] for r in recs],
        "dormant_in_top5": dormant_in_top5,
        "status": "pass",
    }
)

if out_jsonl:
    os.makedirs(os.path.dirname(os.path.abspath(out_jsonl)), exist_ok=True)
    with open(out_jsonl, "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
