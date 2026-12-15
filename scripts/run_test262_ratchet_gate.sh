#!/usr/bin/env bash
set -euo pipefail

# Test262 Monotonic Pass-Set Ratchet Gate (bd-rc-2026-12-14-bridge-kbhh6.7 / .8).
# Enforces P_new >= P_base (zero silent conformance regressions) with fail-closed
# diagnostics citing exact dropped test IDs.
#
# Usage:
#   scripts/run_test262_ratchet_gate.sh <baseline_pass_set.json> <current_pass_set.json>
#   scripts/run_test262_ratchet_gate.sh --selftest

if [[ "${1:-}" == "--selftest" ]]; then
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/test262-ratchet-selftest.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  printf '{"passed_test_ids":["a.js","b.js","c.js"]}\n' >"$tmp/base.json"
  printf '{"passed_test_ids":["a.js","b.js","c.js","d.js"]}\n' >"$tmp/superset.json"
  printf '{"passed_test_ids":["a.js","c.js","d.js"]}\n' >"$tmp/regressed.json"
  "$0" "$tmp/base.json" "$tmp/superset.json"
  set +e
  "$0" "$tmp/base.json" "$tmp/regressed.json" >"$tmp/neg.out" 2>"$tmp/neg.err"
  neg_rc=$?
  set -e
  if [[ "$neg_rc" -eq 0 ]]; then
    echo "SELFTEST FAIL: ratchet failed to reject regressed pass set" >&2
    exit 1
  fi
  if ! grep -q "b.js" "$tmp/neg.out" "$tmp/neg.err"; then
    echo "SELFTEST FAIL: ratchet rejection did not cite dropped test id b.js" >&2
    exit 1
  fi
  echo "SELFTEST PASS: superset accepted (+1), regressed rejected (caught dropped b.js)"
  exit 0
fi

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <baseline_pass_set.json> <current_pass_set.json> | --selftest" >&2
  exit 2
fi

python3 - "$1" "$2" <<'PY'
import json, pathlib, sys

base_doc = json.loads(pathlib.Path(sys.argv[1]).read_text())
curr_doc = json.loads(pathlib.Path(sys.argv[2]).read_text())

def extract_ids(doc):
    if isinstance(doc, dict):
        if "passed_test_ids" in doc and isinstance(doc["passed_test_ids"], list):
            return set(doc["passed_test_ids"])
        if "results" in doc and isinstance(doc["results"], list):
            return {r["test_id"] for r in doc["results"] if r.get("outcome") == "pass"}
    raise ValueError("pass-set JSON must contain 'passed_test_ids' list or 'results' list")

base_set = extract_ids(base_doc)
curr_set = extract_ids(curr_doc)
regressed = sorted(base_set - curr_set)
gained = sorted(curr_set - base_set)

report = {
    "schema_version": "franken-engine.test262-monotonic-ratchet.v1",
    "baseline_count": len(base_set),
    "current_count": len(curr_set),
    "gained_count": len(gained),
    "regressed_count": len(regressed),
    "regressed_test_ids": regressed[:50],
    "verdict": "PASS" if not regressed else "FAIL_CLOSED_REGRESSION",
}
print(json.dumps(report, indent=2))
if regressed:
    print(f"ERROR: Test262 monotonic pass-set regression: {len(regressed)} previously passing test(s) regressed: {regressed[:10]}", file=sys.stderr)
    sys.exit(1)
PY
