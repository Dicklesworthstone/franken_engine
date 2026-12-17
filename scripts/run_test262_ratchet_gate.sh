#!/usr/bin/env bash
set -euo pipefail

# Test262 Monotonic Pass-Set Ratchet Gate (bd-rc-2026-12-14-bridge-kbhh6.7 / .8).
# Enforces P_new >= P_base (zero silent conformance regressions) with fail-closed
# diagnostics citing exact dropped test IDs.
#
# Usage:
#   scripts/run_test262_ratchet_gate.sh <baseline_pass_set.json> <current_pass_set.json>
#   scripts/run_test262_ratchet_gate.sh <prior/test262_evidence.jsonl> <new/test262_evidence.jsonl>
#   scripts/run_test262_ratchet_gate.sh --selftest

if [[ $# == 1 && "$1" == "--selftest" ]]; then
  base='{"passed_test_ids":["a.js","b.js","c.js"]}'
  bash "$0" <(echo "$base") <(echo '{"passed_test_ids":["a.js","b.js","c.js","d.js"]}')
  neg_rc=0
  failure="$(bash "$0" <(echo "$base") <(echo '{"passed_test_ids":["a.js","c.js","d.js"]}') 2>&1)" || neg_rc=$?
  if [[ "$neg_rc" -ne 1 ]]; then
    echo "SELFTEST FAIL: ratchet failed to reject regressed pass set" >&2
    exit 1
  fi
  if [[ "$failure" != *'"b.js"'* || "$failure" != *"FAIL_CLOSED_REGRESSION"* ]]; then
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
from collections import Counter
import json
from pathlib import Path
import re
import sys

OUTCOMES = {"pass": "passed", "fail": "failed", "timeout": "timed_out",
            "waived": "waived", "crash": "crashed"}

def unique(pairs):
    doc = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError(f"duplicate JSON key {key!r}")
        doc[key] = value
    return doc

def extract_ids(path):
    seen, passed, counts = set(), set(), Counter()
    header = scope = None
    with path.open(encoding="utf-8") as source:
        if path.suffix == ".jsonl":
            header = json.loads(source.readline(), object_pairs_hook=unique)
            if not isinstance(header, dict) or header.get("schema_version") != "franken-engine.test262-evidence.v1":
                raise ValueError("invalid Test262 evidence header")
            scope = (header.get("pin_hash"), header.get("profile_hash"))
            if not all(isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h) for h in scope):
                raise ValueError("missing pin or profile hash")
            rows = (json.loads(line, object_pairs_hook=unique) for line in source)
        else:
            doc = json.load(source, object_pairs_hook=unique)
            if not isinstance(doc, dict) or ("passed_test_ids" in doc) == ("results" in doc):
                raise ValueError("expected exactly one of passed_test_ids or results")
            rows = doc.get("results", doc.get("passed_test_ids"))
            if not isinstance(rows, list):
                raise ValueError("expected an array of cases")
            if "passed_test_ids" in doc:
                rows = ({"test_id": name, "outcome": "pass"} for name in rows)
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("expected a case object")
            if header and (row.get("event") != "test262_case_evaluated"
                           or row.get("component") != "test262_release_gate"):
                raise ValueError("unexpected evidence event")
            name, outcome = row.get("test_id"), row.get("outcome")
            if not isinstance(name, str) or not name or name.strip() != name or name in seen:
                raise ValueError(f"invalid or duplicate test ID {name!r}")
            if not isinstance(outcome, str) or outcome not in OUTCOMES:
                raise ValueError(f"unknown outcome for {name}: {outcome!r}")
            seen.add(name)
            counts[OUTCOMES[outcome]] += 1
            if outcome == "pass":
                passed.add(name)
    if header:
        counts["total_profile_tests"] = len(seen)
        counts["blocked_failures"] = counts["failed"] + counts["timed_out"] + counts["crashed"]
        for key in (*OUTCOMES.values(), "total_profile_tests", "blocked_failures"):
            if type(header.get(key)) is not int or header[key] != counts[key]:
                raise ValueError(f"inconsistent {key} in {path}")
    return scope, seen, passed

try:
    scope, baseline_cases, base_set = extract_ids(Path(sys.argv[1]))
    current_scope, current_cases, curr_set = extract_ids(Path(sys.argv[2]))
    if not base_set:
        raise ValueError("baseline contains no passing tests")
    if scope and scope != current_scope:
        raise ValueError("baseline evidence requires the same pin and profile in current evidence")
except (OSError, ValueError) as exc:
    print(f"ERROR: invalid Test262 evidence: {exc}", file=sys.stderr)
    sys.exit(2)

regressed = sorted(base_set - curr_set)
gained = sorted(curr_set - base_set)
missing = sorted(baseline_cases - current_cases) if scope else []

report = {
    "schema_version": "franken-engine.test262-monotonic-ratchet.v1",
    "baseline_count": len(base_set),
    "current_count": len(curr_set),
    "gained_count": len(gained),
    "regressed_count": len(regressed),
    "regressed_test_ids": regressed,
    "missing_test_ids": missing,
    "verdict": "PASS" if not regressed and not missing else "FAIL_CLOSED_REGRESSION",
}
print(json.dumps(report, indent=2))
if regressed:
    print(f"ERROR: Test262 monotonic pass-set regression: {len(regressed)} previously passing test(s) regressed: {regressed[:10]}", file=sys.stderr)
    sys.exit(1)
if missing:
    print(f"ERROR: missing Test262 evidence for {len(missing)} cases: {missing[:10]}", file=sys.stderr)
    sys.exit(1)
PY
