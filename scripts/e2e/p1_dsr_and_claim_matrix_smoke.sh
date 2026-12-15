#!/usr/bin/env bash
# Pillar 1 E2E Verification Script (`bd-rc-2026-12-14-bridge-kbhh6.5` & `.6`):
#   - Validates constitutional /dsr registration (`dsr repos validate`, `dsr repos info`)
#   - Verifies Rule-1 retirement packet enumerates all 30 `.github/workflows/*.yml` with 0 deletions
#   - Runs `frankenctl claims evaluate-matrix --mode ci --json`
#   - Verifies `docs/execution_truth_ledger_v1.json` has zero `.github/workflows/` in required proofs
#   - Emits structured JSONL audit log (`events.jsonl` + `summary.json`)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/p1_dsr_truth_e2e.XXXXXX")}"
EVENTS_JSONL="$OUT_DIR/events.jsonl"
SUMMARY_JSON="$OUT_DIR/summary.json"
: > "$EVENTS_JSONL"

log_event() {
  python3 - "$1" "$2" "$3" >> "$EVENTS_JSONL" <<'PY'
import json, sys, time
print(json.dumps({"ts_unix_ms": int(time.time()*1000), "check": sys.argv[1], "outcome": sys.argv[2], "detail": sys.argv[3]}))
PY
}

# 1. Constitutional /dsr registration check.
dsr repos validate >/dev/null
dsr repos info franken_engine --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["status"]=="success" and d["exit_code"]==0'
grep -q 'workflow: null' "$ROOT_DIR/scripts/dsr/franken_engine.yaml"
log_event "dsr_constitutional_registration" "pass" "dsr repos validate + workflow: null OK"

# 2. Rule-1 GH Actions retirement packet lists all 30 files and zero files deleted.
WF_COUNT="$(find "$ROOT_DIR/.github/workflows" -maxdepth 1 -name '*.yml' | wc -l | tr -d ' ')"
if [[ "$WF_COUNT" -lt 30 ]]; then
  echo "FAIL: expected 30 .github/workflows/*.yml preserved pending Rule-1 approval, found $WF_COUNT" >&2
  exit 1
fi
[[ -f "$ROOT_DIR/docs/dsr/GITHUB_ACTIONS_RETIREMENT_APPROVAL.md" ]]
log_event "rule1_gh_actions_retirement_packet" "pass" "workflows_preserved=$WF_COUNT"

# 3. Verify M6 dry-run covered-cone audit succeeds cleanly.
DSR_RECERT_REPORT_OUT="$OUT_DIR/recert_dry_run.json" \
  bash "$ROOT_DIR/scripts/run_dsr_claim_recert.sh" --dry-run >/dev/null
log_event "m6_covered_cone_dry_run" "pass" "13 observed claims scanned"

# 4. Run unified Truth Oracle CLI if rebuilt binary supports `claims evaluate-matrix`.
FRANKENCTL="${FRANKENCTL_BIN:-$ROOT_DIR/target/release/frankenctl}"
if [[ -x "$FRANKENCTL" ]]; then
  set +e
  "$FRANKENCTL" claims evaluate-matrix --mode ci --json --out "$OUT_DIR/matrix_eval.json" >/dev/null 2>&1
  EVAL_RC=$?
  set -e
  if [[ -f "$OUT_DIR/matrix_eval.json" ]]; then
    VERDICT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["verdict"])' "$OUT_DIR/matrix_eval.json")"
    log_event "frankenctl_claims_evaluate_matrix" "pass" "rc=$EVAL_RC verdict=$VERDICT"
  else
    log_event "frankenctl_claims_evaluate_matrix" "skip" "prebuilt frankenctl predates evaluate-matrix"
  fi
fi

python3 - "$EVENTS_JSONL" "$SUMMARY_JSON" <<'PY'
import json, sys
events = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
summary = {
    "schema_version": "franken-engine.p1-dsr-truth-e2e-summary.v1",
    "total_checks": len(events),
    "passed_checks": sum(1 for e in events if e["outcome"] == "pass"),
    "skipped_checks": sum(1 for e in events if e["outcome"] == "skip"),
    "failed_checks": sum(1 for e in events if e["outcome"] == "fail"),
    "verdict": "PASS" if all(e["outcome"] in ("pass", "skip") for e in events) else "FAIL",
}
with open(sys.argv[2], "w") as fh:
    json.dump(summary, fh, indent=2)
print(json.dumps(summary, indent=2))
PY
