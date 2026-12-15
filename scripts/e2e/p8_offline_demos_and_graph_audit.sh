#!/usr/bin/env bash
# Pillar 8 E2E Audit: Offline Canonical Demos (<15s with CARGO=/bin/false) & Work-Graph Invariants
# (`bd-rc-2026-12-14-bridge-kbhh6.17` & `bd-rc-2026-12-14-bridge-kbhh6.18`).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/p8_offline_demos_and_graph.XXXXXX")}"
EVENTS_JSONL="$OUT_DIR/events.jsonl"
SUMMARY_JSON="$OUT_DIR/summary.json"
: > "$EVENTS_JSONL"

log_event() {
  python3 - "$1" "$2" "$3" >> "$EVENTS_JSONL" <<'PY'
import json, sys, time
print(json.dumps({"ts_unix_ms": int(time.time()*1000), "check": sys.argv[1], "outcome": sys.argv[2], "detail": sys.argv[3]}))
PY
}

# 1. Run canonical demos strictly offline with CARGO=/bin/false and RCH_BIN=/bin/false (<15s SLA).
DEMO_START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
CARGO=/bin/false RCH_BIN=/bin/false OUT_DIR="$OUT_DIR/demos" \
  "$ROOT_DIR/scripts/e2e/run_all_canonical_demos_offline.sh" >/dev/null
DEMO_END_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
DEMO_ELAPSED_MS=$((DEMO_END_MS - DEMO_START_MS))

if [[ "$DEMO_ELAPSED_MS" -ge 15000 ]]; then
  echo "FAIL: offline canonical demos exceeded 15000ms SLA (${DEMO_ELAPSED_MS}ms)" >&2
  exit 1
fi
log_event "offline_canonical_demos_under_15s" "pass" "elapsed_ms=$DEMO_ELAPSED_MS"

# 2. Verify zero GITHUB_ACTIONS leaks remain in examples/*.sh.
LEAKS="$(grep -rn "GITHUB_ACTIONS" "$ROOT_DIR/examples" --include='*.sh' || true)"
if [[ -n "$LEAKS" ]]; then
  echo "FAIL: forbidden GITHUB_ACTIONS references remain in examples/:" >&2
  echo "$LEAKS" >&2
  exit 1
fi
log_event "zero_github_actions_in_examples" "pass" "leaks=0"

# 3. Verify Beads work-graph has 0 active dependency cycles.
CYCLES_OUT="$(cd "$ROOT_DIR" && br dep cycles 2>&1)"
if ! grep -qi "No active dependency cycles" <<<"$CYCLES_OUT"; then
  echo "FAIL: active dependency cycles detected: $CYCLES_OUT" >&2
  exit 1
fi
log_event "beads_dep_cycles_zero" "pass" "$CYCLES_OUT"

# 4. Verify 5-epic crosswalk document exists and references all 5 canonical epics.
CROSSWALK="$ROOT_DIR/docs/audit/reality_check_backlog_crosswalk_2026_12.md"
for epic in \
  bd-performance-conformance-bridge-tu32j \
  bd-rc-2026-11-11-epic-g2vrp \
  bd-9vouw \
  bd-rc-1212-ls9oh \
  bd-rc-2026-12-14-bridge-kbhh6; do
  if ! grep -q "$epic" "$CROSSWALK"; then
    echo "FAIL: crosswalk missing canonical epic $epic" >&2
    exit 1
  fi
done
log_event "five_epic_crosswalk_complete" "pass" "all_5_epics_present=true"

python3 - "$EVENTS_JSONL" "$SUMMARY_JSON" "$DEMO_ELAPSED_MS" <<'PY'
import json, sys
events = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
summary = {
    "schema_version": "franken-engine.p8-offline-demos-and-graph-summary.v1",
    "demo_elapsed_ms": int(sys.argv[3]),
    "sla_ms": 15000,
    "total_checks": len(events),
    "passed_checks": sum(1 for e in events if e["outcome"] == "pass"),
    "failed_checks": sum(1 for e in events if e["outcome"] != "pass"),
    "verdict": "PASS" if all(e["outcome"] == "pass" for e in events) else "FAIL",
}
with open(sys.argv[2], "w") as fh:
    json.dump(summary, fh, indent=2)
print(json.dumps(summary, indent=2))
PY
