#!/usr/bin/env bash
# Clean-room E2E verification for Track-G 6-claim bundle (`FE-CLAIM-016..021`)
# (`bd-rc-2026-12-14-bridge-kbhh6.9` & `bd-rc-2026-12-14-bridge-kbhh6.10`).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="$HOME/.elan/bin:$HOME/.local/bin:$PATH"

OUT_DIR="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/p6_track_g_e2e.XXXXXX")}"
BUNDLE_DIR="$OUT_DIR/bundle"
GATE_ARTIFACTS="$OUT_DIR/promotion_gate"
EVENTS_JSONL="$OUT_DIR/events.jsonl"
SUMMARY_JSON="$OUT_DIR/summary.json"
mkdir -p "$BUNDLE_DIR" "$GATE_ARTIFACTS"
: > "$EVENTS_JSONL"

START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
"$ROOT_DIR/scripts/run_track_g_full_proof_bundle.sh" "$BUNDLE_DIR"
END_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
PRODUCER_ELAPSED_MS=$((END_MS - START_MS))

# Run the independent G.10 umbrella promotion gate against our clean-room bundle.
GATE_OUT="$(
  FE_CLAIM_016_021_PROOF_BUNDLE_DIR="$BUNDLE_DIR" \
  FE_CLAIM_016_021_PROMOTION_ARTIFACT_ROOT="$GATE_ARTIFACTS" \
  "$ROOT_DIR/scripts/run_fe_claim_016_021_promotion_gate.sh" ci
)"
echo "$GATE_OUT"

# Inspect latest promotion decision JSON and verify all 6 claims are proven.
DECISION_FILE="$(find "$GATE_ARTIFACTS" -name 'promotion_decision.json' | sort | tail -n 1)"
if [[ -z "$DECISION_FILE" || ! -f "$DECISION_FILE" ]]; then
  echo "FAIL: promotion_decision.json not found under $GATE_ARTIFACTS" >&2
  exit 1
fi

python3 - "$BUNDLE_DIR" "$DECISION_FILE" "$EVENTS_JSONL" "$SUMMARY_JSON" "$PRODUCER_ELAPSED_MS" <<'PY'
import hashlib, json, pathlib, sys

bundle_dir = pathlib.Path(sys.argv[1])
decision_path = pathlib.Path(sys.argv[2])
events_path = pathlib.Path(sys.argv[3])
summary_path = pathlib.Path(sys.argv[4])
elapsed_ms = int(sys.argv[5])

decision = json.loads(decision_path.read_text(encoding="utf-8"))
claims = ["FE-CLAIM-016", "FE-CLAIM-017", "FE-CLAIM-018", "FE-CLAIM-019", "FE-CLAIM-020", "FE-CLAIM-021"]

events = []
for cid in claims:
    p = bundle_dir / f"{cid}.proof.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    ev = {
        "claim_id": cid,
        "prover": data.get("producer_tool", "unknown"),
        "version": data.get("producer_version", "unknown"),
        "outcome": data.get("verdict", "missing"),
        "elapsed_ms": elapsed_ms,
        "bundle_sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        "theorem_count": data.get("theorem_count", 0),
    }
    events.append(ev)

events_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

proven_count = decision.get("proven_count", decision.get("summary", {}).get("proven_count"))
agg_decision = decision.get("decision")
if proven_count is None:
    # Support per-claim array layouts cleanly.
    rows = decision.get("claims", [])
    proven_count = sum(1 for r in rows if r.get("proven") is True or r.get("proof_verdict") == "proven")

summary = {
    "schema_version": "franken-engine.p6-track-g-e2e-summary.v1",
    "bundle_dir": str(bundle_dir),
    "decision_file": str(decision_path),
    "gate_decision": agg_decision,
    "proven_count": proven_count,
    "total_claims": len(claims),
    "producer_elapsed_ms": elapsed_ms,
    "verdict": "PASS" if (proven_count == 6 and agg_decision == "PROMOTE_ALL_TO_OBSERVED") else "FAIL",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
if summary["verdict"] != "PASS":
    raise SystemExit(f"FAIL: expected 6/6 PROMOTE_ALL_TO_OBSERVED, got {proven_count}/6 ({agg_decision})")
PY
