#!/usr/bin/env bash
# Pillar 1 E2E Verification Script (`bd-rc-2026-12-14-bridge-kbhh6.5` & `.6`):
#   - Validates constitutional /dsr registration (`dsr repos validate`, `dsr repos info`)
#   - Verifies Rule-1 retirement packet enumerates all 30 `.github/workflows/*.yml` with 0 deletions
#   - Runs `frankenctl claims evaluate-matrix --mode ci --json`
#   - Compares the CLI's observed claims with the read-only recertification scan
#   - Emits structured JSONL audit log (`events.jsonl` + `summary.json`)
set -euo pipefail
set -C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/p1_dsr_truth_e2e.XXXXXX")}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
FRANKENCTL="${FRANKENCTL_BIN:-$ROOT_DIR/target/release/frankenctl}"
if [[ "$FRANKENCTL" == */* && "$FRANKENCTL" != /* ]]; then
  FRANKENCTL="$PWD/$FRANKENCTL"
fi
cd "$ROOT_DIR" || exit 2
matrix="$ROOT_DIR/docs/claim_to_proof_matrix_v1.json"
revision="$(git rev-parse HEAD)"

# An old report must never satisfy a missing CLI invocation. Reserve the
# attempt with noclobber before invoking anything that writes via --out.
for name in events.jsonl summary.json registration.json recert_dry_run.json matrix_eval.json recert.stdout matrix.stdout; do
  if [[ -e "$OUT_DIR/$name" || -L "$OUT_DIR/$name" ]]; then
    echo "P1 output already exists: $OUT_DIR/$name" >&2
    exit 2
  fi
done
: > "$OUT_DIR/events.jsonl"
echo "p1_out_dir=$OUT_DIR"

registration=0
dsr repos validate || registration=$?
dsr repos info franken_engine --json > "$OUT_DIR/registration.json" || registration=$?

audit=0
CLAIM_TO_PROOF_MATRIX_PATH="$matrix" DSR_RECERT_REPORT_OUT="$OUT_DIR/recert_dry_run.json" \
  bash scripts/run_dsr_claim_recert.sh --dry-run > "$OUT_DIR/recert.stdout" || audit=$?

evaluation=0
"$FRANKENCTL" claims evaluate-matrix --mode ci --workspace-root "$ROOT_DIR" \
  --matrix "$matrix" --json --out "$OUT_DIR/matrix_eval.json" > "$OUT_DIR/matrix.stdout" || evaluation=$?

python3 scripts/e2e/p1_claim_reports.py "$OUT_DIR" "$revision" "$registration" "$audit" "$evaluation"
