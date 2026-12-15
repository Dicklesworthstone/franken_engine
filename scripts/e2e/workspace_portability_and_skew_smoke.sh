#!/usr/bin/env bash
# Relocated-binary workspace portability & sibling-skew E2E smoke test
# (`bd-rc-2026-12-14-bridge-kbhh6.1` & `bd-rc-2026-12-14-bridge-kbhh6.2`).
#
# Copies freshly built frankenctl + sibling binaries into an isolated mktemp directory
# completely outside the repository checkout and verifies:
#   1. Matching `--build-fingerprint` across frankenctl and sibling binaries.
#   2. Relocated `frankenctl orchestrate context-refactor` and `frankenctl gates zero-placeholder`
#      succeed from repo cwd (exit 0) and from /tmp with `--workspace-root <REPO>` (exit 0).
#   3. Relocated commands fail closed from /tmp without `--workspace-root` or
#      `FRANKEN_ENGINE_WORKSPACE_ROOT` (non-zero exit, structured remediation, zero `/data/tmp/rch`).
#   4. Skewed fake sibling `franken_test262_runner` fails closed with `SiblingBinarySkewError`
#      without executing the skewed sibling body, while `--allow-sibling-skew` permits execution
#      and logs a structured skew override warning.
#   5. Emits structured JSONL event log (`events.jsonl`) and `summary.json`.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${FRANKEN_BIN_DIR:-$ROOT_DIR/target/release}"
OUT_DIR="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/p4_portability_e2e.XXXXXX")}"
RELOC_DIR="$(mktemp -d "${TMPDIR:-/tmp}/p4_relocated_bins.XXXXXX")"
EVENTS_JSONL="$OUT_DIR/events.jsonl"
SUMMARY_JSON="$OUT_DIR/summary.json"
: > "$EVENTS_JSONL"

log_event() {
  local check="$1" outcome="$2" detail="$3"
  python3 - "$check" "$outcome" "$detail" >> "$EVENTS_JSONL" <<'PY'
import json, sys, time
print(json.dumps({
    "ts_unix_ms": int(time.time() * 1000),
    "check": sys.argv[1],
    "outcome": sys.argv[2],
    "detail": sys.argv[3],
}))
PY
}

REQUIRED_BINS=(
  frankenctl
  franken_orchestrator_context_refactor
  franken_test262_runner
  franken_zero_placeholder_gate
)

for bin in "${REQUIRED_BINS[@]}"; do
  if [[ ! -x "$BIN_DIR/$bin" ]]; then
    echo "ERROR: missing required executable $BIN_DIR/$bin (set FRANKEN_BIN_DIR or build release bins)" >&2
    exit 2
  fi
  cp -f "$BIN_DIR/$bin" "$RELOC_DIR/$bin"
  chmod +x "$RELOC_DIR/$bin"
done

# 1. Verify identical build_fingerprint across frankenctl and copied siblings.
PARENT_FP_JSON="$("$RELOC_DIR/frankenctl" --build-fingerprint)"
PARENT_FP="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert len(d["build_fingerprint"])==64 and d["abi_version"]=="v1"; print(d["build_fingerprint"])' "$PARENT_FP_JSON")"
for bin in "${REQUIRED_BINS[@]}"; do
  SIB_JSON="$("$RELOC_DIR/$bin" --build-fingerprint)"
  SIB_FP="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["build_fingerprint"])' "$SIB_JSON")"
  if [[ "$SIB_FP" != "$PARENT_FP" ]]; then
    echo "FAIL: fingerprint mismatch for $bin ($SIB_FP != $PARENT_FP)" >&2
    log_event "fingerprint_match:$bin" "fail" "$SIB_FP != $PARENT_FP"
    exit 1
  fi
done
log_event "fingerprint_match_all" "pass" "parent_fp=$PARENT_FP"

# 2. Relocated frankenctl orchestrate context-refactor from repo cwd succeeds.
(
  cd "$ROOT_DIR"
  unset FRANKEN_ENGINE_WORKSPACE_ROOT
  "$RELOC_DIR/frankenctl" orchestrate context-refactor --out "$OUT_DIR/ctx_cwd.json" >/dev/null
)
log_event "relocated_context_refactor_from_repo_cwd" "pass" "exit=0"

# 3. Relocated frankenctl gates zero-placeholder from repo cwd succeeds.
(
  cd "$ROOT_DIR"
  unset FRANKEN_ENGINE_WORKSPACE_ROOT
  "$RELOC_DIR/frankenctl" gates zero-placeholder --out-dir "$OUT_DIR/zpg_cwd" >/dev/null
)
log_event "relocated_zero_placeholder_from_repo_cwd" "pass" "exit=0"

# 4. Relocated commands from /tmp WITH --workspace-root succeed.
(
  cd /tmp
  unset FRANKEN_ENGINE_WORKSPACE_ROOT
  "$RELOC_DIR/frankenctl" orchestrate context-refactor --workspace-root "$ROOT_DIR" --out "$OUT_DIR/ctx_flag.json" >/dev/null
  "$RELOC_DIR/frankenctl" gates zero-placeholder --workspace-root "$ROOT_DIR" --out-dir "$OUT_DIR/zpg_flag" >/dev/null
)
log_event "relocated_from_tmp_with_workspace_root_flag" "pass" "exit=0"

# 5. Relocated commands from /tmp WITHOUT --workspace-root fail closed with zero RCH leak.
set +e
TMP_ERR_CTX="$(cd /tmp && env -u FRANKEN_ENGINE_WORKSPACE_ROOT "$RELOC_DIR/frankenctl" orchestrate context-refactor 2>&1)"
TMP_RC_CTX=$?
TMP_ERR_ZPG="$(cd /tmp && env -u FRANKEN_ENGINE_WORKSPACE_ROOT "$RELOC_DIR/frankenctl" gates zero-placeholder --out-dir "$OUT_DIR/zpg_fail" 2>&1)"
TMP_RC_ZPG=$?
set -e

if [[ "$TMP_RC_CTX" -eq 0 ]] || [[ "$TMP_RC_ZPG" -eq 0 ]]; then
  echo "FAIL: relocated command unexpectedly succeeded from /tmp without workspace root (ctx=$TMP_RC_CTX zpg=$TMP_RC_ZPG)" >&2
  exit 1
fi
if grep -q "/data/tmp/rch" <<<"$TMP_ERR_CTX$TMP_ERR_ZPG"; then
  echo "FAIL: leaked /data/tmp/rch path in error output" >&2
  exit 1
fi
if ! grep -q -- "--workspace-root" <<<"$TMP_ERR_CTX" || ! grep -q -- "--workspace-root" <<<"$TMP_ERR_ZPG"; then
  echo "FAIL: missing actionable --workspace-root remediation in fail-closed error" >&2
  exit 1
fi
log_event "relocated_from_tmp_without_root_fails_closed" "pass" "ctx_rc=$TMP_RC_CTX zpg_rc=$TMP_RC_ZPG"

# 6. Skewed sibling binary fails closed without executing body; --allow-sibling-skew overrides with warning.
SKEW_DIR="$(mktemp -d "${TMPDIR:-/tmp}/p4_skew_test.XXXXXX")"
MARKER_FILE="$SKEW_DIR/executed.marker"
cp -f "$RELOC_DIR/frankenctl" "$SKEW_DIR/frankenctl"
cat > "$SKEW_DIR/franken_test262_runner" <<EOF
#!/usr/bin/env sh
if [ "\$1" = "--build-fingerprint" ]; then
  printf '%s\n' '{"schema_version":"franken-engine.build-fingerprint.v1","binary":"franken_test262_runner","version":"0.3.0","build_fingerprint":"0000000000000000000000000000000000000000000000000000000000000000","abi_version":"v1"}'
  exit 0
fi
touch "$MARKER_FILE"
exit 0
EOF
chmod +x "$SKEW_DIR/franken_test262_runner"

set +e
SKEW_ERR="$("$SKEW_DIR/frankenctl" test test262 --out-dir "$OUT_DIR/t262_skew_blocked" 2>&1)"
SKEW_RC=$?
set -e

if [[ "$SKEW_RC" -eq 0 ]]; then
  echo "FAIL: skewed sibling was not blocked" >&2
  exit 1
fi
if [[ -e "$MARKER_FILE" ]]; then
  echo "FAIL: skewed sibling body executed despite fingerprint mismatch!" >&2
  exit 1
fi
if ! grep -q "SiblingBinarySkewError" <<<"$SKEW_ERR"; then
  echo "FAIL: missing SiblingBinarySkewError diagnostic: $SKEW_ERR" >&2
  exit 1
fi
log_event "skewed_sibling_fail_closed" "pass" "rc=$SKEW_RC marker_absent=true"

OVERRIDE_STDERR="$("$SKEW_DIR/frankenctl" test test262 --out-dir "$OUT_DIR/t262_skew_override" --allow-sibling-skew 2>&1 >/dev/null)"
if [[ ! -e "$MARKER_FILE" ]]; then
  echo "FAIL: --allow-sibling-skew did not execute sibling" >&2
  exit 1
fi
if ! grep -q "sibling_binary_skew_overridden" <<<"$OVERRIDE_STDERR"; then
  echo "FAIL: --allow-sibling-skew missing structured warning: $OVERRIDE_STDERR" >&2
  exit 1
fi
log_event "skewed_sibling_override_with_warning" "pass" "marker_present=true"

python3 - "$EVENTS_JSONL" "$SUMMARY_JSON" "$PARENT_FP" <<'PY'
import json, sys
events = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
summary = {
    "schema_version": "franken-engine.p4-portability-e2e-summary.v1",
    "build_fingerprint": sys.argv[3],
    "total_checks": len(events),
    "passed_checks": sum(1 for e in events if e["outcome"] == "pass"),
    "failed_checks": sum(1 for e in events if e["outcome"] != "pass"),
    "verdict": "PASS" if all(e["outcome"] == "pass" for e in events) else "FAIL",
}
with open(sys.argv[2], "w") as fh:
    json.dump(summary, fh, indent=2)
print(json.dumps(summary, indent=2))
PY
