#!/usr/bin/env bash
# Relocated-binary workspace portability & sibling-skew E2E smoke test
# (`bd-rc-2026-12-14-bridge-kbhh6.1` & `bd-rc-2026-12-14-bridge-kbhh6.2`).
#
# Copies freshly built frankenctl + sibling binaries into an isolated mktemp directory
# completely outside the repository checkout and verifies:
#   1. Matching `--build-fingerprint` across frankenctl and sibling binaries.
#   2. Context refactor, zero-placeholder and the packaged Test262 vectors succeed
#      from the repo and from the isolated directory with `--workspace-root <REPO>`.
#   3. Relocated commands fail closed outside the checkout without `--workspace-root` or
#      `FRANKEN_ENGINE_WORKSPACE_ROOT` (non-zero exit, structured remediation, zero `/data/tmp/rch`).
#   4. A mismatched fingerprint prevents dispatch. Explicit override logs a warning
#      and runs the same real Test262 vectors through the deliberately skewed shim.
#   5. Emits structured JSONL event log (`events.jsonl`) and `summary.json`.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${FRANKEN_BIN_DIR:-${CARGO_TARGET_DIR:-$ROOT_DIR/target}/release}"
OUT_DIR="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/p4_portability_e2e.XXXXXX")}"
RELOC_DIR="$(mktemp -d "${TMPDIR:-/tmp}/p4_relocated_bins.XXXXXX")"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd -P)"
RELOC_DIR="$(cd "$RELOC_DIR" && pwd -P)"
if [[ "$RELOC_DIR" == "$ROOT_DIR"/* || -n "$(ls -A "$OUT_DIR")" ]]; then
  echo "Use a TMPDIR outside the checkout and an empty OUT_DIR" >&2
  exit 2
fi
unset FRANKEN_ENGINE_WORKSPACE_ROOT FRANKENCTL_ALLOW_SIBLING_SKEW
EVENTS_JSONL="$OUT_DIR/events.jsonl"
SUMMARY_JSON="$OUT_DIR/summary.json"
echo "Workspace portability results in $OUT_DIR"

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
  cp "$BIN_DIR/$bin" "$RELOC_DIR/$bin"
  chmod +x "$RELOC_DIR/$bin"
  cmp "$BIN_DIR/$bin" "$RELOC_DIR/$bin"
done

# 1. Require the exact role in addition to the shared build and ABI.
for bin in "${REQUIRED_BINS[@]}"; do
  "$RELOC_DIR/$bin" --build-fingerprint >"$OUT_DIR/$bin.json"
done
PARENT_FP="$(python3 - "$OUT_DIR" "${REQUIRED_BINS[@]}" <<'PY'
import json, re, sys
from pathlib import Path
out = Path(sys.argv[1])
parent = json.loads((out / 'frankenctl.json').read_bytes())
if (parent['schema_version'] != 'franken-engine.build-fingerprint.v1'
        or parent['abi_version'] != 'v1' or not re.fullmatch('[a-f0-9]{64}', parent['build_fingerprint'])):
    raise SystemExit(f'Invalid CLI fingerprint {parent}')
for name in sys.argv[2:]:
    helper = json.loads((out / f'{name}.json').read_bytes())
    if helper != dict(parent, binary=name):
        raise SystemExit(f'Inconsistent operator {name}: {helper}')
print(parent['build_fingerprint'])
PY
)"
log_event "fingerprint_match_all" "pass" "parent_fp=$PARENT_FP"

# 2. Relocated frankenctl orchestrate context-refactor from repo cwd succeeds.
(
  cd "$ROOT_DIR"
  "$RELOC_DIR/frankenctl" orchestrate context-refactor --out "$OUT_DIR/ctx_cwd.json"
)
log_event "relocated_context_refactor_from_repo_cwd" "pass" "exit=0"

# 3. Relocated frankenctl gates zero-placeholder from repo cwd succeeds.
(
  cd "$ROOT_DIR"
  "$RELOC_DIR/frankenctl" gates zero-placeholder --out-dir "$OUT_DIR/zpg_cwd"
)
log_event "relocated_zero_placeholder_from_repo_cwd" "pass" "exit=0"

(
  cd "$ROOT_DIR"
  "$RELOC_DIR/frankenctl" test test262 --out-dir "$OUT_DIR/t262_cwd" | tee "$OUT_DIR/t262_cwd.log"
)
log_event "relocated_test262_from_repo_cwd" "pass" "exit=0"

# 4. Explicit root must override even a bad environment value.
(
  cd "$RELOC_DIR"
  export FRANKEN_ENGINE_WORKSPACE_ROOT="$RELOC_DIR/absent"
  ./frankenctl orchestrate context-refactor --workspace-root "$ROOT_DIR" --out "$OUT_DIR/ctx_flag.json"
  ./frankenctl gates zero-placeholder --workspace-root "$ROOT_DIR" --out-dir "$OUT_DIR/zpg_flag"
  ./frankenctl test test262 --workspace-root "$ROOT_DIR" --out-dir "$OUT_DIR/t262_flag" | tee "$OUT_DIR/t262_flag.log"
)
log_event "relocated_from_tmp_with_workspace_root_flag" "pass" "exit=0"

# 5. Verify the failure of every command separately. An unrelated error
# (e.g. missing helper, bad option or conformance failure) must never pass.
expect_missing_root() {
  local name="$1" rc=0 log="$OUT_DIR/$1.log"
  shift
  (cd "$RELOC_DIR" && ./frankenctl "$@") >"$log" 2>&1 || rc=$?
  cat "$log" >&2
  if [[ $rc != 2 ]] || grep -qF '/data/tmp/rch' "$log" ||
     ! grep -qF 'unable to locate franken_engine workspace root' "$log" ||
     ! grep -qF -- '--workspace-root' "$log"; then
    log_event "$name" fail "unexpected workspace diagnostic or exit=$rc"
    exit 1
  fi
  log_event "$name" pass "exit=$rc"
}
expect_missing_root ctx_fail orchestrate context-refactor
expect_missing_root zpg_fail gates zero-placeholder --out-dir "$OUT_DIR/zpg_fail"
expect_missing_root t262_fail test test262 --out-dir "$OUT_DIR/t262_fail"

# 6. Skewed sibling binary fails closed without executing body; --allow-sibling-skew overrides with warning.
SKEW_DIR="$RELOC_DIR/skew"
mkdir "$SKEW_DIR"
MARKER_FILE="$SKEW_DIR/executed.marker"
ln "$RELOC_DIR/frankenctl" "$SKEW_DIR/frankenctl"
cat > "$SKEW_DIR/franken_test262_runner" <<'EOF'
#!/usr/bin/env sh
set -eu
if [ "$#" -eq 1 ] && [ "$1" = "--build-fingerprint" ]; then
  printf '%s\n' '{"schema_version":"franken-engine.build-fingerprint.v1","binary":"franken_test262_runner","version":"0.3.0","build_fingerprint":"0000000000000000000000000000000000000000000000000000000000000000","abi_version":"v1"}'
  exit 0
fi
touch "${0%/*}/executed.marker"
exec "${0%/*}/../franken_test262_runner" "$@"
EOF
chmod +x "$SKEW_DIR/franken_test262_runner"

SKEW_RC=0
"$SKEW_DIR/frankenctl" test test262 --workspace-root "$ROOT_DIR" --out-dir "$OUT_DIR/t262_skew_blocked" \
  >"$OUT_DIR/skew_blocked.log" 2>&1 || SKEW_RC=$?
cat "$OUT_DIR/skew_blocked.log" >&2
if [[ "$SKEW_RC" -ne 2 || -e "$OUT_DIR/t262_skew_blocked" ]]; then
  echo "FAIL: skewed sibling was not blocked before creating output" >&2
  exit 1
fi
if [[ -e "$MARKER_FILE" ]]; then
  echo "FAIL: skewed sibling body executed despite fingerprint mismatch!" >&2
  exit 1
fi
if ! grep -q "SiblingBinarySkewError" "$OUT_DIR/skew_blocked.log"; then
  echo "FAIL: missing SiblingBinarySkewError diagnostic" >&2
  exit 1
fi
log_event "skewed_sibling_fail_closed" "pass" "rc=$SKEW_RC marker_absent=true"

"$SKEW_DIR/frankenctl" test test262 --workspace-root "$ROOT_DIR" --out-dir "$OUT_DIR/t262_skew_override" \
  --allow-sibling-skew 2>"$OUT_DIR/skew_override.stderr" | tee "$OUT_DIR/t262_skew_override.log"
cat "$OUT_DIR/skew_override.stderr" >&2
if [[ ! -e "$MARKER_FILE" ]]; then
  echo "FAIL: --allow-sibling-skew did not execute sibling" >&2
  exit 1
fi
python3 - "$OUT_DIR" "$ROOT_DIR" "$PARENT_FP" <<'PY'
import json, sys
from pathlib import Path
out, root = map(Path, sys.argv[1:3])
def read(path):
    return json.loads(path.read_bytes())

warnings = [json.loads(line.removeprefix('WARNING: '))
            for line in (out / 'skew_override.stderr').read_text().splitlines()
            if line.startswith('WARNING: ')]
if not any(w.get('event') == 'sibling_binary_skew_overridden'
           and w['sibling'] == 'franken_test262_runner' and w['parent_binary'] == 'frankenctl'
           and w['expected_fp'] == sys.argv[3] and w['actual_fp'] == '0' * 64 for w in warnings):
    raise SystemExit(f'Missing exact override warning {warnings}')

for mode in ('cwd', 'flag'):
    context = read(out / f'ctx_{mode}.json')['report']
    if context['outcome'] != 'pass' or not context['summary']['guard_count']:
        raise SystemExit(f'Context guards failed for {mode}')
    gate = read(out / f'zpg_{mode}/placeholder_gate_report.json')
    if gate['verdict'] != 'pass':
        raise SystemExit(f'Zero-placeholder gate failed for {mode}')
if read(out / 'ctx_cwd.json') != read(out / 'ctx_flag.json'):
    raise SystemExit('Relocation changed context analysis')

def records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]

vectors = records(root / 'crates/franken-engine/tests/test262_case_vectors.jsonl')
expected = sorted((v['test_id'], v['expected_value']) for v in vectors)
if not expected:
    raise SystemExit('Test262 inputs missing')
for mode in ('cwd', 'flag', 'skew_override'):
    name = f't262_{mode}'
    report, = (out / name).glob('*/test262_case_execution.jsonl')
    cases = records(report)
    if ('test262 blocked=false' not in (out / f'{name}.log').read_text().splitlines()
            or any(c['outcome'] != 'pass' for c in cases)
            or sorted((c['test_id'], c['observed_value']) for c in cases) != expected):
        raise SystemExit(f'Check Test262 vector outcomes in {report}')
PY
log_event "skewed_sibling_override_with_warning" "pass" "marker_present=true real_vectors_verified=true"

python3 - "$EVENTS_JSONL" "$SUMMARY_JSON" "$PARENT_FP" <<'PY'
import json, sys
events = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
required = {
    'fingerprint_match_all', 'relocated_context_refactor_from_repo_cwd',
    'relocated_zero_placeholder_from_repo_cwd', 'relocated_test262_from_repo_cwd',
    'relocated_from_tmp_with_workspace_root_flag', 'ctx_fail', 'zpg_fail', 't262_fail',
    'skewed_sibling_fail_closed', 'skewed_sibling_override_with_warning',
}
if len(events) != len(required) or {e['check'] for e in events} != required:
    raise SystemExit('Missing or repeated portability checks')
summary = {
    "schema_version": "franken-engine.p4-portability-e2e-summary.v1",
    "build_fingerprint": sys.argv[3],
    "total_checks": len(events),
    "passed_checks": sum(1 for e in events if e["outcome"] == "pass"),
    "failed_checks": sum(1 for e in events if e["outcome"] != "pass"),
    "verdict": "PASS" if all(e["outcome"] == "pass" for e in events) else "FAIL",
}
with open(sys.argv[2], "x") as fh:
    json.dump(summary, fh, indent=2)
print(json.dumps(summary, indent=2))
if summary['verdict'] != 'PASS':
    raise SystemExit(1)
PY
