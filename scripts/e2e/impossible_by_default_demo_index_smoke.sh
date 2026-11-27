#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root_dir"

./scripts/check_impossible_by_default_demo_index.sh

out_dir="${IMPOSSIBLE_DEMO_INDEX_SMOKE_OUT_DIR:-${root_dir}/artifacts/impossible_by_default_demo_index_smoke/$(date -u +%Y%m%dT%H%M%SZ)-$$}"
mkdir -p "$out_dir"

expect_gate_failure() {
  local case_name="$1"
  local root_override="$2"
  local examples_override="$3"
  local expected_substring="$4"
  local stderr_file="${out_dir}/${case_name}.stderr"

  set +e
  IMPOSSIBLE_DEMO_INDEX_ROOT_README="$root_override" \
    IMPOSSIBLE_DEMO_INDEX_EXAMPLES_README="$examples_override" \
    ./scripts/check_impossible_by_default_demo_index.sh >"${out_dir}/${case_name}.stdout" 2>"$stderr_file"
  local rc=$?
  set -e

  if ((rc == 0)); then
    printf 'FAIL [%s]: expected non-zero exit for mislabeled demo index\n' "$case_name" >&2
    exit 1
  fi
  if ! grep -Fq "$expected_substring" "$stderr_file"; then
    printf 'FAIL [%s]: stderr missing expected diagnostic %q\n' "$case_name" "$expected_substring" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
}

replace_once() {
  local src="$1"
  local dst="$2"
  local old="$3"
  local new="$4"
  python3 - "$src" "$dst" "$old" "$new" <<'PY'
import pathlib, sys
src, dst, old, new = sys.argv[1:5]
text = pathlib.Path(src).read_text(encoding="utf-8")
if old not in text:
    raise SystemExit(f"expected substring not found in {src}: {old!r}")
pathlib.Path(dst).write_text(text.replace(old, new, 1), encoding="utf-8")
PY
}

# Negative 1 (bd-9vouw.10): removing the fixture annotation from a fixture-only
# demo (15_proof_carrying_optimization) must fail closed because its verify.sh
# runs no engine binary.
neg1_root="${out_dir}/neg1_README.md"
replace_once \
  "${root_dir}/README.md" \
  "$neg1_root" \
  "\`./examples/15_proof_carrying_optimization/verify.sh\` *(fixture: runs no engine code)*" \
  "\`./examples/15_proof_carrying_optimization/verify.sh\`"
expect_gate_failure \
  "fixture_mislabeled_live" \
  "$neg1_root" \
  "${root_dir}/examples/README.md" \
  "does not execute frankenctl or an engine binary"

# Negative 2: removing the fixture annotation in only examples/README.md must
# fail closed on cross-document fixture consistency as well as live execution.
neg2_examples="${out_dir}/neg2_examples_README.md"
replace_once \
  "${root_dir}/examples/README.md" \
  "$neg2_examples" \
  "\`./examples/20_signed_checkpoints/verify.sh\` *(fixture: runs no engine code)*" \
  "\`./examples/20_signed_checkpoints/verify.sh\`"
expect_gate_failure \
  "cross_doc_fixture_mismatch" \
  "${root_dir}/README.md" \
  "$neg2_examples" \
  "fixture annotation mismatch"

# Negative 3: pointing a fixture row's live companion at a fixture-only script
# must fail closed.
neg3_root="${out_dir}/neg3_README.md"
replace_once \
  "${root_dir}/README.md" \
  "$neg3_root" \
  "live: \`./examples/22_live_ifc_declassification/verify.sh\`" \
  "live: \`./examples/17_information_flow_confinement/verify.sh\`"
expect_gate_failure \
  "bogus_live_companion" \
  "$neg3_root" \
  "${root_dir}/examples/README.md" \
  "live companion './examples/17_information_flow_confinement/verify.sh' does not execute frankenctl or an engine binary"

printf 'Impossible-by-default demo index smoke passed (1 positive + 3 negative checks; artifacts: %s)\n' "$out_dir"
