#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir" || exit 1

mode="${1:-ci}"
component="semantic_donor_spec"
bead_id="bd-3u5"
doc_path="docs/SEMANTIC_DONOR_SPEC.md"
plan_path="docs/plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "artifacts/${component}"
run_dir="$(mktemp -d "artifacts/${component}/${timestamp}.XXXXXXXX")"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/semantic_donor_spec_events.jsonl"

declare -a commands_run=()
failed_command=""
failed_error_code=""
manifest_written=false
declared_entries="null"
evidence_scope="structure_and_schema_only"
behavior_dir="${run_dir}/behavior"

run_step() {
  local command_text="$1"
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  if ! "$@"; then
    failed_command="$command_text"
    if [[ -z "$failed_error_code" ]]; then
      failed_error_code="FE-SEM-DONOR-0006"
    fi
    return 1
  fi
}

require_literal() {
  local literal="$1"
  local file="$2"
  local code="$3"
  if ! rg --no-config -nFi -- "$literal" "$file" >/dev/null; then
    echo "missing required literal in ${file}: ${literal}" >&2
    failed_error_code="$code"
    return 1
  fi
}

semantic_entries() {
  # Examples in section 2 and references inside a description are not
  # declarations. Check every required ID, including both native epoch cases.
  python3 - "$1" <<'PY'
import collections
import json
import re
import sys
from pathlib import Path

def invalid(message):
    print(message, file=sys.stderr)
    sys.exit(3)


document = Path(sys.argv[1]).read_text(encoding="utf-8")
entries = []
fence = None
inside = found = False
for line in re.sub(r"<!--.*?(?:-->|\Z)", "", document, flags=re.S).splitlines():
    if fence:
        if re.fullmatch(r" {0,3}" + fence[0] + "{" + str(len(fence)) + r",}\s*", line):
            fence = None
        continue
    opening = re.match(r" {0,3}(`{3,}|~{3,})", line)
    if opening:
        fence = opening[1]
    elif line.startswith("## "):
        inside = line.rstrip() == "## 4. Compatibility-Critical Semantic Entries"
        if inside and found:
            invalid("duplicate semantic declaration section")
        found |= inside
    elif inside and re.match(r"\s*[-+*]\s+`?SEM-", line):
        entry = re.fullmatch(r"- `(SEM-[A-Z]{3}-[0-9]{3})`:[ \t]+\S.*", line)
        if not entry:
            invalid(f"malformed semantic declaration: {line}")
        entries.append(entry[1])
if not found or inside or fence:
    invalid("expected one complete semantic declaration section")
duplicates = sorted(name for name, count in collections.Counter(entries).items() if count > 1)
minimum = dict(LEX=2, FUN=2, OBJ=4, EQL=2, NUM=1, ARR=1, ITR=1, GEN=1,
               PRM=3, ASY=2, MOD=2, ERR=2, JSN=4, REG=1, SEC=2)
required = {f"SEM-{domain}-{n:03}" for domain, size in minimum.items() for n in range(1, size + 1)}
missing = sorted(required.difference(entries))
if missing or duplicates:
    invalid(f"invalid semantic declarations, missing {missing}, duplicates {duplicates}")
print(json.dumps(entries))
PY
}

validate_machine_readable_fixture() {
  python3 - "$1" <<'PY'
import re
import sys
from pathlib import Path

import yaml


def invalid(message):
    print(f"fixture {sys.argv[1]}: {message}", file=sys.stderr)
    sys.exit(3)


def text(node):
    return isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:str" and node.value.strip()


try:
    record = yaml.compose(Path(sys.argv[1]).read_text(encoding="utf-8"), Loader=yaml.SafeLoader)
except yaml.YAMLError as error:
    invalid(error)
if not isinstance(record, yaml.MappingNode):
    invalid("expected a mapping")
fields = {}
for key, value in record.value:
    if not text(key) or key.value in fields:
        invalid("invalid or duplicate field")
    fields[key.value] = value
for name in ("semantic_id", "category", "observable_contract", "compatibility_impact", "waiver_policy", "status"):
    if not text(fields.get(name)):
        invalid(f"missing or invalid {name}")
if not re.fullmatch(r"SEM-[A-Z]{3}-[0-9]{3}", fields["semantic_id"].value):
    invalid("invalid semantic_id")
for name in ("edge_cases", "test262_refs", "lockstep_fixture_refs"):
    values = fields.get(name)
    if not isinstance(values, yaml.SequenceNode) or not values.value or not all(map(text, values.value)):
        invalid(f"missing or invalid {name}")
    if len({item.value.strip() for item in values.value}) != len(values.value):
        invalid(f"duplicate value in {name}")
PY
}

check_document_structure() {
  require_literal "## 1. Purpose And Scope" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 2. Semantic Entry Schema (Machine-Readable Contract)" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 3. Semantic Domain Catalog" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 4. Compatibility-Critical Semantic Entries" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 5. Edge-Case Coverage Requirements" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 6. test262 And Lockstep Mapping Rules" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 7. Non-Goals (Explicitly Excluded)" "$doc_path" "FE-SEM-DONOR-0001" || return 1
  require_literal "## 8. Structured Audit Requirements" "$doc_path" "FE-SEM-DONOR-0001" || return 1

  require_literal "test262_refs" "$doc_path" "FE-SEM-DONOR-0002" || return 1
  require_literal "lockstep_fixture_refs" "$doc_path" "FE-SEM-DONOR-0002" || return 1
  require_literal "observable semantics" "$doc_path" "FE-SEM-DONOR-0002" || return 1
  require_literal "not HOW donor engines implement it" "$doc_path" "FE-SEM-DONOR-0002" || return 1

  require_literal "- [x] Add semantic donor spec document (observable behavior, edge cases, compatibility-critical semantics) as implementation source of truth (\`docs/SEMANTIC_DONOR_SPEC.md\`)." "$plan_path" "FE-SEM-DONOR-0003" || return 1

  local field
  for field in trace_id decision_id policy_id component event outcome error_code; do
    require_literal "\`${field}\`" "$doc_path" "FE-SEM-DONOR-0005" || return 1
  done

  if ! declared_entries="$(semantic_entries "$doc_path")"; then
    declared_entries="null"
    failed_error_code="FE-SEM-DONOR-0002"
    return 1
  fi
}

run_schema_fixtures() {
  local pass_fixture="${run_dir}/semantic_fixture_pass.yml"
  local fail_fixture="${run_dir}/semantic_fixture_fail_missing_field.yml"

  cat >"$pass_fixture" <<'EOF' || return 1
semantic_id: SEM-PRM-001
category: promise-microtasks
observable_contract: FIFO microtask ordering for promise jobs.
edge_cases:
  - nested queueMicrotask in then
compatibility_impact: high
test262_refs:
  - test/built-ins/Promise/prototype/then/S25.4.5.3_A5.1_T1.js
lockstep_fixture_refs:
  - artifacts/lockstep/promise_fifo_jobs_seed_v1.json
waiver_policy: explicit-waiver-required
status: required
EOF

  cat >"$fail_fixture" <<'EOF' || return 1
semantic_id: SEM-PRM-002
category: promise-microtasks
observable_contract: rejection propagation ordering
edge_cases:
  - then throws synchronously
compatibility_impact: high
test262_refs:
  - test/built-ins/Promise/prototype/catch/name.js
# lockstep_fixture_refs: this comment is not a field
waiver_policy: explicit-waiver-required
status: required
EOF

  if ! validate_machine_readable_fixture "$pass_fixture"; then
    failed_error_code="FE-SEM-DONOR-0004"
    return 1
  fi

  if validate_machine_readable_fixture "$fail_fixture"; then
    echo "expected fail fixture to be rejected by schema validator" >&2
    failed_error_code="FE-SEM-DONOR-0004"
    return 1
  elif [[ $? != 3 ]]; then
    return 1
  fi
  local invalid_record="${run_dir}/duplicate_key.yml"
  { cat "$pass_fixture" && printf '%s\n' 'semantic_id: SEM-PRM-002'; } >"$invalid_record" || return 1
  if validate_machine_readable_fixture "$invalid_record"; then
    echo "duplicate fixture key accepted" >&2
    return 1
  elif [[ $? != 3 ]]; then
    return 1
  fi

  # Exercise real declarations, including a deletion whose references remain.
  local invalid="${run_dir}/invalid_declarations.md"
  semantic_entries "$doc_path" >/dev/null || return 1
  awk '/^- `SEM-OBJ-004`:/ {print} {print}' "$doc_path" >"$invalid" || return 1
  if semantic_entries "$invalid"; then
    echo "duplicate semantic declaration accepted" >&2
    return 1
  elif [[ $? != 3 ]]; then
    return 1
  fi
  local missing="${run_dir}/missing_declaration.md"
  awk '!/^- `SEM-OBJ-004`:/' "$doc_path" >"$missing" || return 1
  if semantic_entries "$missing"; then
    echo "cross-reference counted as a semantic declaration" >&2
    return 1
  elif [[ $? != 3 ]]; then
    return 1
  fi
  local fenced="${run_dir}/fenced_declaration.md"
  awk '/^- `SEM-OBJ-004`:/ {print "~~~"; print; print "~~~"; next} {print}' "$doc_path" >"$fenced" || return 1
  if semantic_entries "$fenced"; then
    echo "fenced example counted as a semantic declaration" >&2
    return 1
  elif [[ $? != 3 ]]; then
    return 1
  fi
}

run_behavior() {
  local tree pins=crates/franken-engine/tests/test262_conformance_pins.toml
  # shellcheck source=scripts/lib/test262_pinned_tree.sh
  source scripts/lib/test262_pinned_tree.sh || return 1
  tree="$(test262_pinned_tree "${TEST262_SUITE_PATH:-/data/projects/test262_corpus}" "$pins")" || {
    failed_error_code="FE-SEM-DONOR-0007"
    return 1
  }
  evidence_scope="selected_test262_variants_lockstep_and_external_epoch_pin_checks"
  python3 -B -m scripts.e2e.semantic_donor --suite "$tree" --out "$behavior_dir" \
    --declarations "$declared_entries" || {
    failed_error_code="FE-SEM-DONOR-0008"
    return 1
  }
  test262_verify_tree "$tree" "$(test262_pinned_commit "$pins")" || return 1
}

run_mode() {
  case "$mode" in
    check)
      run_step "semantic donor spec structure checks" check_document_structure
      ;;
    test)
      run_step "semantic donor schema fixtures" run_schema_fixtures
      run_step "python3 -B -m unittest scripts.tests.test_semantic_donor" python3 -B -m unittest scripts.tests.test_semantic_donor
      ;;
    behavior)
      run_step "semantic donor spec structure checks" check_document_structure
      run_step "pinned Test262, Node/Bun comparison and authenticated replay" run_behavior
      ;;
    ci)
      run_step "semantic donor spec structure checks" check_document_structure
      run_step "semantic donor schema fixtures" run_schema_fixtures
      run_step "python3 -B -m unittest scripts.tests.test_semantic_donor" python3 -B -m unittest scripts.tests.test_semantic_donor
      run_step "pinned Test262, Node/Bun comparison and authenticated replay" run_behavior
      ;;
    *)
      echo "usage: $0 [check|test|behavior|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome git_commit dirty_worktree idx comma
  local run_id="${run_dir##*/}" mode_json

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true
  mode_json="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$mode")" || return 1

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
  else
    outcome="fail"
  fi

  git_commit="$(git rev-parse HEAD || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD --; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"${run_dir}/commands.txt"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.semantic-donor-spec.run-manifest.v1",'
    echo "  \"component\": \"${component}\","
    echo "  \"bead_id\": \"${bead_id}\","
    printf '  "mode": %s,\n' "$mode_json"
    echo "  \"evidence_scope\": \"${evidence_scope}\","
    if [[ -d "$behavior_dir" ]]; then
      echo '  "unverified": ["SEM-SEC-002 durable frontier recovery", "SEM-JSN-004 stdlib unsupported-surface policy"],'
    fi
    echo "  \"declared_entries\": ${declared_entries},"
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"outcome\": \"${outcome}\","
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"${failed_command}\","
    fi
    if [[ -n "$failed_error_code" ]]; then
      echo "  \"error_code\": \"${failed_error_code}\","
    else
      echo '  "error_code": null,'
    fi
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"${commands_run[$idx]}\"${comma}"
    done
    echo '  ],'
    echo '  "artifacts": {'
    if [[ -f "$behavior_dir/observations.jsonl" ]]; then
      echo "    \"observations\": \"${behavior_dir}/observations.jsonl\","
    fi
    if [[ -f "$behavior_dir/processes.jsonl" ]]; then
      echo "    \"processes\": \"${behavior_dir}/processes.jsonl\","
    fi
    echo "    \"command_log\": \"${run_dir}/commands.txt\","
    echo "    \"manifest\": \"${manifest_path}\","
    echo "    \"events\": \"${events_path}\","
    echo "    \"semantic_doc\": \"${doc_path}\","
    echo "    \"plan_doc\": \"${plan_path}\""
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${run_dir}/commands.txt\","
    echo '    "./scripts/run_semantic_donor_spec_suite.sh ci"'
    echo '  ]'
    echo "}"
  } >"${manifest_path}"

  python3 - "$run_id" "$component" "$outcome" "$failed_error_code" >"$events_path" <<'PY'
import json
import sys

run, component, outcome, error = sys.argv[1:]
print(json.dumps(dict(trace_id="trace-sem-donor-" + run, decision_id="decision-sem-donor-" + run,
                      policy_id="policy-sem-donor-v1", component=component, event="suite_completed",
                      outcome=outcome, error_code=error or None)))
PY

  echo "semantic donor spec run manifest: ${manifest_path}"
  echo "semantic donor spec events: ${events_path}"
}

trap 'write_manifest $?' EXIT
run_mode
