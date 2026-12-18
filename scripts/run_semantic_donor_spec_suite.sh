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
  if ! rg -nFi -- "$literal" "$file" >/dev/null; then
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

document = Path(sys.argv[1]).read_text(encoding="utf-8")
sections = re.findall(r"^## 4\. Compatibility-Critical Semantic Entries\s*$(.*?)(?=^## )",
                      document, re.M | re.S)
if len(sections) != 1:
    sys.exit("expected one complete semantic declaration section")
entries = re.findall(r"^- `(SEM-[A-Z]{3}-[0-9]{3})`:[ \t]+\S", sections[0], re.M)
duplicates = sorted(name for name, count in collections.Counter(entries).items() if count > 1)
minimum = dict(LEX=2, FUN=2, OBJ=4, EQL=2, NUM=1, ARR=1, ITR=1, GEN=1,
               PRM=3, ASY=2, MOD=2, ERR=2, JSN=4, REG=1, SEC=2)
required = {f"SEM-{domain}-{n:03}" for domain, size in minimum.items() for n in range(1, size + 1)}
missing = sorted(required.difference(entries))
if missing or duplicates:
    sys.exit(f"invalid semantic declarations, missing {missing}, duplicates {duplicates}")
print(json.dumps(entries))
PY
}

validate_machine_readable_fixture() {
  local file="$1"
  local required_fields=(
    "semantic_id:"
    "category:"
    "observable_contract:"
    "edge_cases:"
    "compatibility_impact:"
    "test262_refs:"
    "lockstep_fixture_refs:"
    "waiver_policy:"
    "status:"
  )
  local field
  for field in "${required_fields[@]}"; do
    if rg -nF -- "$field" "$file" >/dev/null; then
      continue
    elif [[ $? == 1 ]]; then
      echo "fixture ${file} missing required field ${field}" >&2
      return 1
    else
      return 2
    fi
  done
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

  cat >"$pass_fixture" <<'EOF'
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

  cat >"$fail_fixture" <<'EOF'
semantic_id: SEM-PRM-002
category: promise-microtasks
observable_contract: rejection propagation ordering
edge_cases:
  - then throws synchronously
compatibility_impact: high
test262_refs:
  - test/built-ins/Promise/prototype/catch/name.js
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
  elif [[ $? != 1 ]]; then
    return 1
  fi

  # Exercise real declarations, including a deletion whose references remain.
  local invalid="${run_dir}/invalid_declarations.md"
  semantic_entries "$doc_path" >/dev/null || return 1
  awk '/^- `SEM-OBJ-004`:/ {print} {print}' "$doc_path" >"$invalid" || return 1
  if semantic_entries "$invalid"; then
    echo "duplicate semantic declaration accepted" >&2
    return 1
  fi
  local missing="${run_dir}/missing_declaration.md"
  awk '!/^- `SEM-OBJ-004`:/' "$doc_path" >"$missing" || return 1
  if semantic_entries "$missing"; then
    echo "cross-reference counted as a semantic declaration" >&2
    return 1
  fi
}

run_mode() {
  case "$mode" in
    check)
      run_step "semantic donor spec structure checks" check_document_structure
      ;;
    test)
      run_step "semantic donor schema fixtures" run_schema_fixtures
      ;;
    ci)
      run_step "semantic donor spec structure checks" check_document_structure
      run_step "semantic donor schema fixtures" run_schema_fixtures
      ;;
    *)
      echo "usage: $0 [check|test|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome git_commit dirty_worktree idx comma

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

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
    echo "  \"mode\": \"${mode}\","
    echo '  "evidence_scope": "structure_and_schema_only",'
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
    echo "    \"${0} ci\""
    echo '  ]'
    echo "}"
  } >"${manifest_path}"

  {
    if [[ -n "$failed_error_code" ]]; then
      echo "{\"trace_id\":\"trace-sem-donor-${timestamp}\",\"decision_id\":\"decision-sem-donor-${timestamp}\",\"policy_id\":\"policy-sem-donor-v1\",\"component\":\"${component}\",\"event\":\"suite_completed\",\"outcome\":\"${outcome}\",\"error_code\":\"${failed_error_code}\"}"
    else
      echo "{\"trace_id\":\"trace-sem-donor-${timestamp}\",\"decision_id\":\"decision-sem-donor-${timestamp}\",\"policy_id\":\"policy-sem-donor-v1\",\"component\":\"${component}\",\"event\":\"suite_completed\",\"outcome\":\"${outcome}\",\"error_code\":null}"
    fi
  } >"${events_path}"

  echo "semantic donor spec run manifest: ${manifest_path}"
  echo "semantic donor spec events: ${events_path}"
}

trap 'write_manifest $?' EXIT
run_mode
