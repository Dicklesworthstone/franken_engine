#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir" || exit 1

mode="${1:-ci}"
component="donor_extraction_scope"
bead_id="bd-10a"
doc_path="docs/DONOR_EXTRACTION_SCOPE.md"
plan_path="docs/plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "artifacts/${component}"
run_dir="$(mktemp -d "artifacts/${component}/${timestamp}.XXXXXXXX")"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/donor_extraction_scope_events.jsonl"
source_scan_path="${run_dir}/source_guardrail_scan.jsonl"

declare -a commands_run=()
failed_command=""
failed_error_code=""
manifest_written=false

run_step() {
  local command_text="$1"
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  if ! "$@"; then
    failed_command="$command_text"
    if [[ -z "$failed_error_code" ]]; then
      failed_error_code="FE-DONOR-SCOPE-0006"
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

scan_guardrail_pattern() {
  local code="$1"
  local pattern_name="$2"
  local regex="$3"
  shift 3

  # Only ripgrep exit 1 means no matches. Preserve paths and source text
  # containing colons and quotes, and propagate every scan or decoding error.
  local matches
  if ! matches="$(
    { rg --no-config --hidden --no-ignore --text --sort path --json -n -e "$regex" "$@" || [[ $? == 1 ]]; } |
      jq -c --arg code "$code" --arg pattern "$pattern_name" '
        if .type == "summary" and .data.stats.searches == 0 then error("no files scanned") else . end |
        select(.type == "match") | .data
        | {error_code: $code, pattern: $pattern,
           file: (.path.text // error("unreadable path")), line: .line_number,
           text: ((.lines.text // error("unreadable source")) | rtrimstr("\n"))}'
  )"; then
    failed_error_code="FE-DONOR-SCOPE-0006"
    echo "could not complete $pattern_name scan" >&2
    return 1
  fi
  if [[ -n "$matches" ]]; then
    printf '%s\n' "$matches" >>"$source_scan_path" || return 1
    if [[ -z "$failed_error_code" ]]; then
      failed_error_code="$code"
    fi
    return 1
  fi

  return 0
}

check_source_and_manifest_guardrails() {
  : >"$source_scan_path" || return 1

  local manifest_regex source_binding_regex legacy_include_regex delegate_exec_regex
  manifest_regex='(?i)(^|[[:space:]"'\''{(])(rusty[-_]v8|rquickjs|v8[-_]sys|v8|quick[-_]?js|quick[-_]?js[-_]sys|quick[-_]?js[-_]runtime|deno_core|boa_engine|boa_runtime|duktape|javascriptcore)([[:space:]"'\'',}=)]|$)'
  source_binding_regex='(?i)(\b(extern[[:space:]]+crate|use)[[:space:]]+(rusty_v8|rquickjs|deno_core|boa_engine|boa_runtime|quick[_-]?js(_sys|_runtime)?|v8(_sys)?)\b|\b(rusty_v8|rquickjs|deno_core|boa_engine|boa_runtime|quick[_-]?js(_sys|_runtime)?|v8(_sys)?)::)'
  legacy_include_regex='(?i)(include_(str|bytes)![[:space:]]*\([[:space:]]*"[^"]*legacy_(quickjs|v8)/|#\[path[[:space:]]*=[[:space:]]*"[^"]*legacy_(quickjs|v8)/)'
  delegate_exec_regex='(?i)(std::process::)?Command::new[[:space:]]*\([[:space:]]*"(node|deno|bun|qjs|quickjs|d8)"'

  # Let rg traverse the trees directly. File names can contain newlines and
  # the full source list already exceeds some systems' argument size limit.
  local manifest_targets=(--glob Cargo.toml -- Cargo.toml crates fuzz)
  [[ ! -f Cargo.lock ]] || manifest_targets+=(Cargo.lock)
  local source_targets=(--glob '*.rs' --glob '*.sh' --glob '*.py'
    --glob '!**/target/**' --glob '!**/target_*/**'
    --glob '!**/legacy_v8/**' --glob '!**/legacy_quickjs/**' -- crates scripts)

  local failed=false
  scan_guardrail_pattern \
      "FE-DONOR-SCOPE-0007" \
      "forbidden-engine-binding-manifest-entry" \
      "$manifest_regex" \
      "${manifest_targets[@]}" || failed=true
  scan_guardrail_pattern \
      "FE-DONOR-SCOPE-0008" \
      "forbidden-engine-binding-source-reference" \
      "$source_binding_regex" \
      "${source_targets[@]}" || failed=true
  scan_guardrail_pattern \
      "FE-DONOR-SCOPE-0009" \
      "direct-legacy-corpus-source-include" \
      "$legacy_include_regex" \
      "${source_targets[@]}" || failed=true
  scan_guardrail_pattern \
      "FE-DONOR-SCOPE-0010" \
      "delegate-engine-execution-path" \
      "$delegate_exec_regex" \
      "${source_targets[@]}" || failed=true
  if [[ "$failed" == true ]]; then
    echo "source guardrail scan found forbidden donor/native-scope references: ${source_scan_path}" >&2
    return 1
  fi
}

validate_change_record_fixture() {
  local file="$1"
  local required_fields=(
    "source_corpus_ref:"
    "extracted_behavior:"
    "native_mapping:"
    "equivalence_artifact_ref:"
    "trace_id:"
    "decision_id:"
    "policy_id:"
    "component:"
    "event:"
    "outcome:"
    "error_code:"
  )

  local forbidden_phrases=(
    "hidden class layout"
    "inline cache architecture"
    "turbofan"
    "ignition"
    "quickjs bytecode"
    "copy donor code"
    "rusty_v8"
    "rquickjs"
    "silent fallback-to-delegate"
  )

  local field
  for field in "${required_fields[@]}"; do
    local pattern="^${field}[[:blank:]]+[^#[:space:]]"
    if [[ "$field" == "error_code:" ]]; then
      pattern="^error_code:([[:blank:]]|$)"
    fi
    if rg --no-config -n -- "$pattern" "$file" >/dev/null; then
      continue
    elif [[ $? == 1 ]]; then
      echo "fixture ${file} missing required field ${field}" >&2
      return 1
    else
      return 2
    fi
  done

  local phrase
  for phrase in "${forbidden_phrases[@]}"; do
    if rg --no-config -nFi -- "$phrase" "$file" >/dev/null; then
      echo "fixture ${file} contains forbidden donor phrase: ${phrase}" >&2
      return 1
    elif [[ $? != 1 ]]; then
      return 2
    fi
  done
}

check_scope_document_structure() {
  require_literal "## 1. Policy Objective" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 2. Allowlist: Permitted Donor Outputs" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 3. Denylist: Prohibited Donor Imports" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 4. Required Provenance Record For Donor-Informed Changes" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 5. Workflow Stages (Collect -> Normalize -> Approve -> Integrate)" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 6. PR/Review Gate Checklist (Blocking)" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 7. CI Guardrails And Audit Logging" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 8. Exception Policy (Strict, Time-Bounded)" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1
  require_literal "## 9. Anti-Drift Policy" "$doc_path" "FE-DONOR-SCOPE-0001" || return 1

  require_literal "observable semantics" "$doc_path" "FE-DONOR-SCOPE-0002" || return 1
  require_literal "compatibility-critical edge cases" "$doc_path" "FE-DONOR-SCOPE-0002" || return 1
  require_literal "conformance vectors and fixtures" "$doc_path" "FE-DONOR-SCOPE-0002" || return 1
  require_literal "hidden classes/shapes" "$doc_path" "FE-DONOR-SCOPE-0002" || return 1
  require_literal "inline-cache architecture" "$doc_path" "FE-DONOR-SCOPE-0002" || return 1
  require_literal "hidden fallback-to-delegate behavior" "$doc_path" "FE-DONOR-SCOPE-0002" || return 1

  require_literal "- [x] Add donor-extraction scope document with explicit exclusions for V8/QuickJS semantic harvesting (\`docs/DONOR_EXTRACTION_SCOPE.md\`)." "$plan_path" "FE-DONOR-SCOPE-0003" || return 1

  local field
  for field in trace_id decision_id policy_id component event outcome error_code; do
    require_literal "\`${field}\`" "$doc_path" "FE-DONOR-SCOPE-0005" || return 1
  done
}

run_policy_fixtures() {
  local pass_fixture="${run_dir}/fixture_pass.md"
  local fail_missing_fixture="${run_dir}/fixture_fail_missing_field.md"
  local fail_forbidden_fixture="${run_dir}/fixture_fail_forbidden_phrase.md"

  cat >"$pass_fixture" <<'EOF' || return 1
source_corpus_ref: legacy_v8/test262/promises.json#v1
extracted_behavior: Promise job ordering for chained then/catch handlers.
native_mapping: crates/franken-engine/src/scheduler_lane.rs
equivalence_artifact_ref: artifacts/lockstep/promise_jobs_20260222.json
trace_id: trace-donor-0001
decision_id: decision-donor-0001
policy_id: donor-scope-v1
component: donor_extraction_scope
event: integrate
outcome: approved
error_code:
EOF

  cat >"$fail_missing_fixture" <<'EOF' || return 1
source_corpus_ref: legacy_quickjs/tests/iterators.json#v1
# native_mapping: a comment does not provide a mapping
extracted_behavior: Iterator closing semantics on abrupt completion.
equivalence_artifact_ref: artifacts/lockstep/iterator_close_20260222.json
trace_id: trace-donor-0002
decision_id: decision-donor-0002
policy_id: donor-scope-v1
component: donor_extraction_scope
event: integrate
outcome: approved
error_code:
EOF

  cat >"$fail_forbidden_fixture" <<'EOF' || return 1
source_corpus_ref: legacy_v8/v8/src/objects#shape
extracted_behavior: Object property reads.
native_mapping: crates/franken-engine/src/runtime_observability.rs
equivalence_artifact_ref: artifacts/lockstep/object_read_20260222.json
trace_id: trace-donor-0003
decision_id: decision-donor-0003
policy_id: donor-scope-v1
component: donor_extraction_scope
event: integrate
outcome: approved
error_code:
notes: mirror hidden class layout for speed.
EOF

  if ! validate_change_record_fixture "$pass_fixture"; then
    failed_error_code="FE-DONOR-SCOPE-0004"
    return 1
  fi

  if validate_change_record_fixture "$fail_missing_fixture"; then
    echo "expected missing-field fixture to fail validation" >&2
    failed_error_code="FE-DONOR-SCOPE-0004"
    return 1
  elif [[ $? != 1 ]]; then
    return 1
  fi

  if validate_change_record_fixture "$fail_forbidden_fixture"; then
    echo "expected forbidden-phrase fixture to fail validation" >&2
    failed_error_code="FE-DONOR-SCOPE-0004"
    return 1
  elif [[ $? != 1 ]]; then
    return 1
  fi

  test_source_scanner
}

test_source_scanner() {
  # Exercise the actual renderer without mixing deliberate violations into
  # the production scan. A read error must fail even with zero matches.
  local source_scan_path="${run_dir}/fixture_scan.jsonl"
  local failed_error_code=""
  local input="${run_dir}/fixture:scan.txt"
  printf '%s\n' 'clean' 'marker: "quoted"' 'marker donor-scope-allow: unapproved' >"$input" || return 1
  scan_guardrail_pattern "fixture" "marker" "absent" -- "$input" || return 1
  if scan_guardrail_pattern "fixture" "marker" "marker" -- "$input"; then
    return 1
  fi
  jq -es --arg input "$input" '
    length == 2 and .[0].file == $input and .[0].line == 2 and
    .[0].error_code == "fixture" and .[0].text == "marker: \"quoted\"" and
    .[1].line == 3 and .[1].text == "marker donor-scope-allow: unapproved"
  ' "$source_scan_path" >/dev/null || return 1
  if scan_guardrail_pattern "fixture" "unreadable input control" "marker" -- "${input}.missing"; then
    return 1
  fi
  [[ "$failed_error_code" == "FE-DONOR-SCOPE-0006" ]]
}

run_mode() {
  case "$mode" in
    check)
      run_step "donor scope document structure checks" check_scope_document_structure
      run_step "donor source and manifest guardrail scan" check_source_and_manifest_guardrails
      ;;
    test)
      run_step "donor scope policy fixtures" run_policy_fixtures
      ;;
    ci)
      run_step "donor scope document structure checks" check_scope_document_structure
      run_step "donor source and manifest guardrail scan" check_source_and_manifest_guardrails
      run_step "donor scope policy fixtures" run_policy_fixtures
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
  local run_id="${run_dir##*/}" mode_json

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true
  mode_json="$(jq -cn --arg mode "$mode" '$mode')" || return 1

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
    echo '  "schema_version": "franken-engine.donor-extraction-scope.run-manifest.v1",'
    echo "  \"component\": \"${component}\","
    echo "  \"bead_id\": \"${bead_id}\","
    printf '  "mode": %s,\n' "$mode_json"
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
    if [[ -f "$source_scan_path" ]]; then
      echo "    \"source_guardrail_scan\": \"${source_scan_path}\","
    fi
    echo "    \"scope_doc\": \"${doc_path}\","
    echo "    \"plan_doc\": \"${plan_path}\""
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${run_dir}/commands.txt\","
    echo '    "./scripts/run_donor_extraction_scope_suite.sh ci"'
    echo '  ]'
    echo "}"
  } >"${manifest_path}"

  jq -cn --arg run "$run_id" --arg component "$component" --arg outcome "$outcome" \
    --arg error "$failed_error_code" '{
      trace_id: ("trace-donor-scope-" + $run), decision_id: ("decision-donor-scope-" + $run),
      policy_id: "policy-donor-scope-v1", component: $component, event: "suite_completed",
      outcome: $outcome, error_code: (if $error == "" then null else $error end)
    }' >"$events_path"

  echo "donor extraction scope run manifest: ${manifest_path}"
  echo "donor extraction scope events: ${events_path}"
}

trap 'write_manifest $?' EXIT
run_mode
