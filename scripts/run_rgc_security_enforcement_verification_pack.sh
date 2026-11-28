#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-nightly}"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_rgc_security_enforcement_verification_pack}"
artifact_root="${RGC_SECURITY_ENFORCEMENT_VERIFICATION_PACK_ARTIFACT_ROOT:-artifacts/rgc_security_enforcement_verification_pack}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
trace_ids_path="${run_dir}/trace_ids.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
step_logs_dir="${run_dir}/step_logs"
report_path="${run_dir}/security_verification_report.json"

contract_json="docs/rgc_security_enforcement_verification_pack_v1.json"
vectors_json="docs/rgc_security_enforcement_verification_vectors_v1.json"

trace_id="trace-rgc-security-enforcement-verification-pack-${timestamp}"
decision_id="decision-rgc-security-enforcement-verification-pack-${timestamp}"
policy_id="policy-rgc-security-enforcement-verification-pack-v1"
component="rgc_security_enforcement_verification_pack_gate"
scenario_id="rgc-059"
replay_command="RGC_SECURITY_ENFORCEMENT_VERIFICATION_PACK_REPLAY_RUN_DIR=\"${run_dir}\" ./scripts/e2e/rgc_security_enforcement_verification_pack_replay.sh ${mode}"

mkdir -p "$run_dir" "$step_logs_dir"

if [[ ! -f "$contract_json" ]]; then
  echo "FE-RGC-059-CONTRACT-0001: missing contract JSON (${contract_json})" >&2
  exit 1
fi

if [[ ! -f "$vectors_json" ]]; then
  echo "FE-RGC-059-VECTORS-0001: missing vectors JSON (${vectors_json})" >&2
  exit 1
fi

if ! jq -e '.' "$vectors_json" >/dev/null 2>&1; then
  echo "FE-RGC-059-VECTORS-0002: failed to parse vectors JSON (${vectors_json})" >&2
  exit 1
fi

validate_vectors_contract() {
  local duplicate_ids duplicate_seeds contract_version vectors_contract_version contract_bead_id vectors_bead_id
  local -a required_classes=()
  local -a attack_classes=()
  local -a scenario_ids=()
  local -a deterministic_seeds=()
  local -a validation_errors=()

  contract_version="$(jq -r '.contract_version // ""' "$contract_json")"
  vectors_contract_version="$(jq -r '.contract_version // ""' "$vectors_json")"
  contract_bead_id="$(jq -r '.bead_id // ""' "$contract_json")"
  vectors_bead_id="$(jq -r '.bead_id // ""' "$vectors_json")"
  local _item
  while IFS= read -r _item; do
    [[ -n "$_item" ]] && required_classes+=("$_item")
  done < <(jq -r '.required_attack_classes[]? // empty' "$contract_json")
  while IFS= read -r _item; do
    [[ -n "$_item" ]] && attack_classes+=("$_item")
  done < <(jq -r '.vectors[]?.attack_class // empty' "$vectors_json")
  while IFS= read -r _item; do
    [[ -n "$_item" ]] && scenario_ids+=("$_item")
  done < <(jq -r '.vectors[]?.scenario_id // empty' "$vectors_json")
  while IFS= read -r _item; do
    [[ -n "$_item" ]] && deterministic_seeds+=("$_item")
  done < <(jq -r '.vectors[]?.deterministic_seed // empty' "$vectors_json")

  if [[ -z "$contract_version" || -z "$vectors_contract_version" || "$contract_version" != "$vectors_contract_version" ]]; then
    validation_errors+=("contract_version mismatch: pack=${contract_version:-<missing>} vectors=${vectors_contract_version:-<missing>}")
  fi

  if [[ -z "$contract_bead_id" || -z "$vectors_bead_id" || "$contract_bead_id" != "$vectors_bead_id" ]]; then
    validation_errors+=("bead_id mismatch: pack=${contract_bead_id:-<missing>} vectors=${vectors_bead_id:-<missing>}")
  fi

  if (( ${#scenario_ids[@]} == 0 )); then
    validation_errors+=("vectors array must be non-empty")
  fi

  if (( ${#required_classes[@]} == 0 )); then
    validation_errors+=("contract required_attack_classes must be non-empty")
  fi

  duplicate_ids="$(printf '%s\n' "${scenario_ids[@]:-}" | sed '/^$/d' | sort | uniq -d | paste -sd ',' -)"
  if [[ -n "$duplicate_ids" ]]; then
    validation_errors+=("duplicate scenario_id values: ${duplicate_ids}")
  fi

  duplicate_seeds="$(printf '%s\n' "${deterministic_seeds[@]:-}" | sed '/^$/d' | sort | uniq -d | paste -sd ',' -)"
  if [[ -n "$duplicate_seeds" ]]; then
    validation_errors+=("duplicate deterministic_seed values: ${duplicate_seeds}")
  fi

  for required_class in "${required_classes[@]}"; do
    if ! printf '%s\n' "${attack_classes[@]:-}" | rg -qx "$required_class"; then
      validation_errors+=("missing required attack_class coverage: ${required_class}")
    fi
  done

  if ! jq -e '(.vectors // []) | all(.requires_replay == true)' "$vectors_json" >/dev/null; then
    validation_errors+=("all vectors must set requires_replay=true")
  fi

  if ! jq -e '(.vectors // []) | all(((.command_template // "") | gsub("^\\s+|\\s+$"; "") | length) > 0)' "$vectors_json" >/dev/null; then
    validation_errors+=("all vectors must provide non-empty command_template")
  fi

  if ! jq -e '(.vectors // []) | all((.path_type == "golden") or (.path_type == "failure"))' "$vectors_json" >/dev/null; then
    validation_errors+=("path_type must be one of: golden|failure")
  fi

  if (( ${#validation_errors[@]} > 0 )); then
    for error in "${validation_errors[@]}"; do
      echo "vector validation error: ${error}" >&2
    done
    return 1
  fi

  return 0
}

if ! validate_vectors_contract; then
  echo "FE-RGC-059-VECTORS-0003: vector contract validation failed (${vectors_json})" >&2
  exit 1
fi

if ! command -v rch >/dev/null 2>&1; then
  echo "rch is required for RGC security enforcement verification pack heavy commands" >&2
  exit 2
fi

run_rch() {
  timeout "${rch_timeout_seconds}" \
    rch exec -- env \
    "RUSTUP_TOOLCHAIN=${toolchain}" \
    "CARGO_TARGET_DIR=${target_dir}" \
    "$@"
}

rch_strip_ansi() {
  sed -E $'s/\x1B\\[[0-9;]*[[:alpha:]]//g' "$1"
}

rch_remote_exit_code() {
  local log_path="$1"
  local remote_exit_line remote_exit_code

  remote_exit_line="$(rch_strip_ansi "$log_path" | rg -o 'Remote command finished: exit=[0-9]+' | tail -n1 || true)"
  if [[ -z "$remote_exit_line" ]]; then
    return 1
  fi

  remote_exit_code="${remote_exit_line##*=}"
  if [[ -z "$remote_exit_code" ]]; then
    return 1
  fi

  printf '%s\n' "$remote_exit_code"
}

rch_reject_local_fallback() {
  local log_path="$1"
  if rch_strip_ansi "$log_path" | grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326'; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

rch_reject_artifact_retrieval_failure() {
  local log_path="$1"
  if rch_strip_ansi "$log_path" | grep -Eiq 'Artifact retrieval failed|Failed to retrieve artifacts:|rsync artifact retrieval failed|rsync error: .*code 23'; then
    echo "rch artifact retrieval failed; refusing to mark heavy command as successful" >&2
    return 1
  fi
}

rch_recovered_success() {
  local log_path="$1"
  if rch_strip_ansi "$log_path" | rg -q 'Remote command finished: exit=0|Finished.*profile|test result: ok\.' \
    && ! rch_strip_ansi "$log_path" | rg -qi 'error(\[[[:alnum:]]+\])?:'; then
    return 0
  fi
  return 1
}

declare -a commands_run=()
declare -a step_logs=()
failed_command=""
manifest_written=false
step_log_index=0

run_step() {
  local command_text="$1"
  local step_log_path status remote_exit_code
  step_log_path="${step_logs_dir}/step_$(printf '%03d' "$step_log_index").log"
  step_log_index=$((step_log_index + 1))
  shift

  commands_run+=("$command_text")
  step_logs+=("$step_log_path")
  echo "==> $command_text"

  set +e
  run_rch "$@" > >(tee "$step_log_path") 2>&1
  status=$?
  set -e

  if [[ "$status" -ne 0 ]]; then
    if [[ "$status" -eq 124 ]]; then
      echo "==> failure: rch command timed out after ${rch_timeout_seconds}s" | tee -a "$step_log_path"
      failed_command="${command_text} (timeout-${rch_timeout_seconds}s)"
      return 1
    fi

    if rch_recovered_success "$step_log_path"; then
      echo "==> recovered: remote execution succeeded; artifact retrieval timed out" | tee -a "$step_log_path"
    else
      remote_exit_code="$(rch_remote_exit_code "$step_log_path" || true)"
      if [[ -n "$remote_exit_code" ]]; then
        failed_command="${command_text} (rch-exit=${status}; remote-exit=${remote_exit_code})"
      else
        failed_command="${command_text} (rch-exit=${status}; missing-remote-exit-marker)"
      fi
      return 1
    fi
  fi

  if ! rch_reject_local_fallback "$step_log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 1
  fi

  if ! rch_reject_artifact_retrieval_failure "$step_log_path"; then
    failed_command="${command_text} (rch-artifact-retrieval-failed)"
    return 1
  fi

  remote_exit_code="$(rch_remote_exit_code "$step_log_path" || true)"
  if [[ -z "$remote_exit_code" ]]; then
    echo "rch output missing remote exit marker; failing closed" | tee -a "$step_log_path"
    failed_command="${command_text} (missing-remote-exit-marker)"
    return 1
  fi
  if [[ "$remote_exit_code" != "0" ]]; then
    failed_command="${command_text} (rch-exit=${status}; remote-exit=${remote_exit_code})"
    return 1
  fi
}

run_mode() {
  case "$mode" in
  check)
    run_step "cargo check -p frankenengine-engine --test rgc_security_enforcement_verification_pack" \
      cargo check -p frankenengine-engine --test rgc_security_enforcement_verification_pack
    ;;
  test)
    run_step "cargo test -p frankenengine-engine --test rgc_security_enforcement_verification_pack" \
      cargo test -p frankenengine-engine --test rgc_security_enforcement_verification_pack
    ;;
  clippy)
    run_step "cargo clippy -p frankenengine-engine --test rgc_security_enforcement_verification_pack -- -D warnings" \
      cargo clippy -p frankenengine-engine --test rgc_security_enforcement_verification_pack -- -D warnings
    ;;
  ci)
    run_step "cargo check -p frankenengine-engine --test rgc_security_enforcement_verification_pack" \
      cargo check -p frankenengine-engine --test rgc_security_enforcement_verification_pack
    run_step "cargo test -p frankenengine-engine --test rgc_security_enforcement_verification_pack" \
      cargo test -p frankenengine-engine --test rgc_security_enforcement_verification_pack
    run_step "cargo clippy -p frankenengine-engine --test rgc_security_enforcement_verification_pack -- -D warnings" \
      cargo clippy -p frankenengine-engine --test rgc_security_enforcement_verification_pack -- -D warnings
    ;;
  *)
    echo "usage: $0 [check|test|clippy|ci]" >&2
    exit 2
    ;;
  esac
}

write_report() {
  local outcome="$1"
  jq -n \
    --arg schema_version "franken-engine.rgc-security-enforcement-verification-pack.report.v1" \
    --arg bead_id "bd-1lsy.11.9" \
    --arg policy_id "$policy_id" \
    --arg scenario_id "$scenario_id" \
    --arg outcome "$outcome" \
    --arg contract_json "$contract_json" \
    --arg vectors_json "$vectors_json" \
    --arg generated_at_utc "$timestamp" \
    '{
      schema_version: $schema_version,
      bead_id: $bead_id,
      policy_id: $policy_id,
      scenario_id: $scenario_id,
      outcome: $outcome,
      generated_at_utc: $generated_at_utc,
      evidence_inputs: {
        contract_json: $contract_json,
        vectors_json: $vectors_json
      }
    }' >"$report_path"
}

write_trace_ids() {
  cat >"${trace_ids_path}" <<EOF_TRACE
{
  "schema_version": "franken-engine.rgc-security-enforcement-verification-pack.trace-ids.v1",
  "bead_id": "bd-1lsy.11.9",
  "component": "$(parser_frontier_json_escape "${component}")",
  "policy_id": "$(parser_frontier_json_escape "${policy_id}")",
  "trace_ids": ["$(parser_frontier_json_escape "${trace_id}")"],
  "decision_ids": ["$(parser_frontier_json_escape "${decision_id}")"]
}
EOF_TRACE
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome error_code_json git_commit dirty_worktree idx comma

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
    error_code_json="null"
  else
    outcome="fail"
    error_code_json='"FE-RGC-059-GATE-0001"'
  fi

  write_trace_ids
  write_report "$outcome"

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"

  {
    echo "{\"schema_version\":\"franken-engine.rgc-security-enforcement-verification-pack.event.v1\",\"trace_id\":\"$(parser_frontier_json_escape "${trace_id}")\",\"decision_id\":\"$(parser_frontier_json_escape "${decision_id}")\",\"policy_id\":\"$(parser_frontier_json_escape "${policy_id}")\",\"component\":\"$(parser_frontier_json_escape "${component}")\",\"event\":\"gate_completed\",\"scenario_id\":\"$(parser_frontier_json_escape "${scenario_id}")\",\"attack_class\":\"matrix\",\"path_type\":\"golden\",\"replay_command\":\"$(parser_frontier_json_escape "${replay_command}")\",\"outcome\":\"$(parser_frontier_json_escape "${outcome}")\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.rgc-security-enforcement-verification-pack.run-manifest.v1",'
    echo '  "bead_id": "bd-1lsy.11.9",'
    echo "  \"component\": \"$(parser_frontier_json_escape "${component}")\","
    echo "  \"scenario_id\": \"$(parser_frontier_json_escape "${scenario_id}")\","
    echo "  \"mode\": \"$(parser_frontier_json_escape "${mode}")\","
    echo "  \"toolchain\": \"$(parser_frontier_json_escape "${toolchain}")\","
    echo "  \"cargo_target_dir\": \"$(parser_frontier_json_escape "${target_dir}")\","
    echo "  \"rch_exec_timeout_seconds\": ${rch_timeout_seconds},"
    echo "  \"trace_id\": \"$(parser_frontier_json_escape "${trace_id}")\","
    echo "  \"decision_id\": \"$(parser_frontier_json_escape "${decision_id}")\","
    echo "  \"policy_id\": \"$(parser_frontier_json_escape "${policy_id}")\","
    echo "  \"git_commit\": \"$(parser_frontier_json_escape "${git_commit}")\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"generated_at_utc\": \"$(parser_frontier_json_escape "${timestamp}")\","
    echo "  \"outcome\": \"$(parser_frontier_json_escape "${outcome}")\","
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"$(parser_frontier_json_escape "${failed_command}")\"," 
    fi
    echo "  \"replay_command\": \"$(parser_frontier_json_escape "${replay_command}")\"," 
    echo '  "deterministic_environment": {'
    parser_frontier_emit_manifest_environment_fields "    " "null"
    echo '  },'
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(parser_frontier_json_escape "${commands_run[$idx]}")\"${comma}"
    done
    echo '  ],'
    echo '  "step_logs": ['
    for idx in "${!step_logs[@]}"; do
      comma=","
      if [[ "$idx" == "$(( ${#step_logs[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(parser_frontier_json_escape "${step_logs[$idx]}")\"${comma}"
    done
    echo '  ],'
    echo '  "artifacts": {'
    echo "    \"manifest\": \"$(parser_frontier_json_escape "${manifest_path}")\","
    echo "    \"trace_ids\": \"$(parser_frontier_json_escape "${trace_ids_path}")\","
    echo "    \"events\": \"$(parser_frontier_json_escape "${events_path}")\","
    echo "    \"commands\": \"$(parser_frontier_json_escape "${commands_path}")\","
    echo "    \"step_logs_dir\": \"$(parser_frontier_json_escape "${step_logs_dir}")\","
    echo "    \"report\": \"$(parser_frontier_json_escape "${report_path}")\","
    echo '    "contract_doc": "docs/RGC_SECURITY_ENFORCEMENT_VERIFICATION_PACK_V1.md",'
    echo '    "contract_json": "docs/rgc_security_enforcement_verification_pack_v1.json",'
    echo '    "vectors_json": "docs/rgc_security_enforcement_verification_vectors_v1.json",'
    echo '    "gate_tests": "crates/franken-engine/tests/rgc_security_enforcement_verification_pack.rs"'
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"$(parser_frontier_json_escape "cat ${manifest_path}")\","
    echo "    \"$(parser_frontier_json_escape "cat ${trace_ids_path}")\","
    echo "    \"$(parser_frontier_json_escape "cat ${events_path}")\","
    echo "    \"$(parser_frontier_json_escape "cat ${commands_path}")\","
    echo "    \"$(parser_frontier_json_escape "cat ${step_logs_dir}/step_000.log")\","
    echo "    \"$(parser_frontier_json_escape "cat ${report_path}")\","
    echo '    "jq empty docs/rgc_security_enforcement_verification_pack_v1.json",'
    echo '    "jq empty docs/rgc_security_enforcement_verification_vectors_v1.json",'
    echo '    "rch exec -- env CARGO_TARGET_DIR=\"$PWD/target_rch_rgc_security_enforcement_verification_pack_verify\" cargo test -p frankenengine-engine --test rgc_security_enforcement_verification_pack",'
    echo "    \"$(parser_frontier_json_escape "${replay_command}")\""
    echo '  ]'
    echo "}"
  } >"$manifest_path"

  echo "rgc security enforcement verification pack manifest: ${manifest_path}"
  echo "rgc security enforcement verification pack trace ids: ${trace_ids_path}"
  echo "rgc security enforcement verification pack events: ${events_path}"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"
exit "$main_exit"
