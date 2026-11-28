#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-nightly}"
artifact_root="${RGC_STRUCTURED_LOGGING_CONTRACT_ARTIFACT_ROOT:-artifacts/rgc_structured_logging_contract}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
rch_build_timeout_sec="${RCH_BUILD_TIMEOUT_SEC:-${RCH_BUILD_TIMEOUT_SECONDS:-900}}"
rch_missing_marker_retry_count="${RCH_MISSING_MARKER_RETRY_COUNT:-1}"
cargo_build_jobs="${CARGO_BUILD_JOBS:-2}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
default_target_dir="/tmp/rch_target_franken_engine_rgc_structured_logging_contract_${timestamp}_$$"
target_dir="${CARGO_TARGET_DIR:-${default_target_dir}}"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
step_logs_dir="${run_dir}/step_logs"

trace_id="trace-rgc-structured-logging-contract-${timestamp}"
decision_id="decision-rgc-structured-logging-contract-${timestamp}"
policy_id="policy-rgc-structured-logging-contract-v1"
component="rgc_structured_logging_contract"
scenario_id="rgc-054a"
replay_command="${0} ${mode}"

mkdir -p "$run_dir"
mkdir -p "$step_logs_dir"

if ! command -v rch >/dev/null 2>&1; then
  echo "rch is required for RGC structured logging contract heavy commands" >&2
  exit 2
fi

run_rch() {
  RCH_BUILD_TIMEOUT_SEC="${rch_build_timeout_sec}" \
    RCH_BUILD_TIMEOUT_SECONDS="${rch_build_timeout_sec}" \
    timeout --kill-after=30 "${rch_timeout_seconds}" rch exec -- env \
    "RUSTUP_TOOLCHAIN=${toolchain}" \
    "CARGO_TARGET_DIR=${target_dir}" \
    "CARGO_BUILD_JOBS=${cargo_build_jobs}" \
    "$@"
}

rch_strip_ansi() {
  local input="$1"
  sed -E $'s/\x1B\\[[0-9;]*[[:alpha:]]//g' "$input"
}

rch_remote_exit_code() {
  local log_path="$1"
  local remote_exit_line remote_exit_code

  remote_exit_line="$(rch_strip_ansi "$log_path" | rg -o 'Remote command finished: exit=[0-9]+' | tail -n 1 || true)"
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
  if rch_strip_ansi "$log_path" | grep -Eiq 'Remote execution failed: .*running locally|Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326'; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

rch_missing_remote_exit_reason() {
  local log_path="$1"
  local run_rch_exit="$2"

  if [[ "$run_rch_exit" == "124" || "$run_rch_exit" == "137" ]]; then
    printf 'timeout-before-remote-exit-marker'
    return
  fi

  if rch_strip_ansi "$log_path" | grep -Eiq 'timed out|timeout protection|deadline exceeded|signal: 9|killed'; then
    printf 'timeout-before-remote-exit-marker'
    return
  fi

  if rch_strip_ansi "$log_path" | grep -Fq 'Executing command remotely:'; then
    printf 'remote-exit-marker-lost-after-remote-start'
    return
  fi

  printf 'missing-remote-exit-marker'
}

declare -a commands_run=()
failed_command=""
manifest_written=false
step_counter=0

run_step() {
  local command_text="$1"
  local log_path remote_exit_code run_rch_exit command_slug missing_marker_reason
  local attempt=0
  local max_retries="$rch_missing_marker_retry_count"
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  step_counter=$((step_counter + 1))
  command_slug="$(printf '%s' "$command_text" | tr '[:space:]/:' '_' | tr -cd '[:alnum:]_.-' | cut -c1-64)"
  if [[ -z "$command_slug" ]]; then
    command_slug="step_${step_counter}"
  fi
  while true; do
    log_path="${step_logs_dir}/$(printf '%02d' "$step_counter")_${command_slug}"
    if (( attempt > 0 )); then
      log_path="${log_path}_retry${attempt}.log"
    else
      log_path="${log_path}.log"
    fi

    set +e
    run_rch "$@" > >(tee "$log_path") 2>&1
    run_rch_exit=$?
    set -e

    if [[ "$run_rch_exit" -ne 0 ]]; then
      remote_exit_code="$(rch_remote_exit_code "$log_path" || true)"
      if [[ "$remote_exit_code" == "0" ]]; then
        echo "==> recovered: remote execution succeeded; artifact retrieval timed out" | tee -a "$log_path"
      elif [[ -n "$remote_exit_code" ]]; then
        failed_command="${command_text} (remote-exit=${remote_exit_code}; rch-exit=${run_rch_exit}; log=${log_path})"
        return 1
      else
        missing_marker_reason="$(rch_missing_remote_exit_reason "$log_path" "$run_rch_exit")"
        if (( attempt < max_retries )) && [[ "$missing_marker_reason" == "timeout-before-remote-exit-marker" || "$missing_marker_reason" == "remote-exit-marker-lost-after-remote-start" ]]; then
          echo "==> retrying due to ${missing_marker_reason} (attempt $((attempt + 1))/${max_retries})" | tee -a "$log_path"
          attempt=$((attempt + 1))
          continue
        fi
        failed_command="${command_text} (rch-exit=${run_rch_exit}; ${missing_marker_reason}; retries=${attempt}; log=${log_path})"
        return 1
      fi
    fi

    if ! rch_reject_local_fallback "$log_path"; then
      failed_command="${command_text} (rch-local-fallback-detected; retries=${attempt}; log=${log_path})"
      return 1
    fi

    remote_exit_code="$(rch_remote_exit_code "$log_path" || true)"
    if [[ -z "$remote_exit_code" ]]; then
      missing_marker_reason="$(rch_missing_remote_exit_reason "$log_path" "$run_rch_exit")"
      if (( attempt < max_retries )) && [[ "$missing_marker_reason" == "timeout-before-remote-exit-marker" || "$missing_marker_reason" == "remote-exit-marker-lost-after-remote-start" ]]; then
        echo "==> retrying due to ${missing_marker_reason} (attempt $((attempt + 1))/${max_retries})" | tee -a "$log_path"
        attempt=$((attempt + 1))
        continue
      fi
      failed_command="${command_text} (${missing_marker_reason}; rch-exit=${run_rch_exit}; retries=${attempt}; log=${log_path})"
      return 1
    fi

    if [[ "$remote_exit_code" != "0" ]]; then
      failed_command="${command_text} (remote-exit=${remote_exit_code}; rch-exit=${run_rch_exit}; retries=${attempt}; log=${log_path})"
      return 1
    fi

    break
  done
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --test test_logging_schema_integration" \
        cargo check -p frankenengine-engine --test test_logging_schema_integration
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --test test_logging_schema_integration" \
        cargo test -p frankenengine-engine --test test_logging_schema_integration
      ;;
    clippy)
      run_step "cargo check -p frankenengine-engine --test test_logging_schema_integration (warmup-for-clippy)" \
        cargo check -p frankenengine-engine --test test_logging_schema_integration
      run_step "cargo clippy -p frankenengine-engine --test test_logging_schema_integration --no-deps -- -D warnings" \
        cargo clippy -p frankenengine-engine --test test_logging_schema_integration --no-deps -- -D warnings
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --test test_logging_schema_integration" \
        cargo check -p frankenengine-engine --test test_logging_schema_integration
      run_step "cargo test -p frankenengine-engine --test test_logging_schema_integration" \
        cargo test -p frankenengine-engine --test test_logging_schema_integration
      run_step "cargo clippy -p frankenengine-engine --test test_logging_schema_integration --no-deps -- -D warnings" \
        cargo clippy -p frankenengine-engine --test test_logging_schema_integration --no-deps -- -D warnings
      ;;
    *)
      echo "usage: $0 [check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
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
    error_code_json='"FE-RGC-054A-LOG-SCHEMA-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"

  {
    echo "{\"schema_version\":\"rgc.structured-logging-contract.gate.event.v1\",\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"gate_completed\",\"scenario_id\":\"${scenario_id}\",\"replay_command\":\"${replay_command}\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "rgc.structured-logging-contract.gate.run-manifest.v1",'
    echo '  "bead_id": "bd-1lsy.11.16",'
    echo "  \"component\": \"${component}\"," 
    echo "  \"scenario_id\": \"${scenario_id}\"," 
    echo "  \"mode\": \"${mode}\"," 
    echo "  \"toolchain\": \"${toolchain}\"," 
    echo "  \"cargo_target_dir\": \"${target_dir}\"," 
    echo "  \"rch_exec_timeout_seconds\": ${rch_timeout_seconds},"
    echo "  \"rch_build_timeout_sec\": ${rch_build_timeout_sec},"
    echo "  \"cargo_build_jobs\": ${cargo_build_jobs},"
    echo "  \"trace_id\": \"${trace_id}\"," 
    echo "  \"decision_id\": \"${decision_id}\"," 
    echo "  \"policy_id\": \"${policy_id}\"," 
    echo "  \"git_commit\": \"${git_commit}\"," 
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"generated_at_utc\": \"${timestamp}\"," 
    echo "  \"outcome\": \"${outcome}\"," 
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"$(parser_frontier_json_escape "${failed_command}")\"," 
    fi
    echo "  \"replay_command\": \"$(parser_frontier_json_escape "${replay_command}")\"," 
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(parser_frontier_json_escape "${commands_run[$idx]}")\"${comma}"
    done
    echo "  ],"
    echo '  "artifacts": {'
    echo "    \"manifest\": \"${manifest_path}\"," 
    echo "    \"events\": \"${events_path}\"," 
    echo "    \"commands\": \"${commands_path}\"," 
    echo "    \"step_logs_dir\": \"${step_logs_dir}\"," 
    echo '    "contract_doc": "docs/RGC_STRUCTURED_LOGGING_CONTRACT.md",'
    echo '    "contract_json": "docs/rgc_structured_logging_contract_v1.json",'
    echo '    "gate_tests": "crates/franken-engine/tests/test_logging_schema_integration.rs",'
    echo '    "schema_impl": "crates/franken-engine/src/test_logging_schema.rs"'
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\"," 
    echo "    \"cat ${events_path}\"," 
    echo "    \"cat ${commands_path}\"," 
    echo "    \"${replay_command}\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "rgc structured logging contract manifest: ${manifest_path}"
  echo "rgc structured logging contract events: ${events_path}"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"
exit "$main_exit"
