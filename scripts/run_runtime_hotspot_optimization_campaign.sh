#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
target_dir="${CARGO_TARGET_DIR:-/tmp/rch_target_franken_engine_runtime_hotspot_optimization_campaign}"
artifact_root="${RUNTIME_HOTSPOT_OPTIMIZATION_CAMPAIGN_ARTIFACT_ROOT:-artifacts/runtime_hotspot_optimization_campaign}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
rch_retry_attempts="${RCH_RETRY_ATTEMPTS:-3}"
rch_retry_probe_all="${RCH_RETRY_PROBE_ALL:-0}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
step_logs_dir="${run_dir}/step_logs"
step_logs_index_path="${run_dir}/step_logs.txt"

trace_id="trace-runtime-hotspot-optimization-campaign-${timestamp}"
decision_id="decision-runtime-hotspot-optimization-campaign-${timestamp}"
policy_id="policy-runtime-hotspot-optimization-campaign-v1"
component="runtime_hotspot_optimization_campaign_gate"
replay_command="${0} ${mode}"

mkdir -p "$run_dir"
mkdir -p "$step_logs_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "rch is required for runtime hotspot optimization campaign heavy commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "${1:-}" == "cargo" && -n "${2:-}" ]]; then
    local cargo_bin="$1" cargo_subcmd="$2"
    shift 2
    set -- "$cargo_bin" "$cargo_subcmd" --features governance-surfaces "$@"
  fi
  if [[ "$use_rch" == true ]]; then
    timeout "${rch_timeout_seconds}" rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  else
    timeout "${rch_timeout_seconds}" env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  fi
}

rch_reject_local_fallback() {
  local log_path="$1"
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|\[RCH\] local \(|Remote execution failed.*running locally|running locally|Dependency preflight blocked remote execution|RCH-E326' "$log_path"; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

rch_last_remote_exit_code() {
  local log_path="$1"
  local exit_line
  exit_line="$(grep -Eo 'Remote command finished: exit=[0-9]+' "$log_path" | tail -n 1 || true)"
  if [[ -z "$exit_line" ]]; then
    echo ""
    return
  fi
  echo "${exit_line##*=}"
}

rch_reject_missing_remote_exit() {
  local log_path="$1"
  if ! grep -Eq 'Remote command finished: exit=[0-9]+' "$log_path"; then
    echo "rch log missing remote exit marker; refusing to mark heavy command as successful" >&2
    return 1
  fi
}

rch_has_recoverable_artifact_timeout() {
  local log_path="$1"
  grep -Eiq 'artifact retrieval timed out|artifact transfer timed out|timed out waiting for artifacts|failed to retrieve artifacts|failed to download artifacts' "$log_path"
}

rch_reject_artifact_retrieval_failure() {
  local log_path="$1"
  if grep -Eiq 'Artifact retrieval failed|Failed to retrieve artifacts:|rsync artifact retrieval failed|rsync error: .*code 23' "$log_path"; then
    echo "rch artifact retrieval failed; refusing to mark heavy command as successful" >&2
    return 1
  fi
}

rch_failure_is_retryable() {
  [[ "$failed_command" == *"(rch-local-fallback-detected)"* ]] || \
    [[ "$failed_command" == *"(rch-artifact-retrieval-failed)"* ]] || \
    [[ "$failed_command" == *"(rch-remote-exit-missing)"* ]]
}

declare -a commands_run=()
declare -a step_logs=()
failed_command=""
manifest_written=false

run_step_once() {
  local command_text="$1"
  local log_path safe_command_text remote_exit_code
  local run_status=0
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  safe_command_text="$(
    echo "$command_text" \
      | tr ' /:' '___' \
      | tr -cd '[:alnum:]_.-'
  )"
  if [[ -z "$safe_command_text" ]]; then
    safe_command_text="step"
  fi
  log_path="$(mktemp "${step_logs_dir}/${safe_command_text}.XXXXXX.log")"
  step_logs+=("$log_path")

  if run_rch "$@" > >(tee "$log_path") 2>&1; then
    run_status=0
  else
    run_status=$?
  fi

  if [[ "$use_rch" != true ]]; then
    if [[ "$run_status" -ne 0 ]]; then
      failed_command="${command_text} (log=${log_path})"
      return 1
    fi
    return 0
  fi

  if ! rch_reject_local_fallback "$log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected; log=${log_path})"
    return 1
  fi

  if ! rch_reject_missing_remote_exit "$log_path"; then
    failed_command="${command_text} (rch-remote-exit-missing; log=${log_path})"
    return 1
  fi

  if ! rch_reject_artifact_retrieval_failure "$log_path"; then
    failed_command="${command_text} (rch-artifact-retrieval-failed; log=${log_path})"
    return 1
  fi

  remote_exit_code="$(rch_last_remote_exit_code "$log_path")"
  if [[ "$remote_exit_code" != "0" ]]; then
    failed_command="${command_text} (remote-exit=${remote_exit_code}; log=${log_path})"
    return 1
  fi

  if [[ "$run_status" -ne 0 ]]; then
    if rch_has_recoverable_artifact_timeout "$log_path"; then
      echo "==> recovered: remote execution succeeded; artifact retrieval timed out" | tee -a "$log_path"
    else
      failed_command="${command_text} (log=${log_path})"
      return 1
    fi
  fi
}

run_step() {
  local command_text="$1"
  local attempt=1
  shift

  if ! [[ "$rch_retry_attempts" =~ ^[0-9]+$ ]] || [[ "$rch_retry_attempts" -lt 1 ]]; then
    echo "RCH_RETRY_ATTEMPTS must be a positive integer (got: ${rch_retry_attempts})" >&2
    exit 2
  fi
  if ! [[ "$rch_retry_probe_all" =~ ^[01]$ ]]; then
    echo "RCH_RETRY_PROBE_ALL must be 0 or 1 (got: ${rch_retry_probe_all})" >&2
    exit 2
  fi

  while true; do
    local attempt_command_text="$command_text"
    if [[ "$rch_retry_attempts" -gt 1 ]]; then
      attempt_command_text="${command_text} [attempt ${attempt}/${rch_retry_attempts}]"
    fi

    if run_step_once "$attempt_command_text" "$@"; then
      return 0
    fi

    if [[ "$attempt" -ge "$rch_retry_attempts" ]] || ! rch_failure_is_retryable; then
      return 1
    fi

    if [[ "$rch_retry_probe_all" == "1" ]]; then
      echo "==> transient rch failure detected; retrying after worker probe (${attempt}/${rch_retry_attempts})"
    else
      echo "==> transient rch failure detected; retrying (${attempt}/${rch_retry_attempts})"
    fi
    if [[ "$rch_retry_probe_all" == "1" ]]; then
      rch workers probe --all >/dev/null 2>&1 || true
    fi
    sleep "$((attempt * 2))"
    attempt=$((attempt + 1))
  done
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --test runtime_hotspot_optimization_campaign" \
        cargo check -p frankenengine-engine --test runtime_hotspot_optimization_campaign || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --test runtime_hotspot_optimization_campaign" \
        cargo test -p frankenengine-engine --test runtime_hotspot_optimization_campaign || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --test runtime_hotspot_optimization_campaign -- -D warnings" \
        cargo clippy -p frankenengine-engine --test runtime_hotspot_optimization_campaign -- -D warnings || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --test runtime_hotspot_optimization_campaign" \
        cargo check -p frankenengine-engine --test runtime_hotspot_optimization_campaign || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --test runtime_hotspot_optimization_campaign" \
        cargo test -p frankenengine-engine --test runtime_hotspot_optimization_campaign || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --test runtime_hotspot_optimization_campaign -- -D warnings" \
        cargo clippy -p frankenengine-engine --test runtime_hotspot_optimization_campaign -- -D warnings || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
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
    error_code_json='"FE-RUNTIME-HOTSPOT-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"
  printf '%s\n' "${step_logs[@]}" >"$step_logs_index_path"

  {
    echo "{\"schema_version\":\"franken-engine.runtime-log-event.v1\",\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"gate_completed\",\"replay_command\":\"${replay_command}\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.runtime-hotspot-optimization-campaign.run-manifest.v1",'
    echo '  "bead_id": "bd-mjh3.6.3",'
    echo "  \"component\": \"${component}\","
    echo "  \"mode\": \"${mode}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
    echo "  \"rch_exec_timeout_seconds\": ${rch_timeout_seconds},"
    echo "  \"trace_id\": \"${trace_id}\","
    echo "  \"decision_id\": \"${decision_id}\","
    echo "  \"policy_id\": \"${policy_id}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo "  \"outcome\": \"${outcome}\","
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"${failed_command}\","
    fi
    echo "  \"replay_command\": \"${replay_command}\","
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"${commands_run[$idx]}\"${comma}"
    done
    echo "  ],"
    echo '  "artifacts": {'
    echo "    \"manifest\": \"${manifest_path}\","
    echo "    \"events\": \"${events_path}\","
    echo "    \"commands\": \"${commands_path}\","
    echo "    \"step_logs_index\": \"${step_logs_index_path}\","
    echo "    \"step_logs_dir\": \"${step_logs_dir}\","
    echo '    "campaign_doc": "docs/RUNTIME_HOTSPOT_OPTIMIZATION_CAMPAIGN.md",'
    echo '    "campaign_fixture": "crates/franken-engine/tests/fixtures/runtime_hotspot_optimization_campaign_v1.json",'
    echo '    "campaign_tests": "crates/franken-engine/tests/runtime_hotspot_optimization_campaign.rs"'
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${commands_path}\","
    echo "    \"cat ${step_logs_index_path}\","
    echo "    \"${replay_command}\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "runtime hotspot optimization campaign manifest: ${manifest_path}"
  echo "runtime hotspot optimization campaign events: ${events_path}"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"

if ! "${root_dir}/scripts/validate_parser_log_schema.sh" \
  --events "$events_path" \
  --schema-prefix "franken-engine.runtime"; then
  failed_command="${failed_command:-validate_parser_log_schema.sh --events ${events_path}}"
  manifest_written=false
  write_manifest 3
  main_exit=3
fi

exit "$main_exit"
