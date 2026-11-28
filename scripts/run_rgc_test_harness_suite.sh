#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
artifact_root="${RGC_TEST_HARNESS_ARTIFACT_ROOT:-artifacts/rgc_test_harness}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
# Use a stable gate target dir by default so rch workers can reuse incremental
# artifacts across runs instead of recompiling from a cold directory each time.
default_target_dir="${root_dir}/target_rch_rgc_test_harness"
target_dir="${CARGO_TARGET_DIR:-${default_target_dir}}"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"

trace_id="trace-rgc-test-harness-${timestamp}"
decision_id="decision-rgc-test-harness-${timestamp}"
policy_id="policy-rgc-test-harness-v1"
component="rgc_test_harness_gate"
scenario_id="rgc-052"
replay_command="./scripts/e2e/rgc_test_harness_replay.sh ${mode}"

mkdir -p "$run_dir"

use_local_ci_runner=false
if ! command -v rch >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for RGC test harness heavy commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_local_ci_runner" != true ]]; then
    timeout "${rch_timeout_seconds}" \
      rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "$@"
  else
    timeout "${rch_timeout_seconds}" \
      env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "$@" # rch-cargo-allow: local CI / explicit opt-in fallback
  fi
}

rch_remote_exit_code() {
  local log_path="$1"
  local remote_exit_line remote_exit_code

  remote_exit_line="$(rg -o 'Remote command finished: exit=[0-9]+' "$log_path" | tail -n 1 || true)"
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
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|\[RCH\] local \(' "$log_path"; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

declare -a commands_run=()
failed_command=""
manifest_written=false

run_step() {
  local command_text="$1"
  local log_path remote_exit_code run_status tee_status
  local -a pipeline_status=()
  shift

  commands_run+=("$command_text")
  echo "==> $command_text"
  log_path="$(mktemp "${run_dir}/rch-log.XXXXXX")"

  set +e
  run_rch "$@" 2>&1 | tee "$log_path"
  pipeline_status=("${PIPESTATUS[@]}")
  set -e
  run_status="${pipeline_status[0]:-1}"
  tee_status="${pipeline_status[1]:-1}"

  if [[ "$tee_status" -ne 0 ]]; then
    rm -f "$log_path"
    failed_command="${command_text} (tee-exit=${tee_status})"
    return 1
  fi

  if [[ "$run_status" -ne 0 ]]; then
    if [[ "$use_local_ci_runner" != true ]] && rg -q "Remote command finished: exit=0" "$log_path"; then
      echo "==> recovered: remote execution succeeded; artifact retrieval timed out" \
        | tee -a "$log_path"
    else
      rm -f "$log_path"
      failed_command="$command_text"
      return 1
    fi
  fi

  if [[ "$use_local_ci_runner" != true ]]; then
    if ! rch_reject_local_fallback "$log_path"; then
      rm -f "$log_path"
      failed_command="${command_text} (rch-local-fallback-detected)"
      return 1
    fi

    remote_exit_code="$(rch_remote_exit_code "$log_path" || true)"
    if [[ -n "$remote_exit_code" && "$remote_exit_code" != "0" ]]; then
      rm -f "$log_path"
      failed_command="${command_text} (remote-exit=${remote_exit_code})"
      return 1
    fi
  fi

  rm -f "$log_path"
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --lib --test rgc_test_harness_integration" \
        cargo check -p frankenengine-engine --lib --test rgc_test_harness_integration # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --test rgc_test_harness_integration" \
        cargo test -p frankenengine-engine --test rgc_test_harness_integration # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --lib rgc_test_harness::tests::" \
        cargo test -p frankenengine-engine --lib rgc_test_harness::tests:: # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --test rgc_test_harness_integration -- -D warnings" \
        cargo clippy -p frankenengine-engine --test rgc_test_harness_integration -- -D warnings # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --lib --test rgc_test_harness_integration" \
        cargo check -p frankenengine-engine --lib --test rgc_test_harness_integration # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --test rgc_test_harness_integration" \
        cargo test -p frankenengine-engine --test rgc_test_harness_integration # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --lib rgc_test_harness::tests::" \
        cargo test -p frankenengine-engine --lib rgc_test_harness::tests:: # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --test rgc_test_harness_integration -- -D warnings" \
        cargo clippy -p frankenengine-engine --test rgc_test_harness_integration -- -D warnings # rch-cargo-allow: delegated to run_step -> run_rch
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
    error_code_json='"FE-RGC-052-TEST-HARNESS-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  if (( ${#commands_run[@]} > 0 )); then
    printf '%s\n' "${commands_run[@]}" >"$commands_path"
  else
    : >"$commands_path"
  fi

  {
    echo "{\"schema_version\":\"franken-engine.rgc-test-harness.gate.event.v1\",\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"gate_completed\",\"scenario_id\":\"${scenario_id}\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.rgc-test-harness.gate.run-manifest.v1",'
    echo '  "bead_id": "bd-1lsy.11.2",'
    echo "  \"component\": \"${component}\","
    echo "  \"scenario_id\": \"${scenario_id}\","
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
    echo "  \"error_code\": ${error_code_json},"
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"$(parser_frontier_json_escape "${failed_command}")\","
    fi
    echo '  "deterministic_environment": {'
    parser_frontier_emit_manifest_environment_fields "    " "null"
    echo "  },"
    echo "  \"replay_command\": \"$(parser_frontier_json_escape "${replay_command}")\","
    echo '  "commands": ['
    for ((idx = 0; idx < ${#commands_run[@]}; idx++)); do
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
    echo '    "module": "crates/franken-engine/src/rgc_test_harness.rs",'
    echo '    "integration_tests": "crates/franken-engine/tests/rgc_test_harness_integration.rs",'
    echo '    "replay_wrapper": "scripts/e2e/rgc_test_harness_replay.sh"'
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${commands_path}\","
    echo "    \"${replay_command}\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "rgc test harness manifest: ${manifest_path}"
  echo "rgc test harness events: ${events_path}"
}

main_exit=0

emit_manifest_on_exit() {
  local trap_exit="$?"
  local exit_code

  # Keep the original script exit code while still emitting triage artifacts.
  set +e
  exit_code="${main_exit}"
  if [[ "$exit_code" -eq 0 && "$trap_exit" -ne 0 ]]; then
    exit_code="$trap_exit"
  fi
  write_manifest "$exit_code" || true
}

trap emit_manifest_on_exit EXIT

run_mode || main_exit=$?
exit "$main_exit"
