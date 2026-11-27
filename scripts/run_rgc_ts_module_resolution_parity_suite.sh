#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
artifact_root="${RGC_TS_MODULE_RESOLUTION_PARITY_ARTIFACT_ROOT:-artifacts/rgc_ts_module_resolution_parity}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
default_target_dir="${root_dir}/target_rch_rgc_ts_module_resolution_parity"
target_dir="${CARGO_TARGET_DIR:-${default_target_dir}}"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"

trace_id="trace-rgc-ts-module-resolution-parity-${timestamp}"
decision_id="decision-rgc-ts-module-resolution-parity-${timestamp}"
policy_id="policy-rgc-ts-module-resolution-parity-v1"
component="rgc_ts_module_resolution_parity"
scenario_id="rgc-202"
replay_command="./scripts/e2e/rgc_ts_module_resolution_parity_replay.sh ${mode}"

mkdir -p "$run_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "rch is required for RGC TS module resolution parity heavy commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_rch" == true ]]; then
    timeout "${rch_timeout_seconds}" \
      rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  else
    timeout "${rch_timeout_seconds}" \
      env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  fi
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

declare -a commands_run=()
failed_command=""
manifest_written=false

run_step() {
  local command_text="$1"
  local log_path remote_exit_code
  shift

  commands_run+=("$command_text")
  echo "==> $command_text"
  log_path="$(mktemp)"

  if ! run_rch "$@" > >(tee "$log_path") 2>&1; then
    if rch_strip_ansi "$log_path" | rg -q "Remote command finished: exit=0"; then
      echo "==> recovered: remote execution succeeded; artifact retrieval timed out" \
        | tee -a "$log_path"
    else
      rm -f "$log_path"
      failed_command="$command_text"
      return 1
    fi
  fi

  if [[ "$use_rch" != true ]]; then
    rm -f "$log_path"
    return 0
  fi

  if ! rch_reject_local_fallback "$log_path"; then
    rm -f "$log_path"
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 1
  fi

  remote_exit_code="$(rch_remote_exit_code "$log_path" || true)"
  if [[ -z "$remote_exit_code" ]]; then
    rm -f "$log_path"
    failed_command="${command_text} (missing-remote-exit-marker)"
    return 1
  fi
  if [[ "$remote_exit_code" != "0" ]]; then
    rm -f "$log_path"
    failed_command="${command_text} (remote-exit=${remote_exit_code})"
    return 1
  fi

  rm -f "$log_path"
}

run_mode() {
  local -a check_cmd=(
    cargo check -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity # rch-cargo-allow: passed to run_step -> run_rch
  )
  local -a test_cmd=(
    cargo test -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity # rch-cargo-allow: passed to run_step -> run_rch
  )
  local -a clippy_cmd=(
    cargo clippy -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity --no-deps -- -D warnings # rch-cargo-allow: passed to run_step -> run_rch
  )
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity" \
        "${check_cmd[@]}"
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity" \
        "${test_cmd[@]}"
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity --no-deps -- -D warnings" \
        "${clippy_cmd[@]}"
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity" \
        "${check_cmd[@]}"
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity" \
        "${test_cmd[@]}"
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test ts_module_resolution_parity --no-deps -- -D warnings" \
        "${clippy_cmd[@]}"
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
    error_code_json='"FE-RGC-202-TS-RESOLUTION-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"

  {
    echo "{\"schema_version\":\"rgc.ts-module-resolution.parity.gate.event.v1\",\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"gate_completed\",\"scenario_id\":\"${scenario_id}\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "rgc.ts-module-resolution.parity.gate.run-manifest.v1",'
    echo '  "bead_id": "bd-1lsy.3.2",'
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
    echo '    "contract_doc": "docs/RGC_TS_MODULE_RESOLUTION_PARITY_V1.md",'
    echo '    "contract_json": "docs/rgc_ts_module_resolution_parity_v1.json",'
    echo '    "resolver_impl": "crates/franken-engine/src/ts_module_resolution.rs",'
    echo '    "integration_tests": "crates/franken-engine/tests/ts_module_resolution_parity.rs",'
    echo '    "replay_wrapper": "scripts/e2e/rgc_ts_module_resolution_parity_replay.sh"'
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${commands_path}\","
    echo "    \"${replay_command}\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "rgc ts module resolution parity manifest: ${manifest_path}"
  echo "rgc ts module resolution parity events: ${events_path}"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"
exit "$main_exit"
