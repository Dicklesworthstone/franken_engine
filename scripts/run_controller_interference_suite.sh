#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
rch_bin="${RCH_BIN:-rch}"
target_dir="${CARGO_TARGET_DIR:-/tmp/rch_target_franken_engine_controller_interference}"
seed="${CONTROLLER_INTERFERENCE_SEED:-controller-interference-seed-v1}"
artifact_root="${CONTROLLER_INTERFERENCE_ARTIFACT_ROOT:-artifacts/controller_interference}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$artifact_root/$timestamp"
manifest_path="$run_dir/run_manifest.json"
commands_path="$run_dir/commands.txt"
events_path="$run_dir/events.jsonl"

trace_id="trace-controller-interference-${timestamp}"
decision_id="decision-controller-interference-${timestamp}"
policy_id="policy-controller-interference-v1"
component="controller_interference_suite"

use_local_ci_runner=false
if ! command -v "$rch_bin" >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for controller interference suite runs" >&2
    exit 2
  fi
fi

mkdir -p "$run_dir"

run_rch() {
  if [[ "$use_local_ci_runner" == true ]]; then
    env "RUSTUP_TOOLCHAIN=$toolchain" "CARGO_TARGET_DIR=$target_dir" "CARGO_INCREMENTAL=0" "CARGO_PROFILE_DEV_DEBUG=0" "CARGO_PROFILE_TEST_DEBUG=0" "$@"
  else
    "$rch_bin" exec --require-remote -- env "RUSTUP_TOOLCHAIN=$toolchain" "CARGO_TARGET_DIR=$target_dir" "CARGO_INCREMENTAL=0" "CARGO_PROFILE_DEV_DEBUG=0" "CARGO_PROFILE_TEST_DEBUG=0" "$@"
  fi
}

reject_local_fallback() {
  local log_path="$1"
  if grep -Eiq 'falling back to local|fallback to local|local fallback|running locally' "$log_path"; then
    echo "rch reported local fallback; refusing local execution" >&2
    return 1
  fi
}

declare -a commands_run=()
failed_command=""
manifest_written=false

run_step() {
  local command_text="$1"
  local log_path
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  log_path="$(mktemp)"
  if ! run_rch "$@" > >(tee "$log_path") 2>&1; then
    rm -f "$log_path"
    failed_command="$command_text"
    return 1
  fi
  if [[ "$use_local_ci_runner" != true ]] && ! reject_local_fallback "$log_path"; then
    rm -f "$log_path"
    failed_command="$command_text"
    return 1
  fi
  rm -f "$log_path"
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test controller_interference" \
        cargo check -p frankenengine-engine --features governance-surfaces --test controller_interference # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test controller_interference" \
        cargo test -p frankenengine-engine --features governance-surfaces --test controller_interference # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test controller_interference -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test controller_interference -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test controller_interference" \
        cargo check -p frankenengine-engine --features governance-surfaces --test controller_interference # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test controller_interference" \
        cargo test -p frankenengine-engine --features governance-surfaces --test controller_interference # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    *)
      echo "usage: $0 [check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome git_commit dirty_worktree idx comma error_code_json

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
    error_code_json="null"
  else
    outcome="fail"
    error_code_json='"FE-CONTROLLER-INTERFERENCE-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"
  echo "{\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"suite_completed\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}" >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.controller-interference.run-manifest.v1",'
    echo "  \"component\": \"${component}\","
    echo "  \"mode\": \"${mode}\","
    echo "  \"seed\": \"${seed}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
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
    echo "    \"command_log\": \"${commands_path}\"," 
    echo "    \"events\": \"${events_path}\"," 
    echo "    \"manifest\": \"${manifest_path}\""
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\"," 
    echo "    \"cat ${events_path}\"," 
    echo "    \"cat ${commands_path}\"," 
    echo "    \"${0} ci\""
    echo '  ]'
    echo "}"
  } >"$manifest_path"

  echo "controller interference manifest: $manifest_path"
}

trap 'write_manifest $?' EXIT
run_mode
