#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${root_dir}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_fuzz_adversarial}"
fuzz_time_seconds="${FUZZ_TIME_SECONDS:-60}"
rss_limit_mb="${FUZZ_RSS_LIMIT_MB:-2048}"
artifact_root="${FUZZ_ADVERSARIAL_ARTIFACT_ROOT:-artifacts/fuzz_adversarial}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$artifact_root/$timestamp"
manifest_path="$run_dir/run_manifest.json"
events_path="$run_dir/events.jsonl"

mkdir -p "$run_dir"

use_local_ci_runner=false
if ! command -v rch >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "error: rch is required for fuzz adversarial target commands" >&2
    exit 1
  fi
fi

run_rch() {
  if [[ "$use_local_ci_runner" == true ]]; then
    env \
      "RUSTUP_TOOLCHAIN=$toolchain" \
      "CARGO_TARGET_DIR=$target_dir" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  else
    rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=$toolchain" \
      "CARGO_TARGET_DIR=$target_dir" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  fi
}

rch_reject_local_fallback() {
  local log_path="$1"
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326' "$log_path"; then
    echo "error: rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

declare -a commands_run=()
failed_command=""
manifest_written=false
step_log_index=0

run_step() {
  local command_text="$1"
  shift
  local step_log_path run_status tee_status
  local -a pipeline_status=()
  step_log_path="${run_dir}/step_$(printf '%03d' "$step_log_index").log"
  step_log_index=$((step_log_index + 1))
  commands_run+=("$command_text")
  echo "==> $command_text"
  set +e
  run_rch "$@" 2>&1 | tee "$step_log_path"
  pipeline_status=("${PIPESTATUS[@]}")
  set -e
  run_status="${pipeline_status[0]:-1}"
  tee_status="${pipeline_status[1]:-1}"
  if [[ "$tee_status" -ne 0 || "$run_status" -ne 0 ]]; then
    failed_command="$command_text"
    return 1
  fi
  if [[ "$use_local_ci_runner" != true ]] && ! rch_reject_local_fallback "$step_log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 86
  fi
}

build_targets() {
  run_step "cargo fuzz build decode_dos" cargo fuzz build decode_dos
  run_step "cargo fuzz build handshake_replay" cargo fuzz build handshake_replay
  run_step "cargo fuzz build token_verification" cargo fuzz build token_verification
  run_step "cargo fuzz build parser_boundary" cargo fuzz build parser_boundary
  run_step "cargo fuzz build ir_lowering_fuzz" cargo fuzz build ir_lowering_fuzz
  run_step "cargo fuzz build ir3_instruction_fuzz" cargo fuzz build ir3_instruction_fuzz
  run_step "cargo fuzz build module_loader_fuzz" cargo fuzz build module_loader_fuzz
  run_step "cargo fuzz build benchmark_regression_fuzz" cargo fuzz build benchmark_regression_fuzz
  run_step "cargo fuzz build governance_verdict_fuzz" cargo fuzz build governance_verdict_fuzz
}

run_fuzz_targets() {
  run_step "cargo fuzz run decode_dos -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run decode_dos -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run handshake_replay -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run handshake_replay -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run token_verification -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run token_verification -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run parser_boundary -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run parser_boundary -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run ir_lowering_fuzz -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run ir_lowering_fuzz -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run ir3_instruction_fuzz -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run ir3_instruction_fuzz -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run module_loader_fuzz -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run module_loader_fuzz -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run benchmark_regression_fuzz -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run benchmark_regression_fuzz -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
  run_step "cargo fuzz run governance_verdict_fuzz -- -max_total_time=$fuzz_time_seconds -rss_limit_mb=$rss_limit_mb -runs=0" \
    cargo fuzz run governance_verdict_fuzz -- "-max_total_time=$fuzz_time_seconds" "-rss_limit_mb=$rss_limit_mb" -runs=0
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial" \
        cargo check -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial # rch-cargo-allow: executed via run_step -> run_rch
      build_targets
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial" \
        cargo test -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    fuzz)
      run_fuzz_targets
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial" \
        cargo check -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial" \
        cargo test -p frankenengine-engine --features governance-surfaces --test fuzz_adversarial # rch-cargo-allow: executed via run_step -> run_rch
      build_targets
      run_fuzz_targets
      ;;
    *)
      echo "usage: $0 [check|test|fuzz|ci]" >&2
      exit 2
      ;;
  esac
}

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"
  value="${value//$'\r'/\\r}"
  value="${value//$'\t'/\\t}"
  printf '%s' "$value"
}

write_manifest() {
  local exit_code="${1:-0}"
  local git_commit dirty_worktree idx comma outcome error_code_json
  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
    error_code_json='null'
  else
    outcome="fail"
    error_code_json='"FE-FUZZ-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  if (( ${#commands_run[@]} > 0 )); then
    printf '%s\n' "${commands_run[@]}" >"$run_dir/commands.txt"
  else
    : >"$run_dir/commands.txt"
  fi

  {
    echo "{"
    echo '  "component": "fuzz_adversarial_targets",'
    echo '  "bead_id": "bd-3mu",'
    echo "  \"mode\": \"$(json_escape "${mode}")\","
    echo "  \"toolchain\": \"$(json_escape "${toolchain}")\","
    echo "  \"cargo_target_dir\": \"$(json_escape "${target_dir}")\","
    echo "  \"fuzz_time_seconds\": ${fuzz_time_seconds},"
    echo "  \"rss_limit_mb\": ${rss_limit_mb},"
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"outcome\": \"${outcome}\","
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"$(json_escape "${failed_command}")\","
    fi
    echo '  "commands": ['
    for ((idx = 0; idx < ${#commands_run[@]}; idx++)); do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(json_escape "${commands_run[$idx]}")\"${comma}"
    done
    echo '  ],'
    echo '  "targets": ["decode_dos","handshake_replay","token_verification","parser_boundary","ir_lowering_fuzz","ir3_instruction_fuzz","module_loader_fuzz","benchmark_regression_fuzz","governance_verdict_fuzz"],'
    echo '  "artifacts": {'
    echo "    \"manifest\": \"$(json_escape "${manifest_path}")\","
    echo "    \"events\": \"$(json_escape "${events_path}")\","
    echo "    \"command_log\": \"$(json_escape "${run_dir}/commands.txt")\""
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat $(json_escape "${manifest_path}")\","
    echo "    \"cat $(json_escape "${events_path}")\","
    echo "    \"cat $(json_escape "${run_dir}/commands.txt")\","
    echo "    \"$(json_escape "${0}") ci\""
    echo '  ]'
    echo "}"
  } >"$manifest_path"

  {
    echo "{\"trace_id\":\"trace-fuzz-adversarial-${timestamp}\",\"decision_id\":\"decision-fuzz-adversarial-${timestamp}\",\"policy_id\":\"policy-fuzz-adversarial-v1\",\"component\":\"fuzz_adversarial_targets\",\"event\":\"suite_completed\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  echo "fuzz adversarial manifest: $manifest_path"
  echo "fuzz adversarial events: $events_path"
}

trap 'write_manifest $?' EXIT
run_mode
