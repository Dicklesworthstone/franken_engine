#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
rch_build_timeout_sec="${RCH_BUILD_TIMEOUT_SEC:-1800}"
artifact_root="${PERSISTENT_CACHE_CONTRACT_ARTIFACT_ROOT:-artifacts/persistent_cache_contract}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
target_dir="${CARGO_TARGET_DIR:-/var/tmp/rch_target_franken_engine_persistent_cache_contract_${timestamp}}"
generated_at_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/suite_run_manifest.json"
trace_id="${PERSISTENT_CACHE_TRACE_ID:-trace.rgc.610a}"
decision_id="${PERSISTENT_CACHE_DECISION_ID:-decision.rgc.610a}"
policy_id="${PERSISTENT_CACHE_POLICY_ID:-policy.rgc.610a}"
run_id="run-persistent-cache-contract-${timestamp}"
source_commit="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
suite_commands_path="${run_dir}/suite_commands.txt"

mkdir -p "$run_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "error: rch is required for persistent cache contract suite commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_rch" == true ]]; then
    RCH_REQUIRE_REMOTE=1 RCH_BUILD_TIMEOUT_SEC="${rch_build_timeout_sec}" \
      rch exec -- env \
        "RUSTUP_TOOLCHAIN=${toolchain}" \
        "CARGO_TARGET_DIR=${target_dir}" \
        "CARGO_INCREMENTAL=0" \
        "CARGO_PROFILE_DEV_DEBUG=0" \
        "CARGO_PROFILE_TEST_DEBUG=0" \
        "$@"
  else
    env \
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
  local step_log_path
  step_log_path="${run_dir}/step_$(printf '%03d' "$step_log_index").log"
  step_log_index=$((step_log_index + 1))
  commands_run+=("$command_text")
  echo "==> $command_text"
  set +e
  run_rch "$@" > >(tee "$step_log_path") 2>&1
  local rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    failed_command="$command_text"
    return "$rc"
  fi
  if [[ "$use_rch" == true ]] && ! rch_reject_local_fallback "$step_log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 86
  fi
}

verify_bundle() {
  local artifact
  for artifact in \
    persistent_cache_contract.json \
    run_manifest.json \
    events.jsonl \
    commands.txt \
    trace_ids.json \
    env.json \
    manifest.json \
    repro.lock \
    summary.md; do
    [[ -f "${run_dir}/${artifact}" ]] || {
      echo "missing required artifact: ${artifact}" >&2
      return 1
    }
  done

  jq -e '.schema_version == "franken-engine.rgc-persistent-cache-contract.v1"' \
    "${run_dir}/persistent_cache_contract.json" >/dev/null
  jq -e '(.receipts | length) >= 2 and (.scenarios | length) >= 5' \
    "${run_dir}/persistent_cache_contract.json" >/dev/null
  jq -e '.schema_version == "franken-engine.rgc-persistent-cache-run-manifest.v1"' \
    "${run_dir}/run_manifest.json" >/dev/null
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract" \
        cargo check -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract" \
        cargo test -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract -- -D warnings # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    run)
      local -a run_cmd=(
        cargo run -p frankenengine-engine --features governance-surfaces --bin franken_persistent_cache_contract -- # rch-cargo-allow: delegated to run_step -> run_rch
          --artifact-dir "${run_dir}"
          --trace-id "${trace_id}"
          --decision-id "${decision_id}"
          --policy-id "${policy_id}"
          --run-id "${run_id}"
          --generated-at-utc "${generated_at_utc}"
          --source-commit "${source_commit}"
          --toolchain "${toolchain}"
          --summary
      )
      run_step "cargo run -p frankenengine-engine --features governance-surfaces --bin franken_persistent_cache_contract -- --artifact-dir ${run_dir} --trace-id ${trace_id} --decision-id ${decision_id} --policy-id ${policy_id} --run-id ${run_id} --generated-at-utc ${generated_at_utc} --source-commit ${source_commit} --toolchain ${toolchain} --summary" \
        "${run_cmd[@]}"
      verify_bundle
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract" \
        cargo check -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract" \
        cargo test -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test persistent_cache_contract --bin franken_persistent_cache_contract -- -D warnings # rch-cargo-allow: delegated to run_step -> run_rch
      local -a ci_run_cmd=(
        cargo run -p frankenengine-engine --features governance-surfaces --bin franken_persistent_cache_contract -- # rch-cargo-allow: delegated to run_step -> run_rch
          --artifact-dir "${run_dir}"
          --trace-id "${trace_id}"
          --decision-id "${decision_id}"
          --policy-id "${policy_id}"
          --run-id "${run_id}"
          --generated-at-utc "${generated_at_utc}"
          --source-commit "${source_commit}"
          --toolchain "${toolchain}"
          --summary
      )
      run_step "cargo run -p frankenengine-engine --features governance-surfaces --bin franken_persistent_cache_contract -- --artifact-dir ${run_dir} --trace-id ${trace_id} --decision-id ${decision_id} --policy-id ${policy_id} --run-id ${run_id} --generated-at-utc ${generated_at_utc} --source-commit ${source_commit} --toolchain ${toolchain} --summary" \
        "${ci_run_cmd[@]}"
      verify_bundle
      ;;
    *)
      echo "usage: $0 [check|test|clippy|run|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome dirty_worktree idx comma
  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
  else
    outcome="fail"
  fi

  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"${suite_commands_path}"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.rgc-persistent-cache-run-manifest.v1",'
    echo '  "component": "persistent_cache_contract_suite",'
    echo "  \"mode\": \"${mode}\","
    echo "  \"trace_id\": \"${trace_id}\","
    echo "  \"decision_id\": \"${decision_id}\","
    echo "  \"policy_id\": \"${policy_id}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
    echo "  \"git_commit\": \"${source_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"generated_at_utc\": \"${generated_at_utc}\","
    echo "  \"outcome\": \"${outcome}\","
    if [[ -n "${failed_command}" ]]; then
      echo "  \"failed_command\": \"${failed_command}\","
    fi
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$((${#commands_run[@]} - 1))" ]]; then
        comma=""
      fi
      echo "    \"${commands_run[$idx]}\"${comma}"
    done
    echo '  ],'
    echo '  "artifacts": {'
    echo "    \"command_log\": \"${suite_commands_path}\","
    echo "    \"contract\": \"${run_dir}/persistent_cache_contract.json\","
    echo "    \"runner_manifest\": \"${run_dir}/run_manifest.json\","
    echo "    \"suite_manifest\": \"${manifest_path}\","
    echo "    \"trace_ids\": \"${run_dir}/trace_ids.json\""
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat ${run_dir}/persistent_cache_contract.json\","
    echo "    \"cat ${run_dir}/run_manifest.json\","
    echo "    \"cat ${manifest_path}\","
    echo "    \"${0} ci\""
    echo '  ]'
    echo "}"
  } >"${manifest_path}"
}

trap 'write_manifest $?' EXIT
run_mode
