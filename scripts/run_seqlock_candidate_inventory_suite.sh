#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
rch_build_timeout_sec="${RCH_BUILD_TIMEOUT_SEC:-1800}"
artifact_root="${SEQLOCK_CANDIDATE_ARTIFACT_ROOT:-target/debug/seqlock_candidate_inventory}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_seqlock_candidate_inventory_${timestamp}}"
generated_at_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/suite_run_manifest.json"
trace_id="${SEQLOCK_CANDIDATE_TRACE_ID:-trace.rgc.621b}"
decision_id="${SEQLOCK_CANDIDATE_DECISION_ID:-decision.rgc.621b}"
policy_id="${SEQLOCK_CANDIDATE_POLICY_ID:-policy.rgc.621b}"
run_id="run-seqlock-candidate-inventory-${timestamp}"
source_commit="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
suite_commands_path="${run_dir}/suite_commands.txt"

use_local_ci_runner=false
if ! command -v rch >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for seqlock candidate inventory suite commands" >&2
    exit 2
  fi
fi

mkdir -p "$run_dir"

run_rch() {
  if [[ "$use_local_ci_runner" == true ]]; then
    env "RUSTUP_TOOLCHAIN=${toolchain}" "CARGO_TARGET_DIR=${target_dir}" "CARGO_INCREMENTAL=0" "CARGO_PROFILE_DEV_DEBUG=0" "CARGO_PROFILE_TEST_DEBUG=0" "$@"
  else
    RCH_BUILD_TIMEOUT_SEC="${rch_build_timeout_sec}" \
      rch exec --require-remote -- env "RUSTUP_TOOLCHAIN=${toolchain}" "CARGO_TARGET_DIR=${target_dir}" "CARGO_INCREMENTAL=0" "CARGO_PROFILE_DEV_DEBUG=0" "CARGO_PROFILE_TEST_DEBUG=0" "$@"
  fi
}

declare -a commands_run=()
failed_command=""
manifest_written=false

run_step() {
  local command_text="$1"
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  if ! run_rch "$@"; then
    failed_command="$command_text"
    return 1
  fi
}

verify_bundle() {
  local artifact
  for artifact in \
    seqlock_candidate_inventory.json \
    retry_safety_matrix.json \
    seqlock_reader_writer_contract.json \
    retry_budget_policy.json \
    incumbent_fallback_matrix.json \
    snapshot_baseline_comparator.json \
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

  jq -e '.counts.accept >= 1 and .counts.reject >= 1' \
    "${run_dir}/seqlock_candidate_inventory.json" >/dev/null
  jq -e '.schema_version == "franken-engine.rgc-seqlock-reader-writer-contract.v1"' \
    "${run_dir}/seqlock_reader_writer_contract.json" >/dev/null
  jq -e '.schema_version == "franken-engine.rgc-seqlock-run-manifest.v1"' \
    "${run_dir}/run_manifest.json" >/dev/null
  jq -e '.retry_budget_policy_hash != null and .incumbent_fallback_matrix_hash != null' \
    "${run_dir}/run_manifest.json" >/dev/null
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory" \
        cargo check -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory" \
        cargo test -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    run)
      run_step "cargo run -p frankenengine-engine --features governance-surfaces --bin franken_seqlock_candidate_inventory -- --artifact-dir ${run_dir} --trace-id ${trace_id} --decision-id ${decision_id} --policy-id ${policy_id} --run-id ${run_id} --generated-at-utc ${generated_at_utc} --source-commit ${source_commit} --toolchain ${toolchain} --summary" \
        cargo run -p frankenengine-engine --features governance-surfaces --bin franken_seqlock_candidate_inventory -- --artifact-dir "${run_dir}" --trace-id "${trace_id}" --decision-id "${decision_id}" --policy-id "${policy_id}" --run-id "${run_id}" --generated-at-utc "${generated_at_utc}" --source-commit "${source_commit}" --toolchain "${toolchain}" --summary # rch-cargo-allow: executed via run_step -> run_rch
      verify_bundle
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory" \
        cargo check -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory" \
        cargo test -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test seqlock_candidate_inventory --bin franken_seqlock_candidate_inventory -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo run -p frankenengine-engine --features governance-surfaces --bin franken_seqlock_candidate_inventory -- --artifact-dir ${run_dir} --trace-id ${trace_id} --decision-id ${decision_id} --policy-id ${policy_id} --run-id ${run_id} --generated-at-utc ${generated_at_utc} --source-commit ${source_commit} --toolchain ${toolchain} --summary" \
        cargo run -p frankenengine-engine --features governance-surfaces --bin franken_seqlock_candidate_inventory -- --artifact-dir "${run_dir}" --trace-id "${trace_id}" --decision-id "${decision_id}" --policy-id "${policy_id}" --run-id "${run_id}" --generated-at-utc "${generated_at_utc}" --source-commit "${source_commit}" --toolchain "${toolchain}" --summary # rch-cargo-allow: executed via run_step -> run_rch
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
    echo '  "schema_version": "franken-engine.rgc-seqlock-run-manifest.v1",'
    echo '  "component": "seqlock_candidate_inventory",'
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
    echo "    \"inventory\": \"${run_dir}/seqlock_candidate_inventory.json\","
    echo "    \"reader_writer_contract\": \"${run_dir}/seqlock_reader_writer_contract.json\","
    echo "    \"retry_budget_policy\": \"${run_dir}/retry_budget_policy.json\","
    echo "    \"incumbent_fallback_matrix\": \"${run_dir}/incumbent_fallback_matrix.json\","
    echo "    \"runner_manifest\": \"${run_dir}/run_manifest.json\","
    echo "    \"suite_manifest\": \"${manifest_path}\""
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat ${run_dir}/seqlock_candidate_inventory.json\","
    echo "    \"cat ${run_dir}/seqlock_reader_writer_contract.json\","
    echo "    \"cat ${manifest_path}\","
    echo "    \"${0} ci\""
    echo '  ]'
    echo "}"
  } >"${manifest_path}"
}

trap 'write_manifest $?' EXIT
run_mode
