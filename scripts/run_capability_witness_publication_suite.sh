#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_capability_witness_publication}"
artifact_root="${CAPABILITY_WITNESS_PUBLICATION_ARTIFACT_ROOT:-artifacts/capability_witness_publication}"
run_dir="$artifact_root/$timestamp"
manifest_path="$run_dir/run_manifest.json"
events_path="$run_dir/capability_witness_publication_events.jsonl"

mkdir -p "$run_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "rch is required for capability witness publication heavy commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_rch" == true ]]; then
    rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=$toolchain" \
      "CARGO_TARGET_DIR=$target_dir" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  else
    env \
      "RUSTUP_TOOLCHAIN=$toolchain" \
      "CARGO_TARGET_DIR=$target_dir" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  fi
}

declare -a commands_run=()
failed_command=""
manifest_written=false
mode_completed=false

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

run_mode() {
  local -a check_cmd=(
    cargo check -p frankenengine-engine --features governance-surfaces --test capability_witness_publication # rch-cargo-allow: passed to run_step -> run_rch
  )
  local -a pub_test_cmd=(
    cargo test -p frankenengine-engine --features governance-surfaces --test capability_witness_publication # rch-cargo-allow: passed to run_step -> run_rch
  )
  local -a edge_test_cmd=(
    cargo test -p frankenengine-engine --features governance-surfaces --test capability_witness_edge_cases pipeline_ # rch-cargo-allow: passed to run_step -> run_rch
  )
  local -a lib_test_cmd=(
    cargo test -p frankenengine-engine --lib capability_witness::tests::publication_pipeline_ # rch-cargo-allow: passed to run_step -> run_rch
  )
  local -a clippy_cmd=(
    cargo clippy -p frankenengine-engine --features governance-surfaces --test capability_witness_publication -- -D warnings # rch-cargo-allow: passed to run_step -> run_rch
  )
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test capability_witness_publication" \
        "${check_cmd[@]}"
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test capability_witness_publication" \
        "${pub_test_cmd[@]}"
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test capability_witness_edge_cases pipeline_" \
        "${edge_test_cmd[@]}"
      run_step "cargo test -p frankenengine-engine --lib capability_witness::tests::publication_pipeline_" \
        "${lib_test_cmd[@]}"
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test capability_witness_publication -- -D warnings" \
        "${clippy_cmd[@]}"
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test capability_witness_publication" \
        "${check_cmd[@]}"
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test capability_witness_publication" \
        "${pub_test_cmd[@]}"
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test capability_witness_edge_cases pipeline_" \
        "${edge_test_cmd[@]}"
      run_step "cargo test -p frankenengine-engine --lib capability_witness::tests::publication_pipeline_" \
        "${lib_test_cmd[@]}"
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test capability_witness_publication -- -D warnings" \
        "${clippy_cmd[@]}"
      ;;
    *)
      echo "usage: $0 [check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
  mode_completed=true
}

write_manifest() {
  local exit_code="${1:-0}"
  local git_commit dirty_worktree outcome idx comma error_code_json

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 && "$mode_completed" == true ]]; then
    outcome="pass"
    error_code_json='null'
  else
    outcome="fail"
    error_code_json='"FE-WITNESS-PUBLICATION-0007"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$run_dir/commands.txt"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.capability-witness-publication.run-manifest.v1",'
    echo '  "component": "capability_witness_publication",'
    echo '  "bead_id": "bd-2w2g",'
    echo "  \"mode\": \"${mode}\","
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"outcome\": \"${outcome}\","
    echo "  \"mode_completed\": ${mode_completed},"
    echo "  \"commands_executed\": ${#commands_run[@]},"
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
    echo "    \"command_log\": \"${run_dir}/commands.txt\","
    echo "    \"manifest\": \"${manifest_path}\","
    echo "    \"events\": \"${events_path}\","
    echo '    "source_module": "crates/franken-engine/src/capability_witness.rs",'
    echo '    "integration_test": "crates/franken-engine/tests/capability_witness_publication.rs"'
    echo '  },'
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${run_dir}/commands.txt\","
    echo "    \"${0} ci\""
    echo '  ]'
    echo "}"
  } >"$manifest_path"

  {
    echo "{\"trace_id\":\"trace-witness-publication-${timestamp}\",\"decision_id\":\"decision-witness-publication-${timestamp}\",\"policy_id\":\"policy-capability-witness-publication-v1\",\"component\":\"capability_witness_publication_suite\",\"event\":\"suite_completed\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  echo "capability witness publication run manifest: $manifest_path"
  echo "capability witness publication events: $events_path"
}

trap 'write_manifest $?' EXIT
run_mode
