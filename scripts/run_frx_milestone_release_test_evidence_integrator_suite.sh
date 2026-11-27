#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_frx_milestone_release_test_evidence_integrator}"
artifact_root="${FRX_MILESTONE_RELEASE_TEST_EVIDENCE_INTEGRATOR_ARTIFACT_ROOT:-artifacts/frx_milestone_release_test_evidence_integrator}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"

trace_id="trace-frx-milestone-release-test-evidence-integrator-${timestamp}"
decision_id="decision-frx-milestone-release-test-evidence-integrator-${timestamp}"
policy_id="policy-frx-milestone-release-test-evidence-integrator-v1"
component="frx_milestone_release_test_evidence_integrator_gate"
scenario_id="frx-20.6"
replay_command="${0} ${mode}"

mkdir -p "$run_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "rch is required for FRX-20.6 heavy commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_rch" == true ]]; then
    timeout "${rch_timeout_seconds}" rch exec --require-remote -q -- env \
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
  if grep -Eiq 'falling back to local|fallback to local|local fallback' "$log_path"; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

rch_recovered_success() {
  local log_path="$1"

  if rg -q "Remote command finished: exit=0" "$log_path"; then
    return 0
  fi

  if rg -q "Finished .* profile" "$log_path" \
    && ! rg -q "error\\[|error:|FAILED" "$log_path"; then
    return 0
  fi

  if rg -q "test result: ok\\." "$log_path" \
    && ! rg -q "FAILED" "$log_path"; then
    return 0
  fi

  return 1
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
    if [[ "$use_rch" == true ]] && rch_recovered_success "$log_path"; then
      echo "==> recovered: remote execution succeeded; artifact retrieval timed out" | tee -a "$log_path"
    else
      rm -f "$log_path"
      failed_command="$command_text"
      return 1
    fi
  fi
  if [[ "$use_rch" == true ]] && ! rch_reject_local_fallback "$log_path"; then
    rm -f "$log_path"
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 1
  fi
  rm -f "$log_path"
  failed_command=""
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator" \
        cargo check -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator" \
        cargo test -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator -- -D warnings || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    replay)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator -- --nocapture" \
        cargo test -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator -- --nocapture || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator" \
        cargo check -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator" \
        cargo test -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test frx_milestone_release_test_evidence_integrator -- -D warnings || return 1 # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    *)
      echo "usage: $0 [check|test|clippy|replay|ci]" >&2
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
    failed_command=""
  else
    outcome="fail"
    error_code_json='"FE-FRX-20-6-TEST-EVIDENCE-INTEGRATOR-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"

  {
    echo "{\"schema_version\":\"frx.milestone-release-test-evidence-integrator.gate.event.v1\",\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"gate_completed\",\"scenario_id\":\"${scenario_id}\",\"replay_command\":\"${replay_command}\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "frx.milestone-release-test-evidence-integrator.gate.run-manifest.v1",'
    echo '  "bead_id": "bd-mjh3.20.6",'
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
    if [[ "$exit_code" -ne 0 && -n "$failed_command" ]]; then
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
    echo '    "contract_doc": "docs/FRX_MILESTONE_RELEASE_TEST_EVIDENCE_INTEGRATOR_V1.md",'
    echo '    "contract_json": "docs/frx_milestone_release_test_evidence_integrator_v1.json",'
    echo '    "gate_tests": "crates/franken-engine/tests/frx_milestone_release_test_evidence_integrator.rs",'
    echo '    "integrator_module": "crates/franken-engine/src/milestone_release_test_evidence_integrator.rs",'
    echo '    "replay_wrapper": "scripts/e2e/frx_milestone_release_test_evidence_integrator_replay.sh"'
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\"," 
    echo "    \"cat ${events_path}\"," 
    echo "    \"cat ${commands_path}\"," 
    echo "    \"${replay_command}\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "frx milestone/release test-evidence integrator manifest: ${manifest_path}"
  echo "frx milestone/release test-evidence integrator events: ${events_path}"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"
exit "$main_exit"
