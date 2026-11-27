#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
rch_bin="${RCH_BIN:-rch}"
target_dir="${CARGO_TARGET_DIR:-/tmp/rch_target_franken_engine_governance_audit_ledger}"
seed="${GOVERNANCE_LEDGER_SEED:-governance-ledger-seed-v1}"
artifact_root="${GOVERNANCE_LEDGER_ARTIFACT_ROOT:-artifacts/governance_audit_ledger}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$artifact_root/$timestamp"
manifest_path="$run_dir/run_manifest.json"

use_local_ci_runner=false
if ! command -v "$rch_bin" >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for governance audit ledger suite Cargo commands" >&2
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

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle" \
        cargo check -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle" \
        cargo test -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle" \
        cargo check -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle" \
        cargo test -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test governance_audit_ledger_lifecycle -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    *)
      echo "usage: $0 [check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local git_commit dirty_worktree idx comma outcome
  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
  else
    outcome="fail"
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
    echo '  "component": "governance_audit_ledger",'
    echo "  \"mode\": \"${mode}\","
    echo "  \"seed\": \"${seed}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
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
      if [[ "$idx" == "$((${#commands_run[@]} - 1))" ]]; then
        comma=""
      fi
      echo "    \"${commands_run[$idx]}\"${comma}"
    done
    echo '  ],'
    echo '  "artifacts": {'
    echo "    \"command_log\": \"${run_dir}/commands.txt\","
    echo "    \"manifest\": \"${manifest_path}\""
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${run_dir}/commands.txt\","
    echo "    \"${0} ci\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "Manifest written to: $manifest_path"
}

trap 'write_manifest $?' EXIT
run_mode
