#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_semantic_twin_state_space}"

use_local_ci_runner=false
if ! command -v rch >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for semantic twin gate commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_local_ci_runner" == true ]]; then
    env "RUSTUP_TOOLCHAIN=${toolchain}" "CARGO_TARGET_DIR=${target_dir}" "CARGO_INCREMENTAL=0" "CARGO_PROFILE_DEV_DEBUG=0" "CARGO_PROFILE_TEST_DEBUG=0" "$@"
  else
    rch exec --require-remote -- env "RUSTUP_TOOLCHAIN=${toolchain}" "CARGO_TARGET_DIR=${target_dir}" "CARGO_INCREMENTAL=0" "CARGO_PROFILE_DEV_DEBUG=0" "CARGO_PROFILE_TEST_DEBUG=0" "$@"
  fi
}

reject_local_fallback() {
  local log_path="$1"
  if [[ "$use_local_ci_runner" == true ]]; then
    return 0
  fi
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(' "$log_path"; then
    echo "rch reported local fallback; refusing local execution" >&2
    return 1
  fi
}

run_step() {
  local command_text="$1"
  local log_path
  shift
  echo "==> $command_text"
  log_path="$(mktemp)"
  if ! run_rch "$@" > >(tee "$log_path") 2>&1; then
    rm -f "$log_path"
    return 1
  fi
  if ! reject_local_fallback "$log_path"; then
    rm -f "$log_path"
    return 1
  fi
  rm -f "$log_path"
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space" \
        cargo check -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space" \
        cargo test -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --lib -- semantic_twin" \
        cargo test -p frankenengine-engine --features governance-surfaces --lib -- semantic_twin # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space" \
        cargo check -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space" \
        cargo test -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --lib -- semantic_twin" \
        cargo test -p frankenengine-engine --features governance-surfaces --lib -- semantic_twin # rch-cargo-allow: executed via run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --test semantic_twin_state_space -- -D warnings # rch-cargo-allow: executed via run_step -> run_rch
      ;;
    *)
      echo "usage: $0 [check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
}

run_mode
