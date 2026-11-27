#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/.." && pwd)"
rch_bin="${RCH_BIN:-rch}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${repo_root}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${1:-${repo_root}/artifacts/lowering_gap_truth_consumer_parity/${stamp}}"
step_logs_dir="${run_dir}/step_logs"
commands_path="${run_dir}/commands.txt"

use_local_ci_runner=false
if ! command -v "${rch_bin}" >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for lowering gap truth consumer parity Cargo commands" >&2
    exit 2
  fi
fi

mkdir -p "${step_logs_dir}"
: >"${commands_path}"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/rch_target_azurefalcon_lowering}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"

cd "${repo_root}"

run_rch_logged() {
  local log_path="$1"
  shift
  local -a command
  if [[ "${use_local_ci_runner}" == true ]]; then
    command=(
      env
      "RUSTUP_TOOLCHAIN=${toolchain}"
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}"
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}"
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}"
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}"
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}"
      "$@"
    )
  else
    command=(
      "${rch_bin}" exec --require-remote -- env
      "RUSTUP_TOOLCHAIN=${toolchain}"
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}"
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}"
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}"
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}"
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}"
      "$@"
    )
  fi
  printf '%s\n' "${command[*]}" >>"${commands_path}"
  "${command[@]}" >"${log_path}" 2>&1
}

run_rch_logged "${step_logs_dir}/step_001_cli.log" cargo run -p frankenengine-engine --features governance-surfaces --bin franken_lowering_gap_inventory -- --out-dir "${run_dir}" # rch-cargo-allow: executed via run_rch_logged

run_rch_logged "${step_logs_dir}/step_002_cargo_test_lowering.log" cargo test -p frankenengine-engine --lib lowering # rch-cargo-allow: executed via run_rch_logged

printf 'lowering truth consumer parity artifacts: %s\n' "${run_dir}"
