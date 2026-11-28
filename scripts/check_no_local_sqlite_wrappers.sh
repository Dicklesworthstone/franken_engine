#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${root_dir}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
target_dir="${CARGO_TARGET_DIR:-/tmp/rch_target_franken_engine_sqlite_policy_guard}"

use_local_ci_runner=false
if ! command -v rch >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for sqlite_policy_guard Cargo commands" >&2
    exit 2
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

case "$mode" in
  check)
    run_rch cargo check -p frankenengine-engine --test sqlite_policy_guard
    ;;
  test)
    run_rch cargo test -p frankenengine-engine --test sqlite_policy_guard
    ;;
  ci)
    run_rch cargo check -p frankenengine-engine --test sqlite_policy_guard
    run_rch cargo test -p frankenengine-engine --test sqlite_policy_guard
    ;;
  *)
    echo "usage: $0 [check|test|ci]" >&2
    exit 2
    ;;
esac
