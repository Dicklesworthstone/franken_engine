#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${repo_root}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"

run_inventory() {
  local target_dir bin
  target_dir="${CARGO_TARGET_DIR:-${repo_root}/target}"
  bin="${target_dir}/debug/franken-architecture-inventory"
  if command -v rch >/dev/null 2>&1; then
    rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}" \
      cargo build -p frankenengine-engine --bin franken-architecture-inventory >&2
    if [[ ! -x "$bin" ]]; then
      echo "architecture inventory binary not found after rch build: ${bin}" >&2
      exit 1
    fi
    "$bin" "$@"
  elif [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    RUSTUP_TOOLCHAIN="${toolchain}" \
      cargo run -q -p frankenengine-engine --bin franken-architecture-inventory -- "$@" # rch-cargo-allow: GitHub Actions CI fallback when rch is absent
  else
    echo "rch is required for architecture inventory Cargo execution" >&2
    exit 2
  fi
}

if [[ $# -eq 0 ]]; then
  rendered="$(run_inventory --stdout)"
  printf '%s\n' "$rendered" >"${repo_root}/docs/ARCHITECTURE_INVENTORY.md"
  echo "wrote ${repo_root}/docs/ARCHITECTURE_INVENTORY.md"
else
  run_inventory "$@"
fi
