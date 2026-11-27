#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 <out-dir> [asupersync-root]" >&2
  exit 1
fi

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out_dir="$1"
asupersync_root="${2:-/dp/asupersync}"
target_dir="${CARGO_TARGET_DIR:-/tmp/rch_target_asupersync_contract_matrix}"
rch_bin="${RCH_BIN:-rch}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"

if command -v "$rch_bin" >/dev/null 2>&1; then
  "$rch_bin" exec --require-remote -- env \
    "RUSTUP_TOOLCHAIN=${toolchain}" \
    "CARGO_TARGET_DIR=${target_dir}" \
    "CARGO_INCREMENTAL=0" \
    "CARGO_PROFILE_DEV_DEBUG=0" \
    cargo run -p frankenengine-engine --features governance-surfaces --bin franken_asupersync_contract_matrix -- --out-dir "$out_dir" --asupersync-root "$asupersync_root" # rch-cargo-allow: wrapped by "$rch_bin" exec --require-remote
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  env \
    "RUSTUP_TOOLCHAIN=${toolchain}" \
    "CARGO_TARGET_DIR=${target_dir}" \
    "CARGO_INCREMENTAL=0" \
    "CARGO_PROFILE_DEV_DEBUG=0" \
    cargo run -p frankenengine-engine --features governance-surfaces --bin franken_asupersync_contract_matrix -- --out-dir "$out_dir" --asupersync-root "$asupersync_root" # rch-cargo-allow: guarded by GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1
else
  echo "rch is required for run_asupersync_contract_matrix Cargo execution" >&2
  exit 2
fi
