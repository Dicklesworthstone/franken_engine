#!/usr/bin/env bash
set -euo pipefail

# Live Self-Replacement Lineage Verifier (RC-1210-7 / jjbob.13).
# Executes the compiled Rust `self_replacement_lineage_replay` example against
# real self_replacement / SlotRegistry lineage receipts instead of checking
# static placeholder JSON fixtures.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${repo_root}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"

cd "${repo_root}"
echo "Running live self-replacement lineage replay (self_replacement_lineage_replay)..."

if command -v "${RCH_BIN}" >/dev/null 2>&1; then
  "${RCH_BIN}" exec --require-remote -- env \
    "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
    cargo run -p frankenengine-engine --no-default-features --features governance-surfaces --example self_replacement_lineage_replay
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  env \
    "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
    cargo run -p frankenengine-engine --no-default-features --features governance-surfaces --example self_replacement_lineage_replay # rch-cargo-allow: explicit local opt-in fallback
else
  echo "Required rch binary not found: ${RCH_BIN} (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 for explicit local execution)" >&2
  exit 2
fi
