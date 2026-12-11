#!/usr/bin/env bash
set -euo pipefail

# Live Signed Policy Checkpoints Verifier (RC-1210-7 / jjbob.13).
# Executes real compiled `policy_checkpoint_integration` tests covering Ed25519
# signed checkpoint creation, monotonic parent linkage, rollback rejection, and
# deterministic replay instead of checking placeholder JSON fixtures.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${repo_root}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"

cd "${repo_root}"
echo "Running live signed policy checkpoint verification (policy_checkpoint_integration)..."

if command -v "${RCH_BIN}" >/dev/null 2>&1; then
  "${RCH_BIN}" exec --require-remote -- env \
    "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
    cargo test -p frankenengine-engine --no-default-features --test policy_checkpoint_integration
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  env \
    "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
    cargo test -p frankenengine-engine --no-default-features --test policy_checkpoint_integration # rch-cargo-allow: explicit local opt-in fallback
else
  echo "Required rch binary not found: ${RCH_BIN} (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 for explicit local execution)" >&2
  exit 2
fi
