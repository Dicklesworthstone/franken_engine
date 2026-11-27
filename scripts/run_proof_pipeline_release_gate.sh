#!/usr/bin/env bash
set -euo pipefail

# Deterministic release-gate validation for bd-2rx.
# All heavy commands are offloaded via rch.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${ROOT_DIR}/rust-toolchain.toml" 2>/dev/null || true)"
TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
TARGET_DIR="${TARGET_DIR:-/tmp/rch_target_franken_engine_proof_gate}"

use_local_ci_runner=false
if ! command -v "$RCH_BIN" >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "[bd-2rx] rch is required for proof pipeline release gate Cargo commands" >&2
    exit 2
  fi
fi

run_rch_cargo() {
  if [[ "$use_local_ci_runner" == true ]]; then
    env \
      "RUSTUP_TOOLCHAIN=${TOOLCHAIN}" \
      "CARGO_TARGET_DIR=${TARGET_DIR}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      cargo "$@" # rch-cargo-allow: guarded by GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1
  else
    "$RCH_BIN" exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${TOOLCHAIN}" \
      "CARGO_TARGET_DIR=${TARGET_DIR}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      cargo "$@"
  fi
}

if [[ "$use_local_ci_runner" != true ]]; then
  echo "[bd-2rx] Checking rch availability..."
  "$RCH_BIN" status >/dev/null
fi

echo "[bd-2rx] Running proof-release-gate unit tests (offloaded)..."
run_rch_cargo test -p frankenengine-engine --lib proof_release_gate::tests::

echo "[bd-2rx] Running proof-release-gate integration tests (offloaded)..."
run_rch_cargo test -p frankenengine-engine --features governance-surfaces --test proof_release_gate_integration

echo "[bd-2rx] Running proof-release-gate clippy checks (offloaded)..."
run_rch_cargo clippy -p frankenengine-engine --features governance-surfaces --lib --test proof_release_gate_integration -- -D warnings

echo "[bd-2rx] Running crate check for compile-active gate module (offloaded)..."
run_rch_cargo check -p frankenengine-engine --lib

echo "[bd-2rx] Proof pipeline release gate checks completed."
