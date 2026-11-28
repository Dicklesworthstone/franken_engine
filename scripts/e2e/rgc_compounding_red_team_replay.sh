#!/usr/bin/env bash
#
# rgc_compounding_red_team_replay.sh — deterministic-replay verifier for the
# Track U.4 compounding red-team gate (bd-cixqu.21.4).
#
# Runs `frankenctl gates compounding-red-team` twice over identical inputs and
# asserts the produced bundle is byte-identical — the audit-verification property
# the gate depends on.
#
# Environment overrides:
#   CRT_CONFIG        optional campaign config TOML
#   CARGO_TARGET_DIR  cargo target dir (default: <repo>/target)
#   RUSTUP_TOOLCHAIN  toolchain (default: channel from rust-toolchain.toml)
#   CARGO_BIN         cargo binary override (default: cargo; uses rch when unset/cargo)
#   RCH_BIN           rch binary (default: rch)
#
# Exit codes: 0 identical, 2 setup error, 3 divergence.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CARGO_BIN="${CARGO_BIN:-cargo}"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${REPO_ROOT}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

rch_reject_local_fallback() {
  local log_path="$1"
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326' "$log_path"; then
    echo "ERROR: rch reported local fallback; refusing local execution" >&2
    return 1
  fi
}

run_cargo_build() {
  local log_path="$1"
  shift
  if [[ "${CARGO_BIN}" != "cargo" ]]; then
    "${CARGO_BIN}" "$@" >"${log_path}" 2>&1
    return $?
  fi
  if command -v "${RCH_BIN}" >/dev/null 2>&1; then
    local rc=0
    "${RCH_BIN}" exec -- env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      cargo "$@" >"${log_path}" 2>&1 || rc=$? # rch-cargo-allow: executed via RCH_BIN exec
    if ! rch_reject_local_fallback "${log_path}"; then
      return 125
    fi
    return "$rc"
  elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    cargo "$@" >"${log_path}" 2>&1 # rch-cargo-allow: guarded by GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1
    return $?
  else
    echo "ERROR: rch is required for cargo build (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 to override)" >"${log_path}"
    return 2
  fi
}

TMP="$(mktemp -d "${TMPDIR:-/tmp}/crt_replay.XXXXXX")"
trap 'rm -rf "${TMP}"' EXIT

cd "${REPO_ROOT}"
if ! run_cargo_build "${TMP}/build.log" build -p frankenengine-engine --bin frankenctl; then
  echo "❌ failed to build frankenctl (see ${TMP}/build.log)" >&2
  cat "${TMP}/build.log" >&2 || true
  exit 2
fi
FRANKENCTL="${CARGO_TARGET_DIR}/debug/frankenctl"

CONFIG_ARGS=()
if [[ -n "${CRT_CONFIG:-}" ]]; then
  CONFIG_ARGS=(--config "${CRT_CONFIG}")
fi

"${FRANKENCTL}" gates compounding-red-team --out-dir "${TMP}/a" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} >/dev/null
"${FRANKENCTL}" gates compounding-red-team --out-dir "${TMP}/b" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} >/dev/null

if cmp -s "${TMP}/a/compounding_red_team_bundle.json" "${TMP}/b/compounding_red_team_bundle.json"; then
  digest="$(grep -o '"bundle_digest": *"[^"]*"' "${TMP}/a/compounding_red_team_bundle.json" | head -1)"
  echo "✅ compounding-red-team bundle is deterministic (byte-identical replay)"
  echo "   ${digest}"
  exit 0
else
  echo "❌ compounding-red-team bundle diverged across identical runs" >&2
  diff "${TMP}/a/compounding_red_team_bundle.json" "${TMP}/b/compounding_red_team_bundle.json" | head -40 >&2 || true
  exit 3
fi
