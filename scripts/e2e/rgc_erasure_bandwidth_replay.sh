#!/usr/bin/env bash
#
# rgc_erasure_bandwidth_replay.sh — deterministic-replay verifier for the
# Track II.3 erasure-vs-replication bandwidth gate (bd-cixqu.35.3).
#
# Runs `frankenctl gates erasure-bandwidth` twice over identical inputs and
# asserts the produced bandwidth report is byte-identical — the audit-verification
# property the gate depends on. Each step is recorded to an ISO-8601 timestamped
# step log under the artifact directory.
#
# Environment overrides:
#   EBW_CONFIG        optional bandwidth config JSON
#   EBW_ARTIFACT_ROOT artifact root (default: <repo>/artifacts/rgc_erasure_bandwidth_replay)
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

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT_ROOT="${EBW_ARTIFACT_ROOT:-${REPO_ROOT}/artifacts/rgc_erasure_bandwidth_replay}"
RUN_DIR="${ARTIFACT_ROOT}/${RUN_ID}"
STEP_LOG_DIR="${RUN_DIR}/step_logs"
mkdir -p "${STEP_LOG_DIR}"

STEP_INDEX=0
log_step() {
  # log_step <message>
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  local file
  file="$(printf '%s/step_%03d.log' "${STEP_LOG_DIR}" "${STEP_INDEX}")"
  printf '%s  %s\n' "${ts}" "$*" | tee "${file}"
  STEP_INDEX=$((STEP_INDEX + 1))
}

cd "${REPO_ROOT}"

log_step "build frankenctl"
if ! run_cargo_build "${RUN_DIR}/build.log" build -p frankenengine-engine --bin frankenctl; then
  log_step "FAIL: could not build frankenctl (see ${RUN_DIR}/build.log)"
  cat "${RUN_DIR}/build.log" >&2 || true
  exit 2
fi
FRANKENCTL="${CARGO_TARGET_DIR}/debug/frankenctl"

CONFIG_ARGS=()
if [[ -n "${EBW_CONFIG:-}" ]]; then
  CONFIG_ARGS=(--config "${EBW_CONFIG}")
fi

log_step "run erasure-bandwidth report (run A)"
"${FRANKENCTL}" gates erasure-bandwidth --out-dir "${RUN_DIR}/a" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} >/dev/null

log_step "run erasure-bandwidth report (run B)"
"${FRANKENCTL}" gates erasure-bandwidth --out-dir "${RUN_DIR}/b" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} >/dev/null

log_step "compare bandwidth reports for byte-identical replay"
if cmp -s "${RUN_DIR}/a/bandwidth_efficiency_report.json" \
  "${RUN_DIR}/b/bandwidth_efficiency_report.json"; then
  digest="$(grep -o '"report_hash": *"[^"]*"' \
    "${RUN_DIR}/a/bandwidth_efficiency_report.json" | head -1)"
  log_step "PASS: bandwidth report is deterministic (${digest})"
  echo "✅ erasure-bandwidth report is deterministic (byte-identical replay)"
  echo "   ${digest}"
  echo "   step logs: ${STEP_LOG_DIR}"
  exit 0
else
  log_step "FAIL: bandwidth report diverged across identical runs"
  echo "❌ erasure-bandwidth report diverged across identical runs" >&2
  diff "${RUN_DIR}/a/bandwidth_efficiency_report.json" \
    "${RUN_DIR}/b/bandwidth_efficiency_report.json" | head -40 >&2 || true
  exit 3
fi
