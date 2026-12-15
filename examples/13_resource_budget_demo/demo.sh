#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${repo_root}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_TARGET_DIR="${RESOURCE_BUDGET_DEMO_CARGO_TARGET_DIR:-${repo_root}/target_rch_resource_budget_demo_$(date +%s)_$$}"
EVIDENCE_DIR="${RESOURCE_BUDGET_DEMO_EVIDENCE_DIR:-${repo_root}/artifacts/resource_budget_demo/$(date -u +%Y%m%dT%H%M%SZ)-$$}"
mkdir -p "${EVIDENCE_DIR}"
stdout_path="${EVIDENCE_DIR}/demo.stdout"
stderr_path="${EVIDENCE_DIR}/demo.stderr"

echo "Running deterministic resource budget escalation demo..."
echo

PREBUILT_BUDGET_BIN=""
if [[ "${FRANKEN_DEMO_FORCE_REBUILD:-0}" != "1" ]]; then
  if [[ -n "${FRANKEN_RESOURCE_BUDGET_DEMO_BIN:-}" ]]; then
    if [[ ! -x "${FRANKEN_RESOURCE_BUDGET_DEMO_BIN}" ]]; then
      echo "FRANKEN_RESOURCE_BUDGET_DEMO_BIN is not executable: ${FRANKEN_RESOURCE_BUDGET_DEMO_BIN}" >&2
      exit 2
    fi
    PREBUILT_BUDGET_BIN="${FRANKEN_RESOURCE_BUDGET_DEMO_BIN}"
  elif [[ -x "${repo_root}/target/release/franken_resource_budget_demo" ]]; then
    PREBUILT_BUDGET_BIN="${repo_root}/target/release/franken_resource_budget_demo"
  elif [[ -x "${repo_root}/target/debug/franken_resource_budget_demo" ]]; then
    PREBUILT_BUDGET_BIN="${repo_root}/target/debug/franken_resource_budget_demo"
  fi
fi

use_rch=0
if [[ -n "${PREBUILT_BUDGET_BIN}" ]]; then
  use_rch=0
elif command -v "${RCH_BIN}" >/dev/null 2>&1; then
  use_rch=1
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  use_rch=0
else
  echo "Required prebuilt franken_resource_budget_demo or rch binary not found: ${RCH_BIN} (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 for local cargo)" >&2
  exit 2
fi

set +e
(
  cd "${repo_root}"
  if [[ -n "${PREBUILT_BUDGET_BIN}" ]]; then
    "${PREBUILT_BUDGET_BIN}" "demo:budget-exhaustion"
  elif [[ "${use_rch}" -eq 1 ]]; then
    "${RCH_BIN}" exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      cargo run -p frankenengine-engine --no-default-features --features governance-surfaces --bin franken_resource_budget_demo -- "demo:budget-exhaustion"
  else
    env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      cargo run -p frankenengine-engine --no-default-features --features governance-surfaces --bin franken_resource_budget_demo -- "demo:budget-exhaustion" # rch-cargo-allow: local CI / explicit opt-in fallback
  fi
) >"${stdout_path}" 2>"${stderr_path}"
status=$?
set -e

if [[ "${use_rch}" -eq 1 ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${stdout_path}" "${stderr_path}"; then
  cat "${stderr_path}" >&2
  echo "rch reported local fallback; refusing local execution" >&2
  echo "evidence logs preserved in ${EVIDENCE_DIR}" >&2
  exit 125
fi

cat "${stdout_path}"

if [[ "${status}" -ne 0 ]]; then
  cat "${stderr_path}" >&2
  echo "evidence logs preserved in ${EVIDENCE_DIR}" >&2
  exit "${status}"
fi
