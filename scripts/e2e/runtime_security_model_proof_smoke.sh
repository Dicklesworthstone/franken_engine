#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${root_dir}"
# shellcheck disable=SC1091
source "${root_dir}/scripts/lib/proof_artifact_contract.sh"

artifact_root="${RUNTIME_SECURITY_MODEL_ARTIFACT_ROOT:-${root_dir}/artifacts/runtime_security_model_proof_smoke}"
run_id="${RUNTIME_SECURITY_MODEL_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
run_dir="${RUNTIME_SECURITY_MODEL_RUN_DIR:-${artifact_root}/${run_id}}"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
source_report_path="${run_dir}/source_report.json"

RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${root_dir}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${root_dir}/target_rch_runtime_security_model_${USER:-agent}}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time() * 1000))'
  else
    printf '%s000\n' "$(date +%s)"
  fi
}

mkdir -p "${run_dir}"
: >"${events_path}"
: >"${commands_path}"

use_rch=0
if command -v "${RCH_BIN}" >/dev/null 2>&1; then
  use_rch=1
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  use_rch=0
else
  echo "runtime_security_model: rch is required for Cargo proof steps outside CI (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true for local execution)" >&2
  exit 2
fi

failure_count=0
local_fallback_seen=0

record_event() {
  local event_name="$1"
  local step_id="$2"
  local command_id="$3"
  local artifact_path="$4"
  local exit_code="$5"
  local duration_ms="$6"
  local decision="$7"
  local remediation="$8"
  local artifact_rel
  local artifact_sha

  artifact_rel="$(proof_contract_repo_relative_path "${artifact_path}")"
  artifact_sha="$(proof_contract_sha256_file "${artifact_path}")"

  jq -nc \
    --arg schema_version "${PROOF_ARTIFACT_EVENT_SCHEMA_VERSION}" \
    --arg event_name "${event_name}" \
    --arg severity "info" \
    --arg step_id "${step_id}" \
    --arg command_id "${command_id}" \
    --arg artifact_path "${artifact_rel}" \
    --arg artifact_sha256 "${artifact_sha}" \
    --argjson exit_code "${exit_code}" \
    --argjson duration_ms "${duration_ms}" \
    --arg decision "${decision}" \
    --arg remediation "${remediation}" \
    '{
      schema_version: $schema_version,
      event_name: $event_name,
      severity: $severity,
      step_id: $step_id,
      command_id: $command_id,
      artifact_path: $artifact_path,
      artifact_sha256: $artifact_sha256,
      exit_code: $exit_code,
      duration_ms: $duration_ms,
      decision: $decision,
      remediation: (if $remediation == "" then null else $remediation end)
    }' >>"${events_path}"
}

run_step() {
  local step_id="$1"
  local command_id="$2"
  shift 2
  local log_path="${run_dir}/${step_id}.log"
  local start_ms
  local end_ms
  local duration_ms
  local exit_code
  local -a command
  if [[ "${use_rch}" -eq 1 ]]; then
    command=(
      "${RCH_BIN}" exec --require-remote -- env
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}"
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}"
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}"
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}"
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}"
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}"
      "$@"
    )
  else
    command=(
      env
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}"
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}"
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}"
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}"
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}"
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}"
      "$@"
    )
  fi

  printf '%q ' "${command[@]}" >>"${commands_path}"
  printf '\n' >>"${commands_path}"

  echo "runtime_security_model: running ${step_id}"
  start_ms="$(now_ms)"
  set +e
  "${command[@]}" >"${log_path}" 2>&1
  exit_code=$?
  set -e
  end_ms="$(now_ms)"
  duration_ms=$((end_ms - start_ms))

  if [[ "${use_rch}" -eq 1 ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${log_path}"; then
    echo "runtime_security_model: rch reported local fallback during ${step_id}; refusing local execution" >&2
    exit_code=125
    local_fallback_seen=1
  fi

  if [[ "${exit_code}" -eq 0 ]]; then
    echo "runtime_security_model: ${step_id} passed (${duration_ms}ms)"
    record_event \
      "runtime_security_model.${step_id}" \
      "${step_id}" \
      "${command_id}" \
      "${log_path}" \
      "${exit_code}" \
      "${duration_ms}" \
      "passed" \
      ""
  else
    echo "runtime_security_model: ${step_id} failed (${duration_ms}ms); see ${log_path}" >&2
    failure_count=$((failure_count + 1))
    record_event \
      "runtime_security_model.${step_id}" \
      "${step_id}" \
      "${command_id}" \
      "${log_path}" \
      "${exit_code}" \
      "${duration_ms}" \
      "failed" \
      "Fix the failing invariant test or downgrade the matching claim wording."
  fi
}

run_step "ifc-lattice-model" "cargo-test-ifc-lattice-model" cargo test -p frankenengine-engine --lib ifc_lattice_model -- --nocapture # rch-cargo-allow: executed via run_step (rch exec unless GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)

run_step "capability-algebra-model" "cargo-test-capability-algebra-model" cargo test -p frankenengine-engine --lib capability_profile_security_algebra -- --nocapture # rch-cargo-allow: executed via run_step (rch exec unless GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)

status="pass"
if [[ "${failure_count}" -ne 0 ]]; then
  status="fail"
fi

jq -n \
  --arg schema_version "franken-engine.runtime-security-model-proof-smoke.v1" \
  --arg status "${status}" \
  --arg model_doc "docs/FORMAL_RUNTIME_SECURITY_MODEL_V1.md" \
  --arg ifc_module "crates/franken-engine/src/ifc_artifacts.rs" \
  --arg capability_module "crates/franken-engine/src/capability.rs" \
  --arg target_dir "${CARGO_TARGET_DIR}" \
  --argjson failure_count "${failure_count}" \
  '{
    schema_version: $schema_version,
    status: $status,
    failure_count: $failure_count,
    model_doc: $model_doc,
    checked_modules: [$ifc_module, $capability_module],
    cargo_target_dir: $target_dir,
    checked_properties: [
      "IFC join/meet lattice laws",
      "IFC computed-label join upper bound",
      "IFC flow policy fail-closed precedence",
      "Capability subsumption and attenuation algebra",
      "Canonical authority partitions remain pairwise disjoint",
      "Unknown capability tags do not create authority"
    ]
  }' >"${source_report_path}"

proof_contract_write_standard_bundle \
  "${run_dir}" \
  "runtime_security_model_proof_smoke" \
  "${status}" \
  "./scripts/e2e/runtime_security_model_proof_smoke.sh" \
  "${source_report_path}" \
  "${events_path}" \
  "${commands_path}" \
  "bd-1uk7a" \
  "FE-CLAIM-016,FE-CLAIM-015,FE-CLAIM-006" \
  "${failure_count}"

echo "runtime_security_model_manifest=${run_dir}/manifest.json"

if [[ "${local_fallback_seen}" -ne 0 ]]; then
  exit 125
fi
if [[ "${failure_count}" -ne 0 ]]; then
  exit 1
fi
