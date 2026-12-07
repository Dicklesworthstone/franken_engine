#!/usr/bin/env bash
# ADR-0013 / bd-9vouw.12: native WebAssembly runtime lane E2E smoke runner.
#
# Builds the native Wasm lane on the pinned Rust toolchain and executes five
# real end-to-end checks:
#   1. numeric_module                - parameterized i32 add via franken_wasm_numeric
#   2. wasi_command_stdout_capture   - WASI preview1 command with captured stdout & proc_exit
#   3. host_import_capability_denied - host import refused by capability policy before start
#   4. quota_exhaustion              - instruction budget exhaustion failing closed
#   5. replayed_host_effect          - recorded host-import buffer replay without live provider
#
# Each step writes a structured JSONL record to <run_dir>/events.jsonl containing:
#   step, module_sha256, expected, observed, verdict, duration_ms, exit_code,
#   stdout_path, stderr_path
# with full stdout and stderr preserved per step.
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${root_dir}"

artifact_root="${WASM_LANE_SMOKE_ARTIFACT_ROOT:-${root_dir}/artifacts/wasm_lane_smoke}"
run_id="${WASM_LANE_SMOKE_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
run_dir="${WASM_LANE_SMOKE_RUN_DIR:-${artifact_root}/${run_id}}"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
summary_path="${run_dir}/summary.json"

RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${root_dir}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"
WASM_LANE_SMOKE_FEATURES="${WASM_LANE_SMOKE_FEATURES:-governance-surfaces}"
RCH_EXEC_TIMEOUT_SECONDS="${RCH_EXEC_TIMEOUT_SECONDS:-1200}"
RCH_CLEAN_OVERLAY_BASE="${RCH_CLEAN_OVERLAY_BASE:-}"

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.monotonic() * 1000))'
  else
    printf '%s000\n' "$(date +%s)"
  fi
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${path}" | awk '{print $1}'
  else
    python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "${path}"
  fi
}

sha256_hex_bytes() {
  local hex_payload="$1"
  python3 -c 'import hashlib, sys; print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())' "${hex_payload}"
}

emit_json_event() {
  local step="$1"
  local module_sha256="$2"
  local expected="$3"
  local observed="$4"
  local verdict="$5"
  local duration_ms="$6"
  local exit_code="$7"
  local stdout_rel="$8"
  local stderr_rel="$9"

  if command -v jq >/dev/null 2>&1; then
    jq -nc \
      --arg schema_version "franken-engine.wasm-lane-smoke.event.v1" \
      --arg step "${step}" \
      --arg module_sha256 "${module_sha256}" \
      --arg expected "${expected}" \
      --arg observed "${observed}" \
      --arg verdict "${verdict}" \
      --argjson duration_ms "${duration_ms}" \
      --argjson exit_code "${exit_code}" \
      --arg stdout_path "${stdout_rel}" \
      --arg stderr_path "${stderr_rel}" \
      '{
        schema_version: $schema_version,
        step: $step,
        module_sha256: $module_sha256,
        expected: $expected,
        observed: $observed,
        verdict: $verdict,
        duration_ms: $duration_ms,
        exit_code: $exit_code,
        stdout_path: $stdout_path,
        stderr_path: $stderr_path
      }' >>"${events_path}"
  else
    python3 -c '
import json, sys
print(json.dumps({
    "schema_version": "franken-engine.wasm-lane-smoke.event.v1",
    "step": sys.argv[1],
    "module_sha256": sys.argv[2],
    "expected": sys.argv[3],
    "observed": sys.argv[4],
    "verdict": sys.argv[5],
    "duration_ms": int(sys.argv[6]),
    "exit_code": int(sys.argv[7]),
    "stdout_path": sys.argv[8],
    "stderr_path": sys.argv[9],
}, separators=(",", ":")))
' "${step}" "${module_sha256}" "${expected}" "${observed}" "${verdict}" "${duration_ms}" "${exit_code}" "${stdout_rel}" "${stderr_rel}" >>"${events_path}"
  fi
}

if ! command -v python3 >/dev/null 2>&1; then
  echo "wasm_lane_smoke: python3 is required for SHA-256 digest and summary generation" >&2
  exit 2
fi

use_rch=0
if command -v "${RCH_BIN}" >/dev/null 2>&1; then
  use_rch=1
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  use_rch=0
else
  echo "wasm_lane_smoke: rch is required for Cargo execution outside CI (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true for local execution)" >&2
  exit 2
fi

mkdir -p "${run_dir}"
: >"${events_path}"
: >"${commands_path}"

passed_steps=0
failed_steps=0
local_fallback_seen=0

run_smoke_step() {
  local step="$1"
  local module_sha256="$2"
  local expected="$3"
  local test_target="$4"
  local test_filter="$5"

  local stdout_path="${run_dir}/${step}.stdout"
  local stderr_path="${run_dir}/${step}.stderr"
  local stdout_rel="${stdout_path#"${root_dir}/"}"
  local stderr_rel="${stderr_path#"${root_dir}/"}"
  local start_ms end_ms duration_ms exit_code
  local observed verdict
  local -a command
  local -a cargo_args

  # Executed through `rch exec --require-remote` whenever rch is available,
  # or under explicit GITHUB_ACTIONS=true / FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1.
  # `franken_wasm_numeric` and `wasm_numeric_vm_e2e` require `governance-surfaces`
  # in crates/franken-engine/Cargo.toml, so all five steps share that feature set.
  cargo_args=(
    cargo test -p frankenengine-engine --no-default-features # rch-cargo-allow
  )
  if [[ -n "${WASM_LANE_SMOKE_FEATURES}" ]]; then
    cargo_args+=(--features "${WASM_LANE_SMOKE_FEATURES}")
  fi
  cargo_args+=(
    --test "${test_target}" -- "${test_filter}" --exact --nocapture
  )

  if [[ "${use_rch}" -eq 1 ]]; then
    command=(
      env
      "RCH_QUEUE_WHEN_BUSY=1"
      "RCH_EXEC_TIMEOUT_SECONDS=${RCH_EXEC_TIMEOUT_SECONDS}"
      "${RCH_BIN}" exec --require-remote
    )
    if [[ -n "${RCH_CLEAN_OVERLAY_BASE}" ]]; then
      command+=(--base "${RCH_CLEAN_OVERLAY_BASE}" --clean-overlay --no-overlay)
    fi
    command+=(
      -- env
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}"
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}"
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}"
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}"
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}"
    )
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
      command+=("CARGO_TARGET_DIR=${CARGO_TARGET_DIR}")
    fi
    command+=("${cargo_args[@]}")
  else
    local local_target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_wasm_lane_smoke_${USER:-agent}}"
    command=(
      env
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}"
      "RUSTC_WRAPPER=${RUSTC_WRAPPER}"
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}"
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}"
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}"
      "CARGO_TARGET_DIR=${local_target_dir}"
      "${cargo_args[@]}"
    )
  fi

  {
    printf '%q ' "${command[@]}"
    printf '\n'
  } >>"${commands_path}"
  start_ms="$(now_ms)"
  set +e
  "${command[@]}" >"${stdout_path}" 2>"${stderr_path}"
  exit_code=$?
  set -e
  end_ms="$(now_ms)"
  duration_ms=$((end_ms - start_ms))
  if (( duration_ms < 0 )); then
    duration_ms=0
  fi

  if [[ "${use_rch}" -eq 1 ]] && grep -Eiq 'falling back to local|running locally|local fallback' "${stdout_path}" "${stderr_path}"; then
    local_fallback_seen=1
    verdict="fail"
    observed="rch_local_fallback_detected"
    failed_steps=$((failed_steps + 1))
  elif [[ "${exit_code}" -eq 0 ]] \
    && ! grep -Eq 'test result: FAILED' "${stdout_path}" "${stderr_path}" \
    && grep -Eq 'test result: ok\. [1-9][0-9]* passed; 0 failed;' "${stdout_path}" "${stderr_path}"; then
    verdict="pass"
    observed="$(grep -hEo 'test result: ok\. [1-9][0-9]* passed; 0 failed;' "${stdout_path}" "${stderr_path}" | tail -n 1)"
    passed_steps=$((passed_steps + 1))
  elif [[ "${exit_code}" -eq 0 ]]; then
    verdict="fail"
    observed="zero_tests_executed_or_missing_test_result"
    failed_steps=$((failed_steps + 1))
  else
    verdict="fail"
    observed="command_exit_${exit_code}"
    failed_steps=$((failed_steps + 1))
  fi

  emit_json_event \
    "${step}" \
    "${module_sha256}" \
    "${expected}" \
    "${observed}" \
    "${verdict}" \
    "${duration_ms}" \
    "${exit_code}" \
    "${stdout_rel}" \
    "${stderr_rel}"

  if [[ "${verdict}" != "pass" ]]; then
    echo "wasm_lane_smoke: step '${step}' FAILED (${observed}; exit=${exit_code})" >&2
    if [[ -s "${stderr_path}" ]]; then
      echo "--- ${stderr_rel} (tail) ---" >&2
      tail -n 30 "${stderr_path}" >&2
    fi
  else
    echo "wasm_lane_smoke: step '${step}' PASS (${observed}, ${duration_ms}ms)"
  fi
}

# Exact ADD_I32_HEX module exercised by wasm_numeric_vm_e2e::parameterized_i32_add_executes_through_process_boundary
numeric_add_i32_hex="0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b"
numeric_module_sha256="$(sha256_hex_bytes "${numeric_add_i32_hex}")"
wasi_command_sha256="$(sha256_file "${root_dir}/crates/franken-engine/tests/wasm_wasi_command.rs")"
host_imports_sha256="$(sha256_file "${root_dir}/crates/franken-engine/tests/wasm_host_imports.rs")"
quota_module_sha256="$(sha256_file "${root_dir}/crates/franken-engine/tests/wasm_numeric_vm_e2e.rs")"
host_replay_sha256="$(sha256_file "${root_dir}/crates/franken-engine/tests/wasm_host_replay.rs")"

run_smoke_step \
  "numeric_module" \
  "${numeric_module_sha256}" \
  "franken_wasm_numeric executes add(20, 22) == I32(42) with bounded meter" \
  "wasm_numeric_vm_e2e" \
  "parameterized_i32_add_executes_through_process_boundary"

run_smoke_step \
  "wasi_command_stdout_capture" \
  "${wasi_command_sha256}" \
  "WASI preview1 command captures fd_write stdout before proc_exit and disables further exports" \
  "wasm_wasi_command" \
  "command_exit::exit_retains_prior_output_and_stores_and_disables_other_exports"

run_smoke_step \
  "host_import_capability_denied" \
  "${host_imports_sha256}" \
  "host import call is refused by capability policy before startup effects" \
  "wasm_host_imports" \
  "vm_dispatch_and_every_declared_capability_are_required_before_start"

run_smoke_step \
  "quota_exhaustion" \
  "${quota_module_sha256}" \
  "instruction quota exhaustion fails closed with empty stdout and diagnostic stderr" \
  "wasm_numeric_vm_e2e" \
  "instruction_budget_exhaustion_fails_closed"

run_smoke_step \
  "replayed_host_effect" \
  "${host_replay_sha256}" \
  "recorded host-import buffer mutations replay deterministically without live provider calls" \
  "wasm_host_replay" \
  "records_real_buffers_and_replays_without_calling_the_provider"

overall_verdict="pass"
if (( failed_steps > 0 || local_fallback_seen > 0 )); then
  overall_verdict="fail"
fi

python3 -c '
import json, pathlib, sys
summary = {
    "schema_version": "franken-engine.wasm-lane-smoke.summary.v1",
    "bead_id": "bd-9vouw.12",
    "adr": "ADR-0013",
    "toolchain": sys.argv[1],
    "execution_mode": "rch_remote" if sys.argv[2] == "1" else "local_ci",
    "passed_steps": int(sys.argv[3]),
    "failed_steps": int(sys.argv[4]),
    "local_fallback_seen": sys.argv[5] == "1",
    "verdict": sys.argv[6],
    "events_jsonl": sys.argv[7],
}
pathlib.Path(sys.argv[8]).write_text(json.dumps(summary, indent=2) + "\n")
' \
  "${RUSTUP_TOOLCHAIN}" \
  "${use_rch}" \
  "${passed_steps}" \
  "${failed_steps}" \
  "${local_fallback_seen}" \
  "${overall_verdict}" \
  "${events_path#"${root_dir}/"}" \
  "${summary_path}"

echo "wasm_lane_smoke: verdict=${overall_verdict} passed=${passed_steps} failed=${failed_steps} events=${events_path#"${root_dir}/"}"

if [[ "${local_fallback_seen}" -eq 1 ]]; then
  exit 125
fi
if (( failed_steps > 0 )); then
  exit 1
fi
exit 0
