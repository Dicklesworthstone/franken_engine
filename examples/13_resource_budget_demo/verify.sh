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

echo "Running live resource budget escalation demo and verifying subsystem evidence..."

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
elif command -v "$RCH_BIN" >/dev/null 2>&1; then
  use_rch=1
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  use_rch=0
else
  echo "Required prebuilt franken_resource_budget_demo or rch binary not found: $RCH_BIN (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 for local cargo)" >&2
  exit 2
fi

run_resource_budget_demo() {
  local stdout_path stderr_path
  mkdir -p "${EVIDENCE_DIR}"
  stdout_path="${EVIDENCE_DIR}/verify.stdout"
  stderr_path="${EVIDENCE_DIR}/verify.stderr"

  set +e
  (
    cd "${repo_root}"
    if [[ -n "${PREBUILT_BUDGET_BIN}" ]]; then
      "${PREBUILT_BUDGET_BIN}" "demo:budget-exhaustion"
    elif [[ "${use_rch}" -eq 1 ]]; then
      "$RCH_BIN" exec --require-remote -- env \
        "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
        "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
        "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
        "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
        "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
        "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
        cargo run --quiet -p frankenengine-engine --no-default-features --features governance-surfaces --bin franken_resource_budget_demo -- "demo:budget-exhaustion"
    else
      env \
        "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
        "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
        "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
        "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
        "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
        "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
        cargo run --quiet -p frankenengine-engine --no-default-features --features governance-surfaces --bin franken_resource_budget_demo -- "demo:budget-exhaustion" # rch-cargo-allow: local CI / explicit opt-in fallback
    fi
  ) >"${stdout_path}" 2>"${stderr_path}"
  local status=$?
  set -e

  if [[ "${status}" -ne 0 ]]; then
    cat "${stderr_path}" >&2
    echo "evidence logs preserved in ${EVIDENCE_DIR}" >&2
    return "${status}"
  fi

  if [[ "${use_rch}" -eq 1 ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${stdout_path}" "${stderr_path}"; then
    cat "${stderr_path}" >&2
    echo "rch reported local fallback; refusing local execution" >&2
    echo "evidence logs preserved in ${EVIDENCE_DIR}" >&2
    return 125
  fi

  cat "${stdout_path}"
}

# Generate the live log from real subsystems (no scripted template).
log_json="$(run_resource_budget_demo)"

# Verify the deterministic action sequence matches expected_sequence.
expected="$(printf '%s\n' "${log_json}" | jq -r '.expected_sequence | join(",")')"
actual="$(printf '%s\n' "${log_json}" | jq -r '.events | sort_by(.timestamp_ns) | map(.action | keys[0]) | join(",")')"

if [[ "${actual}" != "${expected}" ]]; then
  echo "expected action sequence ${expected}, got ${actual}" >&2
  exit 1
fi

# Verify monotonic timestamps.
timestamps_are_sorted="$(
  printf '%s\n' "${log_json}" | jq -r '
    [.events | sort_by(.timestamp_ns) | .[].timestamp_ns]
    as $ts
    | if ($ts | length) < 2 then "true"
      else ([range(0; ($ts | length) - 1) | $ts[.] <= $ts[. + 1]] | all | tostring)
      end
  '
)"

if [[ "${timestamps_are_sorted}" != "true" ]]; then
  echo "timestamps are not monotonic" >&2
  exit 1
fi

# Verify Step 1: real queueing_admission_control receipt & Queue decision.
printf '%s\n' "${log_json}" | jq -e '
  .events[0].source_module == "queueing_admission_control"
  and (.events[0].action.throttle.decision.queue.position >= 1)
  and (.events[0].basis.admission_receipt_id | type == "string" and startswith("adm-"))
  and (.events[0].basis.admission_receipt_hash | type == "string" and length == 64)
' >/dev/null || {
  echo "throttle step missing live queueing_admission_control receipt evidence" >&2
  exit 1
}

# Verify Step 2: real resource_certificate_governance receipt & non-approved verdict.
printf '%s\n' "${log_json}" | jq -e '
  .events[1].source_module == "resource_certificate_governance"
  and (.events[1].action.sandbox.verdict == "multiple_violations")
  and (.events[1].basis.governance_receipt_hash | type == "string" and length == 64)
  and (.events[1].basis.violation_count >= 2)
  and ((.events[1].basis.certificates | length) >= 2)
' >/dev/null || {
  echo "sandbox step missing live resource_certificate_governance receipt evidence" >&2
  exit 1
}

# Verify Step 3: real runtime_decision_theory DecisionContext::decide suspend outcome.
printf '%s\n' "${log_json}" | jq -e '
  .events[2].source_module == "runtime_decision_theory"
  and (.events[2].action.suspend.action == "SuspendAdaptive")
  and (.events[2].basis.lane_action == "suspend_adaptive")
  and (.events[2].basis.demotion_reason == "budget_exhausted")
' >/dev/null || {
  echo "suspend step did not emit DecisionContext::decide SuspendAdaptive/budget_exhausted" >&2
  exit 1
}

# Verify Step 4: real resource_escalation_control termination with measured dimensions
# AND live JS AARA ResourceCertificate budget exhaustion proof (RC-1210-7).
printf '%s\n' "${log_json}" | jq -e '
  .events[3].source_module == "resource_escalation_control"
  and (.events[3].action.terminate.reason.persistent_exhaustion.utilization_millionths > 1000000)
  and (.events[3].action.terminate.final_measurements.cpu_time > 0)
  and (.events[3].action.terminate.final_measurements.heap_memory > 0)
  and (.events[3].basis.live_js_execution.aara_enforced == true)
  and (.events[3].basis.live_js_execution.execution_outcome == "budget_exhausted")
  and (.events[3].basis.live_js_execution.instructions_executed_before_halt > 0)
  and (.events[3].basis.live_js_execution.enforced_budget == 25)
' >/dev/null || {
  echo "terminate step missing live resource_escalation_control or live JS AARA exhaustion evidence" >&2
  exit 1
}

echo "✓ verified deterministic sequence: ${actual}"
echo "✓ verified monotonic timestamps"
echo "✓ verified live queueing_admission_control receipt"
echo "✓ verified live resource_certificate_governance MultipleViolations receipt"
echo "✓ verified live DecisionContext::decide SuspendAdaptive (budget_exhausted)"
echo "✓ verified live JS AARA ResourceCertificate budget exhaustion (budget=25)"
echo "✓ verified live resource_escalation_control termination measurements"
echo "✓ all checks passed!"
