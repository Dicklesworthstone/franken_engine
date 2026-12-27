#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"
# shellcheck disable=SC1091
source "${repo_root}/scripts/lib/proof_artifact_contract.sh"

RCH_BIN="${RCH_BIN:-rch}"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-nightly-2026-09-21}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_TARGET_DIR="${SIGNED_DECISION_RECEIPT_CARGO_TARGET_DIR:-${repo_root}/target_rch_signed_decision_receipt}"
artifact_root="${SIGNED_DECISION_RECEIPT_ARTIFACT_ROOT:-${repo_root}/artifacts/signed_decision_receipt}"
run_id="${SIGNED_DECISION_RECEIPT_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
run_dir="${SIGNED_DECISION_RECEIPT_RUN_DIR:-${artifact_root}/${run_id}}"
receipt_path="${run_dir}/signed_decision_receipt.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"

mkdir -p "${run_dir}"
: >"${events_path}"
printf './examples/02_signed_decision_receipt/verify.sh\n' >"${commands_path}"

PREBUILT_DECISION_BIN=""
if [[ "${FRANKEN_DEMO_FORCE_REBUILD:-0}" != "1" ]]; then
  if [[ -n "${FRANKEN_DECISION_DEMO_BIN:-}" ]]; then
    if [[ ! -x "${FRANKEN_DECISION_DEMO_BIN}" ]]; then
      echo "FRANKEN_DECISION_DEMO_BIN is not executable: ${FRANKEN_DECISION_DEMO_BIN}" >&2
      exit 2
    fi
    PREBUILT_DECISION_BIN="${FRANKEN_DECISION_DEMO_BIN}"
  elif [[ -x "${repo_root}/target/release/franken-decision-demo" && ! "${repo_root}/crates/franken-engine/src/bin/franken_decision_demo.rs" -nt "${repo_root}/target/release/franken-decision-demo" ]]; then
    PREBUILT_DECISION_BIN="${repo_root}/target/release/franken-decision-demo"
  elif [[ -x "${repo_root}/target/debug/franken-decision-demo" && ! "${repo_root}/crates/franken-engine/src/bin/franken_decision_demo.rs" -nt "${repo_root}/target/debug/franken-decision-demo" ]]; then
    PREBUILT_DECISION_BIN="${repo_root}/target/debug/franken-decision-demo"
  fi
fi

EXEC_MODE="prebuilt"
if [[ -n "${PREBUILT_DECISION_BIN}" ]]; then
  EXEC_MODE="prebuilt"
elif command -v "$RCH_BIN" >/dev/null 2>&1; then
  EXEC_MODE="rch"
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  EXEC_MODE="local"
else
  echo "Required prebuilt franken-decision-demo or rch binary not found: $RCH_BIN (build target/release/franken-decision-demo or set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)" >&2
  exit 2
fi

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time() * 1000))'
  else
    printf '%s000\n' "$(date +%s)"
  fi
}

run_decision_demo() {
  local receipt_output="$1"
  local stderr_output="$2"

  if [[ "$EXEC_MODE" == "prebuilt" ]]; then
    printf '%q\n' "${PREBUILT_DECISION_BIN}" >>"${commands_path}"
    (
      cd "${repo_root}"
      "${PREBUILT_DECISION_BIN}"
    ) >"${receipt_output}" 2>"${stderr_output}"
  elif [[ "$EXEC_MODE" == "rch" ]]; then
    printf 'rch exec --require-remote -- env RUSTUP_TOOLCHAIN=%q CARGO_BUILD_JOBS=%q CARGO_TARGET_DIR=%q cargo run --bin franken-decision-demo\n' \
      "$RUSTUP_TOOLCHAIN" "$CARGO_BUILD_JOBS" "$CARGO_TARGET_DIR" >>"${commands_path}"

    (
      cd "${repo_root}"
      "$RCH_BIN" exec --require-remote -- env \
        "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
        "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
        "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
        cargo run --bin franken-decision-demo
    ) >"${receipt_output}" 2>"${stderr_output}"
  else
    printf 'env RUSTUP_TOOLCHAIN=%q CARGO_BUILD_JOBS=%q CARGO_TARGET_DIR=%q cargo run --bin franken-decision-demo\n' \
      "$RUSTUP_TOOLCHAIN" "$CARGO_BUILD_JOBS" "$CARGO_TARGET_DIR" >>"${commands_path}" # rch-cargo-allow: local CI / explicit opt-in fallback command log

    (
      cd "${repo_root}"
      env \
        "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
        "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
        "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
        cargo run --bin franken-decision-demo # rch-cargo-allow: local CI / explicit opt-in fallback
    ) >"${receipt_output}" 2>"${stderr_output}"
  fi
  local status=$?

  if [[ ! -s "${receipt_output}" ]]; then
    awk '
      /^\{/ { capture = 1 }
      capture { print }
      /^\}/ { capture = 0 }
    ' "${stderr_output}" >"${receipt_output}"
  fi

  if [[ "$EXEC_MODE" == "rch" ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${receipt_output}" "${stderr_output}"; then
    echo "rch reported local fallback; refusing local execution" >&2
    return 125
  fi

  return "${status}"
}

cd "${repo_root}"
start_ms="$(now_ms)"
set +e
run_decision_demo "${receipt_path}" "${run_dir}/cargo.stderr"
cargo_exit=$?
set -e
end_ms="$(now_ms)"
duration_ms=$((end_ms - start_ms))

validation_exit=0
if [[ "${cargo_exit}" -eq 0 ]]; then
  set +e
  # The demo parses and executes real JS through ExecutionOrchestrator for a
  # publisher whom the operator's prior distrusts. The decision goes past Allow,
  # and the demo signs the receipt with a fresh OS-entropy Ed25519 keypair
  # (verified cryptographically before emission).
  jq -e '
  . as $receipt
  | ($receipt.decision | IN("challenge", "sandbox", "suspend", "terminate", "quarantine"))
  and ($receipt.instructions_executed | type == "number" and . > 0)
  and ($receipt.execution_value == "undefined")
  and ($receipt.trusted_run.decision == "allow")
  and ($receipt.trusted_run.execution_value == "2016")
  and ($receipt.signing_algorithm == "Ed25519")
  and ($receipt.signature_verified == true)
  and ($receipt.ed25519_signature_hex | test("^[0-9a-f]{128}$"))
  and ($receipt.verification_key_hex | test("^[0-9a-f]{64}$"))
  and ($receipt.signature_hex | test("^[0-9a-f]{64}$"))
  and ($receipt.evidence_entry_count | type == "number" and . >= 1)
  and ($receipt.posterior_after_millionths | type == "number" and . > 600200 and . <= 1000000)
  ' "${receipt_path}" >/dev/null
  validation_exit=$?
  set -e
fi

decision="passed"
severity="info"
remediation=""
exit_code="${cargo_exit}"
failure_count=0
if [[ "${cargo_exit}" -ne 0 ]]; then
  decision="failed"
  severity="error"
  remediation="rch-backed cargo run failed; inspect cargo.stderr and rerun the example verifier." # rch-cargo-allow: remediation diagnostic text, not executable Cargo
  failure_count=1
elif [[ "${validation_exit}" -ne 0 ]]; then
  decision="failed"
  severity="error"
  remediation="decision receipt did not satisfy the signed receipt schema checks."
  exit_code="${validation_exit}"
  failure_count=1
fi

receipt_sha256="$(proof_contract_sha256_file "${receipt_path}")"
receipt_path_rel="$(proof_contract_repo_relative_path "${receipt_path}")"
stderr_path_rel="$(proof_contract_repo_relative_path "${run_dir}/cargo.stderr")"
jq -nc \
  --arg schema_version "${PROOF_ARTIFACT_EVENT_SCHEMA_VERSION}" \
  --arg event_name "signed_decision_receipt.example_verified" \
  --arg severity "${severity}" \
  --arg step_id "signed-decision-receipt" \
  --arg command_id "rch-cargo-run-franken-decision-demo" \
  --arg artifact_path "${receipt_path_rel}" \
  --arg artifact_sha256 "${receipt_sha256}" \
  --argjson exit_code "${exit_code}" \
  --argjson duration_ms "${duration_ms}" \
  --arg decision "${decision}" \
  --arg remediation "${remediation}" \
  --arg stderr_path "${stderr_path_rel}" \
  '{
    schema_version: $schema_version,
    event_name: $event_name,
    severity: $severity,
    step_id: $step_id,
    command_id: $command_id,
    artifact_path: $artifact_path,
    artifact_sha256: (if $artifact_sha256 == "" then null else $artifact_sha256 end),
    exit_code: $exit_code,
    duration_ms: $duration_ms,
    decision: $decision,
    remediation: (if $remediation == "" then null else $remediation end),
    stderr_path: $stderr_path
  }' >>"${events_path}"

proof_contract_write_standard_bundle \
  "${run_dir}" \
  "signed_decision_receipt_example" \
  "${decision}" \
  "./examples/02_signed_decision_receipt/verify.sh" \
  "${receipt_path}" \
  "${events_path}" \
  "${commands_path}" \
  "bd-3mp80,bd-1k59y" \
  "SIGNED-DECISION-RECEIPT" \
  "${failure_count}"

if [[ "${failure_count}" -ne 0 ]]; then
  echo "signed decision receipt verification failed; proof manifest: ${run_dir}/manifest.json" >&2
  exit 1
fi

cat "${receipt_path}"
