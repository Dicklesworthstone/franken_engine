#!/usr/bin/env bash
# scripts/run_rgc_signed_decision_receipt.sh
#
# FE-CLAIM-004 signed-decision-receipt gate (bd-cixqu.1.4). Validates the
# cryptographic-decision-receipt proof surface — receipt-only proof handle
# (A.1), transparency log (A.2), and TEE attestation policy (A.3) — and emits a
# replayable proof bundle.
#
# Modes:
#   ci        — Cross-reference every FE-CLAIM-004 sub-claim (A.1/A.2/A.3) to
#               its in-tree source + test surface, content-address each file
#               (sha256), execute the live Ed25519 signed-receipt + tamper smoke
#               (scripts/run_rgc_signed_decision_receipt_smoke.sh), verify the
#               freshly produced receipt JSON, and execute the receipt,
#               transparency-log, and MMR Cargo integration test suite via rch
#               (or local Cargo under GITHUB_ACTIONS=true / explicit opt-in).
#               Emits a structured artifact bundle:
#                 run_manifest.json + events.jsonl + commands.txt +
#                 trace_ids.json + step_logs/ + live_smoke/.
#               Fails closed if any surface file, live receipt check, or test fails.
#   selftest  — Shape-only validation (no filesystem mutation beyond the run
#               dir and no Cargo invocation): asserts the required-surface
#               manifest is internally consistent, smoke script is executable,
#               and jq is available.
#
# Usage:
#   scripts/run_rgc_signed_decision_receipt.sh [ci|selftest] [output_dir]
#
# Environment:
#   RGC_SIGNED_DECISION_RECEIPT_ARTIFACT_ROOT
#     Override artifacts directory. Default
#     artifacts/signed_decision_receipt.
#   RGC_SIGNED_DECISION_RECEIPT_REPLAY_RUN_DIR
#     If set, write outputs directly into this dir (used by the replay
#     wrapper for deterministic re-runs).

set -euo pipefail

export TZ=UTC
export LC_ALL=C
export LANG=C
export LANGUAGE=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly PROJECT_DIR
cd "${PROJECT_DIR}"

mode="${1:-ci}"
explicit_output_dir="${2:-}"

readonly GATE_NAME="rgc_signed_decision_receipt"
readonly ARTIFACT_ROOT="${RGC_SIGNED_DECISION_RECEIPT_ARTIFACT_ROOT:-artifacts/signed_decision_receipt}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
readonly TIMESTAMP
readonly REPLAY_PIN="${RGC_SIGNED_DECISION_RECEIPT_REPLAY_RUN_DIR:-}"
readonly RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${PROJECT_DIR}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
readonly RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
readonly CARGO_TARGET_DIR="${RGC_SIGNED_DECISION_RECEIPT_CARGO_TARGET_DIR:-${PROJECT_DIR}/target_rch_signed_decision_receipt}"
readonly SMOKE_SCRIPT="${RGC_SIGNED_DECISION_RECEIPT_SMOKE_SCRIPT:-${PROJECT_DIR}/scripts/run_rgc_signed_decision_receipt_smoke.sh}"

if [[ -n "${explicit_output_dir}" ]]; then
  RUN_DIR="${explicit_output_dir}"
elif [[ -n "${REPLAY_PIN}" ]]; then
  RUN_DIR="${REPLAY_PIN}"
else
  RUN_DIR="${ARTIFACT_ROOT}/${TIMESTAMP}"
fi
mkdir -p "${RUN_DIR}"

readonly MANIFEST_PATH="${RUN_DIR}/run_manifest.json"
readonly EVENTS_PATH="${RUN_DIR}/events.jsonl"
readonly COMMANDS_PATH="${RUN_DIR}/commands.txt"
readonly TRACE_IDS_PATH="${RUN_DIR}/trace_ids.json"
readonly STEP_LOGS_DIR="${RUN_DIR}/step_logs"
mkdir -p "${STEP_LOGS_DIR}"

readonly TRACE_ID="trace-${GATE_NAME}-${TIMESTAMP}"
readonly DECISION_ID="decision-${GATE_NAME}-${TIMESTAMP}"
readonly POLICY_ID="policy-fe-claim-004-signed-decision-receipt"
readonly COMPONENT="${GATE_NAME}"

# Reset events so replay-into-pinned-dir does not accumulate stale lines.
: >"${EVENTS_PATH}"
printf './scripts/run_rgc_signed_decision_receipt.sh %s\n' "${mode}" >"${COMMANDS_PATH}"

if ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: jq is required" >&2
  exit 2
fi

sha256_of() {
  local path="$1"
  if [[ ! -f "${path}" ]]; then
    printf ''
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${path}" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${path}" | awk '{print $NF}'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${path}"
  else
    echo "ERROR: a SHA-256 tool (sha256sum, shasum, openssl, or python3) is required" >&2
    return 127
  fi
}

emit_event() {
  local sub_claim="$1"
  local subject="$2"
  local outcome="$3"
  local detail="$4"
  jq -nc \
    --arg trace_id "${TRACE_ID}" \
    --arg decision_id "${DECISION_ID}" \
    --arg policy_id "${POLICY_ID}" \
    --arg component "${COMPONENT}" \
    --arg event "${sub_claim}" \
    --arg outcome "${outcome}" \
    --arg subject "${subject}" \
    --arg detail "${detail}" \
    '{
      schema_version: "franken-engine.gate-event.v1",
      trace_id: $trace_id,
      decision_id: $decision_id,
      policy_id: $policy_id,
      component: $component,
      event: $event,
      outcome: $outcome,
      subject: $subject,
      detail: $detail
    }' >>"${EVENTS_PATH}"
}

# FE-CLAIM-004 required proof surface. Each row is "sub_claim|path".
# A.1 = receipt-only proof handle, A.2 = transparency log + Merkle proofs,
# A.3 = TEE attestation policy + live-quote integration.
readonly REQUIRED_SURFACE=(
  "A.1|crates/franken-engine/src/proof_schema.rs"
  "A.1|crates/franken-engine/src/receipt_verifier_pipeline.rs"
  "A.1|crates/franken-engine/src/evidence_contract.rs"
  "A.1|crates/franken-engine/tests/rgc_signed_decision_receipt.rs"
  "A.1|crates/franken-engine/tests/signed_decision_receipt_integration.rs"
  "A.1|crates/franken-engine/tests/signed_decision_receipt_negative.rs"
  "A.2|crates/franken-engine/src/transparency_log.rs"
  "A.2|crates/franken-engine/src/mmr_proof.rs"
  "A.3|crates/franken-engine/src/tee_attestation_policy.rs"
  "A.3|crates/franken-engine/src/tee_live_quote.rs"
)

# ---------------------------------------------------------------------------
# Live verification helpers (rch-backed Cargo + receipt structure validation)
# ---------------------------------------------------------------------------

validate_fresh_receipt() {
  local receipt_file="$1"
  [[ -f "${receipt_file}" ]] || return 1
  jq -e '
    .schema_version == "franken-engine.signed-decision-receipt.v1"
    and (.receipt_id | type == "string" and length > 0)
    and (.decision_id | type == "string" and length > 0)
    and (.policy_id | type == "string" and length > 0)
    and (.evidence_hash_chain_root | type == "string" and test("^[0-9a-f]{64}$"))
    and (.signature_bundle.signature_algorithm == "ed25519")
    and (.signature_bundle.signature_hex | type == "string" and test("^[0-9a-f]{128}$"))
    and (.signature_bundle.public_key_hex | type == "string" and test("^[0-9a-f]{64}$"))
  ' "${receipt_file}" >/dev/null 2>&1
}

run_rch_cargo() {
  local log_file="$1"
  shift

  local use_rch=0
  if command -v "${RCH_BIN}" >/dev/null 2>&1; then
    use_rch=1
  elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=0
  else
    echo "ERROR: rch is required for FE-CLAIM-004 Cargo tests outside CI (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true)" >"${log_file}"
    cat "${log_file}" >&2
    return 2
  fi

  local status=0
  set +e
  if [[ "${use_rch}" -eq 1 ]]; then
    "${RCH_BIN}" exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      "$@" >"${log_file}" 2>&1
    status=$?
  else
    env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      "$@" >"${log_file}" 2>&1 # rch-cargo-allow: local CI / explicit opt-in fallback
    status=$?
  fi
  set -e

  if [[ "${use_rch}" -eq 1 ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${log_file}"; then
    cat "${log_file}" >&2
    echo "ERROR: rch reported local fallback; refusing local execution" >&2
    return 125
  fi

  return "${status}"
}

# ---------------------------------------------------------------------------
# ci mode — cross-reference surface + live receipt smoke + Cargo test suite
# ---------------------------------------------------------------------------

run_ci_mode() {
  local verdict="pass"
  local final_exit=0
  local present=0
  local missing=0
  local step_trace_ids=()
  local surface_json="[]"

  local idx=0
  local row sub_claim path step_trace step_log file_sha file_status
  for row in "${REQUIRED_SURFACE[@]}"; do
    sub_claim="${row%%|*}"
    path="${row#*|}"
    step_trace="${TRACE_ID}-step-$(printf '%02d' "${idx}")"
    step_trace_ids+=("${step_trace}")
    step_log="${STEP_LOGS_DIR}/$(printf '%02d' "${idx}")_$(basename "${path}").log"

    if [[ -f "${PROJECT_DIR}/${path}" ]]; then
      file_sha="$(sha256_of "${PROJECT_DIR}/${path}")"
      file_status="present"
      present=$((present + 1))
      emit_event "${sub_claim}" "${path}" "pass" "present sha256=${file_sha}"
    else
      file_sha=""
      file_status="missing"
      missing=$((missing + 1))
      verdict="fail"
      final_exit=1
      emit_event "${sub_claim}" "${path}" "fail" "required FE-CLAIM-004 surface artifact missing"
    fi

    {
      printf 'step=%s\n' "${idx}"
      printf 'step_trace_id=%s\n' "${step_trace}"
      printf 'sub_claim=%s\n' "${sub_claim}"
      printf 'path=%s\n' "${path}"
      printf 'status=%s\n' "${file_status}"
      printf 'sha256=%s\n' "${file_sha}"
    } >"${step_log}"

    surface_json="$(jq -c \
      --arg sub_claim "${sub_claim}" \
      --arg path "${path}" \
      --arg status "${file_status}" \
      --arg sha256 "${file_sha}" \
      --arg step_trace "${step_trace}" \
      '. + [{
        sub_claim: $sub_claim,
        path: $path,
        status: $status,
        sha256: (if $sha256 == "" then null else $sha256 end),
        step_trace_id: $step_trace
      }]' <<<"${surface_json}")"

    idx=$((idx + 1))
  done

  # Each sub-claim must contribute at least one present artifact.
  local sub
  for sub in A.1 A.2 A.3; do
    local count
    count="$(jq -r --arg s "${sub}" '[.[] | select(.sub_claim == $s and .status == "present")] | length' <<<"${surface_json}")"
    if [[ "${count}" -eq 0 ]]; then
      verdict="fail"
      final_exit=1
      emit_event "${sub}" "sub_claim_coverage" "fail" "no present artifact for FE-CLAIM-004 sub-claim ${sub}"
    else
      emit_event "${sub}" "sub_claim_coverage" "pass" "${count} present artifact(s)"
    fi
  done

  emit_event "gate" "fe-claim-004-surface" "${verdict}" "present=${present} missing=${missing}"

  # Live step 1: generate, verify, and tamper-drill a fresh Ed25519 decision receipt.
  local smoke_dir="${RUN_DIR}/live_smoke"
  local smoke_log smoke_trace
  smoke_log="${STEP_LOGS_DIR}/$(printf '%02d' "${idx}")_live_smoke.log"
  smoke_trace="${TRACE_ID}-step-$(printf '%02d' "${idx}")"
  step_trace_ids+=("${smoke_trace}")
  idx=$((idx + 1))

  local smoke_exit=0
  local smoke_status="pass"
  local receipt_path="${smoke_dir}/receipt.json"
  local receipt_sha=""
  printf '%s ci\n' "${SMOKE_SCRIPT}" >>"${COMMANDS_PATH}"

  if [[ ! -x "${SMOKE_SCRIPT}" ]]; then
    smoke_exit=1
    smoke_status="fail"
    verdict="fail"
    [[ "${final_exit}" -eq 0 ]] && final_exit=1
    echo "ERROR: signed decision receipt smoke script missing or not executable: ${SMOKE_SCRIPT}" >"${smoke_log}"
    cat "${smoke_log}" >&2
    emit_event "A.1" "live_receipt_smoke" "fail" "smoke script missing or not executable"
  else
    set +e
    SIGNED_RECEIPT_SMOKE_ARTIFACT_DIR="${smoke_dir}" \
      SIGNED_RECEIPT_SMOKE_CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
      RCH_BIN="${RCH_BIN}" \
      RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN}" \
      "${SMOKE_SCRIPT}" ci >"${smoke_log}" 2>&1
    smoke_exit=$?
    set -e

    if [[ "${smoke_exit}" -ne 0 ]]; then
      smoke_status="fail"
      verdict="fail"
      if [[ "${smoke_exit}" -eq 2 || "${smoke_exit}" -eq 125 ]]; then
        final_exit="${smoke_exit}"
      elif [[ "${final_exit}" -eq 0 ]]; then
        final_exit=1
      fi
      cat "${smoke_log}" >&2
      emit_event "A.1" "live_receipt_smoke" "fail" "smoke exited rc=${smoke_exit}"
    elif ! validate_fresh_receipt "${receipt_path}"; then
      smoke_exit=1
      smoke_status="fail"
      verdict="fail"
      [[ "${final_exit}" -eq 0 ]] && final_exit=1
      echo "ERROR: freshly produced receipt failed structure/signature validation: ${receipt_path}" >&2
      emit_event "A.1" "live_receipt_smoke" "fail" "fresh receipt missing or invalid schema/hex"
    else
      receipt_sha="$(sha256_of "${receipt_path}")"
      emit_event "A.1" "live_receipt_smoke" "pass" "receipt_sha256=${receipt_sha}"
    fi
  fi

  # Live step 2: execute receipt, transparency-log, and MMR integration tests.
  local tests_log tests_trace
  tests_log="${STEP_LOGS_DIR}/$(printf '%02d' "${idx}")_cargo_tests.log"
  tests_trace="${TRACE_ID}-step-$(printf '%02d' "${idx}")"
  step_trace_ids+=("${tests_trace}")
  idx=$((idx + 1))

  local cargo_tests_exit=0
  local cargo_tests_status="pass"
  local cargo_test_cmd=(
    cargo test -p frankenengine-engine # rch-cargo-allow: executed via run_rch_cargo (rch exec unless GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)
    --no-default-features
    --features governance-surfaces
    --test rgc_signed_decision_receipt
    --test signed_decision_receipt_integration
    --test signed_decision_receipt_negative
    --test transparency_log_integration
    --test mmr_proof_integration
  )
  printf '%s\n' "${cargo_test_cmd[*]}" >>"${COMMANDS_PATH}"

  if [[ "${final_exit}" -eq 2 || "${final_exit}" -eq 125 ]]; then
    cargo_tests_exit="${final_exit}"
    cargo_tests_status="fail"
    echo "Skipped Cargo test suite after rch preflight/fallback failure (rc=${final_exit})" >"${tests_log}"
    emit_event "A.2" "receipt_transparency_mmr_tests" "fail" "blocked by rch rc=${final_exit}"
  else
    run_rch_cargo "${tests_log}" "${cargo_test_cmd[@]}" || cargo_tests_exit=$?
    if [[ "${cargo_tests_exit}" -ne 0 ]]; then
      cargo_tests_status="fail"
      verdict="fail"
      if [[ "${cargo_tests_exit}" -eq 2 || "${cargo_tests_exit}" -eq 125 ]]; then
        final_exit="${cargo_tests_exit}"
      elif [[ "${final_exit}" -eq 0 ]]; then
        final_exit=1
      fi
      cat "${tests_log}" >&2
      emit_event "A.2" "receipt_transparency_mmr_tests" "fail" "cargo test exited rc=${cargo_tests_exit}"
    else
      emit_event "A.2" "receipt_transparency_mmr_tests" "pass" "receipt + transparency_log + mmr_proof tests passed"
    fi
  fi

  # trace_ids.json — the canonical decision trace + per-step trace ids.
  local step_trace_json
  step_trace_json="$(printf '%s\n' ${step_trace_ids[@]+"${step_trace_ids[@]}"} | jq -R . | jq -s .)"
  jq -n \
    --arg schema "franken-engine.rgc-signed-decision-receipt-gate.trace-ids.v1" \
    --arg trace_id "${TRACE_ID}" \
    --arg decision_id "${DECISION_ID}" \
    --arg policy_id "${POLICY_ID}" \
    --arg component "${COMPONENT}" \
    --argjson step_trace_ids "${step_trace_json}" \
    '{
      schema_version: $schema,
      trace_id: $trace_id,
      decision_id: $decision_id,
      policy_id: $policy_id,
      component: $component,
      step_trace_ids: $step_trace_ids
    }' >"${TRACE_IDS_PATH}"

  jq -n \
    --arg schema "franken-engine.rgc-signed-decision-receipt-gate.manifest.v1" \
    --arg run_dir "${RUN_DIR}" \
    --arg mode "${mode}" \
    --arg trace_id "${TRACE_ID}" \
    --arg decision_id "${DECISION_ID}" \
    --arg policy_id "${POLICY_ID}" \
    --arg component "${COMPONENT}" \
    --arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg source_revision "$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
    --arg verdict "${verdict}" \
    --argjson present "${present}" \
    --argjson missing "${missing}" \
    --argjson surface "${surface_json}" \
    --arg smoke_status "${smoke_status}" \
    --argjson smoke_exit "${smoke_exit}" \
    --arg receipt_path "${receipt_path}" \
    --arg receipt_sha "${receipt_sha}" \
    --arg cargo_tests_status "${cargo_tests_status}" \
    --argjson cargo_tests_exit "${cargo_tests_exit}" \
    '{
      schema_version: $schema,
      run_dir: $run_dir,
      mode: $mode,
      trace_id: $trace_id,
      decision_id: $decision_id,
      policy_id: $policy_id,
      component: $component,
      generated_utc: $generated_utc,
      source_revision: $source_revision,
      freshness: { generated_utc: $generated_utc },
      claim_id: "FE-CLAIM-004",
      verdict: $verdict,
      surface_summary: { present: $present, missing: $missing },
      live_verification: {
        smoke_status: $smoke_status,
        smoke_exit_code: $smoke_exit,
        receipt_path: $receipt_path,
        receipt_sha256: (if $receipt_sha == "" then null else $receipt_sha end),
        cargo_tests_status: $cargo_tests_status,
        cargo_tests_exit_code: $cargo_tests_exit
      },
      required_surface: $surface,
      in_tree_test: "crates/franken-engine/tests/rgc_signed_decision_receipt.rs",
      artifacts: {
        events_jsonl: "events.jsonl",
        commands_txt: "commands.txt",
        trace_ids_json: "trace_ids.json",
        step_logs_dir: "step_logs",
        live_smoke_dir: "live_smoke"
      }
    }' >"${MANIFEST_PATH}"

  echo "rgc_signed_decision_receipt_manifest=${MANIFEST_PATH}"
  echo "rgc_signed_decision_receipt_events=${EVENTS_PATH}"
  echo "rgc_signed_decision_receipt_trace_ids=${TRACE_IDS_PATH}"
  echo "rgc_signed_decision_receipt_verdict=${verdict}"

  if [[ "${final_exit}" -ne 0 ]]; then
    return "${final_exit}"
  fi
  [[ "${verdict}" == "pass" ]]
}

# ---------------------------------------------------------------------------
# selftest mode — shape-only validation
# ---------------------------------------------------------------------------

run_selftest_mode() {
  local failures=0
  if [[ "${#REQUIRED_SURFACE[@]}" -eq 0 ]]; then
    echo "FAIL selftest: required surface list is empty" >&2
    failures=$((failures + 1))
  fi
  local row sub_claim path
  local saw_a1=0 saw_a2=0 saw_a3=0
  for row in "${REQUIRED_SURFACE[@]}"; do
    sub_claim="${row%%|*}"
    path="${row#*|}"
    if [[ -z "${sub_claim}" || -z "${path}" || "${sub_claim}" == "${path}" ]]; then
      echo "FAIL selftest: malformed surface row: ${row}" >&2
      failures=$((failures + 1))
    fi
    case "${sub_claim}" in
      A.1) saw_a1=1 ;;
      A.2) saw_a2=1 ;;
      A.3) saw_a3=1 ;;
    esac
  done
  if [[ "${saw_a1}" -eq 0 || "${saw_a2}" -eq 0 || "${saw_a3}" -eq 0 ]]; then
    echo "FAIL selftest: surface must cover A.1, A.2 and A.3" >&2
    failures=$((failures + 1))
  fi
  if [[ ! -x "${SMOKE_SCRIPT}" ]]; then
    echo "FAIL selftest: smoke script missing or not executable: ${SMOKE_SCRIPT}" >&2
    failures=$((failures + 1))
  fi
  if [[ "${failures}" -eq 0 ]]; then
    printf 'PASS selftest: FE-CLAIM-004 surface manifest shape valid\n'
  fi
  return ${failures}
}

case "${mode}" in
  ci)
    run_ci_mode
    ;;
  selftest)
    run_selftest_mode
    ;;
  -h|--help)
    sed -n '2,30p' "${BASH_SOURCE[0]}"
    exit 0
    ;;
  *)
    echo "ERROR: unknown mode: ${mode}" >&2
    echo "Usage: $0 [ci|selftest] [output_dir]" >&2
    exit 64
    ;;
esac
