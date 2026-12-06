#!/usr/bin/env bash
#
# Smoke test for live Ed25519 signed decision receipt generation and
# cryptographic verification (bd-9vouw.20).
#
# Usage:
#   ./scripts/run_rgc_signed_decision_receipt_smoke.sh [ci|interactive]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${PROJECT_ROOT}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_TARGET_DIR="${SIGNED_RECEIPT_SMOKE_CARGO_TARGET_DIR:-${PROJECT_ROOT}/target_rch_signed_receipt_smoke_$(date +%s)_$$}"
TIMESTAMP="$(date +%s)"
ARTIFACT_DIR="${SIGNED_RECEIPT_SMOKE_ARTIFACT_DIR:-${PROJECT_ROOT}/artifacts/signed_decision_receipt/${TIMESTAMP}}"
STEP_LOGS_DIR="${ARTIFACT_DIR}/step_logs"

log_event() {
    local event="$1"
    local status="$2"
    local details="${3:-}"
    local timestamp_iso
    timestamp_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '{"timestamp":"%s","event":"%s","status":"%s","details":"%s"}\n' \
        "${timestamp_iso}" "${event}" "${status}" "${details}" \
        >> "${ARTIFACT_DIR}/events.jsonl"
}

log_command() {
    local cmd="$1"
    printf '%s: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${cmd}" >> "${ARTIFACT_DIR}/commands.txt"
}

validate_receipt_structure() {
    local receipt_file="$1"
    if [[ ! -f "${receipt_file}" ]]; then
        echo "Receipt file not found: ${receipt_file}" >&2
        return 1
    fi

    jq -e '
        .schema_version == "franken-engine.signed-decision-receipt.v1"
        and (.receipt_id | type == "string" and length > 0)
        and (.decision_id | type == "string" and length > 0)
        and (.policy_id | type == "string" and length > 0)
        and (.evidence_hash_chain_root | type == "string" and test("^[0-9a-f]{64}$"))
        and (.posterior_snapshot.mean_expected_loss | type == "number")
        and (.posterior_snapshot.confidence_interval_95_lower | type == "number")
        and (.posterior_snapshot.confidence_interval_95_upper | type == "number")
        and (.posterior_snapshot.posterior_mode | type == "number")
        and (.posterior_snapshot.evaluation_count | type == "number" and . > 0)
        and (.expected_loss_vector | type == "array" and length > 0)
        and (.action.action_type | type == "string" and length > 0)
        and (.timestamp | type == "number" and . > 0)
        and (.signature_bundle.signature_algorithm == "ed25519")
        and (.signature_bundle.signature_hex | type == "string" and test("^[0-9a-f]{128}$"))
        and (.signature_bundle.public_key_hex | type == "string" and test("^[0-9a-f]{64}$"))
        and (.signature_bundle.threshold_signature | type == "boolean")
    ' "${receipt_file}" >/dev/null
}

run_rch_cargo() {
    local stdout_file="$1"
    local stderr_file="$2"
    shift 2

    local use_rch=0
    if command -v "${RCH_BIN}" >/dev/null 2>&1; then
        use_rch=1
    elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
        use_rch=0
    else
        echo "Required rch binary not found: ${RCH_BIN}" >&2
        return 2
    fi

    set +e
    (
        cd "${PROJECT_ROOT}"
        if [[ "${use_rch}" -eq 1 ]]; then
            "${RCH_BIN}" exec --require-remote -- env \
                "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
                "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
                "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
                "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
                "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
                "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
                "$@"
        else
            env \
                "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
                "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
                "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
                "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
                "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
                "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
                "$@" # rch-cargo-allow: local CI / explicit opt-in fallback
        fi
    ) >"${stdout_file}" 2>"${stderr_file}"
    local status=$?
    set -e

    if [[ "${use_rch}" -eq 1 ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${stdout_file}" "${stderr_file}"; then
        cat "${stderr_file}" >&2
        echo "rch reported local fallback; refusing local execution" >&2
        return 125
    fi

    return "${status}"
}

main() {
    local mode="${1:-interactive}"

    echo "FrankenEngine Live Signed Decision Receipt Smoke Test"
    echo "====================================================="
    echo "Mode: ${mode}"
    echo "Artifact dir: ${ARTIFACT_DIR}"
    echo "Timestamp: ${TIMESTAMP}"
    echo ""

    mkdir -p "${ARTIFACT_DIR}" "${STEP_LOGS_DIR}"
    {
        echo "# Commands executed during signed decision receipt smoke test"
        echo "# Started at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo ""
    } > "${ARTIFACT_DIR}/commands.txt"

    log_event "smoke_test_start" "success" "mode=${mode}"

    # Step 1: Generate receipt via live Ed25519 example (which also re-reads and
    # verifies the signed receipt from disk and executes a tamper self-drill).
    # Pass a repo-relative --out-dir so remote RCH workers write inside their
    # synced workspace even if ${PROJECT_ROOT} does not exist on the worker host.
    local relative_artifact_dir="artifacts/signed_decision_receipt/${TIMESTAMP}"
    local gen_stdout="${STEP_LOGS_DIR}/01_generate.stdout.json"
    local gen_stderr="${STEP_LOGS_DIR}/01_generate.stderr.log"
    local gen_cmd=(
        cargo run --quiet -p frankenengine-engine # rch-cargo-allow: executed via run_rch_cargo (rch exec unless GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)
        --example live_signed_decision_receipt_example
        --no-default-features --
        --out-dir "${relative_artifact_dir}"
    )
    log_command "01_generate: ${gen_cmd[*]}"
    log_event "01_generate" "started" "Generate and self-verify Ed25519 signed receipt"
    local gen_status=0
    run_rch_cargo "${gen_stdout}" "${gen_stderr}" "${gen_cmd[@]}" || gen_status=$?
    if [[ "${gen_status}" -ne 0 ]]; then
        log_event "01_generate" "failure" "example run failed (rc=${gen_status})"
        [[ -f "${gen_stderr}" ]] && cat "${gen_stderr}" >&2
        exit "${gen_status}"
    fi
    if ! grep -q "VERIFIED_ON_DISK:.*tamper_rejected=true" "${gen_stderr}"; then
        log_event "01_generate" "failure" "missing VERIFIED_ON_DISK tamper-rejection receipt"
        cat "${gen_stderr}" >&2
        exit 1
    fi
    log_event "01_generate" "success" "generated and Ed25519 verified on disk"

    # Persist captured receipt JSON locally (needed when remote RCH worker wrote
    # to its own workspace filesystem) so local structure/schema checks run on
    # the exact emitted artifact. Under `rch exec`, remote stdout is streamed on
    # stderr alongside RCH logs, leaving `gen_stdout` empty; in that case decode
    # the exact JSON object emitted after `VERIFIED_ON_DISK:` fail-closed.
    local receipt_json="${ARTIFACT_DIR}/receipt.json"
    if [[ ! -s "${receipt_json}" ]]; then
        if [[ -s "${gen_stdout}" ]]; then
            cp "${gen_stdout}" "${receipt_json}"
        else
            python3 - "${gen_stderr}" "${receipt_json}" <<'PY'
import json, pathlib, re, sys

stderr_text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
out_path = pathlib.Path(sys.argv[2])
m = re.search(
    r"VERIFIED_ON_DISK:\s+receipt_id=(\S+)\s+path=\S+\s+signer=([0-9a-f]{64})\s+tamper_rejected=true",
    stderr_text,
)
if not m:
    sys.stderr.write("error: VERIFIED_ON_DISK marker not found in stderr log\n")
    sys.exit(1)
expected_receipt_id, expected_signer = m.group(1), m.group(2)
decoder = json.JSONDecoder()
pos = stderr_text.find("{")
while pos != -1:
    try:
        obj, _ = decoder.raw_decode(stderr_text, pos)
        if (
            isinstance(obj, dict)
            and obj.get("schema_version") == "franken-engine.signed-decision-receipt.v1"
            and obj.get("receipt_id") == expected_receipt_id
            and isinstance(obj.get("signature_bundle"), dict)
            and obj["signature_bundle"].get("public_key_hex") == expected_signer
        ):
            out_path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            sys.exit(0)
    except json.JSONDecodeError:
        pass
    pos = stderr_text.find("{", pos + 1)
sys.stderr.write(
    f"error: no signed-decision-receipt JSON matching receipt_id={expected_receipt_id} signer={expected_signer}\n"
)
sys.exit(1)
PY
        fi
    fi

    # Step 2: Verify receipt JSON structure & cryptographic field formats.
    log_event "02_verify_structure" "started" "Validate receipt JSON structure and hex lengths"
    if ! validate_receipt_structure "${receipt_json}"; then
        log_event "02_verify_structure" "failure" "invalid receipt structure"
        exit 1
    fi
    log_event "02_verify_structure" "success" "structure and hex invariants verified"

    # Step 3: Run unit-test cryptographic verification + tamper-rejection suite
    # for live_signed_decision_receipt_example on RCH.
    local test_stdout="${STEP_LOGS_DIR}/03_ed25519_tests.stdout.log"
    local test_stderr="${STEP_LOGS_DIR}/03_ed25519_tests.stderr.log"
    local test_cmd=(
        cargo test -p frankenengine-engine # rch-cargo-allow: executed via run_rch_cargo (rch exec unless GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)
        --example live_signed_decision_receipt_example
        --no-default-features
    )
    log_command "03_ed25519_tests: ${test_cmd[*]}"
    log_event "03_ed25519_tests" "started" "Run Ed25519 round-trip and tamper-rejection tests"
    local test_status=0
    run_rch_cargo "${test_stdout}" "${test_stderr}" "${test_cmd[@]}" || test_status=$?
    if [[ "${test_status}" -ne 0 ]]; then
        log_event "03_ed25519_tests" "failure" "Ed25519 example tests failed (rc=${test_status})"
        [[ -f "${test_stdout}" ]] && cat "${test_stdout}" >&2
        [[ -f "${test_stderr}" ]] && cat "${test_stderr}" >&2
        exit "${test_status}"
    fi
    log_event "03_ed25519_tests" "success" "Ed25519 round-trip and tamper tests passed"

    local receipt_id pubkey_hex
    receipt_id="$(jq -r '.receipt_id' "${receipt_json}")"
    pubkey_hex="$(jq -r '.signature_bundle.public_key_hex' "${receipt_json}")"

    cat > "${ARTIFACT_DIR}/run_manifest.json" <<EOF
{
  "run_id": "signed-decision-receipt-smoke-${TIMESTAMP}",
  "timestamp": ${TIMESTAMP},
  "test_type": "smoke_test",
  "mode": "${mode}",
  "receipt_id": "${receipt_id}",
  "signature_algorithm": "ed25519",
  "verification_key_hex": "${pubkey_hex}",
  "ed25519_verified": true,
  "tamper_rejection_verified": true,
  "artifacts": [
    {
      "path": "receipt.json",
      "type": "signed_decision_receipt",
      "schema_version": "franken-engine.signed-decision-receipt.v1"
    },
    {
      "path": "events.jsonl",
      "type": "structured_log"
    },
    {
      "path": "commands.txt",
      "type": "command_log"
    }
  ]
}
EOF

    log_event "smoke_test_complete" "success" "All Ed25519 generation and verification steps passed"

    echo "✓ Verified live Ed25519 signed receipt: ${receipt_id}"
    echo "✓ Verified tamper rejection and structure invariants"
    echo "Artifacts written to: ${ARTIFACT_DIR}"
}

main "$@"
