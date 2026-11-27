#!/usr/bin/env bash
set -euo pipefail

# TEE Attestation E2E evidence wrapper - RC-5.4
# Runs selected TEE policy tests through rch and emits proof-honest mock-provider
# evidence. Mock provider output is never promoted as authoritative TEE proof.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

TIMESTAMP=$(date -u +%Y%m%d_%H%M%S)
LOG="${TEE_ATTESTATION_LOG:-artifacts/test_tee_attestation_${TIMESTAMP}.jsonl}"
ARTIFACTS="${TEE_ATTESTATION_ARTIFACTS_DIR:-artifacts/tee_attestation_evidence/${TIMESTAMP}}"
TEST_OUTPUT_DIR="$ARTIFACTS/test_output"
RESULTS_JSONL="$ARTIFACTS/test_results.jsonl"
COMMANDS_LOG="$ARTIFACTS/commands.txt"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$PROJECT_ROOT/rust-toolchain.toml" 2>/dev/null | head -n 1)"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
CARGO_TARGET_DIR="${TEE_ATTESTATION_CARGO_TARGET_DIR:-$PROJECT_ROOT/target_rch_tee_attestation_${TIMESTAMP}}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
RCH_TIMEOUT_SECONDS="${RCH_TIMEOUT_SECONDS:-3600}"

iso8601_utc_now() {
    date -u '+%Y-%m-%dT%H:%M:%SZ'
}

now_ms() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import time; print(int(time.time() * 1000))'
    else
        printf '%s000\n' "$(date +%s)"
    fi
}

mkdir -p "$(dirname "$LOG")"
mkdir -p "$ARTIFACTS"
mkdir -p "$TEST_OUTPUT_DIR"
: > "$RESULTS_JSONL"
: > "$COMMANDS_LOG"

USE_RCH=0
if command -v "$RCH_BIN" >/dev/null 2>&1; then
    USE_RCH=1
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    USE_RCH=0
else
    echo "Required rch binary not found: $RCH_BIN (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true for local execution)" >&2
    exit 2
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "Required jq binary not found" >&2
    exit 127
fi

echo "=== TEE Attestation Test ==="
echo "Timestamp: $TIMESTAMP"
echo "Artifacts directory: $ARTIFACTS"
echo "Log file: $LOG"
echo "RCH target dir: $CARGO_TARGET_DIR"

jq -n \
    --arg suite "tee_attestation" \
    --arg started "$(iso8601_utc_now)" \
    --arg timestamp "$TIMESTAMP" \
    --arg rch_bin "$RCH_BIN" \
    --arg cargo_target_dir "$CARGO_TARGET_DIR" \
    '{
      suite: $suite,
      started: $started,
      timestamp: $timestamp,
      rch_bin: $rch_bin,
      cargo_target_dir: $cargo_target_dir
    }' >> "$LOG"

echo "=== RCH direct-Cargo TEE attestation regressions ==="
output_file="$TEST_OUTPUT_DIR/tee_attestation_batch.log"
: > "$output_file"
batch_exit=0
fallback_detected=false
start_time=$(now_ms)

run_tee_cargo_step() {
    local step_name="$1"
    shift
    local step_log="$TEST_OUTPUT_DIR/${step_name}.log"
    local step_rc=0

    if [[ "$USE_RCH" -eq 1 ]]; then
        printf '[%s] rch exec --require-remote -- env RUSTUP_TOOLCHAIN=%q CARGO_INCREMENTAL=%q CARGO_BUILD_JOBS=%q CARGO_PROFILE_DEV_DEBUG=%q CARGO_PROFILE_TEST_DEBUG=%q CARGO_TARGET_DIR=%q cargo %s\n' \
            "$(iso8601_utc_now)" "$RUSTUP_TOOLCHAIN" "$CARGO_INCREMENTAL" "$CARGO_BUILD_JOBS" "$CARGO_PROFILE_DEV_DEBUG" "$CARGO_PROFILE_TEST_DEBUG" "$CARGO_TARGET_DIR" "$*" >> "$COMMANDS_LOG"
        if timeout "$RCH_TIMEOUT_SECONDS" "$RCH_BIN" exec --require-remote -- env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_INCREMENTAL=$CARGO_INCREMENTAL" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_PROFILE_DEV_DEBUG=$CARGO_PROFILE_DEV_DEBUG" \
            "CARGO_PROFILE_TEST_DEBUG=$CARGO_PROFILE_TEST_DEBUG" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            cargo "$@" > "$step_log" 2>&1; then
            step_rc=0
        else
            step_rc=$?
        fi
    else
        printf '[%s] env RUSTUP_TOOLCHAIN=%q CARGO_INCREMENTAL=%q CARGO_BUILD_JOBS=%q CARGO_PROFILE_DEV_DEBUG=%q CARGO_PROFILE_TEST_DEBUG=%q CARGO_TARGET_DIR=%q cargo %s\n' \
            "$(iso8601_utc_now)" "$RUSTUP_TOOLCHAIN" "$CARGO_INCREMENTAL" "$CARGO_BUILD_JOBS" "$CARGO_PROFILE_DEV_DEBUG" "$CARGO_PROFILE_TEST_DEBUG" "$CARGO_TARGET_DIR" "$*" >> "$COMMANDS_LOG" # rch-cargo-allow: local CI / explicit opt-in fallback command log
        if timeout "$RCH_TIMEOUT_SECONDS" env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_INCREMENTAL=$CARGO_INCREMENTAL" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_PROFILE_DEV_DEBUG=$CARGO_PROFILE_DEV_DEBUG" \
            "CARGO_PROFILE_TEST_DEBUG=$CARGO_PROFILE_TEST_DEBUG" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            cargo "$@" > "$step_log" 2>&1; then # rch-cargo-allow: local CI / explicit opt-in fallback
            step_rc=0
        else
            step_rc=$?
        fi
    fi

    tee -a "$output_file" < "$step_log"

    if [[ "$USE_RCH" -eq 1 ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|local execution|executing locally|Dependency preflight blocked remote execution|RCH-E326' "$step_log"; then
        fallback_detected=true
        step_rc=125
    fi
    return "$step_rc"
}

run_tee_cargo_step "tee_lib_tests" \
    test --lib -p frankenengine-engine -- --exact --nocapture \
    tee_attestation_policy::tests::mock_generates_valid_quote \
    tee_attestation_policy::tests::tampered_quote_rejected \
    tee_attestation_policy::tests::correct_platform_in_quote \
    tee_attestation_policy::tests::freshness_check || batch_exit=$?

if [[ "$batch_exit" -eq 0 ]]; then
    run_tee_cargo_step "tee_policy_tests" \
        test -p frankenengine-engine --test tee_attestation_policy -- --exact --nocapture \
        stale_quote_is_rejected_for_standard_impact \
        high_impact_has_stricter_freshness_than_standard || batch_exit=$?
fi

if [[ "$batch_exit" -eq 0 ]]; then
    run_tee_cargo_step "tee_policy_integration_tests" \
        test -p frankenengine-engine --test tee_attestation_policy_integration -- --exact --nocapture \
        evaluate_quote_rejects_fail_closed_source_unavailable || batch_exit=$?
fi

end_time=$(now_ms)
duration_ms=$((end_time - start_time))

jq -n \
    --arg test "tee_attestation_batch" \
    --arg description "Direct rch-wrapped proof for selected mock-provider and policy fail-closed TEE regressions." \
    --arg target "rch-backed direct Cargo test steps (lib + tee_attestation_policy + tee_attestation_policy_integration)" \
    --arg output_file "$output_file" \
    --arg commands_log "$COMMANDS_LOG" \
    --arg timestamp "$(iso8601_utc_now)" \
    --argjson exit_code "$batch_exit" \
    --argjson duration_ms "$duration_ms" \
    --argjson fallback_detected "$fallback_detected" \
    '{
      test: $test,
      description: $description,
      target: $target,
      output_file: $output_file,
      commands_log: $commands_log,
      exit_code: $exit_code,
      duration_ms: $duration_ms,
      fallback_detected: $fallback_detected,
      selected_regressions: [
        "tee_attestation_policy::tests::mock_generates_valid_quote",
        "tee_attestation_policy::tests::tampered_quote_rejected",
        "tee_attestation_policy::tests::correct_platform_in_quote",
        "tee_attestation_policy::tests::freshness_check",
        "tee_attestation_policy::stale_quote_is_rejected_for_standard_impact",
        "tee_attestation_policy::high_impact_has_stricter_freshness_than_standard",
        "tee_attestation_policy_integration::evaluate_quote_rejects_fail_closed_source_unavailable"
      ],
      timestamp: $timestamp
    }' >> "$RESULTS_JSONL"

jq -n \
    --arg test "tee_attestation_batch" \
    --arg status "$([ "$batch_exit" -eq 0 ] && echo pass || echo fail)" \
    --arg timestamp "$(iso8601_utc_now)" \
    --argjson exit_code "$batch_exit" \
    --argjson duration_ms "$duration_ms" \
    --argjson fallback_detected "$fallback_detected" \
    '{
      test: $test,
      status: $status,
      exit_code: $exit_code,
      duration_ms: $duration_ms,
      fallback_detected: $fallback_detected,
      timestamp: $timestamp
    }' >> "$LOG"

total_tests=$(jq -s 'length' "$RESULTS_JSONL")
failed_tests=$(jq -s '[.[] | select(.exit_code != 0)] | length' "$RESULTS_JSONL")
passed_tests=$((total_tests - failed_tests))
success_rate=$(jq -n \
    --argjson passed "$passed_tests" \
    --argjson total "$total_tests" \
    'if $total == 0 then 0 else (($passed * 10000 / $total) | round / 100) end')

echo ""
echo "=== TEE Attestation Test Results ==="
echo "Total test groups: $total_tests"
echo "Passed groups: $passed_tests"
echo "Failed groups: $failed_tests"
echo "Success rate: ${success_rate}%"

jq -s \
    --arg timestamp "$(iso8601_utc_now)" \
    --arg artifacts_location "$ARTIFACTS" \
    --arg log_file "$LOG" \
    --arg commands_log "$COMMANDS_LOG" \
    --arg cargo_target_dir "$CARGO_TARGET_DIR" \
    --argjson total_tests "$total_tests" \
    --argjson passed_tests "$passed_tests" \
    --argjson failed_tests "$failed_tests" \
    --argjson success_rate_percent "$success_rate" \
    '{
      schema_version: "franken-engine.tee-attestation-e2e-summary.v2",
      test_suite: "tee_attestation",
      timestamp: $timestamp,
      execution_summary: {
        total_tests: $total_tests,
        passed_tests: $passed_tests,
        failed_tests: $failed_tests,
        success_rate_percent: $success_rate_percent
      },
      test_results: .,
      artifacts_location: $artifacts_location,
      log_file: $log_file,
      commands_log: $commands_log,
      cargo_target_dir: $cargo_target_dir,
      evidence_limits: {
        provider_kind: "mock",
        authoritative_tee_proof: false,
        fail_closed_for_evidence_gates: true,
        limitation: "MockTeeProvider validates deterministic policy wiring only; it is not hardware TEE attestation."
      }
    }' "$RESULTS_JSONL" > "$ARTIFACTS/test_summary.json"

jq -n \
    --arg timestamp "$(iso8601_utc_now)" \
    --arg summary "$ARTIFACTS/test_summary.json" \
    --arg results "$RESULTS_JSONL" \
    '{
      schema_version: "franken-engine.tee-attestation-verification.v1",
      provider_kind: "mock",
      authoritative: false,
      fail_closed_for_evidence_gates: true,
      evidence_gate_status: "fail_closed_non_authoritative_mock_provider",
      verification_timestamp: $timestamp,
      summary_artifact: $summary,
      results_artifact: $results,
      limitation: "This artifact proves selected TEE policy regressions ran; it does not prove hardware-backed TEE attestation."
    }' > "$ARTIFACTS/tee_verification.json"

jq -n \
    --arg suite "tee_attestation" \
    --arg completed "$(iso8601_utc_now)" \
    --argjson total "$total_tests" \
    --argjson passed "$passed_tests" \
    --argjson failed "$failed_tests" \
    --argjson success_rate "$success_rate" \
    '{
      suite: $suite,
      completed: $completed,
      total: $total,
      passed: $passed,
      failed: $failed,
      success_rate: $success_rate
    }' >> "$LOG"

echo ""
echo "Artifacts generated:"
echo "- Summary: $ARTIFACTS/test_summary.json"
echo "- TEE verification: $ARTIFACTS/tee_verification.json"
echo "- Results JSONL: $RESULTS_JSONL"
echo "- Commands: $COMMANDS_LOG"
echo "- Full log: $LOG"
echo ""

if [ "$fallback_detected" = "true" ]; then
    echo "TEE attestation run refused rch local fallback." >&2
    exit 125
elif [ "$failed_tests" -eq 0 ]; then
    echo "All TEE attestation tests passed."
    echo "Mock-provider evidence marked non-authoritative and fail-closed for evidence gates."
    echo "Artifacts written to: $ARTIFACTS"
    exit 0
else
    echo "$failed_tests test case(s) failed."
    echo "Check logs at: $LOG"
    exit 1
fi
