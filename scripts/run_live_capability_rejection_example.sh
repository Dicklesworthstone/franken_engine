#!/usr/bin/env bash
set -euo pipefail

# Live capability and ambient-authority rejection example runner
# Generates proof artifacts for bd-1bao8

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/.." && pwd)"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${repo_root}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
rch_bin="${RCH_BIN:-rch}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
target_dir="${CARGO_TARGET_DIR:-${repo_root}/target_rch_live_capability_rejection}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
artifact_dir="${repo_root}/artifacts/live_capability_rejection_example/${timestamp}"

example_id="bd-1bao8-capability-rejection"
component="live_capability_rejection_example"
schema_version="franken-engine.capability-rejection-example.v1"

if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required for live capability rejection summary generation" >&2
    exit 2
fi

use_local_ci_runner=false
if ! command -v "${rch_bin}" >/dev/null 2>&1; then
    if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
        use_local_ci_runner=true
    else
        echo "rch is required for live capability rejection Cargo commands (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 only in CI)" >&2
        exit 2
    fi
fi

run_rch() {
    local -a timeout_prefix=()
    if command -v timeout >/dev/null 2>&1; then
        timeout_prefix=(timeout "${rch_timeout_seconds}")
    fi
    if [[ "${use_local_ci_runner}" == true ]]; then
        env -u CARGO_ENCODED_RUSTFLAGS \
            "${timeout_prefix[@]}" \
            env "RUSTUP_TOOLCHAIN=${toolchain}" \
            "CARGO_TARGET_DIR=${target_dir}" \
            "CARGO_INCREMENTAL=0" \
            "CARGO_PROFILE_DEV_DEBUG=0" \
            "CARGO_PROFILE_TEST_DEBUG=0" \
            "$@"
    else
        env -u CARGO_ENCODED_RUSTFLAGS \
            "${timeout_prefix[@]}" \
            "${rch_bin}" exec --require-remote -- \
            env -u CARGO_ENCODED_RUSTFLAGS \
            "RUSTUP_TOOLCHAIN=${toolchain}" \
            "CARGO_TARGET_DIR=${target_dir}" \
            "CARGO_INCREMENTAL=0" \
            "CARGO_PROFILE_DEV_DEBUG=0" \
            "CARGO_PROFILE_TEST_DEBUG=0" \
            "$@"
    fi
}

mkdir -p "${artifact_dir}"
cd "${repo_root}"

echo "Running live capability rejection integration tests..."

integration_status=0
if run_rch cargo test -p frankenengine-engine --no-default-features --test live_capability_rejection_integration -- --nocapture > "${artifact_dir}/test_output.log" 2>&1; then # rch-cargo-allow: executed via run_rch -> rch exec --require-remote (CI fallback only when GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)
    echo "✅ Capability rejection integration tests passed"
else
    integration_status=$?
    echo "❌ Capability rejection integration tests failed (exit ${integration_status}) - see ${artifact_dir}/test_output.log"
fi

echo "Running additional capability enforcement validation..."

lib_status=0
if run_rch cargo test -p frankenengine-engine --no-default-features --lib capability > "${artifact_dir}/capability_tests.log" 2>&1; then # rch-cargo-allow: executed via run_rch -> rch exec --require-remote (CI fallback only when GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)
    echo "✅ All capability unit tests passed"
else
    lib_status=$?
    echo "❌ Capability unit tests failed (exit ${lib_status}) - see ${artifact_dir}/capability_tests.log"
fi

integration_verdict="failed"
if [[ "${integration_status}" -eq 0 ]]; then
    integration_verdict="verified"
fi

generated_at_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
jq -n \
    --arg schema_version "${schema_version}" \
    --arg example_id "${example_id}" \
    --arg component "${component}" \
    --arg timestamp "${timestamp}" \
    --arg toolchain "${toolchain}" \
    --arg verdict "${integration_verdict}" \
    --arg generated_at_utc "${generated_at_utc}" \
    --argjson integration_status "${integration_status}" \
    --argjson lib_status "${lib_status}" \
    '{
      schema_version: $schema_version,
      example_id: $example_id,
      component: $component,
      test_suite: "live_capability_rejection_integration",
      toolchain: $toolchain,
      execution_timestamp: $timestamp,
      steps: {
        integration_tests: {log: "test_output.log", exit_status: $integration_status},
        capability_lib_tests: {log: "capability_tests.log", exit_status: $lib_status}
      },
      results: {
        proof_artifacts_generated: ($integration_status == 0),
        ambient_authority_rejection: $verdict,
        declared_capability_allowed: $verdict,
        policy_discrimination: $verdict
      },
      passed: ($integration_status == 0 and $lib_status == 0),
      evidence_files: [
        "test_output.log",
        "capability_tests.log",
        "summary_report.json"
      ],
      generated_at_utc: $generated_at_utc
    }' > "${artifact_dir}/summary_report.json"

echo ""
echo "📁 Artifact directory: ${artifact_dir}"
echo "📊 Summary report: ${artifact_dir}/summary_report.json"

# Copy proof artifacts generated by live_capability_rejection_integration if present locally
if [[ "${integration_status}" -eq 0 && -d "/tmp/capability_rejection_artifacts" ]]; then
    echo "📄 Copying generated proof artifacts..."
    cp -r /tmp/capability_rejection_artifacts/* "${artifact_dir}/" || true
fi

if [[ "${integration_status}" -ne 0 || "${lib_status}" -ne 0 ]]; then
    echo "❌ Live capability rejection example failed (integration=${integration_status}, lib=${lib_status})" >&2
    exit 1
fi

echo ""
echo "🔒 Live capability and ambient-authority rejection demonstrated successfully"
