#!/usr/bin/env bash
set -euo pipefail

# Live IFC/declassification runner (bd-dpfvh): runs the IFC integration tests
# and the live example verifier, records each step's real exit status, and
# fails if any step failed.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/.." && pwd)"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${repo_root}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
rch_bin="${RCH_BIN:-rch}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
target_dir="${CARGO_TARGET_DIR:-${repo_root}/target_rch_live_ifc_declassification}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
artifact_dir="${repo_root}/artifacts/live_ifc_declassification_runner/${timestamp}"

if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required for live IFC/declassification summary generation" >&2
    exit 2
fi

use_local_ci_runner=false
if ! command -v "${rch_bin}" >/dev/null 2>&1; then
    if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
        use_local_ci_runner=true
    else
        echo "rch is required for live IFC/declassification Cargo commands (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 only in CI)" >&2
        exit 2
    fi
fi

run_rch() {
    local -a timeout_prefix=()
    if command -v timeout >/dev/null 2>&1; then
        timeout_prefix=(timeout "${rch_timeout_seconds}")
    fi
    if [[ "${use_local_ci_runner}" == true ]]; then
        "${timeout_prefix[@]}" env \
            "RUSTUP_TOOLCHAIN=${toolchain}" \
            "CARGO_TARGET_DIR=${target_dir}" \
            "CARGO_INCREMENTAL=0" \
            "CARGO_PROFILE_DEV_DEBUG=0" \
            "CARGO_PROFILE_TEST_DEBUG=0" \
            "$@"
    else
        "${timeout_prefix[@]}" "${rch_bin}" exec --require-remote -- env \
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

run_step() {
    local name="$1" log="$2"
    shift 2
    echo "Running ${name}..."
    local status=0
    "$@" > "${artifact_dir}/${log}" 2>&1 || status=$?
    if [[ ${status} -eq 0 ]]; then
        echo "✅ ${name} passed"
    else
        echo "❌ ${name} failed (exit ${status}) - see ${artifact_dir}/${log}"
    fi
    return "${status}"
}

integration_status=0
run_step "IFC declassification integration tests" integration_tests.log \
    run_rch cargo test -p frankenengine-engine --no-default-features \
    --test live_ifc_declassification_integration \
    --test live_ifc_declassification_runtime_integration || integration_status=$? # rch-cargo-allow: executed via run_step -> run_rch -> rch exec --require-remote

lib_status=0
run_step "IFC library unit tests" ifc_lib_tests.log \
    run_rch cargo test -p frankenengine-engine --no-default-features --lib ifc || lib_status=$? # rch-cargo-allow: executed via run_step -> run_rch -> rch exec --require-remote

example_status=0
run_step "live example verification" example_output.log \
    "${repo_root}/examples/22_live_ifc_declassification/verify.sh" || example_status=$?

jq -n \
    --arg timestamp "${timestamp}" \
    --argjson integration_status "${integration_status}" \
    --argjson lib_status "${lib_status}" \
    --argjson example_status "${example_status}" \
    '{
      schema_version: "franken-engine.ifc-declassification-runner.v2",
      bead_id: "bd-dpfvh",
      execution_timestamp: $timestamp,
      steps: {
        integration_tests: {log: "integration_tests.log", exit_status: $integration_status},
        ifc_lib_tests: {log: "ifc_lib_tests.log", exit_status: $lib_status},
        example_verification: {log: "example_output.log", exit_status: $example_status}
      },
      passed: ($integration_status == 0 and $lib_status == 0 and $example_status == 0)
    }' > "${artifact_dir}/summary_report.json"

echo "📁 Artifact directory: ${artifact_dir}"
if [[ ${integration_status} -ne 0 || ${lib_status} -ne 0 || ${example_status} -ne 0 ]]; then
    exit 1
fi
echo "✅ Live IFC/declassification runner passed"
