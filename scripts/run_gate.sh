#!/usr/bin/env bash
# Parameterized gate runner using gates.toml configuration
# Usage: ./run_gate.sh <gate_name> [mode]

set -euo pipefail

GATE_NAME="${1:-}"
MODE="${2:-ci}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/gates.toml"
DEFAULT_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${REPO_ROOT}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${DEFAULT_TOOLCHAIN:-nightly-2026-09-21}}"
RCH_BIN="${RCH_BIN:-rch}"

if [[ -z "${GATE_NAME}" ]]; then
    echo "Usage: $0 <gate_name> [mode]" >&2
    echo "Available gates:" >&2
    grep '^\[gates\.' "${CONFIG_FILE}" | sed 's/\[gates\.//;s/\]//' | sort >&2
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "Error: jq is required for run_gate.sh manifest generation" >&2
    exit 2
fi

# Parse gate config from TOML (basic parsing)
GATE_SECTION="[gates.${GATE_NAME}]"
if ! grep -Fqx "${GATE_SECTION}" "${CONFIG_FILE}"; then
    echo "Error: Gate '${GATE_NAME}' not found in configuration" >&2
    exit 1
fi

# Extract configuration values using awk
extract_config() {
    local key="$1"
    local default="$2"
    local value
    value="$(awk -v sec="${GATE_SECTION}" -v key="${key}" '
        $0 == sec { in_sec = 1; next }
        /^\[/ { in_sec = 0 }
        in_sec && index($0, key " = ") == 1 {
            sub("^" key " = \"", "")
            sub("\"$", "")
            print
            exit
        }
    ' "${CONFIG_FILE}")"
    echo "${value:-${default}}"
}

extract_bool() {
    local key="$1"
    local default="$2"
    local value
    value="$(awk -v sec="${GATE_SECTION}" -v key="${key}" '
        $0 == sec { in_sec = 1; next }
        /^\[/ { in_sec = 0 }
        in_sec && index($0, key " = ") == 1 {
            sub("^" key " = ", "")
            print
            exit
        }
    ' "${CONFIG_FILE}")"
    echo "${value:-${default}}"
}

extract_int() {
    local key="$1"
    local default="$2"
    local value
    value="$(awk -v sec="${GATE_SECTION}" -v key="${key}" '
        $0 == sec { in_sec = 1; next }
        /^\[/ { in_sec = 0 }
        in_sec && index($0, key " = ") == 1 {
            sub("^" key " = ", "")
            print
            exit
        }
    ' "${CONFIG_FILE}")"
    echo "${value:-${default}}"
}

# Read gate configuration
ARTIFACT_ROOT="$(extract_config "artifact_root" "artifacts/${GATE_NAME}")"
CARGO_COMMAND="$(extract_config "cargo_command" "cargo test -p frankenengine-engine --lib ${GATE_NAME}")" # rch-cargo-allow: default config string executed via RCH below
NEEDS_RCH="$(extract_bool "needs_rch" "true")"
RCH_TIMEOUT="$(extract_int "rch_timeout_seconds" "900")"
ENV_BOOTSTRAP="$(extract_config "env_bootstrap" "")"
INPUT_FIXTURE="$(extract_config "input_fixture" "")"
GENERATES_GATE_RESULT="$(extract_bool "generates_gate_result" "false")"
GENERATES_MANIFEST="$(extract_bool "generates_manifest" "false")"

# Read global defaults
DEFAULT_TARGET_DIR_PREFIX="$(awk '
    $0 == "[global]" { in_sec = 1; next }
    /^\[/ { in_sec = 0 }
    in_sec && /^default_target_dir_prefix = / {
        sub(/^default_target_dir_prefix = "/, "")
        sub(/"$/, "")
        print
        exit
    }
' "${CONFIG_FILE}")"
TARGET_DIR_PREFIX="${TARGET_DIR_PREFIX:-${DEFAULT_TARGET_DIR_PREFIX:-${REPO_ROOT}/target_rch_franken_engine}}"
TARGET_DIR="${CARGO_TARGET_DIR:-${TARGET_DIR_PREFIX}_${GATE_NAME}}"

# Fail closed before creating artifact directories if rch is required and absent outside CI
USE_LOCAL_CI_RUNNER=false
if [[ "${NEEDS_RCH}" == "true" ]]; then
    if ! command -v "${RCH_BIN}" >/dev/null 2>&1; then
        if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
            USE_LOCAL_CI_RUNNER=true
        else
            echo "Error: rch is required for gate '${GATE_NAME}' (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 only in CI)" >&2
            exit 2
        fi
    fi
fi

if [[ "${ARTIFACT_ROOT}" == /* ]]; then
    ARTIFACT_DIR="${ARTIFACT_ROOT}"
else
    ARTIFACT_DIR="${REPO_ROOT}/${ARTIFACT_ROOT}"
fi

echo "Running gate: ${GATE_NAME}"
echo "Mode: ${MODE}"
echo "Artifact root: ${ARTIFACT_DIR}"
echo "Toolchain: ${TOOLCHAIN}"
echo "Needs RCH: ${NEEDS_RCH}"
echo "RCH timeout: ${RCH_TIMEOUT}s"

# Tokenize Cargo command safely and ensure frankenengine-engine governance tests compile
read -r -a cargo_cmd_parts <<<"${CARGO_COMMAND}"
if [[ "${#cargo_cmd_parts[@]}" -ge 2 && "${cargo_cmd_parts[0]}" == "cargo" ]]; then
    has_features=false
    is_engine_pkg=false
    for token in "${cargo_cmd_parts[@]}"; do
        if [[ "${token}" == "--features" || "${token}" == --features=* ]]; then
            has_features=true
        fi
        if [[ "${token}" == "frankenengine-engine" ]]; then
            is_engine_pkg=true
        fi
    done
    if [[ "${is_engine_pkg}" == true && "${has_features}" == false ]]; then
        cargo_cmd_parts=(
            "${cargo_cmd_parts[0]}"
            "${cargo_cmd_parts[1]}"
            "--no-default-features"
            "--features"
            "governance-surfaces"
            "${cargo_cmd_parts[@]:2}"
        )
    fi
fi

# Create artifact directory while keeping Cargo cwd at REPO_ROOT
mkdir -p "${ARTIFACT_DIR}/step_logs" "${ARTIFACT_DIR}/rch_step_logs"
cd "${REPO_ROOT}"

# Initialize run manifest
jq -n \
    --arg gate_name "${GATE_NAME}" \
    --arg mode "${MODE}" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg artifact_root "${ARTIFACT_ROOT}" \
    --arg toolchain "${TOOLCHAIN}" \
    --arg cargo_command "${cargo_cmd_parts[*]}" \
    --argjson needs_rch "${NEEDS_RCH}" \
    --argjson generates_manifest "${GENERATES_MANIFEST}" \
    --argjson rch_timeout_seconds "${RCH_TIMEOUT}" \
    '{
      gate_name: $gate_name,
      mode: $mode,
      timestamp: $timestamp,
      artifact_root: $artifact_root,
      toolchain: $toolchain,
      cargo_command: $cargo_command,
      needs_rch: $needs_rch,
      generates_manifest: $generates_manifest,
      rch_timeout_seconds: $rch_timeout_seconds
    }' > "${ARTIFACT_DIR}/run_manifest.json"

# Initialize events log
jq -nc \
    --arg event "gate_start" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg gate_name "${GATE_NAME}" \
    '{event: $event, timestamp: $timestamp, gate_name: $gate_name}' > "${ARTIFACT_DIR}/events.jsonl"

# Initialize commands file
{
    echo "# Gate: ${GATE_NAME}"
    echo "# Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "${ARTIFACT_DIR}/commands.txt"

# Run environment bootstrap if specified
if [[ -n "${ENV_BOOTSTRAP}" ]]; then
    bootstrap_path=""
    if [[ -f "${REPO_ROOT}/${ENV_BOOTSTRAP}" ]]; then
        bootstrap_path="${REPO_ROOT}/${ENV_BOOTSTRAP}"
    elif [[ -f "${SCRIPT_DIR}/${ENV_BOOTSTRAP}" ]]; then
        bootstrap_path="${SCRIPT_DIR}/${ENV_BOOTSTRAP}"
    fi
    if [[ -n "${bootstrap_path}" ]]; then
        echo "Running environment bootstrap: ${ENV_BOOTSTRAP}"
        jq -nc \
            --arg event "env_bootstrap_start" \
            --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            --arg script "${ENV_BOOTSTRAP}" \
            '{event: $event, timestamp: $timestamp, script: $script}' >> "${ARTIFACT_DIR}/events.jsonl"

        set +e
        # shellcheck disable=SC1090
        source "${bootstrap_path}"
        bootstrap_exit_code=$?
        set -e

        jq -nc \
            --arg event "env_bootstrap_complete" \
            --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            --argjson exit_code "${bootstrap_exit_code}" \
            '{event: $event, timestamp: $timestamp, exit_code: $exit_code}' >> "${ARTIFACT_DIR}/events.jsonl"
        echo "source ${bootstrap_path} # exit_code: ${bootstrap_exit_code}" >> "${ARTIFACT_DIR}/commands.txt"

        if [[ ${bootstrap_exit_code} -ne 0 ]]; then
            echo "Environment bootstrap failed with exit code ${bootstrap_exit_code}" >&2
            exit "${bootstrap_exit_code}"
        fi
    fi
fi

# Copy input fixture if specified
if [[ -n "${INPUT_FIXTURE}" && -f "${REPO_ROOT}/${INPUT_FIXTURE}" ]]; then
    echo "Copying input fixture: ${INPUT_FIXTURE}"
    cp "${REPO_ROOT}/${INPUT_FIXTURE}" "${ARTIFACT_DIR}/$(basename "${INPUT_FIXTURE}")"
    echo "cp ${REPO_ROOT}/${INPUT_FIXTURE} ${ARTIFACT_DIR}/$(basename "${INPUT_FIXTURE}")" >> "${ARTIFACT_DIR}/commands.txt"
fi

# Execute cargo command from REPO_ROOT
jq -nc \
    --arg event "cargo_start" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg command "${cargo_cmd_parts[*]}" \
    '{event: $event, timestamp: $timestamp, command: $command}' >> "${ARTIFACT_DIR}/events.jsonl"

timeout_prefix=()
if command -v timeout >/dev/null 2>&1; then
    timeout_prefix=(timeout "${RCH_TIMEOUT}")
fi

set +e
if [[ "${NEEDS_RCH}" == "true" && "${USE_LOCAL_CI_RUNNER}" == false ]]; then
    echo "Executing via RCH (timeout ${RCH_TIMEOUT}s): ${cargo_cmd_parts[*]}"
    echo "${timeout_prefix[*]} ${RCH_BIN} exec --require-remote -- env RUSTUP_TOOLCHAIN=${TOOLCHAIN} CARGO_TARGET_DIR=${TARGET_DIR} CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 ${cargo_cmd_parts[*]}" >> "${ARTIFACT_DIR}/commands.txt"

    "${timeout_prefix[@]}" "${RCH_BIN}" exec --require-remote -- env \
        "RUSTUP_TOOLCHAIN=${TOOLCHAIN}" \
        "CARGO_TARGET_DIR=${TARGET_DIR}" \
        "CARGO_INCREMENTAL=0" \
        "CARGO_PROFILE_DEV_DEBUG=0" \
        "CARGO_PROFILE_TEST_DEBUG=0" \
        "${cargo_cmd_parts[@]}" 2>&1 | tee "${ARTIFACT_DIR}/step_logs/cargo_execution.log"
    cargo_exit_code=${PIPESTATUS[0]}
else
    echo "Executing locally: ${cargo_cmd_parts[*]}"
    echo "env RUSTUP_TOOLCHAIN=${TOOLCHAIN} CARGO_TARGET_DIR=${TARGET_DIR} CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 ${cargo_cmd_parts[*]}" >> "${ARTIFACT_DIR}/commands.txt"

    "${timeout_prefix[@]}" env \
        "RUSTUP_TOOLCHAIN=${TOOLCHAIN}" \
        "CARGO_TARGET_DIR=${TARGET_DIR}" \
        "CARGO_INCREMENTAL=0" \
        "CARGO_PROFILE_DEV_DEBUG=0" \
        "CARGO_PROFILE_TEST_DEBUG=0" \
        "${cargo_cmd_parts[@]}" 2>&1 | tee "${ARTIFACT_DIR}/step_logs/cargo_execution.log"
    cargo_exit_code=${PIPESTATUS[0]}
fi
set -e

jq -nc \
    --arg event "cargo_complete" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --argjson exit_code "${cargo_exit_code}" \
    '{event: $event, timestamp: $timestamp, exit_code: $exit_code}' >> "${ARTIFACT_DIR}/events.jsonl"

# Generate gate result if configured
if [[ "${GENERATES_GATE_RESULT}" == "true" ]]; then
    if [[ ${cargo_exit_code} -eq 0 ]]; then
        verdict="Approved"
    else
        verdict="Rejected"
    fi

    jq -n \
        --arg verdict "${verdict}" \
        --arg gate_id "${GATE_NAME}" \
        --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --argjson exit_code "${cargo_exit_code}" \
        '{
          verdict: $verdict,
          gate_id: $gate_id,
          timestamp: $timestamp,
          exit_code: $exit_code,
          schema_version: "gate-result.v1",
          component: "parameterized_gate_runner"
        }' > "${ARTIFACT_DIR}/gate_result.json"
fi

# Update run manifest with final status
jq --arg exit_code "${cargo_exit_code}" \
   --arg end_time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
   '. + {exit_code: ($exit_code | tonumber), end_timestamp: $end_time}' \
   "${ARTIFACT_DIR}/run_manifest.json" > "${ARTIFACT_DIR}/run_manifest.json.tmp" \
   && mv "${ARTIFACT_DIR}/run_manifest.json.tmp" "${ARTIFACT_DIR}/run_manifest.json"

jq -nc \
    --arg event "gate_complete" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg gate_name "${GATE_NAME}" \
    --argjson exit_code "${cargo_exit_code}" \
    '{event: $event, timestamp: $timestamp, gate_name: $gate_name, exit_code: $exit_code}' >> "${ARTIFACT_DIR}/events.jsonl"

if [[ ${cargo_exit_code} -eq 0 ]]; then
    echo "Gate ${GATE_NAME} completed successfully"
else
    echo "Gate ${GATE_NAME} failed with exit code ${cargo_exit_code}" >&2
    exit "${cargo_exit_code}"
fi