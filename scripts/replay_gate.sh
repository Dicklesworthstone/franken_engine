#!/usr/bin/env bash
# Gate replay runner for validation
# Usage: ./replay_gate.sh <gate_name>

set -euo pipefail

GATE_NAME="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/gates.toml"

if [[ -z "${GATE_NAME}" ]]; then
    echo "Usage: $0 <gate_name>" >&2
    echo "Available replay gates:" >&2
    grep '^\[gates\.' "${CONFIG_FILE}" | grep -A5 "^\[gates\..*_replay\]$" | grep '^\[gates\.' | sed 's/\[gates\.//;s/\]//' | sort >&2
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "Error: jq is required for replay_gate.sh validation" >&2
    exit 2
fi

# Parse gate config from TOML
GATE_SECTION="[gates.${GATE_NAME}]"
if ! grep -Fqx "${GATE_SECTION}" "${CONFIG_FILE}"; then
    echo "Error: Gate '${GATE_NAME}' not found in configuration" >&2
    exit 1
fi

# Extract configuration values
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

# Check if this is a replay gate
IS_REPLAY="$(extract_bool "is_replay" "false")"
SOURCE_GATE="$(extract_config "replay_source_gate" "")"
ARTIFACT_ROOT="$(extract_config "artifact_root" "")"

if [[ "${IS_REPLAY}" != "true" ]]; then
    echo "Error: ${GATE_NAME} is not a replay gate" >&2
    echo "Use ./run_gate.sh for regular gate execution" >&2
    exit 1
fi

if [[ -z "${SOURCE_GATE}" ]]; then
    echo "Error: ${GATE_NAME} missing replay_source_gate configuration" >&2
    exit 1
fi

echo "Replaying gate: ${GATE_NAME} (source: ${SOURCE_GATE})"

# If no artifact_root specified, derive from source gate
if [[ -z "${ARTIFACT_ROOT}" ]]; then
    SOURCE_SECTION="[gates.${SOURCE_GATE}]"
    ARTIFACT_ROOT="$(awk -v sec="${SOURCE_SECTION}" '
        $0 == sec { in_sec = 1; next }
        /^\[/ { in_sec = 0 }
        in_sec && /^artifact_root = / {
            sub(/^artifact_root = "/, "")
            sub(/"$/, "")
            print
            exit
        }
    ' "${CONFIG_FILE}")"
fi

if [[ -z "${ARTIFACT_ROOT}" ]]; then
    echo "Error: Could not determine artifact root for replay" >&2
    exit 1
fi

if [[ "${ARTIFACT_ROOT}" == /* ]]; then
    ARTIFACT_DIR="${ARTIFACT_ROOT}"
else
    ARTIFACT_DIR="${REPO_ROOT}/${ARTIFACT_ROOT}"
fi

echo "Using artifact root: ${ARTIFACT_DIR}"

if [[ ! -d "${ARTIFACT_DIR}" ]]; then
    echo "Error: Source artifacts not found at ${ARTIFACT_DIR}" >&2
    echo "Run source gate first: ./run_gate.sh ${SOURCE_GATE}" >&2
    exit 1
fi

cd "${ARTIFACT_DIR}"

# Validate core replay artifacts before appending replay events
echo "Validating replay artifacts..."
replay_valid=true
missing_artifacts=()

required_files=(
    "run_manifest.json"
    "events.jsonl"
    "commands.txt"
)

for file in "${required_files[@]}"; do
    if [[ ! -f "${file}" ]]; then
        missing_artifacts+=("${file}")
        replay_valid=false
    fi
done

required_dirs=(
    "step_logs"
)

for dir in "${required_dirs[@]}"; do
    if [[ ! -d "${dir}" ]]; then
        missing_artifacts+=("${dir}/")
        replay_valid=false
    fi
done

if [[ "${replay_valid}" != "true" ]]; then
    echo "Error: Missing replay artifacts:" >&2
    printf '%s\n' "${missing_artifacts[@]}" >&2
    exit 1
fi

# Validate manifest structure
echo "Validating run manifest..."
if ! jq . run_manifest.json > /dev/null 2>&1; then
    echo "Error: run_manifest.json is not valid JSON" >&2
    exit 1
fi

# Validate events log is valid JSONL
echo "Validating events log..."
if ! jq -s . events.jsonl > /dev/null 2>&1; then
    echo "Error: events.jsonl contains invalid JSON" >&2
    exit 1
fi

# Initialize replay start event
jq -nc \
    --arg event "replay_start" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg gate_name "${GATE_NAME}" \
    --arg source_gate "${SOURCE_GATE}" \
    '{event: $event, timestamp: $timestamp, gate_name: $gate_name, source_gate: $source_gate}' >> events.jsonl

# Extract key information from manifest
ORIGINAL_GATE="$(jq -r '.gate_name // "unknown"' run_manifest.json)"
ORIGINAL_TIMESTAMP="$(jq -r '.timestamp // "unknown"' run_manifest.json)"
ORIGINAL_EXIT_CODE="$(jq -r '.exit_code // "null"' run_manifest.json)"

echo "Original gate: ${ORIGINAL_GATE}"
echo "Original timestamp: ${ORIGINAL_TIMESTAMP}"
echo "Original exit code: ${ORIGINAL_EXIT_CODE}"

event_count="$(jq -s 'length' events.jsonl)"
gate_start_events="$(jq -s '[.[] | select(.event == "gate_start")] | length' events.jsonl)"
gate_complete_events="$(jq -s '[.[] | select(.event == "gate_complete")] | length' events.jsonl)"

echo "Events: ${event_count} entries"
echo "Gate start events: ${gate_start_events}"
echo "Gate complete events: ${gate_complete_events}"

if [[ "${gate_start_events}" -eq 0 || "${gate_complete_events}" -eq 0 ]]; then
    echo "Error: events.jsonl missing required gate_start/gate_complete lifecycle events" >&2
    jq -nc \
        --arg event "replay_failed" \
        --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg reason "missing_lifecycle_events" \
        '{event: $event, timestamp: $timestamp, reason: $reason}' >> events.jsonl
    exit 1
fi

# Validate gate result if it exists
if [[ -f "gate_result.json" ]]; then
    echo "Validating gate result..."
    if jq . gate_result.json > /dev/null 2>&1; then
        VERDICT="$(jq -r '.verdict // "unknown"' gate_result.json)"
        echo "Gate result verdict: ${VERDICT}"
    else
        echo "Error: gate_result.json is not valid JSON" >&2
        jq -nc \
            --arg event "replay_failed" \
            --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            --arg reason "invalid_gate_result" \
            '{event: $event, timestamp: $timestamp, reason: $reason}' >> events.jsonl
        exit 1
    fi
fi

# Check step logs
if [[ -f "step_logs/cargo_execution.log" ]]; then
    log_size="$(wc -c < step_logs/cargo_execution.log)"
    echo "Cargo execution log: ${log_size} bytes"
else
    echo "Warning: No cargo execution log found" >&2
fi

if [[ "${ORIGINAL_EXIT_CODE}" != "0" ]]; then
    echo "Error: Source gate did not succeed (original exit_code=${ORIGINAL_EXIT_CODE})" >&2
    jq -nc \
        --arg event "replay_failed" \
        --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg reason "source_gate_failed" \
        --arg original_exit_code "${ORIGINAL_EXIT_CODE}" \
        '{event: $event, timestamp: $timestamp, reason: $reason, original_exit_code: $original_exit_code}' >> events.jsonl
    exit 1
fi

# Generate replay summary
jq -n \
    --arg replay_gate "${GATE_NAME}" \
    --arg source_gate "${SOURCE_GATE}" \
    --arg artifact_root "${ARTIFACT_ROOT}" \
    --arg replay_timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg original_timestamp "${ORIGINAL_TIMESTAMP}" \
    --argjson original_exit_code "${ORIGINAL_EXIT_CODE}" \
    --argjson event_count "${event_count}" \
    '{
      replay_gate: $replay_gate,
      source_gate: $source_gate,
      artifact_root: $artifact_root,
      replay_timestamp: $replay_timestamp,
      original_timestamp: $original_timestamp,
      original_exit_code: $original_exit_code,
      event_count: $event_count,
      validation_status: "passed",
      schema_version: "replay-summary.v1"
    }' > replay_summary.json

jq -nc \
    --arg event "replay_complete" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg gate_name "${GATE_NAME}" \
    --arg validation_status "passed" \
    '{event: $event, timestamp: $timestamp, gate_name: $gate_name, validation_status: $validation_status}' >> events.jsonl

echo "Replay validation successful"
echo "Artifacts validated:"
echo "  - Run manifest: ${ORIGINAL_GATE} (exit code: ${ORIGINAL_EXIT_CODE})"
echo "  - Events: ${event_count} entries"
echo "  - Step logs: available"
echo "  - Replay summary: replay_summary.json"

exit 0