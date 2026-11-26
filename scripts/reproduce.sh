#!/bin/bash
set -euo pipefail

# FrankenEngine Reproducibility Script
# Generates a JSON manifest documenting build environment and verification status
# for reproducible artifact claims per AGENTS.md requirements.

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m' # No Color

# Exit codes
EXIT_SUCCESS=0
EXIT_BUILD_FAIL=1
EXIT_LINT_FAIL=2
EXIT_FORMAT_FAIL=3
EXIT_TEST_FAIL=4

# Global status tracking
OVERALL_STATUS="PASS"
ERROR_DETAILS=""

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1" >&2
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1" >&2
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
    OVERALL_STATUS="FAIL"
    ERROR_DETAILS="$ERROR_DETAILS $1;"
}

# Capture environment
log_info "Capturing toolchain and environment information..."

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

DEFAULT_TOOLCHAIN="nightly-2026-09-21"
if [[ -f "${REPO_ROOT}/rust-toolchain.toml" ]]; then
    PARSED_TOOLCHAIN=$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "${REPO_ROOT}/rust-toolchain.toml" | head -n 1 || true)
    if [[ -n "$PARSED_TOOLCHAIN" ]]; then
        DEFAULT_TOOLCHAIN="$PARSED_TOOLCHAIN"
    fi
fi
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-$DEFAULT_TOOLCHAIN}"
export RUSTUP_TOOLCHAIN

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
RCH_RUN_ID=$(date -u +"%Y%m%dT%H%M%SZ")
RCH_BIN="${RCH_BIN:-rch}"
RCH_ARTIFACTS_DIR="${REPRODUCE_ARTIFACTS_DIR:-artifacts/reproduce/${RCH_RUN_ID}}"
CARGO_TARGET_DIR="${REPRODUCE_CARGO_TARGET_DIR:-${REPO_ROOT}/target_rch_reproduce_${RCH_RUN_ID}}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
mkdir -p "$RCH_ARTIFACTS_DIR"

EXEC_MODE="rch"
if command -v "$RCH_BIN" >/dev/null 2>&1; then
    EXEC_MODE="rch"
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    EXEC_MODE="local"
    log_warn "rch binary not found ($RCH_BIN); using local cargo mode (GITHUB_ACTIONS=${GITHUB_ACTIONS:-false}, FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0})"
else
    log_error "Required rch binary not found: $RCH_BIN (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true for local execution)"
    exit $EXIT_BUILD_FAIL
fi

COMMIT_SHA=$(git rev-parse HEAD)
RUSTC_VERSION=$(rustc --version)
CARGO_VERSION=$(cargo --version)

log_info "Pinned toolchain: $RUSTUP_TOOLCHAIN"
log_info "Rust toolchain: $RUSTC_VERSION"
log_info "Cargo version: $CARGO_VERSION"
log_info "Execution mode: $EXEC_MODE"
log_info "Commit SHA: $COMMIT_SHA"
log_info "Reproduce artifact logs: $RCH_ARTIFACTS_DIR"
log_info "Cargo target dir: $CARGO_TARGET_DIR"

# Initialize status variables
CHECK_STATUS="FAIL"
CHECK_DURATION=0
CLIPPY_STATUS="FAIL"
CLIPPY_DURATION=0
FORMAT_STATUS="FAIL"
FORMAT_DURATION=0
TEST_STATUS="FAIL"
TEST_COUNT=0
TEST_DURATION=0

now_seconds() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import time; print(f"{time.monotonic():.6f}")'
    else
        date +%s
    fi
}

elapsed_seconds() {
    local start_s="$1"
    local end_s="$2"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$start_s" "$end_s" <<'PY'
import sys
delta = max(0.0, float(sys.argv[2]) - float(sys.argv[1]))
print(f"{delta:.6f}")
PY
    else
        awk -v s="$start_s" -v e="$end_s" 'BEGIN { d = e - s; if (d < 0) d = 0; printf "%.6f\n", d }'
    fi
}

# Function to run compiled cargo command (remotely via rch unless explicit CI/local mode) and capture timing.
run_rch_cargo_timed() {
    local log_name="$1"
    local log_path start_time end_time status duration
    shift

    log_path="${RCH_ARTIFACTS_DIR}/${log_name}.log"
    start_time=$(now_seconds)
    if [[ "$EXEC_MODE" == "rch" ]]; then
        if "$RCH_BIN" exec -- env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_INCREMENTAL=$CARGO_INCREMENTAL" \
            "$@" > "$log_path" 2>&1; then
            status=0
        else
            status=$?
        fi

        if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|\[RCH\] local \(|running locally' "$log_path"; then
            log_error "rch reported local fallback for $log_name"
            status=1
        fi
    else
        if env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_INCREMENTAL=$CARGO_INCREMENTAL" \
            "$@" > "$log_path" 2>&1; then
            status=0
        else
            status=$?
        fi
    fi
    end_time=$(now_seconds)

    duration=$(elapsed_seconds "$start_time" "$end_time")
    printf '%s\n' "$duration"
    return "$status"
}

# Function to run rustfmt check directly (rch classifies fmt as non-compilation / never-intercept).
# If a caller supplies a custom RCH_BIN stub for shell protocol testing, route through it without
# applying the remote-fallback check.
run_fmt_check_timed() {
    local log_name="$1"
    local log_path start_time end_time status duration
    shift

    log_path="${RCH_ARTIFACTS_DIR}/${log_name}.log"
    start_time=$(now_seconds)
    if [[ "$EXEC_MODE" == "rch" && "$RCH_BIN" != "rch" ]]; then
        if "$RCH_BIN" exec -- env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_INCREMENTAL=$CARGO_INCREMENTAL" \
            "$@" > "$log_path" 2>&1; then
            status=0
        else
            status=$?
        fi
    else
        if env "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" "$@" > "$log_path" 2>&1; then
            status=0
        else
            status=$?
        fi
    fi
    end_time=$(now_seconds)

    duration=$(elapsed_seconds "$start_time" "$end_time")
    printf '%s\n' "$duration"
    return "$status"
}

# 1. cargo check --all-targets
log_info "Running workspace check (--all-targets)..."
if CHECK_DURATION=$(run_rch_cargo_timed cargo_check_all_targets cargo check --all-targets); then
    CHECK_STATUS="PASS"
    log_info "check gate: PASS (${CHECK_DURATION}s)"
else
    CHECK_STATUS="FAIL"
    log_error "check gate: FAIL (${CHECK_DURATION}s)"
fi

# 2. cargo clippy --all-targets -- -D warnings
log_info "Running workspace clippy (--all-targets -- -D warnings)..."
if CLIPPY_DURATION=$(run_rch_cargo_timed cargo_clippy_all_targets cargo clippy --all-targets -- -D warnings); then
    CLIPPY_STATUS="PASS"
    log_info "clippy gate: PASS (${CLIPPY_DURATION}s)"
else
    CLIPPY_STATUS="FAIL"
    log_error "clippy gate: FAIL (${CLIPPY_DURATION}s)"
fi

# 3. cargo fmt --check
log_info "Running workspace format check (--check)..."
if FORMAT_DURATION=$(run_fmt_check_timed cargo_fmt_check cargo fmt --check); then # rch-cargo-allow: cargo fmt is never-intercepted by rch (non-compilation)
    FORMAT_STATUS="PASS"
    log_info "format gate: PASS (${FORMAT_DURATION}s)"
else
    FORMAT_STATUS="FAIL"
    log_error "format gate: FAIL (${FORMAT_DURATION}s)"
fi

# 4. cargo test --lib --no-run (build tests but don't run for budget)
log_info "Running workspace library test build (--lib --no-run)..."
if TEST_DURATION=$(run_rch_cargo_timed cargo_test_lib_no_run cargo test --lib --no-run); then
    TEST_STATUS="PASS"
    # Parse test count from a separate listing pass.
    TEST_LIST_LOG="${RCH_ARTIFACTS_DIR}/cargo_test_lib_list.log"
    if run_rch_cargo_timed cargo_test_lib_list cargo test --lib -- --list >/dev/null; then
        TEST_COUNT=$(grep -c ": test$" "$TEST_LIST_LOG" || true)
        TEST_COUNT="${TEST_COUNT:-0}"
    else
        log_warn "test listing failed; keeping compiled-test count at 0"
        TEST_COUNT=0
    fi
    log_info "test build gate: PASS (${TEST_DURATION}s, $TEST_COUNT tests compiled)"
else
    TEST_STATUS="FAIL"
    TEST_COUNT=0
    log_error "test build gate: FAIL (${TEST_DURATION}s)"
fi

# Optional: Generate artifact hash for reproducibility
ARTIFACT_HASH=""
shopt -s nullglob
artifact_candidates=("${CARGO_TARGET_DIR}"/debug/deps/libfrankenengine_engine-*.rlib)
shopt -u nullglob
if [[ "${#artifact_candidates[@]}" -gt 0 ]]; then
    ARTIFACT_PATH="${artifact_candidates[0]}"
    if command -v sha256sum >/dev/null 2>&1; then
        ARTIFACT_HASH=$(sha256sum "$ARTIFACT_PATH" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        ARTIFACT_HASH=$(shasum -a 256 "$ARTIFACT_PATH" | awk '{print $1}')
    fi
    if [[ -n "$ARTIFACT_HASH" ]]; then
        log_info "Library artifact hash: $ARTIFACT_HASH"
    fi
else
    log_warn "No library artifact found for hashing under $CARGO_TARGET_DIR"
fi

# Generate JSON manifest
if command -v python3 >/dev/null 2>&1; then
    MANIFEST=$(python3 - \
        "$TIMESTAMP" "$COMMIT_SHA" "$RUSTUP_TOOLCHAIN" "$RUSTC_VERSION" "$CARGO_VERSION" \
        "$EXEC_MODE" "$RCH_ARTIFACTS_DIR" "$CARGO_TARGET_DIR" "$CARGO_BUILD_JOBS" "$CARGO_INCREMENTAL" \
        "$CHECK_STATUS" "$CHECK_DURATION" "$CLIPPY_STATUS" "$CLIPPY_DURATION" \
        "$FORMAT_STATUS" "$FORMAT_DURATION" "$TEST_STATUS" "$TEST_DURATION" "$TEST_COUNT" \
        "$ARTIFACT_HASH" "$OVERALL_STATUS" "$ERROR_DETAILS" <<'PY'
import json
import sys

(
    timestamp, commit_sha, pinned_toolchain, rustc_version, cargo_version,
    exec_mode, artifact_logs, cargo_target_dir, cargo_build_jobs, cargo_incremental,
    check_status, check_duration, clippy_status, clippy_duration,
    format_status, format_duration, test_status, test_duration, test_count,
    artifact_hash, overall_status, error_details,
) = sys.argv[1:]

manifest = {
    "timestamp": timestamp,
    "commit_sha": commit_sha,
    "toolchain": {
        "pinned": pinned_toolchain,
        "rustc": rustc_version,
        "cargo": cargo_version,
    },
    "rch": {
        "execution_mode": exec_mode,
        "artifact_logs": artifact_logs,
        "cargo_target_dir": cargo_target_dir,
        "cargo_build_jobs": int(cargo_build_jobs),
        "cargo_incremental": int(cargo_incremental),
    },
    "verification": {
        "check": {
            "status": check_status,
            "duration_seconds": float(check_duration),
        },
        "clippy": {
            "status": clippy_status,
            "duration_seconds": float(clippy_duration),
        },
        "format": {
            "status": format_status,
            "duration_seconds": float(format_duration),
        },
        "test": {
            "status": "NOT_RUN",
            "executed": False,
            "build_status": test_status,
            "duration_seconds": float(test_duration),
            "compiled_test_count": int(test_count),
            "pass": 0,
            "fail": 0,
        },
    },
    "artifact": {
        "hash": artifact_hash,
    },
    "overall_status": overall_status,
    "error_details": error_details,
}
print(json.dumps(manifest, indent=2))
PY
    )
else
    MANIFEST=$(cat <<EOF
{
  "timestamp": "$TIMESTAMP",
  "commit_sha": "$COMMIT_SHA",
  "toolchain": {
    "pinned": "$RUSTUP_TOOLCHAIN",
    "rustc": "$RUSTC_VERSION",
    "cargo": "$CARGO_VERSION"
  },
  "rch": {
    "execution_mode": "$EXEC_MODE",
    "artifact_logs": "$RCH_ARTIFACTS_DIR",
    "cargo_target_dir": "$CARGO_TARGET_DIR",
    "cargo_build_jobs": $CARGO_BUILD_JOBS,
    "cargo_incremental": $CARGO_INCREMENTAL
  },
  "verification": {
    "check": {
      "status": "$CHECK_STATUS",
      "duration_seconds": $CHECK_DURATION
    },
    "clippy": {
      "status": "$CLIPPY_STATUS",
      "duration_seconds": $CLIPPY_DURATION
    },
    "format": {
      "status": "$FORMAT_STATUS",
      "duration_seconds": $FORMAT_DURATION
    },
    "test": {
      "status": "NOT_RUN",
      "executed": false,
      "build_status": "$TEST_STATUS",
      "duration_seconds": $TEST_DURATION,
      "compiled_test_count": $TEST_COUNT,
      "pass": 0,
      "fail": 0
    }
  },
  "artifact": {
    "hash": "$ARTIFACT_HASH"
  },
  "overall_status": "$OVERALL_STATUS",
  "error_details": "$ERROR_DETAILS"
}
EOF
    )
fi

# Output manifest (to stdout for consumption by other tools)
echo "$MANIFEST"

# Log summary to stderr
log_info "=== REPRODUCIBILITY MANIFEST ==="
log_info "Overall Status: $OVERALL_STATUS"
if [[ "$OVERALL_STATUS" != "PASS" ]]; then
    log_error "Errors: $ERROR_DETAILS"

    # Set appropriate exit code based on failure type
    if [[ "$CHECK_STATUS" != "PASS" ]]; then
        exit $EXIT_BUILD_FAIL
    elif [[ "$CLIPPY_STATUS" != "PASS" ]]; then
        exit $EXIT_LINT_FAIL
    elif [[ "$FORMAT_STATUS" != "PASS" ]]; then
        exit $EXIT_FORMAT_FAIL
    elif [[ "$TEST_STATUS" != "PASS" ]]; then
        exit $EXIT_TEST_FAIL
    fi
    exit 1
fi

log_info "Build, lint, format and test compilation checks passed; unit tests were not executed."
exit $EXIT_SUCCESS
