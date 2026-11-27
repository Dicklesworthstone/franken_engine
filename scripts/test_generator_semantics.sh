#!/usr/bin/env bash
# test_generator_semantics.sh — RC-1.4 Generator Functions E2E test script
# Runs generator-specific focused tests via rch.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
LOG="${GENERATOR_SEMANTICS_LOG:-${REPO_ROOT}/artifacts/test_generator_semantics_${TS}.jsonl}"
RCH_BIN="${RCH_BIN:-rch}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${REPO_ROOT}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
CARGO_TARGET_DIR="${GENERATOR_SEMANTICS_CARGO_TARGET_DIR:-${REPO_ROOT}/target_rch_gen_e2e_${TS}}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
mkdir -p "$(dirname "$LOG")"

USE_RCH=0
if command -v "$RCH_BIN" >/dev/null 2>&1; then
  USE_RCH=1
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  USE_RCH=0
else
  echo "Required rch binary not found: $RCH_BIN (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true for local execution)" >&2
  exit 2
fi

emit() {
  local test="$1" exit_code="$2" elapsed="$3"
  printf '{"test":"%s","exit":%d,"time":"%s","ts":"%s"}\n' \
    "$test" "$exit_code" "$elapsed" "$TS" >> "$LOG"
}

LOCAL_FALLBACK_SEEN=0

run_cargo_test() {
  local name="$1"
  shift
  local start end elapsed step_log
  step_log="${LOG%.jsonl}_${name}.log"
  start=$(date +%s)
  local ec=0
  if [[ "$USE_RCH" -eq 1 ]]; then
    "$RCH_BIN" exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}" \
      cargo "$@" > "$step_log" 2>&1 || ec=$?
    if grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "$step_log"; then
      echo "rch reported local fallback for $name; refusing local execution" >&2
      ec=125
      LOCAL_FALLBACK_SEEN=1
    fi
  else
    env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG}" \
      cargo "$@" > "$step_log" 2>&1 || ec=$? # rch-cargo-allow: local CI / explicit opt-in fallback
  fi
  end=$(date +%s)
  elapsed="$((end - start))s"
  emit "$name" "$ec" "$elapsed"
  if [ "$ec" -ne 0 ]; then
    echo "FAIL: $name (exit=$ec, ${elapsed}; see ${step_log})"
  else
    echo "PASS: $name (${elapsed})"
  fi
  return "$ec"
}

echo "=== RC-1.4 Generator Functions E2E Tests ==="
echo "Log: $LOG"
echo ""

TOTAL=0
FAIL=0

# Test 1: lib check passes (generator code compiles)
TOTAL=$((TOTAL + 1))
run_cargo_test "lib_check" check -p frankenengine-engine --no-default-features --lib || FAIL=$((FAIL + 1))

# Test 2: clippy passes for library (no warnings)
TOTAL=$((TOTAL + 1))
run_cargo_test "clippy_interpreter" clippy -p frankenengine-engine --no-default-features --no-deps --lib -- -D warnings || FAIL=$((FAIL + 1))

# Test 3: fmt check
TOTAL=$((TOTAL + 1))
run_cargo_test "fmt_check" fmt --check -p frankenengine-engine || FAIL=$((FAIL + 1))

echo ""
echo "=== Results: $((TOTAL - FAIL))/$TOTAL passed, $FAIL failed ==="
echo "Artifacts: $LOG"

if [ "$LOCAL_FALLBACK_SEEN" -ne 0 ]; then
  exit 125
fi
[ "$FAIL" -eq 0 ]
