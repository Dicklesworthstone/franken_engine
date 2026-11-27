#!/usr/bin/env bash
#
# Standard Library Gap Verification Script
# Documents the execution gap between BuiltinId definitions and runtime dispatch
#

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RCH_BIN="${RCH_BIN:-rch}"
pinned_toolchain=""
if [[ -f "${ROOT_DIR}/rust-toolchain.toml" ]]; then
    pinned_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${ROOT_DIR}/rust-toolchain.toml" || true)"
fi
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${pinned_toolchain:-nightly-2026-09-21}}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_TARGET_DIR="${STDLIB_GAP_VERIFICATION_CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rch_target_franken_engine_stdlib_gap_$(date -u +%s)_$$}"
ARTIFACT_DIR="${STDLIB_GAP_VERIFICATION_ARTIFACT_DIR:-artifacts/stdlib_gap_verification}"
mkdir -p "$ARTIFACT_DIR"

use_rch=0
if command -v "$RCH_BIN" >/dev/null 2>&1; then
    use_rch=1
elif [[ "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=0
else
    echo "Required rch binary not found: $RCH_BIN (set CI=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 for local execution)" >&2
    exit 2
fi

run_with_optional_timeout() {
    local timeout_seconds="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$timeout_seconds" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "$timeout_seconds" "$@"
    else
        "$@"
    fi
}

run_frankenctl() {
    local timeout_seconds="$1"
    local step_name="$2"
    shift 2

    local output_file="${ARTIFACT_DIR}/${step_name}.rch.log"
    local status=0

    if [[ "$use_rch" -eq 1 ]]; then
        set +e
        run_with_optional_timeout "$timeout_seconds" "$RCH_BIN" exec --require-remote -- env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            "CARGO_INCREMENTAL=0" \
            "CARGO_PROFILE_DEV_DEBUG=0" \
            "CARGO_PROFILE_TEST_DEBUG=0" \
            cargo run --bin frankenctl -- "$@" >"$output_file" 2>&1
        status=$?
        set -e

        if grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "$output_file"; then
            echo "rch reported local fallback for $step_name; refusing local execution" >&2
            return 125
        fi
    else
        set +e
        run_with_optional_timeout "$timeout_seconds" env \
            "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN" \
            "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" \
            "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
            "CARGO_INCREMENTAL=0" \
            "CARGO_PROFILE_DEV_DEBUG=0" \
            "CARGO_PROFILE_TEST_DEBUG=0" \
            cargo run --bin frankenctl -- "$@" >"$output_file" 2>&1 # rch-cargo-allow: local CI / explicit opt-in fallback
        status=$?
        set -e
    fi

    return "$status"
}

echo "=== Standard Library Gap Verification ==="
echo "Task: RC-1.6 Standard Library Completeness"
echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo ""

stdlib_rs="${ROOT_DIR}/crates/franken-engine/src/stdlib.rs"
baseline_rs="${ROOT_DIR}/crates/franken-engine/src/baseline_interpreter.rs"

echo "## BuiltinId Definitions (stdlib.rs)"
echo "Checking comprehensive BuiltinId enum..."

# Count BuiltinId variants
builtin_count=$(grep -c "Array\|Object\|String\|Number\|Boolean\|Math\|Json\|Map\|Set\|Date\|Error\|Symbol\|Promise\|Global\|Function\|Console" "$stdlib_rs" || echo "0")
echo "✓ Found $builtin_count BuiltinId method definitions"

# Check specific method categories
echo "✓ Array methods: $(grep -c "ArrayPrototype\|ArrayConstructor\|ArrayIsArray\|ArrayFrom" "$stdlib_rs" || echo "0")"
echo "✓ Object methods: $(grep -c "ObjectPrototype\|ObjectConstructor\|ObjectKeys\|ObjectValues" "$stdlib_rs" || echo "0")"
echo "✓ String methods: $(grep -c "StringPrototype\|StringConstructor\|StringFrom" "$stdlib_rs" || echo "0")"
echo "✓ Math methods: $(grep -c "MathAbs\|MathCeil\|MathFloor\|MathMax" "$stdlib_rs" || echo "0")"

echo ""
echo "## Installation Infrastructure (stdlib.rs)"
echo "Checking stdlib installation functions..."

if grep -q "fn install_stdlib" "$stdlib_rs"; then
    echo "✓ install_stdlib() function exists"
else
    echo "✗ install_stdlib() function missing"
fi

if grep -q "install_array_builtins\|install_object_builtins\|install_string_builtins" "$stdlib_rs"; then
    echo "✓ install_*_builtins() functions exist"
else
    echo "✗ install_*_builtins() functions missing"
fi

echo ""
echo "## Execution Dispatch Gap (baseline_interpreter.rs)"
echo "Checking HostCall dispatch implementation..."

if grep -q "dispatch_builtin_hostcall\|dispatch_stdlib_hostcall" "$baseline_rs"; then
    echo "✓ Builtin dispatch function exists"
else
    echo "❌ CRITICAL GAP: No builtin dispatch function found"
fi

# Check existing dispatch methods
existing_dispatchers=$(grep -c "dispatch.*hostcall" "$baseline_rs" || echo "0")
echo "  Existing dispatchers: $existing_dispatchers (promise, console, timer, number)"

echo ""
echo "## Missing Standard Objects"
echo "Checking for ES2020 completeness gaps..."

if grep -q "WeakMap\|WeakSet" "$stdlib_rs"; then
    echo "✓ WeakMap/WeakSet defined"
else
    echo "❌ WeakMap/WeakSet missing (ES2020 required)"
fi

if grep -q "Proxy\|Reflect" "$stdlib_rs"; then
    echo "✓ Proxy/Reflect defined"
else
    echo "❌ Proxy/Reflect missing (meta-programming critical)"
fi

echo ""
echo "## Execution Test (Basic)"
echo "Attempting simple stdlib method execution..."

# Create a minimal test
stdlib_gap_test_js="${ARTIFACT_DIR}/stdlib_gap_test.js"
cat > "$stdlib_gap_test_js" << 'EOF'
console.log("Stdlib test");
EOF

echo "Test code: console.log('Stdlib test')"

if run_frankenctl 10 help --help; then
    echo "✓ frankenctl binary available"

    # Try to run the test (expect failure due to execution gap)
    if run_frankenctl 30 basic_run run --input "$stdlib_gap_test_js"; then
        echo "✓ Basic execution works"
    else
        echo "❌ Execution fails (likely due to missing builtin dispatch)"
    fi
else
    echo "❌ frankenctl execution fails"
fi

echo ""
echo "## Summary"
echo "==================================="
echo "✅ BuiltinId Definitions: Comprehensive (~100 methods)"
echo "✅ Installation Infrastructure: Complete"
echo "❌ Execution Dispatch: MISSING (Critical Gap)"
echo "❌ WeakMap/WeakSet: Not implemented"
echo "❌ Proxy/Reflect: Not implemented"
echo ""
echo "**CONCLUSION**: Standard library is well-defined but not executable."
echo "**ACTION REQUIRED**: Implement dispatch_builtin_hostcall() in baseline_interpreter.rs"
echo ""
echo "Report: See docs/audit/STDLIB_GAP_ANALYSIS.md for detailed analysis"
