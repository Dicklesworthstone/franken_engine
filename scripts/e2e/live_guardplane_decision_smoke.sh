#!/usr/bin/env bash
set -euo pipefail

# Live guardplane decision example smoke test.
#
# This script demonstrates the FrankenEngine's probabilistic guardplane
# computing posteriors and expected-loss decisions on synthetic data.

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root_dir"

bead_id="bd-1ypps"
component="live_guardplane_decision_example"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
output_dir="artifacts/guardplane_decision_example/${timestamp}"
target_dir="${CARGO_TARGET_DIR:-$root_dir/target/smoke_guardplane}"

echo "🚀 Live Guardplane Decision Example Smoke Test"
echo "   Bead: $bead_id"
echo "   Component: $component"
echo "   Output: $output_dir"

mkdir -p "$output_dir"

# Build the example via rch when available, falling back to local cargo only on
# hosted GitHub Actions runners or when FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 is
# explicitly set (fail closed with exit 2 otherwise). The example target is
# registered under `frankenengine-engine` (Cargo.toml `[[example]]`).
toolchain_from_file=""
if [[ -f "${root_dir}/rust-toolchain.toml" ]]; then
    toolchain_from_file="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml")"
fi
rustup_toolchain="${RUSTUP_TOOLCHAIN:-${toolchain_from_file:-nightly-2026-09-21}}"
cargo_incremental="${CARGO_INCREMENTAL:-0}"
cargo_build_jobs="${CARGO_BUILD_JOBS:-1}"
rch_bin="${RCH_BIN:-rch}"

echo "📦 Building live guardplane decision example..."
cargo_args=(
    env
    "RUSTUP_TOOLCHAIN=${rustup_toolchain}"
    "CARGO_TARGET_DIR=${target_dir}"
    "CARGO_INCREMENTAL=${cargo_incremental}"
    "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}"
    "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}"
    "CARGO_PROFILE_RELEASE_DEBUG=${CARGO_PROFILE_RELEASE_DEBUG:-0}"
    "CARGO_BUILD_JOBS=${cargo_build_jobs}"
    cargo build -p frankenengine-engine --no-default-features --example live_guardplane_decision_example --release # rch-cargo-allow: wrapped by rch exec unless GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1
)
if command -v "$rch_bin" >/dev/null 2>&1; then
    build_log="$output_dir/build.log"
    build_status=0
    set +e
    RCH_ENV_ALLOWLIST="${RCH_ENV_ALLOWLIST:-CARGO_TARGET_DIR,RUSTUP_TOOLCHAIN,CARGO_INCREMENTAL,CARGO_BUILD_JOBS}" \
        "$rch_bin" exec --require-remote -- "${cargo_args[@]}" >"$build_log" 2>&1
    build_status=$?
    set -e
    cat "$build_log"
    if grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "$build_log"; then
        echo "ERROR: rch reported local fallback; refusing local execution" >&2
        exit 125
    fi
    if [[ "$build_status" -ne 0 ]]; then
        exit "$build_status"
    fi
elif [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    "${cargo_args[@]}"
else
    echo "rch is required for live guardplane decision smoke builds (set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1 or run under GITHUB_ACTIONS=true for local execution)" >&2
    exit 2
fi

# Run the example and capture output
echo "🔍 Running guardplane decision analysis..."
# Capture the example's real exit status (bd-9vouw.9): `$(... || true)` followed
# by `$?` always read 0, so a crashing example passed on string matches alone.
example_exit_code=0
example_output="$("$target_dir/release/examples/live_guardplane_decision_example" 2>&1)" \
    || example_exit_code=$?

echo "📊 Example output:"
echo "$example_output"

if [[ $example_exit_code -eq 0 ]]; then
    echo "✅ Example completed successfully"
else
    echo "❌ Example failed with exit code: $example_exit_code"
    exit 1
fi

# Verify expected outputs in the example output
expected_outputs=(
    "FrankenEngine Live Guardplane Decision Example"
    "Example 1: Suspicious Extension Analysis"
    "Example 2: Benign Extension Analysis"
    "Example 3: Live ExecutionOrchestrator Guardplane JS Execution"
    "GUARDPLANE_LIVE_ORCHESTRATOR_VERDICT"
    "Guardplane decision proof artifacts generated"
    "Live guardplane decision examples completed successfully"
)

for expected in "${expected_outputs[@]}"; do
    if echo "$example_output" | grep -q "$expected"; then
        echo "✓ Found expected output: '$expected'"
    else
        echo "✗ Missing expected output: '$expected'"
        exit 1
    fi
done

# Check if proof artifacts were generated in expected locations.
# The example writes bundle-relative dirs under `tmp/` (gitignored) from the
# repo root it is run in (`cd "$root_dir"` above), so resolve them there rather
# than the system `/tmp`.
suspicious_artifacts="${root_dir}/tmp/guardplane_example_suspicious"
benign_artifacts="${root_dir}/tmp/guardplane_example_benign"

for artifacts_dir in "$suspicious_artifacts" "$benign_artifacts"; do
    if [[ -d "$artifacts_dir" ]]; then
        echo "✓ Found artifacts directory: $artifacts_dir"

        # Check for required files
        required_files=(
            "manifest.json"
            "report.json"
            "report.md"
            "events.jsonl"
            "commands.txt"
        )

        for file in "${required_files[@]}"; do
            if [[ -f "$artifacts_dir/$file" ]]; then
                echo "  ✓ Found artifact: $file"
            else
                echo "  ✗ Missing artifact: $file"
                exit 1
            fi
        done

        # Validate JSON structure
        if jq empty < "$artifacts_dir/manifest.json" 2>/dev/null; then
            echo "  ✓ manifest.json is valid JSON"
        else
            echo "  ✗ manifest.json is invalid JSON"
            exit 1
        fi

        if jq empty < "$artifacts_dir/report.json" 2>/dev/null; then
            echo "  ✓ report.json is valid JSON"
        else
            echo "  ✗ report.json is invalid JSON"
            exit 1
        fi

        # Check manifest content
        bead_id_actual="$(jq -r '.bead_id // empty' < "$artifacts_dir/manifest.json")"
        if [[ "$bead_id_actual" == "$bead_id" ]]; then
            echo "  ✓ Manifest has correct bead ID: $bead_id"
        else
            echo "  ✗ Manifest bead ID mismatch. Expected: $bead_id, Got: $bead_id_actual"
            exit 1
        fi

        component_actual="$(jq -r '.component // empty' < "$artifacts_dir/manifest.json")"
        if [[ "$component_actual" == "$component" ]]; then
            echo "  ✓ Manifest has correct component: $component"
        else
            echo "  ✗ Manifest component mismatch. Expected: $component, Got: $component_actual"
            exit 1
        fi
    else
        echo "✗ Missing artifacts directory: $artifacts_dir"
        exit 1
    fi
done

# Validate live ExecutionOrchestrator guardplane proof artifact (bd-9vouw.9 / FE-CLAIM-002)
live_verdict_json="$(printf '%s\n' "$example_output" | sed -n 's/^GUARDPLANE_LIVE_ORCHESTRATOR_VERDICT //p' | tail -n 1)"
if [[ -z "$live_verdict_json" ]] || ! jq -e '
    .suspicious_action != "allow"
    and .suspicious_guardplane_decisions > 0
    and .benign_action == "allow"
    and .benign_execution_value == "42"
    and .benign_instructions_executed > 0
' <<<"$live_verdict_json" >/dev/null; then
    echo "✗ Invalid or missing GUARDPLANE_LIVE_ORCHESTRATOR_VERDICT payload: $live_verdict_json"
    exit 1
fi
echo "✓ Live ExecutionOrchestrator guardplane verdict validated: $live_verdict_json"

live_orch_dir="${root_dir}/tmp/guardplane_example_live_orchestrator"
live_orch_proof="${live_orch_dir}/live_orchestrator_guardplane_proof.json"
if [[ ! -f "$live_orch_proof" ]]; then
    echo "✗ Missing live orchestrator guardplane proof: $live_orch_proof"
    exit 1
fi
if ! jq -e '
    .suspicious_js.containment_action != "allow"
    and .suspicious_js.guardplane_hook_enabled == true
    and .suspicious_js.guardplane_decision_count > 0
    and .suspicious_js.evidence_entry_count > 0
    and .benign_js.containment_action == "allow"
    and .benign_js.execution_value == "42"
    and .benign_js.instructions_executed > 0
' "$live_orch_proof" >/dev/null; then
    echo "✗ Live orchestrator guardplane proof failed invariant validation: $live_orch_proof"
    exit 1
fi
if ! "$target_dir/release/examples/live_guardplane_decision_example" verify "$live_orch_dir" >/dev/null; then
    echo "✗ Disk-only CLI re-verification failed for: $live_orch_dir"
    exit 1
fi
echo "✓ Live ExecutionOrchestrator guardplane proof re-verified from disk: $live_orch_proof"

# Generate summary report
cat > "$output_dir/smoke_test_summary.json" <<EOF
{
  "bead_id": "$bead_id",
  "component": "$component",
  "smoke_test_status": "passed",
  "example_exit_code": $example_exit_code,
  "artifacts_validated": 3,
  "generated_at_utc": "$timestamp"
}
EOF

echo "📋 Summary report: $output_dir/smoke_test_summary.json"
echo "✅ Live guardplane decision example smoke test PASSED"
echo "   Both suspicious and benign extension examples executed successfully"
echo "   All required proof artifacts generated and validated"
