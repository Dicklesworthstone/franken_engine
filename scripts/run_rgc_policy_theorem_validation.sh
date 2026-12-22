#!/usr/bin/env bash
# Test the policy theorem engine: monotone expected-loss selection, the label
# algebra and capability attenuation, each generated from the runtime's tables.
#
# The tests that need Z3 say so and check nothing where it is missing, which may
# be the case on a remote worker. The proofs themselves come from
# scripts/run_track_g_full_proof_bundle.sh, which requires Z3 on this machine.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

run_cargo() {
    if command -v rch >/dev/null 2>&1; then
        rch exec --require-remote -- env CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 "$@"
    elif [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
        "$@"
    else
        echo "ERROR: rch is required for heavy cargo commands" >&2
        exit 2
    fi
}

run_cargo cargo test --locked -p frankenengine-engine --lib policy_theorem_engine -- --nocapture # rch-cargo-allow: delegated to run_cargo
run_cargo cargo test --locked -p frankenengine-engine --test policy_theorem_engine_integration -- --nocapture # rch-cargo-allow: delegated to run_cargo
