#!/usr/bin/env bash
set -euo pipefail

# Live Revocation-First Execution Gate Verifier (RC-1210-7 / jjbob.13).
# Delegates to the live engine revocation-first gate runner (real Ed25519
# publication + revocation receipts and fail-closed post-revocation denial)
# instead of validating static JSON placeholders.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"
cd "${repo_root}"

echo "Running live revocation-first execution gate verification (live_revocation_first_gate_example)..."
exec "${repo_root}/scripts/run_live_revocation_first_gate_example.sh" ci
