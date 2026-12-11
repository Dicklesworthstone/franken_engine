#!/usr/bin/env bash
set -euo pipefail

# Live Information-Flow Confinement Verifier (RC-1210-7 / jjbob.13).
# Delegates directly to the live IFC declassification pipeline example
# (real FlowPolicy + DeclassificationPipeline + Ed25519 receipts and
# negative unauthorized-flow denial) instead of checking placeholder fixtures.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"
cd "${repo_root}"

echo "Running live information-flow confinement & signed declassification verifier..."
exec "${repo_root}/examples/22_live_ifc_declassification/verify.sh" "$@"
