#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

echo "IN_MEMORY_SIM_ONLY: 3-node in-memory quarantine propagation simulation (fixed delay matrix, InMemoryStorageAdapter; unshipped distributed fleet transport — see FE-CLAIM-005 / bd-performance-conformance-bridge-tu32j.24.7)"

RCH_BIN="${RCH_BIN:-rch}"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-nightly-2026-09-21}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
CARGO_TARGET_DIR="${QUARANTINE_MESH_DEMO_CARGO_TARGET_DIR:-${repo_root}/target_rch_quarantine_mesh_demo}"

PREBUILT_QMESH_BIN=""
if [[ "${FRANKEN_DEMO_FORCE_REBUILD:-0}" != "1" ]]; then
  if [[ -n "${FRANKEN_QUARANTINE_DEMO_BIN:-}" ]]; then
    if [[ ! -x "${FRANKEN_QUARANTINE_DEMO_BIN}" ]]; then
      echo "FRANKEN_QUARANTINE_DEMO_BIN is not executable: ${FRANKEN_QUARANTINE_DEMO_BIN}" >&2
      exit 2
    fi
    PREBUILT_QMESH_BIN="${FRANKEN_QUARANTINE_DEMO_BIN}"
  elif [[ -x "${repo_root}/target/release/franken-quarantine-mesh-demo" ]]; then
    PREBUILT_QMESH_BIN="${repo_root}/target/release/franken-quarantine-mesh-demo"
  elif [[ -x "${repo_root}/target/debug/franken-quarantine-mesh-demo" ]]; then
    PREBUILT_QMESH_BIN="${repo_root}/target/debug/franken-quarantine-mesh-demo"
  fi
fi

EXEC_MODE="prebuilt"
if [[ -n "${PREBUILT_QMESH_BIN}" ]]; then
  EXEC_MODE="prebuilt"
elif command -v "$RCH_BIN" >/dev/null 2>&1; then
  EXEC_MODE="rch"
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  EXEC_MODE="local"
else
  echo "Required prebuilt franken-quarantine-mesh-demo or rch binary not found: $RCH_BIN (build target/release/franken-quarantine-mesh-demo or set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)" >&2
  exit 2
fi

log_path="$(mktemp "${TMPDIR:-/tmp}/quarantine-mesh-demo.XXXXXX.log")"
json_path="$(mktemp "${TMPDIR:-/tmp}/quarantine-mesh-demo.XXXXXX.json")"
trap 'rm -f "$log_path" "$json_path"' EXIT

set +e
remote_env=(
  "RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN"
  "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS"
)
if [[ -n "$CARGO_TARGET_DIR" ]]; then
  remote_env+=("CARGO_TARGET_DIR=$CARGO_TARGET_DIR")
fi
if [[ "$EXEC_MODE" == "prebuilt" ]]; then
  "${PREBUILT_QMESH_BIN}" > "$json_path" 2> "$log_path"
elif [[ "$EXEC_MODE" == "rch" ]]; then
  "$RCH_BIN" exec -- env \
    "${remote_env[@]}" \
    cargo run --quiet -p frankenengine-engine --bin franken-quarantine-mesh-demo > "$json_path" 2> "$log_path"
else
  env "${remote_env[@]}" \
    cargo run --quiet -p frankenengine-engine --bin franken-quarantine-mesh-demo > "$json_path" 2> "$log_path" # rch-cargo-allow: local CI / explicit opt-in fallback
fi
status=$?
set -e
cat "$log_path" >&2

if [[ "$EXEC_MODE" == "rch" ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "$log_path" "$json_path"; then
  echo "rch reported local fallback; refusing local execution" >&2
  exit 125
fi
if [[ "$status" -ne 0 ]]; then
  exit "$status"
fi

cat "$json_path"

# The property this demo claims (bd-9vouw.20): every instance applied the
# revocation and checkpointed a quarantine decision within the bounded SLO.
if ! jq -e '
  (.instances | length) == 3
  and all(.instances[]; .target_revoked and .resolved_action == "quarantine" and .within_bounded_slo)
  and .fleet_convergence.within_bounded_slo
' "$json_path" > /dev/null; then
  echo "FAIL: quarantine did not converge on every instance within the bounded SLO" >&2
  exit 1
fi
echo "verified: 3/3 instances revoked and checkpointed quarantine within the bounded SLO" >&2
