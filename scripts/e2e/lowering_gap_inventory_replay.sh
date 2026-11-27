#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${repo_root}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
target_dir="${CARGO_TARGET_DIR:-${repo_root}/target_rch_lowering_gap_inventory}"
timestamp="${LOWERING_GAP_INVENTORY_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
out_dir="${LOWERING_GAP_INVENTORY_OUT_DIR:-$repo_root/artifacts/lowering_gap_inventory/$timestamp}"

mkdir -p "$out_dir"

if ! command -v rch >/dev/null 2>&1; then
  echo "error: rch is required for lowering gap inventory replay" >&2
  exit 2
fi

rch_output="$(mktemp)"
cleanup() {
  rm -f "$rch_output"
}
trap cleanup EXIT

if ! rch exec --require-remote --color never -- env \
  "RUSTUP_TOOLCHAIN=${toolchain}" \
  "CARGO_TARGET_DIR=${target_dir}" \
  CARGO_INCREMENTAL=0 \
  CARGO_PROFILE_DEV_DEBUG=0 \
  CARGO_PROFILE_TEST_DEBUG=0 \
  cargo run -p frankenengine-engine --features governance-surfaces --bin franken_lowering_gap_inventory -- \
  --out-dir "$out_dir" 2>&1 | tee "$rch_output"; then
  exit 1
fi

worker="$(
  sed -n 's/.*Selected worker: \([^ ]*\) at .*/\1/p' "$rch_output" | tail -n 1
)"
if [[ -z "$worker" ]]; then
  echo "failed to determine rch worker for artifact sync" >&2
  exit 1
fi

scp -q -r "${worker}:${out_dir}/." "$out_dir/"

test -f "$out_dir/lowering_gap_inventory.json"
test -f "$out_dir/run_manifest.json"
test -f "$out_dir/events.jsonl"
test -f "$out_dir/commands.txt"

printf 'lowering gap inventory artifacts: %s\n' "$out_dir"
