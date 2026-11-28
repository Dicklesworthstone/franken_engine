#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_storage_adapter}"
seed="${STORAGE_ADAPTER_SEED:-storage-adapter-seed-v1}"
artifact_root="${STORAGE_ADAPTER_ARTIFACT_ROOT:-artifacts/storage_adapter}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$artifact_root/$timestamp"
manifest_path="$run_dir/run_manifest.json"

mkdir -p "$run_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "rch is required for storage_adapter heavy cargo commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_rch" == true ]]; then
    rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=$toolchain" \
      "CARGO_TARGET_DIR=$target_dir" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  else
    env \
      "RUSTUP_TOOLCHAIN=$toolchain" \
      "CARGO_TARGET_DIR=$target_dir" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  fi
}

declare -a commands_run=()
declare -a storage_targets=(
  --lib
  --test storage_adapter_integration
  --test storage_adapter_enrichment_integration
  --test storage_adapter_mock_seam
)

run_step() {
  local command_text="$1"
  shift
  commands_run+=("$command_text")
  echo "==> $command_text"
  run_rch "$@"
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine ${storage_targets[*]}" \
        cargo check -p frankenengine-engine "${storage_targets[@]}" # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --test storage_adapter_integration --test storage_adapter_enrichment_integration --test storage_adapter_mock_seam" \
        cargo test -p frankenengine-engine --test storage_adapter_integration --test storage_adapter_enrichment_integration --test storage_adapter_mock_seam # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --lib storage_adapter::" \
        cargo test -p frankenengine-engine --lib storage_adapter:: # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine ${storage_targets[*]} -- -D warnings" \
        cargo clippy -p frankenengine-engine "${storage_targets[@]}" -- -D warnings # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine ${storage_targets[*]}" \
        cargo check -p frankenengine-engine "${storage_targets[@]}" # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --test storage_adapter_integration --test storage_adapter_enrichment_integration --test storage_adapter_mock_seam" \
        cargo test -p frankenengine-engine --test storage_adapter_integration --test storage_adapter_enrichment_integration --test storage_adapter_mock_seam # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --lib storage_adapter::" \
        cargo test -p frankenengine-engine --lib storage_adapter:: # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine ${storage_targets[*]} -- -D warnings" \
        cargo clippy -p frankenengine-engine "${storage_targets[@]}" -- -D warnings # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    *)
      echo "usage: $0 [check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local git_commit dirty_worktree idx comma
  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$run_dir/commands.txt"

  {
    echo "{"
    echo '  "component": "storage_adapter",'
    echo "  \"mode\": \"${mode}\","
    echo "  \"seed\": \"${seed}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$((${#commands_run[@]} - 1))" ]]; then
        comma=""
      fi
      echo "    \"${commands_run[$idx]}\"${comma}"
    done
    echo '  ],'
    echo '  "artifacts": {'
    echo "    \"command_log\": \"${run_dir}/commands.txt\","
    echo "    \"manifest\": \"${manifest_path}\""
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${run_dir}/commands.txt\","
    echo "    \"${0} ci\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "Manifest written to: $manifest_path"
}

run_mode
write_manifest
