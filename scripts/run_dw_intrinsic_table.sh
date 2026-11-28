#!/usr/bin/env bash
# run_dw_intrinsic_table.sh - E4.TEST intrinsic-table gate (bd-fqlfw.4.6).
#
# Drives the declarative intrinsic-table verification stack per DW.STD
# (bd-fqlfw.11) and emits the mandated audit bundle under
# artifacts/dw_intrinsic_table/<ts>/.
#
# Usage: ./scripts/run_dw_intrinsic_table.sh ci
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$script_dir/.."

# shellcheck source=scripts/dw/lib/dw_e2e_lib.sh
source "$script_dir/dw/lib/dw_e2e_lib.sh"

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${script_dir}/../rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
if [[ "${DW_RUN_LOCAL:-0}" != "1" ]] && ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    DW_RUN_LOCAL=1
  else
    echo "error: rch is required for dw_intrinsic_table cargo runs (set DW_RUN_LOCAL=1 to opt in locally)" >&2
    exit 2
  fi
fi
dw_begin "dw_intrinsic_table" "$mode"

dw_rustflags="$(dw_compose_linker_policy_rustflags "${RUSTFLAGS:--C linker=cc -C debuginfo=0}")"
printf -v dw_rustflags_shell '%q' "$dw_rustflags"

dw_cargo() {
  local target_dir
  target_dir="${DW_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-/tmp/rch_target_dw_intrinsic_table_${USER:-agent}}}"
  if [[ "${DW_RUN_LOCAL:-0}" == "1" ]]; then
    env -u CARGO_ENCODED_RUSTFLAGS RCH_CARGO_WRAPPER_BYPASS=1 \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" \
      CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}" \
      CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}" \
      CARGO_TARGET_DIR="$target_dir" \
      RUSTFLAGS="$dw_rustflags" "$@"
  else
    env -u CARGO_ENCODED_RUSTFLAGS \
      rch exec --require-remote --no-self-healing -- env -u CARGO_ENCODED_RUSTFLAGS \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" \
      CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}" \
      CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}" \
      CARGO_TARGET_DIR="$target_dir" \
      RUSTFLAGS="$dw_rustflags" "$@"
  fi
}

dw_cargo_label() {
  if [[ "${DW_RUN_LOCAL:-0}" == "1" ]]; then
    printf 'DW_RUN_LOCAL=1 env -u CARGO_ENCODED_RUSTFLAGS RCH_CARGO_WRAPPER_BYPASS=1 RUSTUP_TOOLCHAIN=%s RUSTFLAGS=%s %s' "$toolchain" "$dw_rustflags_shell" "$*"
  else
    printf 'env -u CARGO_ENCODED_RUSTFLAGS rch exec --require-remote --no-self-healing -- env -u CARGO_ENCODED_RUSTFLAGS RUSTUP_TOOLCHAIN=%s CARGO_INCREMENTAL=0 RUSTFLAGS=%s %s' "$toolchain" "$dw_rustflags_shell" "$*"
  fi
}

run_source_guards() {
  dw_run_step "intrinsic-table codegen production surface remains glue-only" \
    bash -c 'test -f crates/franken-engine/src/intrinsics_codegen.rs && ! awk "/^#\\[cfg\\(test\\)\\]/{exit} {print}" crates/franken-engine/src/intrinsics_codegen.rs | grep -nE "fn string_|match .*Value|=> .*Value"'

  dw_run_step "Secret receiver IFC regression remains wired" \
    grep -rq "fn table_dispatch_propagates_secret_receiver_label_to_dst" \
      crates/franken-engine/src/baseline_interpreter.rs \
      crates/franken-engine/src/baseline_interpreter

  dw_run_step "intrinsic-table replay wrapper is executable" \
    test -x scripts/e2e/dw_intrinsic_table_replay.sh
}

run_tests() {
  local label
  label="$(dw_cargo_label cargo test -p frankenengine-engine intrinsics_codegen --lib -- --nocapture)" # rch-cargo-allow: label only
  dw_run_step "$label" \
    dw_cargo_results dw_cargo cargo test -p frankenengine-engine intrinsics_codegen --lib -- --nocapture # rch-cargo-allow: delegated to dw_cargo

  label="$(dw_cargo_label cargo test -p frankenengine-engine string_intrinsic_table_parity_tests --lib -- --nocapture)" # rch-cargo-allow: label only
  dw_run_step "$label" \
    dw_cargo_results dw_cargo cargo test -p frankenengine-engine string_intrinsic_table_parity_tests --lib -- --nocapture # rch-cargo-allow: delegated to dw_cargo

  label="$(dw_cargo_label cargo test -p frankenengine-engine --test intrinsic_table_string_family_migration -- --nocapture)" # rch-cargo-allow: label only
  dw_run_step "$label" \
    dw_cargo_results dw_cargo cargo test -p frankenengine-engine --test intrinsic_table_string_family_migration -- --nocapture # rch-cargo-allow: delegated to dw_cargo
}

case "$mode" in
  check)
    check_label="$(dw_cargo_label cargo check -p frankenengine-engine --test intrinsic_table_string_family_migration)" # rch-cargo-allow: label only
    dw_run_step "$check_label" \
      dw_cargo cargo check -p frankenengine-engine --test intrinsic_table_string_family_migration # rch-cargo-allow: delegated to dw_cargo
    ;;
  test)
    run_source_guards
    run_tests
    ;;
  ci)
    check_label="$(dw_cargo_label cargo check -p frankenengine-engine --test intrinsic_table_string_family_migration)" # rch-cargo-allow: label only
    dw_run_step "$check_label" \
      dw_cargo cargo check -p frankenengine-engine --test intrinsic_table_string_family_migration # rch-cargo-allow: delegated to dw_cargo
    run_source_guards
    run_tests
    ;;
  *) echo "usage: $0 [check|test|ci]" >&2; exit 2 ;;
esac

dw_finish
