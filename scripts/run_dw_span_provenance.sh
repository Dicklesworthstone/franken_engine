#!/usr/bin/env bash
# run_dw_span_provenance.sh — E1.TEST span-provenance gate (bd-fqlfw.1.4).
#
# Drives the span-provenance verification stack per DW.STD (bd-fqlfw.11) and
# emits the mandated audit bundle under artifacts/dw_span_provenance/<ts>/:
#
#   1. span_provenance_goldens          — exact line/column goldens for the
#      security-relevant accessors (process.env, globalThis.process, nested
#      member chains, require call sites), multi-line placement, AST
#      Member/Call statement-span equality, bare-accessor contract, and the
#      stale-doctrine regression pin (one column of drift fails).
#   2. ambient_authority_lowering_rejection_integration — the denial paths
#      the spans decorate, end to end.
#   3. A fail-closed source check that the pre-bd-fqlfw.1.2 "Currently
#      always `None`" span doctrine stays removed.
#   4. A span-coverage tally derived from the golden run's own output,
#      logged to events.jsonl by node kind; fails closed if any
#      spanned-kind golden did not pass, and records the bare-identifier
#      gap explicitly (documented, tracked — never a silent pass).
#
# Ir2Op.span coverage extends this gate when bd-fqlfw.1.5 (E1.T2b) lands.
#
# Usage: ./scripts/run_dw_span_provenance.sh ci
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
    echo "error: rch is required for dw_span_provenance cargo runs (set DW_RUN_LOCAL=1 to opt in locally)" >&2
    exit 2
  fi
fi
dw_begin "dw_span_provenance" "$mode"

dw_rustflags="$(dw_compose_linker_policy_rustflags "${RUSTFLAGS:--C linker=cc}")"
printf -v dw_rustflags_shell '%q' "$dw_rustflags"

dw_cargo() {
  if [[ "${DW_RUN_LOCAL:-0}" == "1" ]]; then
    env -u CARGO_ENCODED_RUSTFLAGS RCH_CARGO_WRAPPER_BYPASS=1 \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
      ${DW_CARGO_TARGET_DIR:+CARGO_TARGET_DIR="$DW_CARGO_TARGET_DIR"} \
      RUSTFLAGS="$dw_rustflags" "$@"
  else
    env -u CARGO_ENCODED_RUSTFLAGS \
      rch exec --require-remote -- env -u CARGO_ENCODED_RUSTFLAGS \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
      RUSTFLAGS="$dw_rustflags" "$@"
  fi
}

dw_cargo_label() {
  if [[ "${DW_RUN_LOCAL:-0}" == "1" ]]; then
    printf 'DW_RUN_LOCAL=1 env -u CARGO_ENCODED_RUSTFLAGS RCH_CARGO_WRAPPER_BYPASS=1 RUSTUP_TOOLCHAIN=%s RUSTFLAGS=%s %s' "$toolchain" "$dw_rustflags_shell" "$*"
  else
    printf 'env -u CARGO_ENCODED_RUSTFLAGS rch exec --require-remote -- env -u CARGO_ENCODED_RUSTFLAGS RUSTUP_TOOLCHAIN=%s CARGO_INCREMENTAL=0 RUSTFLAGS=%s %s' "$toolchain" "$dw_rustflags_shell" "$*"
  fi
}

# Span-coverage tally by node kind, derived from the golden run's own log
# (steps/01_*.log) rather than hardcoded numbers.
tally_coverage() {
  local log="" candidate
  for candidate in "$DW_STEPS_DIR"/01_*.log; do
    if [[ -f "$candidate" ]]; then
      log="$candidate"
      break
    fi
  done
  if [[ -z "$log" ]]; then
    echo "missing golden test log under $DW_STEPS_DIR/01_*.log" >&2
    return 1
  fi
  local spanned_ok spanned_expected bare_ok bare_expected
  # Spanned-kind goldens assert Some(span) with exact values.
  spanned_expected=$(grep -c '^fn golden_' crates/franken-engine/tests/span_provenance_goldens.rs || true)
  bare_expected=$(grep -c '^fn golden_bare_' crates/franken-engine/tests/span_provenance_goldens.rs || true)
  # Non-span structural tests (doc pin, strictness) are excluded from the
  # spanned tally below.
  local meta_expected
  meta_expected=$(grep -cE '^fn golden_(stale|span_convention)' crates/franken-engine/tests/span_provenance_goldens.rs || true)
  spanned_expected=$((spanned_expected - bare_expected - meta_expected))
  spanned_ok=$(grep -cE '^test golden_.* \.\.\. ok$' "$log" || true)
  bare_ok=$(grep -cE '^test golden_bare_.* \.\.\. ok$' "$log" || true)
  local meta_ok
  meta_ok=$(grep -cE '^test golden_(stale|span_convention).* \.\.\. ok$' "$log" || true)
  spanned_ok=$((spanned_ok - bare_ok - meta_ok))

  local pct=0
  [[ "$spanned_expected" -gt 0 ]] && pct=$((100 * spanned_ok / spanned_expected))
  dw_log_event "span_coverage_tally" "info" "$(printf \
    '{"spanned_kind_goldens":{"ok":%d,"expected":%d,"coverage_pct":%d},"bare_identifier_goldens":{"ok":%d,"expected":%d,"contract":"span None — documented gap, tracked by identifier-span follow-up + bd-fqlfw.1.5"},"granularity":"statement (sub-expression precision is a tracked follow-up)"}' \
    "$spanned_ok" "$spanned_expected" "$pct" "$bare_ok" "$bare_expected")"
  if [[ "$pct" -ne 100 || "$bare_ok" -ne "$bare_expected" ]]; then
    echo "span coverage below contract: spanned ${spanned_ok}/${spanned_expected}, bare ${bare_ok}/${bare_expected}" >&2
    return 1
  fi
}

run_suite() {
  local label
  # Judge hook-routed cargo tests by delivered test-result evidence; the shared
  # helper logs wrapper-exit anomalies without turning green test output red.
  label="$(dw_cargo_label cargo test -p frankenengine-engine --test span_provenance_goldens)" # rch-cargo-allow: label only
  dw_run_step "$label" \
    dw_cargo_results dw_cargo cargo test -p frankenengine-engine --test span_provenance_goldens # rch-cargo-allow: delegated to dw_cargo

  label="$(dw_cargo_label cargo test -p frankenengine-engine --test ambient_authority_lowering_rejection_integration)" # rch-cargo-allow: label only
  dw_run_step "$label" \
    dw_cargo_results dw_cargo cargo test -p frankenengine-engine --test ambient_authority_lowering_rejection_integration # rch-cargo-allow: delegated to dw_cargo

  dw_run_step "stale span doctrine stays removed from lowering_pipeline.rs" \
    bash -c '! grep -q "Currently always \`None\`" crates/franken-engine/src/lowering_pipeline.rs'

  dw_run_step "span-coverage tally by node kind (fail-closed at 100% of spanned kinds)" \
    tally_coverage
}

case "$mode" in
  check)
    check_label="$(dw_cargo_label cargo check -p frankenengine-engine --test span_provenance_goldens --test ambient_authority_lowering_rejection_integration)" # rch-cargo-allow: label only
    dw_run_step "$check_label" \
      dw_cargo cargo check -p frankenengine-engine --test span_provenance_goldens --test ambient_authority_lowering_rejection_integration # rch-cargo-allow: delegated to dw_cargo
    ;;
  test|ci)
    run_suite
    ;;
  *) echo "usage: $0 [check|test|ci]" >&2; exit 2 ;;
esac

dw_finish
