#!/usr/bin/env bash
# bd-cixqu.5.6 — E.6 smoke wrapper for the FE-CLAIM-010 matrix-promotion gate.
#
# The run mode uses the shipped frankenctl calculator and neutral verifier.
#   1. check: the gate + this wrapper parse cleanly and the gate carries the
#      fail-closed over-claim and missing-repro-lock error codes.
#   2. run:   the gate's own `selftest` proves all four decision paths —
#        - unsubstantiated clears + observed  -> fail closed        (exit 1)
#        - parity + target                    -> STAY_TARGET        (exit 0)
#        - parity + observed (fudge)          -> fail closed        (exit 1)
#        - clears 3.0 but no repro.lock        -> fail closed        (exit 1)
#   3. run:   against the LIVE tree the gate emits a coherent decision artifact
#      whose `decision`/`matrix` pair is internally consistent (no over-claim).

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root_dir" || exit 1

gate_script="${root_dir}/scripts/run_fe_claim_010_promotion_gate.sh"

failures=0
record_pass() { printf 'PASS fe-claim-010-promotion %s\n' "$1"; }
record_failure() { printf 'FAIL fe-claim-010-promotion %s\n' "$1" >&2; failures=$((failures + 1)); }

usage() {
  cat >&2 <<'EOF'
Usage: ./scripts/e2e/fe_claim_010_promotion_gate_smoke.sh [check|run] [output_dir]
EOF
}

run_check() {
  bash -n "$gate_script"
  bash -n "${BASH_SOURCE[0]}"
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -x "$gate_script" "${BASH_SOURCE[0]}"
  fi

  test -x "$gate_script" || record_failure "gate script must be executable"

  grep -Fq 'FeClaim010PromotionError::ObservedWithoutClearedThreshold' "$gate_script" \
    || record_failure "gate must define the over-claim error code"
  grep -Fq 'FeClaim010PromotionError::ObservedWithoutReproLock' "$gate_script" \
    || record_failure "gate must define the missing-repro-lock error code"
  grep -Fq 'PROMOTE_TO_OBSERVED' "$gate_script" \
    || record_failure "gate must define the PROMOTE_TO_OBSERVED decision"
  grep -Fq 'STAY_TARGET' "$gate_script" \
    || record_failure "gate must define the STAY_TARGET decision"

  [[ "$failures" -eq 0 ]] && record_pass "gate-script wiring + fail-closed error codes"
}

score_regression() {
  local work="$1" binary="${FRANKENCTL_BIN:-$root_dir/target/release/frankenctl}"
  local name bun expected report log score_exit
  binary="$(realpath "$binary")"
  mkdir -p "$work"
  for name in one slow; do
    bun=950
    expected=true
    if [[ "$name" == slow ]]; then
      bun=1200
      expected=false
    fi
    # Keep execution_authentic omitted as in the original one-cell reproducer.
    jq -n --argjson bun "$bun" '
      def row($n): {workload_id:"boot-storm/s",throughput_franken_tps:3000,
        throughput_baseline_tps:$n,weight:null,behavior_equivalent:true,
        latency_envelope_ok:true,error_envelope_ok:true};
      {node_cases:[row(900)],bun_cases:[row($bun)],
       native_coverage_progression:[{recorded_at_utc:"2026-11-12T00:00:00Z",native_slots:42,total_slots:48}],
       replacement_lineage_ids:["lineage-g2vrp-22"]}' >"$work/$name.json"
    (
      cd "$work" || exit 1
      score_exit=0
      "$binary" benchmark score --input "$name.json" --output "$name-score.json" >"$name-stdout.json" || score_exit=$?
      if [[ "$name:$score_exit" != one:0 && "$name:$score_exit" != slow:25 ]]; then
        echo "Unexpected benchmark score exit for $name: $score_exit" >&2
        exit 1
      fi
      "$binary" benchmark verify --bundle "./$name-score.bundle" >"$name-verification.json"
      jq -e '.verdict == "verified" and .scope_limitations == [] and (.checks | length > 0 and all(.passed))' \
        "$name-verification.json" >/dev/null
      jq -e --argjson expected "$expected" --slurpfile stored "$name-score.json" '
        .publish_allowed == $expected and .publish_allowed == $stored[0].claimed.publish_allowed
        and .score_vs_node == $stored[0].claimed.score_vs_node
        and .score_vs_bun == $stored[0].claimed.score_vs_bun
        and (.score_vs_node >= 3) and ((.score_vs_bun >= 3) == $expected)' "$name-stdout.json" >/dev/null
      cp "$name-stdout.json" "$name-score.bundle/captured-stdout.json"
    )
    log="$work/$name.log"
    FE_CLAIM_010_SCORE_PATH="$work/$name-score.bundle/captured-stdout.json" \
      FE_CLAIM_010_PROMOTION_ARTIFACT_ROOT="$work/promotions" "$gate_script" ci >"$log"
    report="$(sed -n 's/^fe_claim_010_promotion_gate_report=//p' "$log")"
    jq -e --argjson expected "$expected" '
      .decision == "STAY_TARGET" and .live_score.present and .live_score.bundle_verified
      and .live_score.publish_allowed == $expected and .live_score.meets_threshold == $expected
      and (.live_score.blockers | index("node_cases:expected_15_workloads") != null)' "$report" >/dev/null \
      || record_failure "one-cell $name score must verify numerically but remain ineligible"
    FE_CLAIM_010_SCORE_PATH="$work/$name-score.bundle/captured-stdout.json" \
      "$gate_script" verify "$report"
    jq '.decision="PROMOTE_TO_OBSERVED"' "$report" >"$work/$name-forged.json"
    if FE_CLAIM_010_SCORE_PATH="$work/$name-score.bundle/captured-stdout.json" \
        "$gate_script" verify "$work/$name-forged.json"; then
      record_failure "verification accepted a forged promotion for $name"
    fi
  done
}

run_smoke() {
  local output_dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/fe-claim-010-smoke.XXXXXX")}"

  mkdir -p "$output_dir"
  score_regression "$(mktemp -d "$output_dir/scorer.XXXXXXXX")"
  # (1) The gate's own selftest must exercise every decision path and pass.
  local selftest_exit
  set +e
  "$gate_script" selftest >"${output_dir}/selftest.log" 2>&1
  selftest_exit=$?
  set -e
  if [[ "$selftest_exit" -ne 0 ]]; then
    record_failure "gate selftest must pass (exit ${selftest_exit}); see ${output_dir}/selftest.log"
  else
    record_pass "gate selftest exercised clears/parity/fudge/no-reprolock paths"
  fi
  for label in "clears-and-observed" "parity-and-target" "parity-but-observed-fudge" "clears-no-reprolock-observed"; do
    grep -Fq "PASS selftest [$label]" "${output_dir}/selftest.log" \
      || record_failure "selftest path missing or failed: $label"
  done

  # (2) Live-tree run must produce an internally consistent decision artifact.
  local live_exit
  set +e
  CLAIM_TO_PROOF_MATRIX_PATH="${CLAIM_TO_PROOF_MATRIX_PATH:-docs/claim_to_proof_matrix_v1.json}" \
    FE_CLAIM_010_PROMOTION_ARTIFACT_ROOT="${output_dir}/live" \
    "$gate_script" ci >"${output_dir}/live.log" 2>&1
  live_exit=$?
  set -e
  local report
  report="$(grep -oE 'fe_claim_010_promotion_gate_report=.*' "${output_dir}/live.log" | tail -1 | cut -d= -f2-)"
  if [[ -z "$report" || ! -f "$report" ]]; then
    record_failure "live run did not emit a usable decision artifact; see ${output_dir}/live.log"
    return
  fi
  # The live matrix must NOT over-claim: exit must be 0 and decision coherent.
  if [[ "$live_exit" -ne 0 ]]; then
    record_failure "live tree FE-CLAIM-010 matrix over-claims relative to S_B evidence (exit ${live_exit})"
  else
    record_pass "live decision artifact is internally consistent (no over-claim)"
  fi
  if ! jq -e '
    .schema_version == "franken-engine.fe-claim-010-promotion-gate.v1"
    and .claim_id == "FE-CLAIM-010"
    and (.decision == "PROMOTE_TO_OBSERVED" or .decision == "STAY_TARGET")
    and (.consistent == true)
  ' "$report" >/dev/null; then
    record_failure "live decision artifact failed schema/consistency assertion"
  else
    record_pass "live decision artifact carries valid schema + decision"
  fi
  # The gate must agree with the matrix's recorded state.
  local decision matrix_state
  decision="$(jq -r '.decision' "$report")"
  matrix_state="$(jq -r '.matrix.actual_wording_state' "$report")"
  if [[ "$decision" == "STAY_TARGET" && "$matrix_state" == "observed" ]]; then
    record_failure "STAY_TARGET decision but matrix says observed — fudge not caught"
  else
    record_pass "decision/matrix pairing honest: decision=${decision} matrix=${matrix_state}"
  fi

  printf 'fe_claim_010_promotion_gate_smoke_artifacts=%s\n' "$output_dir"
}

case "${1:-check}" in
  check)
    run_check
    ;;
  run)
    run_check
    if [[ "$failures" -eq 0 ]]; then
      output_dir="${2:-$(mktemp -d "${TMPDIR:-/tmp}/fe-claim-010-smoke.XXXXXX")}"
      run_smoke "$output_dir"
    fi
    ;;
  -h|--help)
    usage
    ;;
  *)
    usage
    record_failure "unknown mode: ${1:-}"
    exit 64
    ;;
esac

if [[ "$failures" -ne 0 ]]; then
  exit 1
fi
