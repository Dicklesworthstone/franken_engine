#!/usr/bin/env bash
# shellcheck disable=SC2016
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir" || exit 1
# shellcheck source=scripts/lib/proof_artifact_contract.sh
source "${root_dir}/scripts/lib/proof_artifact_contract.sh"

mode="${1:-ci}"
input_path="${2:-}"
artifact_root="${REPLAY_COVERAGE_METRIC_ARTIFACT_ROOT:-artifacts/replay_coverage_metric}"
run_dir="${REPLAY_COVERAGE_METRIC_RUN_DIR:-}"
code_revision="$(git rev-parse HEAD)"
binary="${FRANKENCTL_BIN:-${CARGO_TARGET_DIR:-target}/release/frankenctl}"
inventory_pin="${REPLAY_COVERAGE_INVENTORY_SHA256:-}"
driver=(python3 scripts/replay_coverage.py "$binary" "$code_revision")

validate_input_and_detect_placeholders() {
  if [[ ! -f "$input_path" ]]; then
    echo "Error: Input file not found: $input_path" >&2
    exit 1
  fi

  echo "Processing replay coverage input: $input_path"

  # Validate input JSON
  if ! jq empty < "$input_path"; then
    echo "Error: Invalid JSON in input file: $input_path" >&2
    exit 1
  fi

  # Known placeholder hash patterns
  placeholder_hash_1="sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
  placeholder_hash_2="sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  uses_placeholder_data=false
  input_validation_failure_count=0

  # Check for placeholder hashes in decisions
  placeholder_hash_count="$(jq -r --arg ph1 "$placeholder_hash_1" --arg ph2 "$placeholder_hash_2" '[.decisions[] | select(.expected_hash == $ph1 or .actual_hash == $ph1 or .replay_report_hash == $ph1 or .expected_hash == $ph2 or .actual_hash == $ph2 or .replay_report_hash == $ph2)] | length' < "$input_path")"
  if [[ "$placeholder_hash_count" -gt 0 ]]; then
    echo "⚠ WARNING: Detected $placeholder_hash_count decision entries using placeholder hashes"
    uses_placeholder_data=true
  fi

  # Check for suspiciously uniform durations (all 1ms indicates synthetic data)
  uniform_duration_count="$(jq -r '[.decisions[] | select(.duration_ms == 1)] | length' < "$input_path")"
  total_decision_count="$(jq -r '.decisions | length' < "$input_path")"
  if [[ "$total_decision_count" -eq 0 ]]; then
    echo "Error: replay coverage input has no decisions" >&2
    input_validation_failure_count=$((input_validation_failure_count + 1))
  fi

  duplicate_decision_count="$(jq -r '[.decisions[].decision_id] as $ids | ($ids | length) - ($ids | unique | length)' < "$input_path")"
  if [[ "$duplicate_decision_count" -gt 0 ]]; then
    echo "Error: detected $duplicate_decision_count duplicate replay decision id(s)" >&2
    input_validation_failure_count=$((input_validation_failure_count + duplicate_decision_count))
  fi

  missing_decision_kind_count="$(jq -r '(["allow","deny","escalate"] - ([.decisions[] | select(.security_critical == true) | .decision_kind] | unique)) | length' < "$input_path")"
  if [[ "$missing_decision_kind_count" -gt 0 ]]; then
    echo "Error: replay coverage input does not cover allow, deny, and escalate security decisions" >&2
    input_validation_failure_count=$((input_validation_failure_count + missing_decision_kind_count))
  fi

  if [[ "$uniform_duration_count" -eq "$total_decision_count" && "$total_decision_count" -gt 0 ]]; then
    echo "⚠ WARNING: All $total_decision_count decisions have identical 1ms duration (synthetic timing)"
    uses_placeholder_data=true
  fi

  too_fast_verified_count="$(jq -r '[.decisions[] | select(.security_critical == true and .replay_verified == true and (.duration_ms < 10))] | length' < "$input_path")"
  if [[ "$too_fast_verified_count" -gt 0 ]]; then
    echo "Error: $too_fast_verified_count verified replay decision(s) use sub-10ms synthetic timing" >&2
    input_validation_failure_count=$((input_validation_failure_count + too_fast_verified_count))
  fi

  # Check for placeholder artifact paths (test fixtures vs real artifacts)
  test_path_count="$(jq -r '[.decisions[] | select(.replay_trace_path | test("test|fixture"))] | length' < "$input_path")"
  if [[ "$test_path_count" -gt 0 ]]; then
    echo "⚠ WARNING: $test_path_count decisions reference test/fixture paths instead of real artifacts"
    uses_placeholder_data=true
  fi

  invalid_hash_count="$(jq -r '[.decisions[] | select((.expected_hash | test("^sha256:[0-9a-f]{64}$") | not) or (.actual_hash | test("^sha256:[0-9a-f]{64}$") | not) or (.replay_report_hash | test("^sha256:[0-9a-f]{64}$") | not))] | length' < "$input_path")"
  if [[ "$invalid_hash_count" -gt 0 ]]; then
    echo "Error: $invalid_hash_count replay decision(s) contain malformed sha256 hashes" >&2
    input_validation_failure_count=$((input_validation_failure_count + invalid_hash_count))
  fi

  invalid_envelope_shape_count="$(jq -r '[.decisions[] | select((.envelope_shape // "legacy_per_entry") as $shape | ($shape != "legacy_per_entry" and $shape != "merkle_batched"))] | length' < "$input_path")"
  if [[ "$invalid_envelope_shape_count" -gt 0 ]]; then
    echo "Error: $invalid_envelope_shape_count replay decision(s) contain unsupported envelope_shape values" >&2
    input_validation_failure_count=$((input_validation_failure_count + invalid_envelope_shape_count))
  fi

  invalid_merkle_metadata_count="$(jq -r '
    [
      .decisions[]
      | select((.envelope_shape // "legacy_per_entry") == "merkle_batched")
      | select(
          ((.merkle_batch_id // "") | length) == 0
          or ((.merkle_root_hash // "") | test("^sha256:[0-9a-f]{64}$") | not)
          or ((.merkle_root_signature_hash // "") | test("^sha256:[0-9a-f]{64}$") | not)
          or ((.merkle_leaf_index | type) != "number")
          or ((.merkle_tree_size | type) != "number")
          or (.merkle_leaf_index < 0)
          or (.merkle_tree_size <= .merkle_leaf_index)
        )
    ] | length
  ' < "$input_path")"
  if [[ "$invalid_merkle_metadata_count" -gt 0 ]]; then
    echo "Error: $invalid_merkle_metadata_count Merkle-batched replay decision(s) lack required envelope metadata" >&2
    input_validation_failure_count=$((input_validation_failure_count + invalid_merkle_metadata_count))
  fi

  unverified_evidence_count="$(jq -r '[.decisions[] | select(.security_critical == true) | select((.replay_verified != true) or (.replay_exit_code != 0) or (.expected_hash != .actual_hash) or ((.verification_status // "") != "verified") or ((.evidence_bead_id // "") == "") or ((.evidence_commit_hash // "") == "") or ((.evidence_test_name // "") == ""))] | length' < "$input_path")"
  if [[ "$unverified_evidence_count" -gt 0 ]]; then
    echo "Error: $unverified_evidence_count security-critical replay decision(s) lack verified evidence" >&2
    input_validation_failure_count=$((input_validation_failure_count + unverified_evidence_count))
  fi

  if [[ "$uses_placeholder_data" == "true" ]]; then
    echo "⚠ DEFENSIVE: Input contains placeholder/synthetic replay data - gate fails closed"
    input_validation_failure_count=$((input_validation_failure_count + 1))
  fi

  export uses_placeholder_data
  export input_validation_failure_count
}

write_bundle() {
  local bundle_dir="$1"
  local variant="$2"
  local fail_one="${3:-false}"
  local details_path="${bundle_dir}/coverage_details.json"
  local metric_path="${bundle_dir}/metric_artifact.json"
  local metric_report_path="${bundle_dir}/metric_report.json"
  local events_path="${bundle_dir}/events.jsonl"
  local commands_path="${bundle_dir}/commands.txt"
  local summary_path="${bundle_dir}/summary.md"
  local decisions_path="${bundle_dir}/decisions.jsonl"
  local envelope_shapes_path="${bundle_dir}/envelope_shapes.json"
  local verification_command
  printf -v verification_command 'FRANKENCTL_BIN=%q REPLAY_COVERAGE_INVENTORY_SHA256=%q ./scripts/run_replay_coverage_metric_gate.sh %q %q' \
    "$binary" "$inventory_pin" "$variant" "$input_path"
  local manifest_path="${bundle_dir}/manifest.json"
  local run_manifest_path="${bundle_dir}/run_manifest.json"
  local coverage_numerator
  local coverage_denominator
  local coverage_millionths
  local decision
  local reason
  local details_hash
  local envelope_shapes_hash
  local failure_count

  # Validate input and detect placeholders
  validate_input_and_detect_placeholders

  mkdir -p "$bundle_dir"

  local options=()
  if [[ "$fail_one" == "true" ]]; then
    options+=(--negative)
  fi
  "${driver[@]}" "$input_path" --verify="$inventory_pin" "${options[@]}" > "$decisions_path"

  # Calculate coverage from the decision artifact that will be emitted.
  coverage_denominator="$(jq -s -r '[.[] | select(.security_critical == true)] | length' "$decisions_path")"
  coverage_numerator="$(jq -s -r '[.[] | select(.security_critical == true and .replay_verified == true and .replay_exit_code == 0 and .expected_hash == .actual_hash and ((.verification_status // "") == "verified"))] | length' "$decisions_path")"

  if [[ "$coverage_denominator" -eq 0 ]]; then
    coverage_millionths=0
  else
    coverage_millionths=$(( (coverage_numerator * 1000000) / coverage_denominator ))
  fi

  jq -s '
    def shape: (.envelope_shape // "legacy_per_entry");
    {
      schema_version: "franken-engine.replay-coverage-envelope-shapes.v1",
      component: "replay_coverage_metric_gate",
      bead_id: "bd-o4cbn.9.4",
      envelope_shape_counts: (
        map(shape)
        | group_by(.)
        | map({envelope_shape: .[0], count: length})
      ),
      decisions: map({
        decision_id,
        decision_kind,
        trace_id,
        envelope_shape: shape,
        merkle_batch_id: (.merkle_batch_id // null),
        merkle_root_hash: (.merkle_root_hash // null),
        merkle_leaf_index: (.merkle_leaf_index // null),
        merkle_tree_size: (.merkle_tree_size // null),
        merkle_root_signature_hash: (.merkle_root_signature_hash // null)
      })
    }
  ' "$decisions_path" >"$envelope_shapes_path"
  envelope_shapes_hash="$(proof_contract_sha256_file "$envelope_shapes_path")"

  # Determine outcome. Any evidence-quality failure blocks observed coverage.
  if [[ "$input_validation_failure_count" -gt 0 ]]; then
    decision="fail"
    reason="replay_evidence_validation_failed"
    failure_count="$input_validation_failure_count"
  elif [[ "$coverage_millionths" -ge 1000000 ]]; then
    decision="pass"
    reason="all_security_critical_decisions_replay_backed"
    failure_count=0
  else
    decision="fail"
    reason="insufficient_replay_coverage"
    failure_count=$((coverage_denominator - coverage_numerator))
  fi

  # Extract scenario_set from input
  scenario_set="$(jq -r '.scenario_set' < "$input_path")"

  jq -s \
    --arg schema_version "franken-engine.replay-coverage-metric-gate.details.v1" \
    --arg component "replay_coverage_metric_gate" \
    --arg bead_id "bd-2488a" \
    --arg code_revision "$code_revision" \
    --arg scenario_set "$scenario_set" \
    --argjson total "$coverage_denominator" \
    --argjson covered "$coverage_numerator" \
    --argjson coverage "$coverage_millionths" \
    --slurpfile envelope_shapes "$envelope_shapes_path" \
    '{
      schema_version: $schema_version,
      component: $component,
      bead_id: $bead_id,
      code_revision: $code_revision,
      scenario_set: $scenario_set,
      total_security_critical_decisions: $total,
      replay_backed_security_critical_decisions: $covered,
      coverage_millionths: $coverage,
      envelope_shapes: $envelope_shapes[0].decisions,
      decisions: .
    }' "$decisions_path" >"$details_path"
  details_hash="sha256:$(proof_contract_sha256_file "$details_path")"

  jq -n \
    --arg code_revision "$code_revision" \
    --arg artifact_path "$(proof_contract_repo_relative_path "$details_path")" \
    --arg artifact_hash "$details_hash" \
    --arg verification_command "$verification_command" \
    --arg scenario_set "$scenario_set" \
    --arg denominator_id "security_critical_decisions:${coverage_denominator}" \
    --argjson observed "$coverage_millionths" \
    '{
      metric_id: "security_decision_replay_coverage",
      threshold: 1000000,
      observed_value: $observed,
      unit: "millionths",
      baseline: "security_decision_inventory",
      candidate: "franken_engine",
      denominator_id: $denominator_id,
      scenario_set: $scenario_set,
      artifact_path: $artifact_path,
      artifact_hash: $artifact_hash,
      code_revision: $code_revision,
      freshness_days: 0,
      confidence_millionths: 1000000,
      coverage_millionths: $observed,
      verification_command: $verification_command,
      redaction_status: "redacted"
    }' >"$metric_path"

  printf '%s\n' "$verification_command" >"$commands_path"
  jq -r '.replay_command // empty' "$decisions_path" >>"$commands_path"

  jq -c \
    --arg schema_version "$PROOF_ARTIFACT_EVENT_SCHEMA_VERSION" \
    --arg event_name "replay_coverage_metric.decision_checked" \
    --arg metric_id "security_decision_replay_coverage" \
    --arg proof_manifest_id "replay_coverage_metric_gate:${variant}" \
    --arg artifact_path "$(proof_contract_repo_relative_path "$details_path")" \
    --arg artifact_hash "$details_hash" \
    --arg code_revision "$code_revision" \
    --arg redaction_status "redacted" \
    --argjson numerator "$coverage_numerator" \
    --argjson denominator "$coverage_denominator" \
    --arg coverage_percent "$(printf '%0.6f' "$(awk "BEGIN { print ${coverage_millionths} / 10000 }")")" \
    '. as $decision
    | ($decision.security_critical == true
      and $decision.expected_hash == $decision.actual_hash
      and $decision.replay_exit_code == 0
      and $decision.replay_verified == true
      and (($decision.verification_status // "") == "verified")) as $covered
    | {
        schema_version: $schema_version,
        event_name: $event_name,
        severity: (if $covered then "info" else "error" end),
        step_id: $decision.decision_id,
        command_id: ("replay:" + $decision.decision_id),
        metric_id: $metric_id,
        proof_manifest_id: $proof_manifest_id,
        decision_id: $decision.decision_id,
        decision_class: $decision.decision_kind,
        trace_id: $decision.trace_id,
        replay_mode: $decision.replay_mode,
        security_critical: $decision.security_critical,
        replay_verified: $decision.replay_verified,
        envelope_shape: ($decision.envelope_shape // "legacy_per_entry"),
        replay_trace_path: $decision.replay_trace_path,
        replay_report_path: $decision.replay_report_path,
        expected_hash: $decision.expected_hash,
        actual_hash: $decision.actual_hash,
        replay_report_hash: $decision.replay_report_hash,
        coverage_numerator: $numerator,
        coverage_denominator: $denominator,
        coverage_percent: $coverage_percent,
        command: $decision.replay_command,
        exit_code: $decision.replay_exit_code,
        decision: (if $covered then "covered" else "uncovered" end),
        reason: (if $covered then "replay_artifact_verified" else $decision.verification_error end),
        artifact_path: $artifact_path,
        artifact_hash: $artifact_hash,
        code_revision: $code_revision,
        duration_ms: $decision.duration_ms,
        verification_duration_ms: $decision.verification_duration_ms,
        freshness_days: 0,
        redaction_status: $redaction_status,
        remediation: (if $covered then "none" else "rerun strict replay and compare deterministic output hashes" end)
      }' "$decisions_path" >"$events_path"

  jq -n \
    --arg schema_version "franken-engine.replay-coverage-metric-gate.v1" \
    --arg component "replay_coverage_metric_gate" \
    --arg bead_id "bd-2488a" \
    --slurpfile metric "$metric_path" \
    --argjson total "$coverage_denominator" \
    --argjson covered "$coverage_numerator" \
    --argjson coverage "$coverage_millionths" \
    --arg decision "$decision" \
    --arg reason "$reason" \
    --slurpfile events "$events_path" \
    --slurpfile envelope_shapes "$envelope_shapes_path" \
    '{
      schema_version: $schema_version,
      component: $component,
      bead_id: $bead_id,
      metric_artifact: $metric[0],
      total_security_critical_decisions: $total,
      replay_backed_security_critical_decisions: $covered,
      coverage_millionths: $coverage,
      decision: $decision,
      reason: $reason,
      uncovered_decision_ids: [$events[] | select(.decision == "uncovered") | .decision_id],
      envelope_shapes: $envelope_shapes[0].decisions,
      events: $events
    }' >"$metric_report_path"

  {
    printf '# Replay Coverage Metric Gate\n\n'
    printf -- '- Variant: `%s`\n' "$variant"
    printf -- '- Decision: `%s`\n' "$decision"
    printf -- '- Coverage: `%s` / `%s` security-critical decisions (`%s` millionths)\n' \
      "$coverage_numerator" "$coverage_denominator" "$coverage_millionths"
    printf -- '- Envelope shapes: `%s`\n' "$(jq -r '.envelope_shape_counts | map(.envelope_shape + "=" + (.count | tostring)) | join(", ")' "$envelope_shapes_path")"
    printf -- '- Metric artifact: `%s`\n' "$(proof_contract_repo_relative_path "$metric_path")"
    printf -- '- Shared proof manifest: `%s`\n' "$(proof_contract_repo_relative_path "${bundle_dir}/manifest.json")"
    printf '\n'
    if [[ "$decision" != "pass" ]]; then
      jq -r '.uncovered_decision_ids[] | "- `" + . + "`"' "$metric_report_path"
    fi
  } >"$summary_path"

  proof_contract_write_standard_bundle \
    "$bundle_dir" \
    "replay_coverage_metric_gate" \
    "$decision" \
    "$verification_command" \
    "$metric_report_path" \
    "$events_path" \
    "$commands_path" \
    "bd-2488a,bd-x7nod" \
    "disruptive_floor.security_decision_replay_coverage_100pct" \
    "$failure_count"

  jq \
    --arg envelope_shapes_json "$(proof_contract_repo_relative_path "$envelope_shapes_path")" \
    --arg envelope_shapes_sha256 "$envelope_shapes_hash" \
    --arg run_manifest_json "$(proof_contract_repo_relative_path "$run_manifest_path")" \
    --slurpfile envelope_shapes "$envelope_shapes_path" \
    '.artifact_paths.envelope_shapes_json = $envelope_shapes_json
      | .artifact_paths.run_manifest_json = $run_manifest_json
      | .envelope_shapes = $envelope_shapes[0].decisions
      | .generated_artifacts += [{
          path: $envelope_shapes_json,
          sha256: $envelope_shapes_sha256,
          role: "replay_envelope_shape_inventory"
        }]' \
    "$manifest_path" >"${manifest_path}.tmp"
  mv "${manifest_path}.tmp" "$manifest_path"
  cp "$manifest_path" "$run_manifest_path"

  echo "replay_coverage_metric_artifact=${metric_path}"
  echo "replay_coverage_proof_manifest=${bundle_dir}/manifest.json"
  echo "replay_coverage_run_manifest=${run_manifest_path}"
}

case "$mode" in
  ci|pass|fail_closed) ;;
  *) echo "usage: $0 [ci|pass|fail_closed] [pinned-inventory.json]" >&2; exit 2 ;;
esac
if [[ "${REPLAY_COVERAGE_METRIC_CODE_REVISION:-$code_revision}" != "$code_revision" ]]; then
  echo "Error: replay coverage revision must match the checkout" >&2
  exit 2
fi
if [[ -z "$run_dir" ]]; then
  mkdir -p "$artifact_root"
  if [[ -n "${REPLAY_COVERAGE_METRIC_RUN_ID:-}" ]]; then
    run_dir="$artifact_root/$REPLAY_COVERAGE_METRIC_RUN_ID"
  else
    timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
    run_dir="$(mktemp -d "$artifact_root/$timestamp.XXXXXXXX")"
  fi
fi
mkdir -p "$run_dir"
if [[ -n "$(find "$run_dir" -mindepth 1 -print -quit)" ]]; then
  echo "Error: replay coverage needs a fresh output directory: $run_dir" >&2
  exit 2
fi
if [[ -z "$input_path" ]]; then
  input_path="$run_dir/live/inventory.json"
  inventory_pin="$("${driver[@]}" "$input_path")"
  echo "replay_coverage_inventory=$input_path"
  echo "replay_coverage_inventory_sha256=$inventory_pin"
fi

case "$mode" in
  ci)
    write_bundle "${run_dir}/pass" "pass" "false"
    if ! jq -e '.status == "pass" and .failure_count == 0' "${run_dir}/pass/report.json" >/dev/null; then
      echo "Error: replay coverage metric pass bundle failed validation or dropped below 100% coverage" >&2
      exit 1
    fi
    write_bundle "${run_dir}/fail_closed" "fail_closed" "true"
    jq -e '.status == "fail" and .failure_count == 1' "${run_dir}/fail_closed/report.json" >/dev/null
    jq -e '.uncovered_decision_ids == ["allow-extension-read"] and
      .events[0].reason == "strict_replay_failed" and .events[0].exit_code == 2' \
      "${run_dir}/fail_closed/metric_report.json" >/dev/null
    ;;
  pass)
    write_bundle "$run_dir" "pass" "false"
    if ! jq -e '.status == "pass" and .failure_count == 0' "${run_dir}/report.json" >/dev/null; then
      echo "Error: replay coverage metric pass bundle failed validation or dropped below 100% coverage" >&2
      exit 1
    fi
    ;;
  fail_closed)
    write_bundle "$run_dir" "fail_closed" "true"
    exit 1
    ;;
esac
