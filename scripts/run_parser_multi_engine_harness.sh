#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_parser_multi_engine_harness}"
artifact_root="${PARSER_MULTI_ENGINE_HARNESS_ARTIFACT_ROOT:-artifacts/parser_multi_engine_harness}"
fixture_catalog="${PARSER_MULTI_ENGINE_FIXTURE_CATALOG:-crates/franken-engine/tests/fixtures/parser_phase0_semantic_fixtures.json}"
fixture_limit="${PARSER_MULTI_ENGINE_FIXTURE_LIMIT:-8}"
fixture_id="${PARSER_MULTI_ENGINE_FIXTURE_ID:-}"
seed="${PARSER_MULTI_ENGINE_SEED:-7}"
fail_on_divergence="${PARSER_MULTI_ENGINE_FAIL_ON_DIVERGENCE:-0}"
fail_on_critical_drift="${PARSER_MULTI_ENGINE_FAIL_ON_CRITICAL_DRIFT:-1}"
emit_governance_actions="${PARSER_MULTI_ENGINE_EMIT_GOVERNANCE_ACTIONS:-1}"
harness_bead_id="${PARSER_MULTI_ENGINE_BEAD_ID:-bd-1lsy.2.4}"

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
report_path="${run_dir}/report.json"
repro_packs_dir="${run_dir}/repro_packs"
governance_actions_path="${run_dir}/governance_actions.json"

trace_id="trace-parser-multi-engine-harness-${timestamp}"
decision_id="decision-parser-multi-engine-harness-${timestamp}"
policy_id="policy-parser-multi-engine-harness-v1"
component="parser_multi_engine_harness"

mkdir -p "$run_dir"

use_rch=true
if ! command -v rch >/dev/null 2>&1; then
  if [[ -n "${CI:-}" || "${FRANKEN_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_rch=false
  else
    echo "error: rch is required for parser multi-engine harness commands" >&2
    exit 2
  fi
fi

run_rch() {
  if [[ "$use_rch" == true ]]; then
    if [[ "${PARSER_MULTI_ENGINE_RCH_VERBOSE:-0}" == "1" ]]; then
      rch exec --require-remote -- env \
        "RUSTUP_TOOLCHAIN=${toolchain}" \
        "CARGO_TARGET_DIR=${target_dir}" \
        "CARGO_INCREMENTAL=0" \
        "CARGO_PROFILE_DEV_DEBUG=0" \
        "CARGO_PROFILE_TEST_DEBUG=0" \
        "$@"
    else
      rch exec --require-remote -q -- env \
        "RUSTUP_TOOLCHAIN=${toolchain}" \
        "CARGO_TARGET_DIR=${target_dir}" \
        "CARGO_INCREMENTAL=0" \
        "CARGO_PROFILE_DEV_DEBUG=0" \
        "CARGO_PROFILE_TEST_DEBUG=0" \
        "$@"
    fi
  else
    env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
  fi
}

rch_reject_local_fallback() {
  local log_path="$1"
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326' "$log_path"; then
    echo "error: rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

extract_json_report() {
  local source_path="$1"
  local destination_path="$2"

  awk '
    function strip_strings(line,    ch, i, in_string, escaped, result) {
      result = ""
      in_string = 0
      escaped = 0
      for (i = 1; i <= length(line); i++) {
        ch = substr(line, i, 1)
        if (in_string) {
          if (escaped) {
            escaped = 0
            continue
          }
          if (ch == "\\") {
            escaped = 1
            continue
          }
          if (ch == "\"") {
            in_string = 0
          }
          continue
        }
        if (ch == "\"") {
          in_string = 1
          continue
        }
        result = result ch
      }
      return result
    }

    BEGIN {
      capture = 0
      depth = 0
    }

    {
      line = $0
      if (!capture) {
        if (line ~ /^[[:space:]]*\{[[:space:]]*$/) {
          capture = 1
        } else {
          next
        }
      }

      if (capture) {
        print line
        stripped = strip_strings(line)
        opens = gsub(/\{/, "&", stripped)
        closes = gsub(/\}/, "&", stripped)
        depth += opens - closes
        if (depth == 0) {
          exit
        }
      }
    }
  ' "$source_path" >"$destination_path"
}

declare -a commands_run=()
failed_command=""
manifest_written=false
divergent_fixtures=0
nondeterministic_fixtures=0
critical_drift_fixtures=0
repro_pack_fixtures=0
governance_action_count=0
step_log_index=0

run_step() {
  local command_text="$1"
  shift
  local step_log_path
  step_log_path="${run_dir}/step_$(printf '%03d' "$step_log_index").log"
  step_log_index=$((step_log_index + 1))
  commands_run+=("$command_text")
  echo "==> $command_text"
  set +e
  run_rch "$@" > >(tee "$step_log_path") 2>&1
  local rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    failed_command="$command_text"
    return "$rc"
  fi
  if [[ "$use_rch" == true ]] && ! rch_reject_local_fallback "$step_log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 86
  fi
}

run_report_step() {
  local report_stdout_path="${run_dir}/report.stdout"
  local report_stdout_clean_path="${run_dir}/report.stdout.clean"
  local -a command=(
    cargo run -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness -- # rch-cargo-allow: delegated to run_rch
      --fixture-catalog "$fixture_catalog"
      --fixture-limit "$fixture_limit"
      --seed "$seed"
      --trace-id "$trace_id"
      --decision-id "$decision_id"
      --policy-id "$policy_id"
      --locale C
      --timezone UTC
      --out "$report_path"
  )

  if [[ -n "$fixture_id" ]]; then
    command+=(--fixture-id "$fixture_id")
  fi
  if [[ "$fail_on_divergence" == "1" ]]; then
    command+=(--fail-on-divergence)
  fi
  if [[ "$fail_on_critical_drift" == "1" ]]; then
    command+=(--fail-on-critical-drift)
  fi
  if [[ "$emit_governance_actions" == "1" ]]; then
    command+=(--governance-actions-out "$governance_actions_path")
  fi

  local command_text
  command_text="$(printf '%q ' "${command[@]}")"
  command_text="${command_text% }"
  commands_run+=("$command_text")
  echo "==> $command_text"

  set +e
  run_rch "${command[@]}" 2>&1 | tee "$report_stdout_path"
  local rc="${PIPESTATUS[0]}"
  set -e

  if [[ "$use_rch" == true ]] && ! rch_reject_local_fallback "$report_stdout_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 86
  fi

  # Normalize ANSI/control sequences so JSON extraction works with colored rch output.
  sed -E $'s/\x1B\\[[0-9;]*[[:alpha:]]//g' "$report_stdout_path" >"$report_stdout_clean_path"

  if [[ ! -f "$report_path" && -s "$report_stdout_path" ]]; then
    if jq -e '.summary and .parser_telemetry and .schema_version' "$report_stdout_clean_path" >/dev/null 2>&1; then
      cp "$report_stdout_clean_path" "$report_path"
    else
      local extracted_json_path="${run_dir}/report.stdout.extracted.json"
      extract_json_report "$report_stdout_clean_path" "$extracted_json_path"
      if [[ -s "$extracted_json_path" ]] && jq -e '.summary and .parser_telemetry and .schema_version' "$extracted_json_path" >/dev/null 2>&1; then
        cp "$extracted_json_path" "$report_path"
      fi
    fi
  fi

  if [[ "$rc" -ne 0 ]]; then
    failed_command="$command_text"
    return "$rc"
  fi

  if [[ ! -f "$report_path" ]]; then
    failed_command="${command_text} (report artifact missing)"
    return 4
  fi

  if ! jq -e '.summary and .parser_telemetry and .schema_version' "$report_path" >/dev/null 2>&1; then
    failed_command="${command_text} (report artifact invalid)"
    return 5
  fi

  if [[ -f "$report_path" ]]; then
    divergent_fixtures="$(jq -r '.summary.divergent_fixtures // 0' "$report_path")"
    nondeterministic_fixtures="$(jq -r '.summary.fixtures_with_nondeterminism // 0' "$report_path")"
    critical_drift_fixtures="$(jq -r '.summary.drift_critical_fixtures // 0' "$report_path")"
    repro_pack_fixtures="$(jq -r '[.fixture_results[] | select(.repro_pack != null)] | length' "$report_path")"
    mkdir -p "$repro_packs_dir"
    jq -c '.fixture_results[] | select(.repro_pack != null) | .repro_pack' "$report_path" \
      | while IFS= read -r repro_json; do
          fixture_key="$(jq -r '.fixture_id' <<<"$repro_json")"
          jq '.' <<<"$repro_json" >"${repro_packs_dir}/${fixture_key}.json"
        done
  fi

  if [[ "$emit_governance_actions" == "1" ]]; then
    if [[ ! -f "$governance_actions_path" && -f "$report_path" ]]; then
      jq '
        {
          schema_version: "franken-engine.parser-drift-governance-actions.v1",
          generated_at_utc: .generated_at_utc,
          run_id: .run_id,
          trace_id: .trace_id,
          decision_id: .decision_id,
          policy_id: .policy_id,
          actions: (
            [
              .fixture_results[]
              | select(.drift_classification != null and .repro_pack != null)
              | {
                  schema_version: "franken-engine.parser-drift-governance-action.v1",
                  action: "create",
                  bead_id: (
                    "bd-auto-" + (
                      ((.repro_pack.provenance_hash | sub("^sha256:"; ""))[:8])
                      | if length == 0 then "00000000" else . end
                    )
                  ),
                  fingerprint: .repro_pack.provenance_hash,
                  fixture_id: .fixture_id,
                  category: .drift_classification.category,
                  severity: .drift_classification.severity,
                  owner_hint: .drift_classification.owner_hint,
                  remediation_hint: .drift_classification.remediation_hint,
                  replay_command: .replay_command,
                  minimized_source_hash: .repro_pack.minimized_source_hash,
                  provenance_hash: .repro_pack.provenance_hash
                }
            ]
            | sort_by(.fingerprint)
            | unique_by(.fingerprint)
          )
        }
      ' "$report_path" >"$governance_actions_path"
    fi
    if [[ ! -f "$governance_actions_path" ]]; then
      failed_command="${command_text} (governance actions artifact missing)"
      return 6
    fi
    if ! jq -e '.actions and .schema_version' "$governance_actions_path" >/dev/null 2>&1; then
      failed_command="${command_text} (governance actions artifact invalid)"
      return 7
    fi
    governance_action_count="$(jq -r '.actions | length' "$governance_actions_path")"
  fi
}

run_mode() {
  case "$mode" in
    check)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration" \
        cargo check -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    test)
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test parser_multi_engine_harness_integration" \
        cargo test -p frankenengine-engine --features governance-surfaces --test parser_multi_engine_harness_integration || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    clippy)
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration -- -D warnings || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      ;;
    report)
      run_report_step || return $?
      ;;
    ci)
      run_step "cargo check -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration" \
        cargo check -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo test -p frankenengine-engine --features governance-surfaces --test parser_multi_engine_harness_integration" \
        cargo test -p frankenengine-engine --features governance-surfaces --test parser_multi_engine_harness_integration || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_step "cargo clippy -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration -- -D warnings" \
        cargo clippy -p frankenengine-engine --features governance-surfaces --bin franken_parser_multi_engine_harness --test parser_multi_engine_harness_integration -- -D warnings || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_report_step || return $?
      ;;
    *)
      echo "usage: $0 [check|test|clippy|report|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome error_code_json git_commit dirty_worktree idx comma

  if [[ "$manifest_written" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
    error_code_json="null"
  else
    outcome="fail"
    error_code_json='"FE-PARSER-MULTI-ENGINE-HARNESS-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  printf '%s\n' "${commands_run[@]}" >"$commands_path"
  {
    echo "{\"schema_version\":\"franken-engine.parser-log-event.v1\",\"trace_id\":\"${trace_id}\",\"decision_id\":\"${decision_id}\",\"policy_id\":\"${policy_id}\",\"component\":\"${component}\",\"event\":\"harness_completed\",\"outcome\":\"${outcome}\",\"error_code\":${error_code_json},\"divergent_fixtures\":${divergent_fixtures},\"nondeterministic_fixtures\":${nondeterministic_fixtures}}"
  } >"$events_path"

  {
    echo "{"
    echo '  "schema_version": "franken-engine.parser-multi-engine-harness.run-manifest.v1",'
    echo "  \"bead_id\": \"${harness_bead_id}\","
    echo "  \"component\": \"${component}\","
    echo "  \"mode\": \"${mode}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
    echo "  \"trace_id\": \"${trace_id}\","
    echo "  \"decision_id\": \"${decision_id}\","
    echo "  \"policy_id\": \"${policy_id}\","
    echo "  \"fixture_catalog\": \"${fixture_catalog}\","
    echo "  \"fixture_limit\": \"${fixture_limit}\","
    echo "  \"fixture_id\": \"${fixture_id}\","
    echo "  \"seed\": ${seed},"
    echo "  \"fail_on_divergence\": ${fail_on_divergence},"
    echo "  \"fail_on_critical_drift\": ${fail_on_critical_drift},"
    echo "  \"emit_governance_actions\": ${emit_governance_actions},"
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"outcome\": \"${outcome}\","
    echo "  \"divergent_fixtures\": ${divergent_fixtures},"
    echo "  \"nondeterministic_fixtures\": ${nondeterministic_fixtures},"
    echo "  \"critical_drift_fixtures\": ${critical_drift_fixtures},"
    echo "  \"repro_pack_fixtures\": ${repro_pack_fixtures},"
    echo "  \"governance_action_count\": ${governance_action_count},"
    if [[ -n "$failed_command" ]]; then
      echo "  \"failed_command\": \"${failed_command}\","
    fi
    echo '  "commands": ['
    for idx in "${!commands_run[@]}"; do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"${commands_run[$idx]}\"${comma}"
    done
    echo "  ],"
    echo '  "artifacts": {'
    echo "    \"manifest\": \"${manifest_path}\","
    echo "    \"events\": \"${events_path}\","
    echo "    \"commands\": \"${commands_path}\","
    echo "    \"report\": \"${report_path}\","
    echo "    \"repro_packs_dir\": \"${repro_packs_dir}\","
    if [[ "$emit_governance_actions" == "1" ]]; then
      echo "    \"governance_actions\": \"${governance_actions_path}\""
    else
      echo '    "governance_actions": null'
    fi
    echo "  },"
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${report_path}\","
    echo "    \"ls ${repro_packs_dir}\","
    if [[ "$emit_governance_actions" == "1" ]]; then
      echo "    \"cat ${governance_actions_path}\","
    fi
    echo "    \"${0} report\""
    echo "  ]"
    echo "}"
  } >"$manifest_path"

  echo "parser multi-engine harness manifest: $manifest_path"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"

if ! "${root_dir}/scripts/validate_parser_log_schema.sh" --events "$events_path"; then
  failed_command="${failed_command:-validate_parser_log_schema.sh --events ${events_path}}"
  manifest_written=false
  write_manifest 3
  main_exit=3
fi

exit "$main_exit"
