#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root_dir"

source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
toolchain="${RUSTUP_TOOLCHAIN:-$(awk -F'"' '/^channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || echo nightly-2026-09-21)}"
artifact_root="${FRANKENCTL_REACT_CLI_ARTIFACT_ROOT:-artifacts/frankenctl_react_cli_workflow}"
explicit_replay_run_dir="${FRANKENCTL_REACT_CLI_WORKFLOW_REPLAY_RUN_DIR:-}"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
target_namespace="${mode}_$$"
target_dir="${CARGO_TARGET_DIR:-${root_dir}/target_rch_frankenctl_react_cli_workflow_${target_namespace}}"
run_dir="${artifact_root}/${timestamp}"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"
trace_ids_path="${run_dir}/trace_ids.json"
contract_path="${run_dir}/react_cli_contract.json"
compile_report_path="${run_dir}/react_compile_report.json"
build_report_path="${run_dir}/react_build_report.json"
doctor_input_path="${run_dir}/doctor_input.json"
doctor_report_path="${run_dir}/doctor_report.json"
help_output_path="${run_dir}/react_help.txt"
step_logs_dir="${run_dir}/step_logs"
fixtures_dir="${run_dir}/fixtures"
support_bundle_dir="${run_dir}/support_bundle"
support_index_path="${support_bundle_dir}/index.json"
support_preflight_path="${support_bundle_dir}/preflight_report.json"
support_scorecard_path="${support_bundle_dir}/onboarding_scorecard.json"
support_rollout_path="${support_bundle_dir}/rollout_decision_artifact.json"
support_rollout_packet_path="${support_bundle_dir}/rollout_decision_packet.json"
support_rollout_summary_path="${support_bundle_dir}/rollout_decision_summary.md"
support_platform_risk_matrix_path="${support_bundle_dir}/platform_risk_matrix.json"
support_redaction_audit_path="${support_bundle_dir}/redaction_audit_report.json"
support_leak_fixture_matrix_path="${support_bundle_dir}/leak_fixture_matrix.json"
support_privacy_summary_path="${support_bundle_dir}/privacy_verdict_summary.md"
support_doctor_report_path="${support_bundle_dir}/frankenctl_doctor_report.json"
compile_source_path="${fixtures_dir}/workflow_app.tsx"
build_entry_path="${fixtures_dir}/workflow_entry.jsx"

workflow_trace_id="trace-frankenctl-react-cli-workflow-${timestamp}"
workflow_decision_id="decision-frankenctl-react-cli-workflow-${timestamp}"
workflow_policy_id="policy-frankenctl-react-cli-workflow-v1"
contract_trace_id="trace-frankenctl-react-contract-${timestamp}"
contract_decision_id="decision-frankenctl-react-contract-${timestamp}"
contract_policy_id="policy-frankenctl-react-contract-v1"
compile_trace_id="trace-frankenctl-react-compile-${timestamp}"
compile_decision_id="decision-frankenctl-react-compile-${timestamp}"
compile_policy_id="policy-frankenctl-react-compile-v1"
build_trace_id="trace-frankenctl-react-build-${timestamp}"
build_decision_id="decision-frankenctl-react-build-${timestamp}"
build_policy_id="policy-frankenctl-react-build-v1"
doctor_trace_id="trace-frankenctl-react-doctor-${timestamp}"
doctor_decision_id="decision-frankenctl-react-doctor-${timestamp}"
doctor_policy_id="policy-frankenctl-react-doctor-v1"
component="frankenctl_react_cli_workflow_gate"
scenario_id="bd-1lsy.10.12.1"
replay_command="FRANKENCTL_REACT_CLI_WORKFLOW_REPLAY_RUN_DIR=\"${run_dir}\" ./scripts/e2e/frankenctl_react_cli_workflow.sh ${mode}"

run_dir_is_complete() {
  local candidate="${1:-}"
  [[ -n "${candidate}" ]] || return 1
  [[ -f "${candidate}/run_manifest.json" ]] || return 1
  [[ -f "${candidate}/trace_ids.json" ]] || return 1
  [[ -f "${candidate}/events.jsonl" ]] || return 1
  [[ -f "${candidate}/commands.txt" ]] || return 1
  [[ -f "${candidate}/react_cli_contract.json" ]] || return 1
  [[ -f "${candidate}/react_compile_report.json" ]] || return 1
  [[ -f "${candidate}/react_build_report.json" ]] || return 1
  [[ -f "${candidate}/doctor_input.json" ]] || return 1
  [[ -f "${candidate}/doctor_report.json" ]] || return 1
  [[ -f "${candidate}/react_help.txt" ]] || return 1
  [[ -f "${candidate}/step_logs/step_000.log" ]] || return 1
  [[ -f "${candidate}/support_bundle/index.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/preflight_report.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/onboarding_scorecard.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/rollout_decision_artifact.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/rollout_decision_packet.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/rollout_decision_summary.md" ]] || return 1
  [[ -f "${candidate}/support_bundle/platform_risk_matrix.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/redaction_audit_report.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/leak_fixture_matrix.json" ]] || return 1
  [[ -f "${candidate}/support_bundle/privacy_verdict_summary.md" ]] || return 1
  [[ -f "${candidate}/support_bundle/frankenctl_doctor_report.json" ]] || return 1
}

replay_existing_run_dir() {
  local candidate="${1:-}"
  if ! run_dir_is_complete "${candidate}"; then
    echo "frankenctl React CLI workflow replay could not use explicit run directory; explicit run directory is incomplete: ${candidate}" >&2
    exit 1
  fi

  echo "frankenctl React CLI workflow replay manifest: ${candidate}/run_manifest.json"
  cat "${candidate}/run_manifest.json"
  echo "frankenctl React CLI workflow replay trace ids: ${candidate}/trace_ids.json"
  cat "${candidate}/trace_ids.json"
  echo "frankenctl React CLI workflow replay events: ${candidate}/events.jsonl"
  cat "${candidate}/events.jsonl"
  echo "frankenctl React CLI workflow replay commands: ${candidate}/commands.txt"
  cat "${candidate}/commands.txt"
  echo "frankenctl React CLI workflow replay contract: ${candidate}/react_cli_contract.json"
  cat "${candidate}/react_cli_contract.json"
  echo "frankenctl React CLI workflow replay compile report: ${candidate}/react_compile_report.json"
  cat "${candidate}/react_compile_report.json"
  echo "frankenctl React CLI workflow replay build report: ${candidate}/react_build_report.json"
  cat "${candidate}/react_build_report.json"
  echo "frankenctl React CLI workflow replay doctor input: ${candidate}/doctor_input.json"
  cat "${candidate}/doctor_input.json"
  echo "frankenctl React CLI workflow replay doctor report: ${candidate}/doctor_report.json"
  cat "${candidate}/doctor_report.json"
  echo "frankenctl React CLI workflow replay help output: ${candidate}/react_help.txt"
  cat "${candidate}/react_help.txt"
  echo "frankenctl React CLI workflow replay first step log: ${candidate}/step_logs/step_000.log"
  cat "${candidate}/step_logs/step_000.log"
  echo "frankenctl React CLI workflow replay support bundle index: ${candidate}/support_bundle/index.json"
  cat "${candidate}/support_bundle/index.json"
  echo "frankenctl React CLI workflow replay support bundle preflight: ${candidate}/support_bundle/preflight_report.json"
  cat "${candidate}/support_bundle/preflight_report.json"
  echo "frankenctl React CLI workflow replay support bundle onboarding scorecard: ${candidate}/support_bundle/onboarding_scorecard.json"
  cat "${candidate}/support_bundle/onboarding_scorecard.json"
  echo "frankenctl React CLI workflow replay support bundle rollout decision: ${candidate}/support_bundle/rollout_decision_artifact.json"
  cat "${candidate}/support_bundle/rollout_decision_artifact.json"
  echo "frankenctl React CLI workflow replay support bundle rollout decision packet: ${candidate}/support_bundle/rollout_decision_packet.json"
  cat "${candidate}/support_bundle/rollout_decision_packet.json"
  echo "frankenctl React CLI workflow replay support bundle rollout decision summary: ${candidate}/support_bundle/rollout_decision_summary.md"
  cat "${candidate}/support_bundle/rollout_decision_summary.md"
  echo "frankenctl React CLI workflow replay support bundle platform risk matrix: ${candidate}/support_bundle/platform_risk_matrix.json"
  cat "${candidate}/support_bundle/platform_risk_matrix.json"
  echo "frankenctl React CLI workflow replay support bundle redaction audit: ${candidate}/support_bundle/redaction_audit_report.json"
  cat "${candidate}/support_bundle/redaction_audit_report.json"
  echo "frankenctl React CLI workflow replay support bundle leak fixture matrix: ${candidate}/support_bundle/leak_fixture_matrix.json"
  cat "${candidate}/support_bundle/leak_fixture_matrix.json"
  echo "frankenctl React CLI workflow replay support bundle privacy verdict summary: ${candidate}/support_bundle/privacy_verdict_summary.md"
  cat "${candidate}/support_bundle/privacy_verdict_summary.md"
  echo "frankenctl React CLI workflow replay support bundle doctor report: ${candidate}/support_bundle/frankenctl_doctor_report.json"
  cat "${candidate}/support_bundle/frankenctl_doctor_report.json"
}

if [[ -n "${explicit_replay_run_dir}" ]]; then
  replay_existing_run_dir "${explicit_replay_run_dir}"
  exit 0
fi

mkdir -p "$run_dir" "$step_logs_dir" "$fixtures_dir" "$support_bundle_dir"

cat >"$compile_source_path" <<'EOF'
<section data-workflow="react-cli">React CLI workflow</section>
EOF

cat >"$build_entry_path" <<'EOF'
export default function WorkflowEntry() { return <main data-build="react-cli" />; }
EOF

if ! command -v rch >/dev/null 2>&1 \
  && [[ "${GITHUB_ACTIONS:-}" != "true" && "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" != "1" ]]; then
  echo "rch is required for frankenctl React CLI workflow heavy commands" >&2
  exit 2
fi

run_rch() {
  if command -v rch >/dev/null 2>&1; then
    timeout "${rch_timeout_seconds}" \
      rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "CARGO_TERM_COLOR=never" \
      "$@"
  else
    timeout "${rch_timeout_seconds}" \
      env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-0}" \
      "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}" \
      "CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}" \
      "CARGO_TERM_COLOR=never" \
      "$@" # rch-cargo-allow: local CI / explicit opt-in fallback
  fi
}

rch_strip_ansi() {
  sed -E $'s/\x1B\\[[0-9;]*[[:alpha:]]//g' "$1"
}

rch_remote_exit_code() {
  local log_path="$1"
  local remote_exit_line remote_exit_code

  remote_exit_line="$(rch_strip_ansi "$log_path" | rg -o 'Remote command finished: exit=[0-9]+' | tail -n1 || true)"
  if [[ -z "$remote_exit_line" ]]; then
    return 1
  fi

  remote_exit_code="${remote_exit_line##*=}"
  if [[ -z "$remote_exit_code" ]]; then
    return 1
  fi

  printf '%s\n' "$remote_exit_code"
}

rch_reject_local_fallback() {
  local log_path="$1"
  if rch_strip_ansi "$log_path" | grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326'; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

rch_recovered_success() {
  local log_path="$1"
  if rch_strip_ansi "$log_path" | rg -q 'Remote command finished: exit=[0-9]+'; then
    return 0
  fi
  return 1
}

extract_json_from_log() {
  local log_path="$1"
  local output_path="$2"

  rch_strip_ansi "$log_path" | awk '
    BEGIN {
      capture = 0
      depth = 0
    }
    {
      line = $0
      if (!capture && line ~ /^[[:space:]]*\{[[:space:]]*$/) {
        capture = 1
      }
      if (!capture) {
        next
      }
      print line
      tmp = line
      opens = gsub(/\{/, "{", tmp)
      closes = gsub(/\}/, "}", tmp)
      depth += opens - closes
      if (depth == 0) {
        exit
      }
    }
  ' >"$output_path"

  if [[ ! -s "$output_path" ]]; then
    echo "failed to extract JSON artifact from ${log_path}" >&2
    return 1
  fi

  jq -e '.' "$output_path" >/dev/null
}

append_event() {
  local event="$1"
  local path_type="$2"
  local outcome="$3"
  local trace_id="$4"
  local decision_id="$5"
  local policy_id="$6"
  local error_code="${7:-null}"
  local artifact_path="${8:-null}"

  cat >>"$events_path" <<EOF
{"schema_version":"franken-engine.frankenctl.react-cli-workflow.event.v1","scenario_id":"${scenario_id}","trace_id":"${trace_id}","decision_id":"${decision_id}","policy_id":"${policy_id}","component":"${component}","event":"${event}","path_type":"${path_type}","outcome":"${outcome}","error_code":${error_code},"artifact_path":${artifact_path}}
EOF
}

json_quote() {
  jq -Rn --arg value "$1" '$value'
}

declare -a commands_run=()
failed_command=""
manifest_written=false
step_log_index=0
last_step_log_path=""

run_step() {
  local command_text="$1"
  local expected_remote_exit="$2"
  local artifact_path="${3:-}"
  local log_path status remote_exit_code
  shift 3

  commands_run+=("${command_text}")
  log_path="${step_logs_dir}/step_$(printf '%03d' "${step_log_index}").log"
  step_log_index=$((step_log_index + 1))
  last_step_log_path="${log_path}"

  echo "==> ${command_text}"

  set +e
  run_rch "$@" > >(tee "$log_path") 2>&1
  status=$?
  set -e

  if [[ "${status}" -ne 0 ]]; then
    if [[ "${status}" -eq 124 ]]; then
      failed_command="${command_text} (timeout-${rch_timeout_seconds}s)"
      return 1
    fi

    if ! rch_recovered_success "$log_path"; then
      remote_exit_code="$(rch_remote_exit_code "$log_path" || true)"
      if [[ -n "${remote_exit_code}" ]]; then
        failed_command="${command_text} (rch-exit=${status}; remote-exit=${remote_exit_code})"
      else
        failed_command="${command_text} (rch-exit=${status}; missing-remote-exit-marker)"
      fi
      return 1
    fi
  fi

  if ! rch_reject_local_fallback "$log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    return 1
  fi

  remote_exit_code="$(rch_remote_exit_code "$log_path" || true)"
  if [[ -z "${remote_exit_code}" ]]; then
    failed_command="${command_text} (missing-remote-exit-marker)"
    return 1
  fi
  if [[ "${remote_exit_code}" != "${expected_remote_exit}" ]]; then
    failed_command="${command_text} (expected-remote-exit=${expected_remote_exit}; remote-exit=${remote_exit_code})"
    return 1
  fi

  if [[ -n "${artifact_path}" ]]; then
    extract_json_from_log "$log_path" "$artifact_path"
  fi
}

write_doctor_input() {
  cat >"$doctor_input_path" <<EOF
{
  "trace_id": "${doctor_trace_id}",
  "decision_id": "${doctor_decision_id}",
  "policy_id": "${doctor_policy_id}",
  "runtime_state": {
    "snapshot_timestamp_ns": 42000,
    "loaded_extensions": [
      {
        "extension_id": "react-cli-contract-lane",
        "containment_state": "running"
      }
    ],
    "active_policies": [
      "${doctor_policy_id}",
      "${workflow_policy_id}"
    ],
    "security_epoch": 7,
    "gc_pressure": [
      {
        "extension_id": "react-cli-contract-lane",
        "used_bytes": 128,
        "budget_bytes": 1024
      }
    ],
    "scheduler_lanes": [
      {
        "lane": "react_cli_contract",
        "queue_depth": 1,
        "max_depth": 8,
        "tasks_submitted": 3,
        "tasks_scheduled": 3,
        "tasks_completed": 3,
        "tasks_timed_out": 0
      }
    ]
  },
  "evidence_entries": [],
  "hostcall_records": [],
  "containment_receipts": [],
  "replay_artifacts": [
    {
      "trace_id": "${contract_trace_id}",
      "extension_id": "react-cli-contract-lane",
      "timestamp_ns": 42001,
      "artifact_id": "react_cli_contract",
      "replay_pointer": "${contract_path}"
    },
    {
      "trace_id": "${compile_trace_id}",
      "extension_id": "react-cli-contract-lane",
      "timestamp_ns": 42002,
      "artifact_id": "react_compile_report",
      "replay_pointer": "${compile_report_path}"
    },
    {
      "trace_id": "${build_trace_id}",
      "extension_id": "react-cli-contract-lane",
      "timestamp_ns": 42003,
      "artifact_id": "react_build_report",
      "replay_pointer": "${build_report_path}"
    }
  ]
}
EOF
}

emit_trace_ids() {
  cat >"$trace_ids_path" <<EOF
{
  "schema_version": "franken-engine.frankenctl.react-cli-workflow.trace-ids.v1",
  "bead_id": "bd-1lsy.10.12.1",
  "workflow_trace_id": "${workflow_trace_id}",
  "trace_ids": [
    "${contract_trace_id}",
    "${compile_trace_id}",
    "${build_trace_id}",
    "${doctor_trace_id}"
  ],
  "decision_ids": [
    "${contract_decision_id}",
    "${compile_decision_id}",
    "${build_decision_id}",
    "${doctor_decision_id}"
  ],
  "policy_ids": [
    "${contract_policy_id}",
    "${compile_policy_id}",
    "${build_policy_id}",
    "${doctor_policy_id}"
  ],
  "artifact_paths": {
    "react_cli_contract": "${contract_path}",
    "react_compile_report": "${compile_report_path}",
    "react_build_report": "${build_report_path}",
    "doctor_input": "${doctor_input_path}",
    "doctor_report": "${doctor_report_path}",
    "support_bundle_index": "${support_index_path}",
    "run_manifest": "${manifest_path}",
    "events": "${events_path}",
    "commands": "${commands_path}"
  }
}
EOF
}

run_artifact_flow() {
  : >"$events_path"

  local -a react_contract_cmd=(cargo run -q -p frankenengine-engine --bin frankenctl -- react contract) # rch-cargo-allow: delegated to run_step -> run_rch
  local -a react_compile_cmd=(cargo run -q -p frankenengine-engine --bin frankenctl -- react compile) # rch-cargo-allow: delegated to run_step -> run_rch
  local -a react_build_cmd=(cargo run -q -p frankenengine-engine --bin frankenctl -- react build) # rch-cargo-allow: delegated to run_step -> run_rch
  local -a doctor_cmd=(cargo run -q -p frankenengine-engine --bin frankenctl -- doctor) # rch-cargo-allow: delegated to run_step -> run_rch

  run_step \
    "cargo run -q -p frankenengine-engine --bin frankenctl -- react --help" \
    "0" \
    "" \
    cargo run -q -p frankenengine-engine --bin frankenctl -- react --help || return $? # rch-cargo-allow: delegated to run_step -> run_rch
  rch_strip_ansi "${last_step_log_path}" | awk '/^react usage:$/,/^$/' >"$help_output_path"
  append_event "react_help_captured" "control" "pass" "${workflow_trace_id}" "${workflow_decision_id}" "${workflow_policy_id}" "null" "$(json_quote "${help_output_path}")"

  run_step \
    "cargo run -q -p frankenengine-engine --bin frankenctl -- react contract --trace-id ${contract_trace_id} --decision-id ${contract_decision_id} --policy-id ${contract_policy_id}" \
    "0" \
    "${contract_path}" \
    "${react_contract_cmd[@]}" \
      --trace-id "${contract_trace_id}" \
      --decision-id "${contract_decision_id}" \
      --policy-id "${contract_policy_id}" \
      --out "${contract_path}" || return $?
  append_event "react_contract_emitted" "contract" "pass" "${contract_trace_id}" "${contract_decision_id}" "${contract_policy_id}" "null" "$(json_quote "${contract_path}")"

  run_step \
    "cargo run -q -p frankenengine-engine --bin frankenctl -- react compile --input ${compile_source_path} --source-form tsx --runtime automatic --trace-id ${compile_trace_id} --decision-id ${compile_decision_id} --policy-id ${compile_policy_id}" \
    "0" \
    "${compile_report_path}" \
    "${react_compile_cmd[@]}" \
      --input "${compile_source_path}" \
      --source-form tsx \
      --runtime automatic \
      --trace-id "${compile_trace_id}" \
      --decision-id "${compile_decision_id}" \
      --policy-id "${compile_policy_id}" \
      --out "${compile_report_path}" || return $?
  append_event "react_compile_report_emitted" "shipped" "pass" "${compile_trace_id}" "${compile_decision_id}" "${compile_policy_id}" "null" "$(json_quote "${compile_report_path}")"

  run_step \
    "cargo run -q -p frankenengine-engine --bin frankenctl -- react build --entry ${build_entry_path} --target ssr --trace-id ${build_trace_id} --decision-id ${build_decision_id} --policy-id ${build_policy_id}" \
    "0" \
    "${build_report_path}" \
    "${react_build_cmd[@]}" \
      --entry "${build_entry_path}" \
      --target ssr \
      --trace-id "${build_trace_id}" \
      --decision-id "${build_decision_id}" \
      --policy-id "${build_policy_id}" \
      --out "${build_report_path}" || return $?
  jq -e '.support_status == "gated_preview" and .blocked == false and .shipped == false and (.ssr_build.rendered_html | contains("data-build=\"react-cli\""))' "${build_report_path}" >/dev/null || return 1
  append_event "react_build_report_emitted" "gated_preview" "preview_built" "${build_trace_id}" "${build_decision_id}" "${build_policy_id}" "null" "$(json_quote "${build_report_path}")"

  write_doctor_input
  append_event "doctor_input_emitted" "doctor_input" "pass" "${doctor_trace_id}" "${doctor_decision_id}" "${doctor_policy_id}" "null" "$(json_quote "${doctor_input_path}")"

  run_step \
    "cargo run -q -p frankenengine-engine --bin frankenctl -- doctor --input ${doctor_input_path} --out-dir ${run_dir}" \
    "0" \
    "${doctor_report_path}" \
    "${doctor_cmd[@]}" \
      --input "${doctor_input_path}" \
      --out-dir "${run_dir}" || return $?
  append_event "doctor_support_bundle_emitted" "support_bundle" "pass" "${doctor_trace_id}" "${doctor_decision_id}" "${doctor_policy_id}" "null" "$(json_quote "${doctor_report_path}")"

  emit_trace_ids
  append_event "trace_ids_emitted" "trace_index" "pass" "${workflow_trace_id}" "${workflow_decision_id}" "${workflow_policy_id}" "null" "$(json_quote "${trace_ids_path}")"

  for required_path in \
    "${contract_path}" \
    "${compile_report_path}" \
    "${build_report_path}" \
    "${doctor_input_path}" \
    "${doctor_report_path}" \
    "${trace_ids_path}" \
    "${help_output_path}" \
    "${step_logs_dir}/step_000.log" \
    "${support_index_path}" \
    "${support_preflight_path}" \
    "${support_scorecard_path}" \
    "${support_rollout_path}" \
    "${support_rollout_packet_path}" \
    "${support_rollout_summary_path}" \
    "${support_platform_risk_matrix_path}" \
    "${support_redaction_audit_path}" \
    "${support_leak_fixture_matrix_path}" \
    "${support_privacy_summary_path}" \
    "${support_doctor_report_path}"; do
    if [[ ! -f "${required_path}" ]]; then
      echo "required artifact missing: ${required_path}" >&2
      failed_command="artifact_presence_check (${required_path})"
      return 1
    fi
  done
}

run_mode() {
  case "$mode" in
    artifacts)
      run_artifact_flow || return $?
      ;;
    check)
      run_step \
        "cargo check -p frankenengine-engine --bin frankenctl --test frankenctl_cli" \
        "0" \
        "" \
        cargo check -p frankenengine-engine --bin frankenctl --test frankenctl_cli || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_artifact_flow || return $?
      ;;
    test)
      run_step \
        "cargo test -p frankenengine-engine --test frankenctl_cli frankenctl_react_" \
        "0" \
        "" \
        cargo test -p frankenengine-engine --test frankenctl_cli frankenctl_react_ || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_artifact_flow || return $?
      ;;
    clippy)
      run_step \
        "cargo clippy -p frankenengine-engine --bin frankenctl --test frankenctl_cli -- -D warnings" \
        "0" \
        "" \
        cargo clippy -p frankenengine-engine --bin frankenctl --test frankenctl_cli -- -D warnings || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_artifact_flow || return $?
      ;;
    ci)
      run_step \
        "cargo check -p frankenengine-engine --bin frankenctl --test frankenctl_cli" \
        "0" \
        "" \
        cargo check -p frankenengine-engine --bin frankenctl --test frankenctl_cli || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_step \
        "cargo test -p frankenengine-engine --test frankenctl_cli frankenctl_react_" \
        "0" \
        "" \
        cargo test -p frankenengine-engine --test frankenctl_cli frankenctl_react_ || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_step \
        "cargo clippy -p frankenengine-engine --bin frankenctl --test frankenctl_cli -- -D warnings" \
        "0" \
        "" \
        cargo clippy -p frankenengine-engine --bin frankenctl --test frankenctl_cli -- -D warnings || return $? # rch-cargo-allow: delegated to run_step -> run_rch
      run_artifact_flow || return $?
      ;;
    *)
      echo "usage: $0 [artifacts|check|test|clippy|ci]" >&2
      exit 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome error_code_json git_commit dirty_worktree idx comma

  if [[ "${manifest_written}" == true ]]; then
    return
  fi
  manifest_written=true

  if [[ "${exit_code}" -eq 0 ]]; then
    outcome="pass"
    error_code_json="null"
  else
    outcome="fail"
    error_code_json='"FE-RGC-912A-WORKFLOW-0001"'
  fi

  git_commit="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
  if git diff --quiet --ignore-submodules HEAD -- >/dev/null 2>&1; then
    dirty_worktree=false
  else
    dirty_worktree=true
  fi

  if (( ${#commands_run[@]} > 0 )); then
    printf '%s\n' "${commands_run[@]}" >"$commands_path"
  else
    : >"$commands_path"
  fi

  if [[ ! -s "${events_path}" ]]; then
    append_event "workflow_completed" "gate" "${outcome}" "${workflow_trace_id}" "${workflow_decision_id}" "${workflow_policy_id}" "${error_code_json}" "null"
  else
    append_event "workflow_completed" "gate" "${outcome}" "${workflow_trace_id}" "${workflow_decision_id}" "${workflow_policy_id}" "${error_code_json}" "null"
  fi

  {
    echo "{"
    echo '  "schema_version": "franken-engine.frankenctl.react-cli-workflow.run-manifest.v1",'
    echo '  "bead_id": "bd-1lsy.10.12.1",'
    echo "  \"component\": \"${component}\","
    echo "  \"scenario_id\": \"${scenario_id}\","
    echo "  \"mode\": \"${mode}\","
    echo "  \"toolchain\": \"${toolchain}\","
    echo "  \"cargo_target_dir\": \"${target_dir}\","
    echo "  \"rch_exec_timeout_seconds\": ${rch_timeout_seconds},"
    echo "  \"trace_id\": \"${workflow_trace_id}\","
    echo "  \"decision_id\": \"${workflow_decision_id}\","
    echo "  \"policy_id\": \"${workflow_policy_id}\","
    echo "  \"generated_at_utc\": \"${timestamp}\","
    echo "  \"git_commit\": \"${git_commit}\","
    echo "  \"dirty_worktree\": ${dirty_worktree},"
    echo "  \"outcome\": \"${outcome}\","
    echo "  \"error_code\": ${error_code_json},"
    if [[ -n "${failed_command}" ]]; then
      echo "  \"failed_command\": \"$(parser_frontier_json_escape "${failed_command}")\","
    fi
    echo "  \"replay_command\": \"$(parser_frontier_json_escape "${replay_command}")\","
    echo '  "deterministic_environment": {'
    parser_frontier_emit_manifest_environment_fields "    "
    echo '  },'
    echo '  "commands": ['
    for ((idx = 0; idx < ${#commands_run[@]}; idx++)); do
      comma=","
      if [[ "${idx}" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(parser_frontier_json_escape "${commands_run[$idx]}")\"${comma}"
    done
    echo '  ],'
    echo '  "artifacts": {'
    echo "    \"manifest\": \"${manifest_path}\","
    echo "    \"events\": \"${events_path}\","
    echo "    \"commands\": \"${commands_path}\","
    echo "    \"trace_ids\": \"${trace_ids_path}\","
    echo "    \"react_cli_contract\": \"${contract_path}\","
    echo "    \"react_compile_report\": \"${compile_report_path}\","
    echo "    \"react_build_report\": \"${build_report_path}\","
    echo "    \"doctor_input\": \"${doctor_input_path}\","
    echo "    \"doctor_report\": \"${doctor_report_path}\","
    echo "    \"react_help\": \"${help_output_path}\","
    echo "    \"step_logs_dir\": \"${step_logs_dir}\","
    echo "    \"support_bundle_index\": \"${support_index_path}\","
    echo '    "support_bundle": ['
    echo '      "support_bundle/index.json",'
    echo '      "support_bundle/preflight_report.json",'
    echo '      "support_bundle/onboarding_scorecard.json",'
    echo '      "support_bundle/rollout_decision_artifact.json",'
    echo '      "support_bundle/rollout_decision_packet.json",'
    echo '      "support_bundle/rollout_decision_summary.md",'
    echo '      "support_bundle/platform_risk_matrix.json",'
    echo '      "support_bundle/redaction_audit_report.json",'
    echo '      "support_bundle/leak_fixture_matrix.json",'
    echo '      "support_bundle/privacy_verdict_summary.md",'
    echo '      "support_bundle/frankenctl_doctor_report.json"'
    echo '    ]'
    echo '  },'
    echo '  "consumer_routes": ['
    echo '    {"consumer":"doctor","artifact":"doctor_input.json","command":"frankenctl doctor --input <runtime_input.json> [--summary] [--out-dir <path>]"},'
    echo '    {"consumer":"support_bundle","artifact":"support_bundle/index.json","command":"frankenctl doctor --input <runtime_input.json> --out-dir <path>"},'
    echo '    {"consumer":"support_bundle","artifact":"support_bundle/preflight_report.json","command":"frankenctl doctor --input <runtime_input.json> --out-dir <path>"},'
    echo '    {"consumer":"docs_smoke","artifact":"react_cli_contract.json","command":"frankenctl react contract --trace-id <id> --decision-id <id> --policy-id <id>"}'
    echo '  ],'
    echo '  "operator_verification": ['
    echo "    \"cat ${manifest_path}\","
    echo "    \"cat ${events_path}\","
    echo "    \"cat ${commands_path}\","
    echo "    \"cat ${trace_ids_path}\","
    echo "    \"cat ${contract_path}\","
    echo "    \"cat ${compile_report_path}\","
    echo "    \"cat ${build_report_path}\","
    echo "    \"cat ${doctor_report_path}\","
    echo "    \"cat ${support_index_path}\","
    echo "    \"cat ${support_redaction_audit_path}\","
    echo "    \"cat ${support_leak_fixture_matrix_path}\","
    echo "    \"cat ${support_privacy_summary_path}\","
    echo "    \"${replay_command}\""
    echo '  ]'
    echo "}"
  } >"$manifest_path"

  echo "frankenctl React CLI workflow manifest: ${manifest_path}"
  echo "frankenctl React CLI workflow events: ${events_path}"
  echo "frankenctl React CLI workflow commands: ${commands_path}"
  echo "frankenctl React CLI workflow trace ids: ${trace_ids_path}"
}

main_exit=0
run_mode || main_exit=$?
write_manifest "$main_exit"
exit "$main_exit"
