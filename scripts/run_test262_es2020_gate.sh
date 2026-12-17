#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

mode="${1:-ci}"
default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${root_dir}/rust-toolchain.toml" | head -n 1)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
target_dir="${CARGO_TARGET_DIR:-$root_dir/target}"
artifact_root="${TEST262_GATE_ARTIFACT_ROOT:-artifacts/test262_es2020_gate}"
timestamp="$(date -u +"%Y%m%dT%H%M%SZ")"
mkdir -p "$artifact_root"
run_dir="$(mktemp -d "${artifact_root}/${timestamp}.XXXXXXXX")"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/test262_gate_events.jsonl"
commands_path="${run_dir}/commands.txt"
logs_dir="${run_dir}/logs"

trace_id="trace-test262-gate-${timestamp}"
decision_id="decision-test262-gate-${timestamp}"
policy_id="policy-test262-es2020"
component="test262_es2020_gate_runner"
bead_id="${TEST262_GATE_BEAD_ID:-bd-11p}"
run_date="$(date -u +%Y-%m-%d)"
rch_timeout_seconds="${RCH_EXEC_TIMEOUT_SECONDS:-900}"
pins_path="crates/franken-engine/tests/test262_conformance_pins.toml"
profile_path="crates/franken-engine/tests/test262_es2020_profile.toml"
waivers_path="crates/franken-engine/tests/test262_conformance_waivers.toml"
case_vectors_path="crates/franken-engine/tests/test262_case_vectors.jsonl"
runner_output_root="${run_dir}/test262_runner"
canonical_hwm_path="${run_dir}/test262_hwm.json"

mkdir -p "$logs_dir"

run_rch() {
  local -a timeout_prefix=()
  if command -v timeout >/dev/null 2>&1; then
    timeout_prefix=(timeout "${rch_timeout_seconds}")
  fi
  if ! command -v rch >/dev/null 2>&1; then
    echo "rch is required for test262 ES2020 gate heavy commands" >&2
    return 2
  fi
  CARGO_TARGET_DIR="$target_dir" RCH_REQUIRE_REMOTE=1 \
    "${timeout_prefix[@]}" rch exec --require-remote -- env \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "$@"
}

rch_reject_local_fallback() {
  local log_path="$1"
  if grep -Eiq 'Remote toolchain failure, falling back to local|falling back to local|fallback to local|local fallback|running locally|\[RCH\] local \(|Failed to query daemon:.*running locally|Dependency preflight blocked remote execution|RCH-E326' "$log_path"; then
    echo "rch reported local fallback; refusing local execution for heavy command" >&2
    return 1
  fi
}

json_escape() {
  local input="$1"
  input="${input//\\/\\\\}"
  input="${input//\"/\\\"}"
  input="${input//$'\n'/\\n}"
  printf '%s' "$input"
}

declare -a commands_run=()
declare -a command_logs=()
failed_command=""
failed_log_path=""
runner_manifest_path=""
runner_evidence_path=""
runner_hwm_path=""
runner_canonical_hwm_path=""
runner_case_execution_path=""

run_step() {
  local command_text="$1"
  shift
  local step_index="${#commands_run[@]}"
  local log_path run_status tee_status
  local -a pipeline_status=()
  log_path="${logs_dir}/step_$(printf '%02d' "$step_index").log"
  commands_run+=("$command_text")
  command_logs+=("$log_path")
  echo "==> $command_text"
  if [[ "$1" == run_rch ]]; then
    run_rch "${@:2}" 2>&1 | tee "$log_path"
    pipeline_status=("${PIPESTATUS[@]}")
  else
    "$@" 2>&1 | tee "$log_path"
    pipeline_status=("${PIPESTATUS[@]}")
  fi
  run_status="${pipeline_status[0]:-1}"
  tee_status="${pipeline_status[1]:-1}"

  if [[ "$tee_status" -ne 0 ]]; then
    failed_command="${command_text} (tee-exit=${tee_status})"
    failed_log_path="$log_path"
    return 1
  fi

  if [[ "$run_status" -ne 0 ]]; then
    failed_command="$command_text"
    failed_log_path="$log_path"
    return "$run_status"
  fi

  if [[ "$1" == run_rch ]] && ! rch_reject_local_fallback "$log_path"; then
    failed_command="${command_text} (rch-local-fallback-detected)"
    failed_log_path="$log_path"
    return 1
  fi

  return 0
}

run_cargo() {
  local -a command=(cargo "$1" --locked -p frankenengine-engine --test test262_release_gate
                    --test p2_conformance_eval_isolation_integration --bin franken_test262_runner)
  if [[ "$1" == clippy ]]; then
    command+=(-- -D warnings)
  fi
  run_step "${command[*]}" run_rch "${command[@]}"
}

verify_live_vectors() {
  python3 - "$1" "$runner_output_root" "$case_vectors_path" "$canonical_hwm_path" "$2" <<'PY'
from collections import Counter
import json
from pathlib import Path
import re
import sys

log, output, vectors, canonical = map(Path, sys.argv[1:5])
status = int(sys.argv[5])
def unique(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise SystemExit(f"Duplicate Test262 field {key!r}")
        values[key] = value
    return values

def decode(data):
    return json.loads(data, object_pairs_hook=unique)

def rows(path):
    return [decode(line) for line in path.read_bytes().splitlines()]

summary = unique(re.findall(r"^test262 (\w+)=(.*)$", log.read_text(), re.M))
run_id = summary.get("run_id", "")
if not re.fullmatch(r"test262-[0-9a-f]+", run_id) or summary.get("execution_mode") != "live_case_vectors":
    raise SystemExit("Expected a live Test262 run")
root = output / run_id
paths = {"run_manifest": root / "run_manifest.json", "evidence": root / "test262_evidence.jsonl",
         "case_execution": root / "test262_case_execution.jsonl",
         "high_water_mark": root / "test262_hwm.json", "canonical_high_water_mark": canonical}
for key, path in paths.items():
    if root.is_symlink() or path.is_symlink() or not path.is_file() or Path(summary[key]) != path:
        raise SystemExit(f"Missing or unexpected Test262 {key} at {path}")
manifest = decode(paths["run_manifest"].read_bytes())
header, *events = rows(paths["evidence"])
expected = unique((v["test_id"], v["expected_value"]) for v in rows(vectors))
if not expected or manifest["run_id"] != run_id or header["run_id"] != run_id:
    raise SystemExit("Wrong Test262 run or empty vector selection")
outcomes = unique((e["test_id"], e["outcome"]) for e in events)
counts = Counter(outcomes.values())
blocked = counts["fail"] + counts["timeout"] + counts["crash"]
if (summary["blocked"] != str(bool(blocked)).lower() or status != int(bool(blocked))
        or counts["pass"] + blocked != len(expected)):
    raise SystemExit("Unexpected Test262 exit status or skipped vector")
for key, count in (("total_profile_tests", len(expected)), ("passed", counts["pass"]),
                   ("failed", counts["fail"]), ("waived", 0), ("timed_out", counts["timeout"]),
                   ("crashed", counts["crash"]), ("blocked_failures", blocked)):
    if (summary[key] != str(count) or type(manifest[key]) is not int or manifest[key] != count
            or type(header[key]) is not int or header[key] != count):
        raise SystemExit(f"Test262 {key} disagrees with packaged vectors")
cases = rows(paths["case_execution"])
if (outcomes.keys() != expected.keys()
        or unique((c["test_id"], c["outcome"]) for c in cases) != outcomes
        or any(c["observed_value"] != expected[c["test_id"]] for c in cases if c["outcome"] == "pass")):
    raise SystemExit("Test262 observations disagree with packaged vectors")
hwm = decode(canonical.read_bytes())
if hwm != decode(paths["high_water_mark"].read_bytes()) or hwm["pass_count"] != counts["pass"]:
    raise SystemExit("Test262 high water marks disagree with the live run")
print(run_id)
PY
}

run_live() {
  local runner="${TEST262_RUNNER_BIN:-}" run_id command_text
  if [[ -z "$runner" && -n "${FRANKENCTL_BIN:-}" ]]; then
    runner="$(python3 -c 'from pathlib import Path
import sys
print(Path(sys.argv[1]).resolve().with_name("franken_test262_runner"))' "$FRANKENCTL_BIN")" || return
  elif [[ -z "$runner" && "$mode" == live ]]; then
    runner="$target_dir/release/franken_test262_runner"
  elif [[ -z "$runner" ]]; then
    # Retrieve the executable through RCH. A remote cargo run would leave
    # the result files in the worker's private source directory.
    local -a build=(cargo build --locked -p frankenengine-engine --bin franken_test262_runner)
    run_step "${build[*]}" run_rch "${build[@]}" || return
    runner="$target_dir/debug/franken_test262_runner"
  fi

  local -a args=("$runner" --pins "$pins_path" --profile "$profile_path" --waivers "$waivers_path"
                 --case-vectors "$case_vectors_path" --output-root "$runner_output_root"
                 --high-water-mark "$canonical_hwm_path" --run-date "$run_date")
  printf -v command_text '%q ' "${args[@]}"
  local status=0
  run_step "$command_text" "${args[@]}" || status=$?
  local runner_log_path="${command_logs[$(( ${#command_logs[@]} - 1 ))]}"
  if (( status != 0 )) && ! grep -Fxq 'test262 blocked=true' "$runner_log_path"; then
    return "$status"
  fi
  if ! run_id="$(verify_live_vectors "$runner_log_path" "$status")"; then
    failed_command="$command_text (invalid live results)"
    failed_log_path="$runner_log_path"
    return 1
  fi
  runner_manifest_path="$runner_output_root/$run_id/run_manifest.json"
  runner_evidence_path="$runner_output_root/$run_id/test262_evidence.jsonl"
  runner_hwm_path="$runner_output_root/$run_id/test262_hwm.json"
  runner_canonical_hwm_path="$canonical_hwm_path"
  runner_case_execution_path="$runner_output_root/$run_id/test262_case_execution.jsonl"
  return "$status"
}

run_mode() {
  case "$mode" in
    check|clippy)
      run_cargo "$mode"
      ;;
    test)
      run_cargo test && run_live
      ;;
    live)
      run_live
      ;;
    ci)
      run_cargo check && run_cargo test && run_live && run_cargo clippy
      ;;
    *)
      echo "usage: $0 [check|test|live|clippy|ci]" >&2
      return 2
      ;;
  esac
}

write_manifest() {
  local exit_code="${1:-0}"
  local outcome error_code failed_log_json runner_manifest_json runner_evidence_json
  local runner_hwm_json canonical_hwm_json runner_case_execution_json idx comma
  local manifest_display
  manifest_display="$(json_escape "$manifest_path")"

  if [[ "$exit_code" -eq 0 ]]; then
    outcome="pass"
    error_code="null"
  elif [[ -n "$failed_log_path" ]] && rg -q "test262 blocked=true" "$failed_log_path"; then
    outcome="blocked"
    error_code='"FE-T262-1005"'
  else
    outcome="fail"
    error_code='"FE-T262-1008"'
  fi

  if (( ${#commands_run[@]} > 0 )); then
    printf '%s\n' "${commands_run[@]}" >"$commands_path"
  else
    : >"$commands_path"
  fi

  if [[ -n "$failed_log_path" ]]; then
    failed_log_json="\"$(json_escape "$failed_log_path")\""
  else
    failed_log_json="null"
  fi

  if [[ -n "$runner_manifest_path" ]]; then
    runner_manifest_json="\"$(json_escape "$runner_manifest_path")\""
  else
    runner_manifest_json="null"
  fi

  if [[ -n "$runner_evidence_path" ]]; then
    runner_evidence_json="\"$(json_escape "$runner_evidence_path")\""
  else
    runner_evidence_json="null"
  fi

  if [[ -n "$runner_hwm_path" ]]; then
    runner_hwm_json="\"$(json_escape "$runner_hwm_path")\""
  else
    runner_hwm_json="null"
  fi

  if [[ -n "$runner_canonical_hwm_path" ]]; then
    canonical_hwm_json="\"$(json_escape "$runner_canonical_hwm_path")\""
  else
    canonical_hwm_json="null"
  fi

  if [[ -n "$runner_case_execution_path" ]]; then
    runner_case_execution_json="\"$(json_escape "$runner_case_execution_path")\""
  else
    runner_case_execution_json="null"
  fi

  cat >"$events_path" <<JSONL
{"trace_id":"${trace_id}","decision_id":"${decision_id}","policy_id":"${policy_id}","component":"${component}","event":"suite_completed","outcome":"${outcome}","error_code":${error_code}}
JSONL

  {
    echo "{";
    echo '  "schema_version": "franken-engine.test262-gate.run-manifest.v2",';
    echo "  \"bead_id\": \"${bead_id}\",";
    echo "  \"timestamp_utc\": \"$(json_escape "$timestamp")\",";
    echo "  \"mode\": \"$(json_escape "$mode")\",";
    echo "  \"toolchain\": \"$(json_escape "$toolchain")\",";
    echo "  \"cargo_target_dir\": \"$(json_escape "$target_dir")\",";
    echo "  \"run_date\": \"$(json_escape "$run_date")\",";
    echo "  \"trace_id\": \"$(json_escape "$trace_id")\",";
    echo "  \"decision_id\": \"$(json_escape "$decision_id")\",";
    echo "  \"policy_id\": \"$(json_escape "$policy_id")\",";
    echo "  \"outcome\": \"$(json_escape "$outcome")\",";
    echo "  \"failed_command\": \"$(json_escape "$failed_command")\",";
    echo "  \"failed_log\": ${failed_log_json},";
    echo '  "fixture_inputs": {';
    echo "    \"pins\": \"$(json_escape "$pins_path")\",";
    echo "    \"profile\": \"$(json_escape "$profile_path")\",";
    echo "    \"waivers\": \"$(json_escape "$waivers_path")\",";
    echo "    \"case_vectors\": \"$(json_escape "$case_vectors_path")\"";
    echo '  },';
    echo '  "runner_artifacts": {';
    echo "    \"runner_manifest\": ${runner_manifest_json},";
    echo "    \"runner_evidence\": ${runner_evidence_json},";
    echo "    \"runner_high_water_mark\": ${runner_hwm_json},";
    echo "    \"canonical_high_water_mark\": ${canonical_hwm_json},";
    echo "    \"runner_case_execution\": ${runner_case_execution_json}";
    echo '  },';
    echo '  "commands": [';
    for ((idx = 0; idx < ${#commands_run[@]}; idx++)); do
      comma=","
      if [[ "$idx" == "$(( ${#commands_run[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(json_escape "${commands_run[$idx]}")\"${comma}"
    done
    echo '  ],';
    echo '  "command_logs": [';
    for ((idx = 0; idx < ${#command_logs[@]}; idx++)); do
      comma=","
      if [[ "$idx" == "$(( ${#command_logs[@]} - 1 ))" ]]; then
        comma=""
      fi
      echo "    \"$(json_escape "${command_logs[$idx]}")\"${comma}"
    done
    echo '  ],';
    echo '  "targets": [';
    if [[ "$mode" != live ]]; then
      echo '    "test262_release_gate",';
      echo '    "p2_conformance_eval_isolation_integration",';
    fi
    echo '    "franken_test262_runner"';
    echo '  ],';
    echo '  "operator_verification": [';
    echo "    \"cat $manifest_display\",";
    echo "    \"cat $(json_escape "$events_path")\",";
    echo "    \"cat $(json_escape "$commands_path")\",";
    echo "    \"find $(json_escape "$runner_output_root") -maxdepth 2 -type f | sort\",";
    echo "    \"cat $(json_escape "$runner_output_root")/*/test262_case_execution.jsonl\",";
    echo "    \"cat $(json_escape "$canonical_hwm_path")\",";
    echo "    \"${0} ci\"";
    echo '  ]';
    echo "}";
  } >"$manifest_path"
}

set +e
run_mode
exit_code=$?
set -e

write_manifest "$exit_code"

echo "test262 gate run manifest: ${manifest_path}"
echo "test262 gate events: ${events_path}"

exit "$exit_code"
