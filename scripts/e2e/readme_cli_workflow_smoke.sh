#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readme_path="${root_dir}/README.md"
source "${root_dir}/scripts/lib/proof_artifact_contract.sh"

workflow_id="readme-cli-workflow-smoke-v1"
manifest_schema="franken-engine.readme-cli-workflow-smoke.v1"
frankenctl_schema="franken-engine.frankenctl.v1"
frankenctl_run_schema="franken-engine.frankenctl.run.v2"
compile_artifact_schema="franken-engine.frankenctl.compile-artifact.v1"
fixture_schema="franken-engine.readme-cli-workflow.fixture.v1"
version_stdout_schema="franken-engine.frankenctl.version.stdout.v1"
readme_section="README.md#quick-start"
debug_section="README.md#navigating-a-trace-with-the-replay-debugger"
debug_command="./target/release/frankenctl replay debug --trace ./examples/05_replay_demo/sample_trace.json --script ./examples/05_replay_demo/navigation.jsonl --checkpoint-interval 1 --mode strict"

artifact_root="${README_CLI_WORKFLOW_ARTIFACT_ROOT:-${root_dir}/artifacts/readme_cli_workflow_smoke}"
run_id="${README_CLI_WORKFLOW_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
run_dir="${README_CLI_WORKFLOW_RUN_DIR:-${artifact_root}/${run_id}}"
workspace_dir="${run_dir}/workspace"
step_logs_dir="${run_dir}/step_logs"
manifest_path="${run_dir}/run_manifest.json"
events_path="${run_dir}/events.jsonl"
commands_path="${run_dir}/commands.txt"

require_tool() {
  local tool="$1"
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "required tool not found: ${tool}" >&2
    exit 2
  fi
}

monotonic_milliseconds() {
  local value
  # This runs twice per command. The built-in clock needs no site packages.
  if ! value="$(python3 -I -S -c 'import time; print(time.monotonic_ns() // 1000000)')"; then
    echo "README workflow smoke could not read the monotonic clock" >&2
    return 1
  fi
  # Bound the decimal before shell arithmetic, which uses signed integers.
  if ! [[ "$value" =~ ^[0-9]+$ ]] || [[ "${#value}" -gt 18 ]]; then
    echo "README workflow smoke received an invalid monotonic clock value" >&2
    return 1
  fi
  printf '%s\n' "$value"
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  else
    openssl dgst -sha256 "$path" | awk '{print $NF}'
  fi
}

sha256_text() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  else
    openssl dgst -sha256 | awk '{print $NF}'
  fi
}

json_args() {
  jq -nc --args '$ARGS.positional' -- "$@"
}

readme_line_for() {
  local needle="$1"
  local heading="## Quick Start"
  if [[ "$needle" == "$debug_command" ]]; then
    heading="## Navigating a trace with the replay debugger"
  fi
  # Normalize the needle's internal whitespace to single spaces so the contract
  # match is independent of how the README formats the command.
  # Normalize the README the same way before searching: join trailing-backslash
  # continuation lines into one logical line (keyed to the first physical line
  # number) and collapse runs of whitespace. The README documents each CLI
  # command as a multi-line, space-aligned block (`cmd \` + indented flags), so a
  # literal single-line grep would spuriously report contract drift even though
  # the command is present. This keeps the contract ("the README documents this
  # exact command, modulo shell line-continuation formatting") while matching the
  # form the README actually ships.
  # ENVIRON preserves literal backslashes in commands such as printf.
  README_NEEDLE="$needle" awk -v heading="$heading" '
    BEGIN { needle=ENVIRON["README_NEEDLE"]; gsub(/[[:space:]]+/, " ", needle) }
    function flush() {
      if (!have) return
      gsub(/[ \t]+/, " ", buf)
      sub(/^ +/, "", buf)
      sub(/ +$/, "", buf)
      if (!found && buf == needle) { print start; found=1 }
      have=0
      buf=""
    }
    /^## / { flush(); active=($0 == heading); next }
    !active { next }
    { line=$0
      if(!have){ start=NR; have=1 }
      if(line ~ /\\[ \t]*$/){ sub(/\\[ \t]*$/, "", line); buf=buf line " " }
      else { buf=buf line; flush() }
    }
    END{ flush() }
  ' "$readme_path"
}

resolve_cargo_target_dir() {
  local target_dir="${CARGO_TARGET_DIR:-target}"
  if [[ "$target_dir" = /* ]]; then
    printf '%s\n' "$target_dir"
  else
    printf '%s/%s\n' "$root_dir" "$target_dir"
  fi
}

assert_readme_contains() {
  local needle="$1"
  if [[ -z "$(readme_line_for "$needle")" ]]; then
    echo "README CLI contract drift: missing command: ${needle}" >&2
    exit 3
  fi
}

resolve_frankenctl_bin() {
  local candidate="${FRANKENCTL_BIN:-}"
  if [[ -z "$candidate" ]]; then
    candidate="$(resolve_cargo_target_dir)/release/frankenctl"
  fi
  if [[ ! -x "$candidate" ]]; then
    cat >&2 <<EOF
frankenctl binary is not executable: ${candidate}
Set FRANKENCTL_BIN=/path/to/frankenctl or build it first, for example:
  RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --release --locked -p frankenengine-engine --bin frankenctl
EOF
    exit 4
  fi
  local candidate_dir
  local candidate_base
  candidate_dir="$(cd "$(dirname "$candidate")" && pwd)"
  candidate_base="$(basename "$candidate")"
  printf '%s/%s\n' "$candidate_dir" "$candidate_base"
}

write_event() {
  local step_name="$1"
  local readme_command="$2"
  local command_name="$3"
  local args_json="$4"
  local cwd="$5"
  local artifact_path="$6"
  local artifact_schema="$7"
  local exit_code="$8"
  local expected_exit_code="$9"
  local stdout_path="${10}"
  local stderr_path="${11}"
  local duration_ms="${12}"
  local decision="${13}"
  local error_code="${14}"
  local remediation="${15}"
  local readme_line="${16}"
  local artifact_sha256="${17}"
  local link_signature="${18}"
  local signed_link="${19}"
  local readme_line_json="null"
  local severity="info"

  if [[ -n "$readme_line" ]]; then
    readme_line_json="$readme_line"
  fi
  if [[ "$decision" != "passed" ]]; then
    severity="error"
  fi

  jq -nc \
    --arg schema_version "$PROOF_ARTIFACT_EVENT_SCHEMA_VERSION" \
    --arg event_name "readme_cli_workflow.step_completed" \
    --arg severity "$severity" \
    --arg workflow_id "$workflow_id" \
    --arg step_name "$step_name" \
    --arg readme_section "$readme_section" \
    --arg readme_command "$readme_command" \
    --arg command "$command_name" \
    --argjson args "$args_json" \
    --arg cwd "$cwd" \
    --arg artifact_path "$artifact_path" \
    --arg schema_id "$artifact_schema" \
    --argjson exit_code "$exit_code" \
    --argjson expected_exit_code "$expected_exit_code" \
    --arg stdout_path "$stdout_path" \
    --arg stderr_path "$stderr_path" \
    --argjson duration_ms "$duration_ms" \
    --arg decision "$decision" \
    --arg error_code "$error_code" \
    --arg remediation "$remediation" \
    --argjson readme_line "$readme_line_json" \
    --arg artifact_sha256 "$artifact_sha256" \
    --arg link_signature "$link_signature" \
    --arg signed_link "$signed_link" \
    '{
      schema_version: $schema_version,
      event_name: $event_name,
      severity: $severity,
      step_id: $step_name,
      command_id: $step_name,
      workflow_id: $workflow_id,
      step_name: $step_name,
      readme_section: $readme_section,
      readme_line: $readme_line,
      readme_command: $readme_command,
      command: $command,
      args: $args,
      cwd: $cwd,
      artifact_path: $artifact_path,
      schema_id: $schema_id,
      exit_code: $exit_code,
      expected_exit_code: $expected_exit_code,
      exit_code_matches_expectation: ($exit_code == $expected_exit_code),
      stdout_path: $stdout_path,
      stderr_path: $stderr_path,
      duration_ms: $duration_ms,
      decision: $decision,
      error_code: (if $error_code == "" then null else $error_code end),
      remediation: (if $remediation == "" then null else $remediation end),
      artifact_sha256: (if $artifact_sha256 == "" then null else $artifact_sha256 end),
      link_signature: $link_signature,
      signed_link: $signed_link
    }' >>"$events_path"
}

validate_step_artifact() {
  local step_name="$1"
  local artifact_path="$2"
  local stdout_path="$3"
  local compiled="${workspace_dir}/artifacts/demo.compile.json"
  local executed="${workspace_dir}/artifacts/demo.run.json"

  case "$step_name" in
    setup_demo_source)
      [[ -s "$artifact_path" ]]
      ;;
    setup_artifacts_dir)
      [[ -d "$artifact_path" ]]
      ;;
    stage_replay_fixture)
      cmp "$root_dir/examples/05_replay_demo/sample_trace.json" "$artifact_path" &&
        cmp "$root_dir/examples/05_replay_demo/navigation.jsonl" "$workspace_dir/examples/05_replay_demo/navigation.jsonl"
      ;;
    version)
      grep -Eq '^frankenctl [0-9]+\.[0-9]+\.[0-9]+' "$stdout_path"
      ;;
    compile)
      local source_hash
      source_hash="$(sha256_file "$workspace_dir/demo.js")" || return 1
      jq -se --arg schema "$compile_artifact_schema" --arg digest "sha256:$source_hash" \
        --slurpfile summary "$stdout_path" '
        length == 1 and ($summary | length) == 1 and (.[0] |
          .schema_version == $schema and .source_path == "./demo.js" and .parse_goal == "script"
          and .source_ingestion.original_source_hash == $digest
          and .source_ingestion.normalized_source_hash == $digest
          and .source_ingestion == $summary[0].source_ingestion
          and .hashes == $summary[0].hashes
          and .trace_id == $summary[0].trace_id and .decision_id == $summary[0].decision_id
          and .policy_id == $summary[0].policy_id
          and $summary[0].artifact_path == "./artifacts/demo.compile.json"
        )' "$artifact_path" >/dev/null
      ;;
    verify_compile_artifact)
      jq -se --arg schema "$frankenctl_schema" --slurpfile compiled "$compiled" '
        length == 1 and (.[0] |
          .schema_version == $schema and .passed == true and .errors == []
          and .artifact_path == "./artifacts/demo.compile.json"
          and .trace_id == $compiled[0].trace_id and .decision_id == $compiled[0].decision_id
          and .policy_id == $compiled[0].policy_id
        )' "$stdout_path" >/dev/null
      ;;
    run)
      # The ordinary script run uses an extension label when lowering. Bind
      # the source to compile, then the executed IR3 to the run's IR4 witness.
      python3 - "$artifact_path" "$stdout_path" "$compiled" "$workspace_dir/demo.js" "$frankenctl_run_schema" <<'PY'
import json
from pathlib import Path
import sys

report, printed, compiled = (json.loads(Path(p).read_bytes()) for p in sys.argv[1:4])
inputs = report["replay_input"]
witness = report["ir4_witness"]
executed = witness["executed_ir3_hash"]
valid = (
    report == printed and report["schema_version"] == sys.argv[5]
    and report["source_ingestion"] == compiled["source_ingestion"]
    and report["extension_id"] == inputs["extension_id"] == "demo-ext"
    and report["parse_goal"] == inputs["parse_goal"] == compiled["parse_goal"]
    and inputs["source_label"] == compiled["source_path"]
    and inputs["source"].encode() == Path(sys.argv[4]).read_bytes() == b"const answer = 40 + 2;\n"
    and report["trace_id"] == inputs["randomness_transcript"]["session_id"]
    and witness == inputs["unsigned_execution_content"]["ir4_witness"]
    and witness["header"]["source_hash"] == witness["executed_ir3_hash"]
    and isinstance(executed, list) and len(executed) == 32
    and all(type(byte) is int and 0 <= byte <= 255 for byte in executed)
    and bytes(executed).hex() == inputs["ir3_hash"]
)
sys.exit(0 if valid else 1)
PY
      ;;
    replay_run)
      jq -se --arg schema "$frankenctl_schema" --slurpfile run "$executed" \
        --slurpfile printed "$stdout_path" '
        length == 1 and . == $printed and (.[0] |
          .schema_version == $schema and .complete == true
          and .mode == "strict" and .replay_kind == "reexecution"
          and .session_id == $run[0].trace_id and .trace_path == $run[0].report_path
          and .ir3_hash_match == true and .unsigned_execution_content_match == true
          and .decisions_match == true and .randomness_transcript_match == true
          and .critical_divergences == 0 and .divergence_count == 0
          and .event_count == ($run[0].replay_input.randomness_transcript.events | length)
          and .replayed_events == .event_count
        )' "$artifact_path" >/dev/null
      ;;
    replay_debug)
      # Robot command errors are JSON responses even when the process exits 0.
      jq -se 'all(.[]; .ok == true and .payload.state.divergence_count == 0)
        and map(.payload.kind) == ["state","stepped","stepped","stepped","state"]
        and map(.payload.state.tick) == [0,1,0,1,1]
        and map(.payload.state.replayed_events) == [0,1,0,1,1]
        and map(.payload.state.virtual_ts) == [0,1000,0,1000,1000]
        and map(.payload.state.at_end) == [false,true,false,true,true]' "$artifact_path" >/dev/null
      ;;
    *)
      [[ -s "$artifact_path" || -s "$stdout_path" ]]
      ;;
  esac
}

run_step() {
  local step_index="$1"
  local step_name="$2"
  local readme_command="$3"
  local artifact_rel="$4"
  local artifact_schema="$5"
  local expected_exit_code="$6"
  local executable="$7"
  shift 7
  local exec_args=("$@")
  if [[ "$step_name" == replay_debug || "$step_name" == stage_replay_fixture ]]; then
    local readme_section="$debug_section"
  fi
  local step_prefix
  local stdout_path
  local stderr_path
  local command_name
  local args_as_json
  local readme_line
  local start_ms
  local end_ms
  local duration_ms
  local exit_code
  local decision="passed"
  local error_code=""
  local remediation=""
  local artifact_path
  local artifact_sha256=""
  local artifact_path_for_event
  local stdout_path_for_event
  local stderr_path_for_event
  local workspace_dir_for_event
  local link_signature
  local signed_link

  if ! [[ "$expected_exit_code" =~ ^-?[0-9]+$ ]]; then
    echo "invalid expected exit code for step ${step_name}: ${expected_exit_code}" >&2
    exit 5
  fi

  step_prefix="$(printf '%03d' "$step_index")"
  stdout_path="${step_logs_dir}/step_${step_prefix}_${step_name}.stdout"
  stderr_path="${step_logs_dir}/step_${step_prefix}_${step_name}.stderr"

  if [[ "$executable" == "$frankenctl_bin" ]]; then
    command_name="frankenctl"
  else
    command_name="${executable##*/}"
  fi
  args_as_json="$(json_args "${exec_args[@]}")"
  readme_line="$(readme_line_for "$readme_command")"

  if [[ "$artifact_rel" == "__stdout__" ]]; then
    artifact_path="$stdout_path"
  else
    artifact_path="${workspace_dir}/${artifact_rel}"
  fi

  {
    printf '[step %03d] cwd=%s\n' "$step_index" "$workspace_dir"
    printf '  README: %s:%s %s\n' "$readme_path" "${readme_line:-unknown}" "$readme_command"
    printf '  display: %s\n' "$readme_command"
    printf '  expected_exit_code: %s\n' "$expected_exit_code"
    printf '  actual:'
    printf ' %q' "$executable" "${exec_args[@]}"
    printf '\n'
  } >>"$commands_path"

  start_ms="$(monotonic_milliseconds)" || return 1
  set +e
  (
    cd "$workspace_dir" || exit 1
    "$executable" "${exec_args[@]}"
  ) >"$stdout_path" 2>"$stderr_path"
  exit_code=$?
  set -e
  end_ms="$(monotonic_milliseconds)" || return 1
  if ((10#$end_ms < 10#$start_ms)); then
    echo "README workflow smoke monotonic clock regressed at step ${step_name}" >&2
    return 1
  fi
  duration_ms=$((10#$end_ms - 10#$start_ms))

  if [[ "$exit_code" -ne "$expected_exit_code" ]]; then
    decision="failed"
    error_code="unexpected_exit_code"
    remediation="Expected exit code ${expected_exit_code}; inspect stderr_path and rerun the README command from cwd."
  elif [[ "$expected_exit_code" -eq 0 ]] && ! validate_step_artifact "$step_name" "$artifact_path" "$stdout_path"; then
    decision="failed"
    error_code="artifact_validation_failed"
    remediation="The command exited successfully but did not emit the README contract artifact."
  fi

  if [[ -f "$artifact_path" ]]; then
    artifact_sha256="$(sha256_file "$artifact_path")"
  elif [[ -d "$artifact_path" ]]; then
    artifact_sha256="$(printf '%s' "directory:${artifact_path}" | sha256_text)"
  fi
  # All four paths are children of the fresh run directory. Strip the known
  # checkout prefix once per path, leaving external artifact roots intact.
  artifact_path_for_event="${artifact_path#"$root_dir"/}"
  stdout_path_for_event="${stdout_path#"$root_dir"/}"
  stderr_path_for_event="${stderr_path#"$root_dir"/}"
  workspace_dir_for_event="${workspace_dir#"$root_dir"/}"
  link_signature="$(
    printf '%s' "${workflow_id}|${step_name}|${readme_section}|${readme_line}|${artifact_path_for_event}|${artifact_sha256}" \
      | sha256_text
  )"
  signed_link="sha256:${link_signature}:${artifact_path_for_event}"

  write_event \
    "$step_name" \
    "$readme_command" \
    "$command_name" \
    "$args_as_json" \
    "$workspace_dir_for_event" \
    "$artifact_path_for_event" \
    "$artifact_schema" \
    "$exit_code" \
    "$expected_exit_code" \
    "$stdout_path_for_event" \
    "$stderr_path_for_event" \
    "$duration_ms" \
    "$decision" \
    "$error_code" \
    "$remediation" \
    "$readme_line" \
    "$artifact_sha256" \
    "$link_signature" \
    "$signed_link"

  if [[ "$decision" != "passed" ]]; then
    echo "README workflow smoke failed at step ${step_name}; see ${stderr_path}" >&2
    return 1
  fi
}

write_manifest() {
  # A command can execute without its evidence being recorded. Refuse a green
  # bundle unless the exact workflow completed and every step has valid data.
  if ! jq -se --argjson expected_steps \
    '["version","setup_artifacts_dir","setup_demo_source","compile","verify_compile_artifact","run","stage_replay_fixture","replay_run","replay_debug"]' \
    'map(.step_name) == $expected_steps
     and all(.[];
       .decision == "passed"
       and .exit_code == .expected_exit_code
       and (.duration_ms | type == "number" and . >= 0)
       and (.artifact_sha256 | type == "string" and length > 0)
     )' "$events_path" >/dev/null; then
    echo "README workflow smoke has incomplete or invalid step evidence" >&2
    return 1
  fi
  # shellcheck disable=SC2094
  jq -n \
    --arg schema_version "$manifest_schema" \
    --arg workflow_id "$workflow_id" \
    --arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg repo_root "$root_dir" \
    --arg readme_path "$readme_path" \
    --arg readme_section "$readme_section" \
    --arg debug_section "$debug_section" \
    --arg frankenctl_bin "$frankenctl_bin" \
    --arg run_dir "$run_dir" \
    --arg workspace_dir "$workspace_dir" \
    --arg commands_path "$commands_path" \
    --arg events_path "$events_path" \
    --arg manifest_path "$manifest_path" \
    --slurpfile steps "$events_path" \
    '{
      schema_version: $schema_version,
      workflow_id: $workflow_id,
      generated_utc: $generated_utc,
      repo_root: $repo_root,
      frankenctl_bin: $frankenctl_bin,
      source_claims: [
        {
          document: $readme_path,
          section: $readme_section,
          claim: "README CLI Contract end-to-end frankenctl workflow"
        },
        {
          document: $readme_path,
          section: $debug_section,
          claim: "Replay debugger cursor navigation on the one-event example"
        }
      ],
      artifacts: {
        run_dir: $run_dir,
        workspace_dir: $workspace_dir,
        manifest_path: $manifest_path,
        command_transcript_path: $commands_path,
        structured_events_path: $events_path
      },
      steps: $steps,
      signed_artifact_links: [
        $steps[]
        | {
            step_name,
            readme_section,
            readme_line,
            artifact_path,
            artifact_sha256,
            link_signature,
            signed_link
          }
      ]
    }' >"$manifest_path"
}

require_tool jq
require_tool awk
require_tool python3
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  require_tool openssl
fi

assert_readme_contains "cargo build --release -p frankenengine-engine --bin frankenctl"
assert_readme_contains "./target/release/frankenctl version"
assert_readme_contains "mkdir -p ./artifacts"
assert_readme_contains "printf 'const answer = 40 + 2;\\n' > ./demo.js"
assert_readme_contains "./target/release/frankenctl compile --input ./demo.js --out ./artifacts/demo.compile.json --goal script"
assert_readme_contains "./target/release/frankenctl verify compile-artifact --input ./artifacts/demo.compile.json"
assert_readme_contains "./target/release/frankenctl run --input ./demo.js --extension-id demo-ext --out ./artifacts/demo.run.json"
assert_readme_contains "./target/release/frankenctl replay run --trace ./artifacts/demo.run.json --mode strict --out ./artifacts/replay_report.json"
assert_readme_contains "$debug_command"

frankenctl_bin="$(resolve_frankenctl_bin)"

mkdir -p "$run_dir"
if [[ -n "$(find "$run_dir" -mindepth 1 -print -quit)" ]]; then
  echo "README workflow smoke requires a fresh output directory: $run_dir" >&2
  exit 2
fi
mkdir "$workspace_dir" "$step_logs_dir"
: >"$events_path"
: >"$commands_path"

run_step 0 version \
  "./target/release/frankenctl version" \
  "__stdout__" \
  "$version_stdout_schema" \
  0 \
  "$frankenctl_bin" version

run_step 1 setup_artifacts_dir \
  "mkdir -p ./artifacts" \
  "artifacts" \
  "$fixture_schema" \
  0 \
  bash -c "mkdir -p ./artifacts"

run_step 2 setup_demo_source \
  "printf 'const answer = 40 + 2;\\n' > ./demo.js" \
  "demo.js" \
  "$fixture_schema" \
  0 \
  bash -c "printf 'const answer = 40 + 2;\n' > ./demo.js"

run_step 3 compile \
  "./target/release/frankenctl compile --input ./demo.js --out ./artifacts/demo.compile.json --goal script" \
  "artifacts/demo.compile.json" \
  "$compile_artifact_schema" \
  0 \
  "$frankenctl_bin" compile --input ./demo.js --out ./artifacts/demo.compile.json --goal script

run_step 4 verify_compile_artifact \
  "./target/release/frankenctl verify compile-artifact --input ./artifacts/demo.compile.json" \
  "__stdout__" \
  "$frankenctl_schema" \
  0 \
  "$frankenctl_bin" verify compile-artifact --input ./artifacts/demo.compile.json

run_step 5 run \
  "./target/release/frankenctl run --input ./demo.js --extension-id demo-ext --out ./artifacts/demo.run.json" \
  "artifacts/demo.run.json" \
  "$frankenctl_run_schema" \
  0 \
  "$frankenctl_bin" run --input ./demo.js --extension-id demo-ext --out ./artifacts/demo.run.json

mkdir -p "$workspace_dir/examples/05_replay_demo"
run_step 6 stage_replay_fixture \
  "cp ${root_dir}/examples/05_replay_demo/{sample_trace.json,navigation.jsonl} ./examples/05_replay_demo/" \
  "examples/05_replay_demo/sample_trace.json" \
  "$fixture_schema" \
  0 \
  cp "$root_dir"/examples/05_replay_demo/{sample_trace.json,navigation.jsonl} ./examples/05_replay_demo/

run_step 7 replay_run \
  "./target/release/frankenctl replay run --trace ./artifacts/demo.run.json --mode strict --out ./artifacts/replay_report.json" \
  "artifacts/replay_report.json" \
  "$frankenctl_schema" \
  0 \
  "$frankenctl_bin" replay run --trace ./artifacts/demo.run.json --mode strict --out ./artifacts/replay_report.json

run_step 8 replay_debug \
  "$debug_command" \
  "__stdout__" \
  "$fixture_schema" \
  0 \
  "$frankenctl_bin" replay debug --trace ./examples/05_replay_demo/sample_trace.json \
    --script ./examples/05_replay_demo/navigation.jsonl --checkpoint-interval 1 --mode strict

write_manifest
frankenctl_bin_rel="$(proof_contract_repo_relative_path "$frankenctl_bin")"
proof_contract_write_standard_bundle \
  "$run_dir" \
  "readme_cli_workflow_smoke" \
  "pass" \
  "FRANKENCTL_BIN=${frankenctl_bin_rel} ./scripts/e2e/readme_cli_workflow_smoke.sh" \
  "$manifest_path" \
  "$events_path" \
  "$commands_path" \
  "bd-1k59y" \
  "README-CLI-CONTRACT" \
  "0"

echo "README CLI workflow smoke manifest: ${manifest_path}"
echo "README CLI workflow proof manifest: ${run_dir}/manifest.json"
