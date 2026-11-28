#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

readonly capability_count=13
readonly root_readme="${IMPOSSIBLE_DEMO_INDEX_ROOT_README:-$root_dir/README.md}"
readonly examples_readme="${IMPOSSIBLE_DEMO_INDEX_EXAMPLES_README:-$root_dir/examples/README.md}"

declare -a failures=()
declare -a root_demo_by_capability=()
declare -a root_command_by_capability=()
declare -a root_raw_command_by_capability=()
declare -a examples_demo_by_capability=()
declare -a examples_command_by_capability=()
declare -a examples_raw_command_by_capability=()

record_failure() {
  failures+=("$1")
}

to_lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

trim() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s\n' "$value"
}

first_inline_code_or_trimmed() {
  local value
  value="$(trim "$1")"

  if [[ "$value" == *\`* ]]; then
    value="${value#*\`}"
    value="${value%%\`*}"
  fi

  trim "$value"
}

looks_like_stale_placeholder() {
  local value
  value="$(trim "$1")"
  value="$(to_lower "$value")"

  [[ "$value" == *"no dedicated example"* ]] ||
    [[ "$value" == *"not currently shipped"* ]] ||
    [[ "$value" == *"not shipped"* ]] ||
    [[ "$value" == *"coming soon"* ]] ||
    [[ "$value" == *"todo"* ]] ||
    [[ "$value" == "-" ]] ||
    [[ "$value" == "--" ]]
}

raw_command_is_fixture() {
  local value
  value="$(trim "$1")"
  value="$(to_lower "$value")"

  [[ "$value" == *"fixture"* ]]
}

extract_live_companion_command() {
  local raw="$1"
  local after_first="${raw#*\`}"
  if [[ "$after_first" == "$raw" ]]; then
    return 0
  fi
  after_first="${after_first#*\`}"
  local lower
  lower="$(to_lower "$after_first")"
  if [[ "$lower" != *"live"* ]]; then
    return 0
  fi
  if [[ "$after_first" == *\`* ]]; then
    local rest="${after_first#*\`}"
    if [[ "$rest" == *\`* ]]; then
      trim "${rest%%\`*}"
    fi
  fi
}

script_executes_engine_binary() {
  local script_path="$1"
  [[ -f "$script_path" ]] || return 1

  awk '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    /^[[:space:]]*(echo|printf)[[:space:]]/ { next }
    /(^|[^[:alnum:]_-])cargo[[:space:]]+(run|test|build)($|[^[:alnum:]_-])/ { found = 1 }
    /(^|[^[:alnum:]_-])frankenctl($|[^[:alnum:]_-])/ { found = 1 }
    /(^|[^[:alnum:]_-])run_live_[[:alnum:]_]+\.sh($|[^[:alnum:]_-])/ { found = 1 }
    END { exit(found ? 0 : 1) }
  ' "$script_path"
}

extract_capability_rows() {
  local markdown_file="$1"

  awk -F'|' '
    /^\|[[:space:]]*#[[:space:]]*\|[[:space:]]*Capability[[:space:]]*\|/ {
      in_table = 1
      next
    }

    in_table && /^\|[[:space:]-]+\|/ {
      next
    }

    in_table && /^\|[[:space:]]*[0-9]+[[:space:]]*\|/ {
      number = $2
      capability = $3
      demo = $4
      command = $5

      gsub(/^[[:space:]]+|[[:space:]]+$/, "", number)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", capability)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", demo)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", command)

      print number "\t" capability "\t" demo "\t" command
      next
    }

    in_table && $0 !~ /^\|/ {
      exit
    }
  ' "$markdown_file"
}

load_table() {
  local label="$1"
  local markdown_file="$2"
  local table_kind="$3"
  local count=0

  if [[ ! -f "$markdown_file" ]]; then
    record_failure "$label table file is missing: $markdown_file"
    return
  fi

  while IFS=$'\t' read -r number capability raw_demo raw_command; do
    count=$((count + 1))

    if ! [[ "$number" =~ ^[0-9]+$ ]]; then
      record_failure "$label row has non-numeric capability id: $number"
      continue
    fi

    if ((number < 1 || number > capability_count)); then
      record_failure "$label row $number is outside expected 1..$capability_count range"
      continue
    fi

    if [[ "$table_kind" == "root" ]]; then
      if [[ -n "${root_demo_by_capability[$number]+set}" ]]; then
        record_failure "$label has duplicate row for capability $number"
        continue
      fi
    else
      if [[ -n "${examples_demo_by_capability[$number]+set}" ]]; then
        record_failure "$label has duplicate row for capability $number"
        continue
      fi
    fi

    if looks_like_stale_placeholder "$raw_demo"; then
      record_failure "$label capability $number has stale demo placeholder: $raw_demo"
    fi

    if looks_like_stale_placeholder "$raw_command"; then
      record_failure "$label capability $number has stale command placeholder: $raw_command"
    fi

    if looks_like_stale_placeholder "$capability"; then
      record_failure "$label capability $number has stale capability text: $capability"
    fi

    local parsed_demo parsed_command
    parsed_demo="$(first_inline_code_or_trimmed "$raw_demo")"
    parsed_command="$(first_inline_code_or_trimmed "$raw_command")"
    if [[ "$table_kind" == "root" ]]; then
      root_demo_by_capability[number]="$parsed_demo"
      root_command_by_capability[number]="$parsed_command"
      root_raw_command_by_capability[number]="$raw_command"
    else
      examples_demo_by_capability[number]="$parsed_demo"
      examples_command_by_capability[number]="$parsed_command"
      examples_raw_command_by_capability[number]="$raw_command"
    fi
  done < <(extract_capability_rows "$markdown_file")

  if ((count != capability_count)); then
    record_failure "$label table has $count rows; expected $capability_count"
  fi
}

validate_document_set() {
  local label="$1"
  local table_kind="$2"
  local demo command raw_command

  for number in $(seq 1 "$capability_count"); do
    if [[ "$table_kind" == "root" ]]; then
      if [[ -z "${root_demo_by_capability[$number]+set}" ]]; then
        record_failure "$label is missing capability $number"
        continue
      fi
      demo="${root_demo_by_capability[$number]}"
      command="${root_command_by_capability[$number]}"
      raw_command="${root_raw_command_by_capability[$number]}"
    else
      if [[ -z "${examples_demo_by_capability[$number]+set}" ]]; then
        record_failure "$label is missing capability $number"
        continue
      fi
      demo="${examples_demo_by_capability[$number]}"
      command="${examples_command_by_capability[$number]}"
      raw_command="${examples_raw_command_by_capability[$number]}"
    fi

    if [[ -z "$demo" ]]; then
      record_failure "$label capability $number has an empty demo directory"
      continue
    fi

    if [[ ! -d "$root_dir/examples/$demo" ]]; then
      record_failure "$label capability $number references missing demo directory: examples/$demo"
    fi

    if [[ -z "$command" ]]; then
      record_failure "$label capability $number has an empty command"
      continue
    fi

    if [[ "$command" != ./* ]]; then
      record_failure "$label capability $number command is not repo-relative: $command"
      continue
    fi

    if [[ "$command" != ./examples/"$demo"/* ]]; then
      record_failure "$label capability $number command '$command' is not under examples/$demo/"
    fi

    local command_path="$root_dir/${command#./}"
    if [[ ! -f "$command_path" ]]; then
      record_failure "$label capability $number command file is missing: $command"
      continue
    elif [[ "$command" == *.sh && ! -x "$command_path" ]]; then
      record_failure "$label capability $number shell command is not executable: $command"
    fi

    local is_fixture=0
    if raw_command_is_fixture "$raw_command"; then
      is_fixture=1
    fi

    local executes_engine=0
    if script_executes_engine_binary "$command_path"; then
      executes_engine=1
    fi

    if ((is_fixture == 0 && executes_engine == 0)); then
      record_failure "$label capability $number is labeled live (no fixture annotation), but $command does not execute frankenctl or an engine binary"
    elif ((is_fixture == 1 && executes_engine == 1)); then
      record_failure "$label capability $number is marked as a fixture, but $command executes frankenctl or an engine binary"
    fi

    if ((is_fixture == 1)); then
      local live_cmd
      live_cmd="$(extract_live_companion_command "$raw_command")"
      if [[ -n "$live_cmd" ]]; then
        if [[ "$live_cmd" == ./* ]]; then
          local live_path="$root_dir/${live_cmd#./}"
          if [[ ! -f "$live_path" ]]; then
            record_failure "$label capability $number live companion file is missing: $live_cmd"
          elif [[ "$live_cmd" == *.sh && ! -x "$live_path" ]]; then
            record_failure "$label capability $number live companion script is not executable: $live_cmd"
          elif ! script_executes_engine_binary "$live_path"; then
            record_failure "$label capability $number live companion '$live_cmd' does not execute frankenctl or an engine binary"
          fi
        elif [[ "$live_cmd" == cargo\ * ]]; then
          if ! [[ "$live_cmd" =~ ^cargo[[:space:]]+(run|test)[[:space:]].*-p[[:space:]]+frankenengine- ]]; then
            record_failure "$label capability $number live companion cargo command does not target a frankenengine-* crate: $live_cmd"
          fi
        else
          record_failure "$label capability $number has unrecognized live companion command: $live_cmd"
        fi
      fi
    fi
  done
}

validate_cross_document_consistency() {
  for number in $(seq 1 "$capability_count"); do
    if [[ -z "${root_demo_by_capability[$number]+set}" ]] ||
      [[ -z "${examples_demo_by_capability[$number]+set}" ]]; then
      continue
    fi

    if [[ "${root_demo_by_capability[$number]}" != "${examples_demo_by_capability[$number]}" ]]; then
      record_failure "capability $number demo mismatch: README.md has '${root_demo_by_capability[$number]}', examples/README.md has '${examples_demo_by_capability[$number]}'"
    fi

    if [[ "${root_command_by_capability[$number]}" != "${examples_command_by_capability[$number]}" ]]; then
      record_failure "capability $number command mismatch: README.md has '${root_command_by_capability[$number]}', examples/README.md has '${examples_command_by_capability[$number]}'"
    fi

    local root_is_fixture=0
    local examples_is_fixture=0
    if raw_command_is_fixture "${root_raw_command_by_capability[$number]}"; then
      root_is_fixture=1
    fi
    if raw_command_is_fixture "${examples_raw_command_by_capability[$number]}"; then
      examples_is_fixture=1
    fi
    if ((root_is_fixture != examples_is_fixture)); then
      record_failure "capability $number fixture annotation mismatch between README.md and examples/README.md"
    fi
  done
}

load_table "README.md" "$root_readme" root
load_table "examples/README.md" "$examples_readme" examples

validate_document_set "README.md" root
validate_document_set "examples/README.md" examples
validate_cross_document_consistency

if ((${#failures[@]} > 0)); then
  printf 'Impossible-by-default demo index gate failed:\n' >&2
  for failure in "${failures[@]}"; do
    printf ' - %s\n' "$failure" >&2
  done
  exit 1
fi

printf 'Impossible-by-default demo index gate passed: %d capabilities wired\n' "$capability_count"
