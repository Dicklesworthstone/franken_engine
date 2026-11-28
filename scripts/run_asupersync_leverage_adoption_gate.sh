#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

# shellcheck source=scripts/e2e/parser_deterministic_env.sh
source "${root_dir}/scripts/e2e/parser_deterministic_env.sh"
parser_frontier_bootstrap_env

mode="${1:-ci}"
default_toolchain="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${root_dir}/rust-toolchain.toml" 2>/dev/null || true)"
toolchain="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
rch_bin="${RCH_BIN:-rch}"
artifact_root="${ASUPERSYNC_LEVERAGE_ADOPTION_GATE_ARTIFACT_ROOT:-artifacts/asupersync_leverage_adoption_gate}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
target_dir="${CARGO_TARGET_DIR:-/var/tmp/rch_target_franken_engine_asupersync_adoption_gate}"
cargo_build_jobs="${CARGO_BUILD_JOBS:-4}"
seed="${ASUPERSYNC_LEVERAGE_ADOPTION_GATE_SEED:-1317}"
run_dir="${artifact_root}/${timestamp}_${mode}_$$"
step_logs_dir="${run_dir}/rch_step_logs"
linker_policy_rustflag="-Clinker-features=-lld"

linker_policy_is_effective() {
  local rustflags="${1-}"
  local -a tokens=()
  local index
  local effective_state="unset"

  read -r -a tokens <<<"$rustflags"
  for ((index = 0; index < ${#tokens[@]}; index++)); do
    case "${tokens[$index]}" in
      "$linker_policy_rustflag") effective_state="disabled" ;;
      -Clinker-features=*) effective_state="other" ;;
      -C)
        case "${tokens[$((index + 1))]:-}" in
          linker-features=-lld) effective_state="disabled" ;;
          linker-features=*) effective_state="other" ;;
        esac
        ;;
    esac
  done
  [[ "$effective_state" == "disabled" ]]
}

gate_rustflags="${RUSTFLAGS:--C linker=cc -Clinker-features=-lld}"
if ! linker_policy_is_effective "$gate_rustflags"; then
  gate_rustflags="${gate_rustflags:+${gate_rustflags} }${linker_policy_rustflag}"
fi

use_local_ci_runner=false
if ! command -v "$rch_bin" >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for asupersync leverage adoption gate cargo commands" >&2
    exit 2
  fi
fi

mkdir -p "$run_dir" "$step_logs_dir"

run_rch() {
  if [[ "$use_local_ci_runner" == true ]]; then
    env -u CARGO_ENCODED_RUSTFLAGS \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_BUILD_JOBS=${cargo_build_jobs}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "RUSTFLAGS=${gate_rustflags}" \
      "$@"
  else
    env -u CARGO_ENCODED_RUSTFLAGS \
      "$rch_bin" exec --require-remote -- env -u CARGO_ENCODED_RUSTFLAGS \
      "RUSTUP_TOOLCHAIN=${toolchain}" \
      "CARGO_TARGET_DIR=${target_dir}" \
      "CARGO_BUILD_JOBS=${cargo_build_jobs}" \
      "CARGO_INCREMENTAL=0" \
      "CARGO_PROFILE_DEV_DEBUG=0" \
      "CARGO_PROFILE_TEST_DEBUG=0" \
      "RUSTFLAGS=${gate_rustflags}" \
      "$@"
  fi
}

run_test_rch() {
  run_rch "$@"
}

run_step() {
  local name="$1"
  shift
  local log_path="${step_logs_dir}/${name}.log"
  echo "==> $*"
  "$@" > >(tee "$log_path") 2>&1
}

run_check() {
  run_step check run_rch cargo check -p frankenengine-engine --features governance-surfaces --lib --bin franken_asupersync_leverage_adoption_gate
}

run_test() {
  run_step test run_test_rch cargo test -p frankenengine-engine --features governance-surfaces --test asupersync_leverage_adoption_gate_cli # rch-cargo-allow: executed via run_test_rch -> run_rch
}

run_clippy() {
  run_step clippy run_rch cargo clippy -p frankenengine-engine --features governance-surfaces --lib --bin franken_asupersync_leverage_adoption_gate --test asupersync_leverage_adoption_gate_cli -- -D warnings
}

run_fmt() {
  run_step fmt run_rch cargo fmt -p frankenengine-engine -- --check
}

run_bundle() {
  run_step bundle run_test_rch cargo run -p frankenengine-engine --features governance-surfaces --bin franken_asupersync_leverage_adoption_gate -- --out-dir "$run_dir" --seed "$seed" # rch-cargo-allow: executed via run_test_rch -> run_rch
}

case "$mode" in
  check)
    run_check
    run_bundle
    ;;
  test)
    run_test
    run_bundle
    ;;
  clippy)
    run_clippy
    ;;
  fmt)
    run_fmt
    ;;
  bundle)
    run_bundle
    ;;
  ci)
    run_check
    run_test
    run_bundle
    run_clippy
    run_fmt
    ;;
  *)
    echo "usage: $0 [check|test|clippy|fmt|bundle|ci]" >&2
    exit 2
    ;;
esac

for artifact in asupersync_leverage_adoption_gate.json decision_record.json diagnostic_contract_index.json run_manifest.json events.jsonl commands.txt trace_ids.json summary.md env.json repro.lock; do
  if [[ "$mode" != "clippy" && "$mode" != "fmt" && ! -f "${run_dir}/${artifact}" ]]; then
    echo "missing required artifact: ${run_dir}/${artifact}" >&2
    exit 1
  fi
done

echo "asupersync leverage adoption gate artifacts: ${run_dir}"
