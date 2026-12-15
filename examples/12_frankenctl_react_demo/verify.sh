#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
input_path="examples/12_frankenctl_react_demo/sample.tsx"
work_dir="$(mktemp -d)"
report_path="${work_dir}/react_compile_report.json"
cargo_stderr="${work_dir}/cargo_build.stderr"
trap 'rm -rf "${work_dir}"' EXIT

RCH_BIN="${RCH_BIN:-rch}"
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-nightly-2026-09-21}"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${repo_root}/target_react_demo}"

cd "${repo_root}"

PREBUILT_FRANKENCTL=""
if [[ "${FRANKEN_DEMO_FORCE_REBUILD:-0}" != "1" ]]; then
  if [[ -n "${FRANKENCTL_BIN:-}" ]]; then
    if [[ ! -x "${FRANKENCTL_BIN}" ]]; then
      echo "FRANKENCTL_BIN is not executable: ${FRANKENCTL_BIN}" >&2
      exit 2
    fi
    PREBUILT_FRANKENCTL="${FRANKENCTL_BIN}"
  elif [[ -x "${repo_root}/target/release/frankenctl" ]]; then
    PREBUILT_FRANKENCTL="${repo_root}/target/release/frankenctl"
  elif [[ -x "${repo_root}/target/debug/frankenctl" ]]; then
    PREBUILT_FRANKENCTL="${repo_root}/target/debug/frankenctl"
  fi
fi

EXEC_MODE="prebuilt"
if [[ -n "${PREBUILT_FRANKENCTL}" ]]; then
  EXEC_MODE="prebuilt"
elif command -v "${RCH_BIN}" >/dev/null 2>&1; then
  EXEC_MODE="rch"
elif [[ "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
  EXEC_MODE="local"
else
  echo "Required prebuilt frankenctl or rch binary not found: ${RCH_BIN} (build target/release/frankenctl or set FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1)" >&2
  exit 2
fi

run_rch_cargo_build() {
  set +e
  if [[ "$EXEC_MODE" == "rch" ]]; then
    "${RCH_BIN}" exec -- env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      cargo build -p frankenengine-engine --bin frankenctl > /dev/null 2> "${cargo_stderr}"
  else
    env \
      "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" \
      "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" \
      "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" \
      cargo build -p frankenengine-engine --bin frankenctl > /dev/null 2> "${cargo_stderr}" # rch-cargo-allow: local CI / explicit opt-in fallback
  fi
  local status=$?
  set -e

  if [[ "$EXEC_MODE" == "rch" ]] && grep -Eiq 'falling back to local|local fallback|running locally|\[RCH\] local \(|Dependency preflight blocked remote execution|RCH-E326' "${cargo_stderr}"; then
    cat "${cargo_stderr}" >&2
    echo "rch reported local fallback; refusing local execution" >&2
    return 125
  fi

  if [[ "${status}" -ne 0 ]]; then
    cat "${cargo_stderr}" >&2
    return "${status}"
  fi
}

if [[ -n "${PREBUILT_FRANKENCTL}" ]]; then
  frankenctl_bin="${PREBUILT_FRANKENCTL}"
else
  run_rch_cargo_build
  frankenctl_bin="${CARGO_TARGET_DIR}/debug/frankenctl"
fi

set +e
"${frankenctl_bin}" react compile \
  --input "${input_path}" \
  --source-form tsx \
  --runtime automatic \
  --trace-id "trace-react-demo" \
  --decision-id "decision-react-demo" \
  --policy-id "policy-react-demo" \
  --out "${report_path}" \
  >/dev/null
status=$?
set -e

if [[ "${status}" -ne 0 ]]; then
  echo "expected frankenctl react compile to exit 0 for shipped TSX automatic compile, got ${status}" >&2
  exit 1
fi

jq -e '
  .schema_version == "franken-engine.frankenctl.react-cli-report.v1" and
  .command == "react-compile" and
  .support_status == "shipped" and
  .shipped == true and
  .blocked == false and
  .capability_id == "tsx-automatic-runtime-compile" and
  .request.input_path == "examples/12_frankenctl_react_demo/sample.tsx" and
  .request.source_form == "tsx" and
  .request.runtime_mode == "automatic" and
  .request.build_target == null and
  .diagnostic.error_code == "OK" and
  .diagnostic.fallback_mode == "execute_native_react_pipeline" and
  .diagnostic.owning_implementation_bead == "bd-1lsy.3.6.2" and
  .diagnostic.parity_gate_bead == "bd-1lsy.9.7.1" and
  .diagnostic.product_surface_bead == "bd-1lsy.10.12.1" and
  .diagnostic.verification_lane == "react_compile_contract" and
  .compilation.language == "tsx" and
  .compilation.runtime_mode == "automatic" and
  (.compilation.generated_code | contains("main")) and
  .compilation.receipt.component == "react_compilation_pipeline"
' "${report_path}" >/dev/null

echo "verified react compile contract report:"
jq '{support_status, blocked, capability_id, generated_code: .compilation.generated_code, error_code: .diagnostic.error_code}' "${report_path}"
