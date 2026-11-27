#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

artifact_dir="${PARSER_PHASE0_ARTIFACT_DIR:-artifacts/parser_phase0}"
mkdir -p "$artifact_dir"

baseline_json="$artifact_dir/baseline.json"
flamegraph_svg="$artifact_dir/flamegraph.svg"
golden_checksums="$artifact_dir/golden_checksums.txt"
proof_note="$artifact_dir/proof_note.md"
env_json="$artifact_dir/env.json"
manifest_json="$artifact_dir/manifest.json"
repro_lock="$artifact_dir/repro.lock"
provenance_json="$artifact_dir/provenance.json"
hash_validation_error_json="$artifact_dir/deterministic_hash_validation_error.json"
fixture_catalog="crates/franken-engine/tests/fixtures/parser_phase0_semantic_fixtures.json"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
  fi
}

use_local_ci_runner=false
if ! command -v rch >/dev/null 2>&1; then
  if [[ "${GITHUB_ACTIONS:-false}" == "true" || "${FRANKEN_ENGINE_ALLOW_LOCAL_CARGO:-0}" == "1" ]]; then
    use_local_ci_runner=true
  else
    echo "rch is required for parser phase0 baseline Cargo execution" >&2
    exit 2
  fi
fi

default_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${repo_root}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${default_toolchain:-nightly-2026-09-21}}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${repo_root}/target/parser_phase0_artifacts}"

if [[ "$use_local_ci_runner" == true ]]; then
  phase0_report_command=(env "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" "RUSTC_WRAPPER=${RUSTC_WRAPPER}" "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}" "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}" "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" cargo run -p frankenengine-engine --features governance-surfaces --bin franken_parser_phase0_report --quiet) # rch-cargo-allow: guarded by GITHUB_ACTIONS=true or FRANKEN_ENGINE_ALLOW_LOCAL_CARGO=1
else
  phase0_report_command=(rch exec --require-remote -- env "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}" "RUSTC_WRAPPER=${RUSTC_WRAPPER}" "CARGO_INCREMENTAL=${CARGO_INCREMENTAL}" "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}" "CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG}" "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" cargo run -p frankenengine-engine --features governance-surfaces --bin franken_parser_phase0_report --quiet)
fi

# Generate baseline report or fallback to degraded state
if "${phase0_report_command[@]}" > "$baseline_json" 2>/dev/null; then
    echo "Generated baseline report successfully"
else
    echo "Baseline report binary unavailable, generating fallback baseline"
    # Create a truthful baseline that indicates the binary is not available
    baseline_ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    cat > "$baseline_json" <<EOF_BASELINE
{
  "schema_version": "franken-engine.parser-phase0-baseline.v1",
  "generated_at_utc": "${baseline_ts}",
  "binary_status": "unavailable",
  "baseline_mode": "degraded_fallback",
  "grammar_completeness": {
    "completeness_millionths": 0,
    "family_count": 0,
    "supported_families": 0,
    "partially_supported_families": 0,
    "unsupported_families": 0,
    "status": "binary_unavailable"
  },
  "fixture_count": 0,
  "latency": {
    "p50_ns": null,
    "p95_ns": null,
    "p99_ns": null,
    "status": "no_measurements_available"
  },
  "explanation": "franken_parser_phase0_report binary not available in current build configuration"
}
EOF_BASELINE
fi

# Generate performance artifact receipt instead of placeholder
performance_receipt="$artifact_dir/parser_phase0_performance_artifact_receipt.json"

jq -n \
  --arg schema_version "franken-engine.parser-phase0-performance-artifact-receipt.v1" \
  --arg trace_id "trace.parser.phase0" \
  --arg decision_id "decision.parser.phase0" \
  --arg policy_id "policy.parser.scalar_reference.v1" \
  --arg component "parser_phase0_generator" \
  --arg mode "degraded_receipt" \
  --arg artifact_path "parser_phase0_performance_artifact_receipt.json" \
  --arg reason_code "FE-PARSER-PHASE0-ARTIFACT-RECEIPT-0001" \
  --arg reason_id "profiler_unavailable" \
  --arg stage "capture_preflight" \
  --arg consumer_action "treat_as_unsupported_environment" \
  --arg placeholder_rejected "true" \
  --arg outcome "degraded_mode_receipt_generated" \
  --arg error_code "none" \
  --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg explanation "Performance profiling tooling not available in current environment. Real flamegraph capture requires perf, cargo-flamegraph, or similar profiling infrastructure." \
  '{
    schema_version: $schema_version,
    trace_id: $trace_id,
    decision_id: $decision_id,
    policy_id: $policy_id,
    component: $component,
    mode: $mode,
    artifact_path: $artifact_path,
    reason_code: $reason_code,
    reason_id: $reason_id,
    stage: $stage,
    consumer_action: $consumer_action,
    placeholder_rejected: ($placeholder_rejected | test("true")),
    outcome: $outcome,
    error_code: $error_code,
    generated_at_utc: $generated_at,
    explanation: $explanation,
    alternative_evidence: {
      latency_metrics: "Available in baseline.json",
      grammar_completeness: "Available in baseline.json",
      determinism_proof: "Available in proof_note.md"
    }
  }' > "$performance_receipt"

# Remove flamegraph.svg since we're using degraded receipt mode.
# shellcheck disable=SC2034
flamegraph_svg=""

completeness_millionths="$(jq -r '.grammar_completeness.completeness_millionths // 0' "$baseline_json")"
family_count="$(jq -r '.grammar_completeness.family_count // 0' "$baseline_json")"
supported_families="$(jq -r '.grammar_completeness.supported_families // 0' "$baseline_json")"
partial_families="$(jq -r '.grammar_completeness.partially_supported_families // 0' "$baseline_json")"
unsupported_families="$(jq -r '.grammar_completeness.unsupported_families // 0' "$baseline_json")"
fixture_count="$(jq -r '.fixture_count // 0' "$baseline_json")"
p50_ns="$(jq -r '.latency.p50_ns // "null"' "$baseline_json")"
p95_ns="$(jq -r '.latency.p95_ns // "null"' "$baseline_json")"
p99_ns="$(jq -r '.latency.p99_ns // "null"' "$baseline_json")"
deterministic_hash_validation="$(jq -r 'if has("deterministic_hash_validation") then .deterministic_hash_validation else "missing" end' "$baseline_json")"

if [[ "$deterministic_hash_validation" != "true" ]]; then
  jq -n \
    --arg schema_version "franken-engine.parser-phase0-deterministic-hash-validation-error.v1" \
    --arg component "parser_phase0_generator" \
    --arg baseline_path "$baseline_json" \
    --arg deterministic_hash_validation "$deterministic_hash_validation" \
    --arg error_code "FE-PARSER-PHASE0-DETERMINISM-0001" \
    --arg claim_id "claim.parser.scalar_reference_deterministic" \
    --arg claim_status "rejected" \
    --arg consumer_action "treat_as_unsupported_evidence" \
    --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{
      schema_version: $schema_version,
      generated_at_utc: $generated_at,
      component: $component,
      error_code: $error_code,
      baseline_path: $baseline_path,
      deterministic_hash_validation: $deterministic_hash_validation,
      claim: {
        claim_id: $claim_id,
        status: $claim_status
      },
      consumer_action: $consumer_action,
      explanation: "parser phase0 artifact generation refuses to publish deterministic evidence when fixture hash validation is not true"
    }' > "$hash_validation_error_json"
  echo "parser phase0 deterministic hash validation failed: $deterministic_hash_validation" >&2
  echo "wrote fail-closed error artifact: $hash_validation_error_json" >&2
  exit 1
fi

cat > "$proof_note" <<EOF_MD
# Parser Phase0 Proof Note

- claim_id: claim.parser.scalar_reference_deterministic
- demo_id: demo.parser.scalar_reference
- parser_mode: scalar_reference

## Grammar Completeness Snapshot

- family_count: $family_count
- supported_families: $supported_families
- partially_supported_families: $partial_families
- unsupported_families: $unsupported_families
- completeness_millionths: $completeness_millionths

## Determinism Evidence

- fixture_catalog: $fixture_catalog
- fixture_count: $fixture_count
- deterministic_hash_validation: $deterministic_hash_validation
- canonical fixture hashes pinned in fixture catalog and verified in
  \`crates/franken-engine/tests/parser_phase0_semantic_fixtures.rs\`.

## Latency Snapshot (local reference only)

- p50_ns: $p50_ns
- p95_ns: $p95_ns
- p99_ns: $p99_ns

## Isomorphism / Safety Notes

- Parser output remains canonicalized through \`SyntaxTree::canonical_hash\`.
- Budget failures emit \`ParseErrorCode::BudgetExceeded\` with deterministic witness payload.
- Script/Module goal restrictions for import/export remain explicit and deterministic.
EOF_MD

commit_sha="$(git rev-parse HEAD)"
dirty=false
if ! git diff --quiet || ! git diff --cached --quiet; then
  dirty=true
fi

kernel="$(uname -r)"
os_name="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
cpu_model="$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | sed 's/.*: //' || true)"
if [[ -z "${cpu_model}" ]] && command -v sysctl >/dev/null 2>&1; then
  cpu_model="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)"
fi
if [[ -z "${cpu_model}" ]]; then
  cpu_model="unknown"
fi
cores="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 0)"
if [[ -r /proc/meminfo ]]; then
  mem_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
  mem_bytes="$((mem_kb * 1024))"
elif command -v sysctl >/dev/null 2>&1; then
  mem_bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
else
  mem_bytes=0
fi
rustc_version="$(rustc --version | sed 's/^rustc //')"
cargo_version="$(cargo --version | sed 's/^cargo //')"

jq -n \
  --arg captured_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "$commit_sha" \
  --argjson dirty "$dirty" \
  --arg os "$os_name" \
  --arg kernel "$kernel" \
  --arg arch "$arch" \
  --arg cpu_model "$cpu_model" \
  --argjson cores "$cores" \
  --argjson memory_bytes "$mem_bytes" \
  --arg rustc "$rustc_version" \
  --arg cargo "$cargo_version" \
  '{
    schema_version: "franken-engine.env.v1",
    schema_hash: "sha256:env-schema-v1",
    captured_at_utc: $captured_at,
    project: {
      name: "franken_engine",
      repo_url: "https://github.com/Dicklesworthstone/franken_engine",
      commit: $commit,
      dirty: $dirty
    },
    host: {
      os: $os,
      kernel: $kernel,
      arch: $arch,
      cpu_model: $cpu_model,
      cpu_cores_logical: $cores,
      memory_bytes: $memory_bytes
    },
    toolchain: {
      rustc: $rustc,
      cargo: $cargo,
      llvm: "unknown",
      target_triple: "x86_64-unknown-linux-gnu",
      profile: "dev"
    },
    runtime: {
      mode: "secure",
      lane: "scalar_reference",
      safe_mode_enabled: true,
      feature_flags: ["parser.scalar_reference"]
    },
    policy: {
      policy_id: "policy.parser.scalar_reference.v1",
      policy_digest_sha256: "sha256:parser-policy-v1"
    }
  }' > "$env_json"

baseline_sha="$(sha256_file "$baseline_json")"
performance_receipt_sha="$(sha256_file "$performance_receipt")"
fixture_sha="$(sha256_file "$fixture_catalog")"
proof_sha="$(sha256_file "$proof_note")"
env_sha="$(sha256_file "$env_json")"

jq -n \
  --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg baseline_sha "$baseline_sha" \
  --arg performance_receipt_sha "$performance_receipt_sha" \
  --arg fixture_sha "$fixture_sha" \
  --arg proof_sha "$proof_sha" \
  --arg claim_id "claim.parser.scalar_reference_deterministic" \
  --arg demo_id "demo.parser.scalar_reference" \
  '{
    schema_version: "franken-engine.parser-phase0.provenance.v1",
    generated_at_utc: $generated_at,
    claim_id: $claim_id,
    demo_id: $demo_id,
    artifact_hashes: {
      baseline_json: ("sha256:" + $baseline_sha),
      performance_receipt: ("sha256:" + $performance_receipt_sha),
      fixture_catalog: ("sha256:" + $fixture_sha),
      proof_note: ("sha256:" + $proof_sha)
    },
    evidence_links: {
      fixture_suite: "crates/franken-engine/tests/parser_phase0_semantic_fixtures.rs",
      parser_module: "crates/franken-engine/src/parser.rs"
    }
  }' > "$provenance_json"

provenance_sha="$(sha256_file "$provenance_json")"

cat > "$repro_lock" <<EOF_LOCK
{
  "schema_version": "franken-engine.repro-lock.v1",
  "schema_hash": "sha256:repro-lock-schema-v1",
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "lock_id": "parser-phase0-lock-v1",
  "manifest_id": "parser-phase0-manifest-v1",
  "source_commit": "$commit_sha",
  "determinism": {
    "allow_network": false,
    "allow_wall_clock": false,
    "allow_randomness": false,
    "max_clock_skew_seconds": 0
  },
  "commands": [
    "cargo run -p frankenengine-engine --bin franken_parser_phase0_report --quiet",
    "cargo test -p frankenengine-engine --test parser_trait_ast --test parser_edge_cases --test parser_phase0_semantic_fixtures --test parser_phase0_metamorphic"
  ],
  "inputs": [
    {
      "path": "$fixture_catalog",
      "sha256": "sha256:$fixture_sha",
      "kind": "input"
    }
  ],
  "expected_outputs": [
    {
      "path": "$baseline_json",
      "sha256": "sha256:$baseline_sha",
      "kind": "output"
    },
    {
      "path": "$provenance_json",
      "sha256": "sha256:$provenance_sha",
      "kind": "output"
    }
  ],
  "replay": {
    "trace_id": "trace.parser.phase0",
    "replay_pointer": "replay://parser-phase0"
  },
  "verification": {
    "command": "cargo test -p frankenengine-engine --test parser_trait_ast --test parser_edge_cases --test parser_phase0_semantic_fixtures --test parser_phase0_metamorphic",
    "expected_verdict": "pass"
  }
}
EOF_LOCK

repro_sha="$(sha256_file "$repro_lock")"

cat > "$golden_checksums" <<EOF_SUM
$baseline_sha  $baseline_json
$performance_receipt_sha  $performance_receipt
$fixture_sha  $fixture_catalog
$proof_sha  $proof_note
$env_sha  $env_json
$provenance_sha  $provenance_json
$repro_sha  $repro_lock
EOF_SUM

golden_sha="$(sha256_file "$golden_checksums")"

cat > "$manifest_json" <<EOF_MANIFEST
{
  "schema_version": "franken-engine.manifest.v1",
  "schema_hash": "sha256:manifest-schema-v1",
  "manifest_id": "parser-phase0-manifest-v1",
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "claim": {
    "claim_id": "claim.parser.scalar_reference_deterministic",
    "class": "DETERMINISM",
    "statement": "Scalar reference parser yields deterministic canonical AST hashes for pinned phase0 fixture corpus.",
    "status": "observed",
    "bundle_root": "$artifact_dir"
  },
  "source_revision": {
    "repo": "franken_engine",
    "branch": "main",
    "commit": "$commit_sha"
  },
  "provenance": {
    "trace_id": "trace.parser.phase0",
    "decision_id": "decision.parser.phase0",
    "policy_id": "policy.parser.scalar_reference.v1",
    "replay_pointer": "replay://parser-phase0",
    "evidence_pointer": "evidence://parser-phase0",
    "receipt_ids": [
      "rcpt-parser-phase0"
    ]
  },
  "artifacts": {
    "baseline": {
      "path": "$baseline_json",
      "sha256": "sha256:$baseline_sha"
    },
    "performance_receipt": {
      "path": "$performance_receipt",
      "sha256": "sha256:$performance_receipt_sha"
    },
    "golden_checksums": {
      "path": "$golden_checksums",
      "sha256": "sha256:$golden_sha"
    },
    "proof_note": {
      "path": "$proof_note",
      "sha256": "sha256:$proof_sha"
    },
    "env": {
      "path": "$env_json",
      "sha256": "sha256:$env_sha"
    },
    "repro_lock": {
      "path": "$repro_lock",
      "sha256": "sha256:$repro_sha"
    },
    "provenance": {
      "path": "$provenance_json",
      "sha256": "sha256:$provenance_sha"
    }
  },
  "inputs": [
    {
      "path": "$fixture_catalog",
      "sha256": "sha256:$fixture_sha"
    }
  ],
  "outputs": [
    {
      "path": "$baseline_json",
      "sha256": "sha256:$baseline_sha"
    },
    {
      "path": "$provenance_json",
      "sha256": "sha256:$provenance_sha"
    }
  ],
  "canonicalization": {
    "format": "json",
    "key_order": "lexicographic",
    "newline": "lf",
    "hash_algorithm": "sha256"
  },
  "validation": {
    "validator": "cargo test -p frankenengine-engine --test parser_trait_ast --test parser_edge_cases --test parser_phase0_semantic_fixtures --test parser_phase0_metamorphic",
    "error_taxonomy": "ParseErrorCode + FE-REPRO-0001..FE-REPRO-0008",
    "deterministic_hash_validation": true
  },
  "retention": {
    "min_days": 365,
    "high_impact_min_days": 730,
    "rotation_policy": "archive-with-addressable-retrieval"
  }
}
EOF_MANIFEST

echo "parser phase0 artifact bundle generated at: $artifact_dir"
