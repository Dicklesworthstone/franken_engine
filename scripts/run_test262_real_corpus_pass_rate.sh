#!/usr/bin/env bash
#
# CEI D.2 (bd-sde5e.4.2) — real tc39/test262 corpus pass-rate measurement.
#
# Runs `franken_test262_runner --suite-path <checkout>` against a *real, pinned*
# tc39/test262 checkout (not the 6-case curated smoke), producing a real
# denominator + pass-rate over a deterministic prefix of the ES2020-normative
# profile, and writes the committed measurement artifact
# `docs/test262_real_corpus_pass_rate_v1.json`.
#
# This is the honest counterpart to the curated, provisional
# `docs/test262_compatibility_pass_rate_v1.json` (denominator = 3): the curated
# posture stays the gated wording authority (full_suite_claim_allowed = false),
# while this artifact records what the engine actually does on a real
# thousands-case slice of the official suite. Non-raw cases load the assertion
# harness and their declared helpers from the pinned checkout.
#
# Fail-closed: if the pinned checkout is absent or at the wrong commit, the gate
# refuses (exit 2) rather than synthesizing numbers.
#
# Usage:
#   scripts/run_test262_real_corpus_pass_rate.sh [suite_path]
#
# Environment:
#   TEST262_SUITE_PATH     real tc39/test262 checkout (default: arg1 or
#                          /data/projects/test262_corpus)
#   TEST262_FETCH          set to 1 to fetch the exact pin into an independent cache
#   TEST262_PINNED_TREE    path for the independent cache
#   TEST262_SAMPLE_COUNT   deterministic file cap before variant expansion (default: all)
#   TEST262_ARTIFACT_ROOT  parent directory for unique run directories
#   TEST262_OUT_ARTIFACT   full run output override. Samples stay in their run directory.
#   TEST262_BASELINE_EVIDENCE  prior test262_evidence.jsonl or pass set to enforce before publication
#   TEST262_RUNNER_BIN     explicit runner, otherwise the sibling of FRANKENCTL_BIN
#                          or the release binary under CARGO_TARGET_DIR (default target)
#   TEST262_WORKER_COUNT   runner worker threads (default: 8)
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT" || exit 2

# Default: run the WHOLE ES2020-normative profile (tens of thousands of cases —
# the deterministic path-sorted prefix that `--sample-count` would take is all
# `built-ins/*`, which is unrepresentative). Set TEST262_SAMPLE_COUNT to cap it.
SUITE_PATH="${TEST262_SUITE_PATH:-${1:-/data/projects/test262_corpus}}"
SAMPLE_COUNT="${TEST262_SAMPLE_COUNT:-}"
RUNNER_BIN="${TEST262_RUNNER_BIN:-}"
if [[ -z "$RUNNER_BIN" && -n "${FRANKENCTL_BIN:-}" ]]; then
    RUNNER_BIN="$(python3 -c 'from pathlib import Path
import sys
print(Path(sys.argv[1]).resolve().with_name("franken_test262_runner"))' "$FRANKENCTL_BIN")"
fi
RUNNER_BIN="${RUNNER_BIN:-${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}/release/franken_test262_runner}"
WORKER_COUNT="${TEST262_WORKER_COUNT:-8}"
PINS="$PROJECT_ROOT/crates/franken-engine/tests/test262_conformance_pins.toml"
PROFILE="$PROJECT_ROOT/crates/franken-engine/tests/test262_es2020_profile.toml"
WAIVERS="$PROJECT_ROOT/crates/franken-engine/tests/test262_conformance_waivers.toml"
OUT_ARTIFACT="${TEST262_OUT_ARTIFACT:-$PROJECT_ROOT/docs/test262_real_corpus_pass_rate_v1.json}"
RUN_PARENT="${TEST262_ARTIFACT_ROOT:-$PROJECT_ROOT/artifacts/test262_real_corpus}"

log() { printf '[t262-real] %s\n' "$*"; }
refuse() { printf '[t262-real] ERROR: %s\n' "$*" >&2; exit 2; }

python3 -c 'import tomllib' || refuse "Python 3.11 or later required"
[[ -x "$RUNNER_BIN" ]] || refuse "runner binary not found/executable: $RUNNER_BIN (build: rch exec -- cargo build --release -p frankenengine-engine --bin franken_test262_runner)" # rch-cargo-allow: help text hint
[[ -z "$SAMPLE_COUNT" || "$SAMPLE_COUNT" =~ ^[1-9][0-9]*$ ]] || refuse "expected a positive file count"

# Resolve a complete corpus at the same pin the harness enforces.
# shellcheck source=scripts/lib/test262_pinned_tree.sh
source "$SCRIPT_DIR/lib/test262_pinned_tree.sh"
PINNED_COMMIT="$(test262_pinned_commit "$PINS")" || refuse "invalid test262_commit pin in $PINS"
SUITE_PATH="$(test262_pinned_tree "$SUITE_PATH" "$PINS")" || refuse "cannot resolve a test262 tree at pinned $PINNED_COMMIT"
[[ -d "$SUITE_PATH/test" ]] || refuse "pinned tree $SUITE_PATH has no 'test/' directory"

mkdir -p "$RUN_PARENT"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_ROOT="$(mktemp -d "$RUN_PARENT/$RUN_STAMP.XXXXXXXX")"
RUN_LOG="$RUN_ROOT/runner.log"
RUN_DATE="${RUN_STAMP:0:4}-${RUN_STAMP:4:2}-${RUN_STAMP:6:2}"

runner_args=(
    --pins "$PINS"
    --profile "$PROFILE"
    --waivers "$WAIVERS"
    --suite-path "$SUITE_PATH"
    --output-root "$RUN_ROOT"
    --run-date "$RUN_DATE"
    --worker-count "$WORKER_COUNT"
)
if [[ -n "$SAMPLE_COUNT" ]]; then
    OUT_ARTIFACT="$RUN_ROOT/test262_real_corpus_pass_rate_v1.json"
    runner_args+=(--sample-count "$SAMPLE_COUNT")
    log "running franken_test262_runner over real corpus (suite=$SUITE_PATH, sample=$SAMPLE_COUNT)"
else
    log "running franken_test262_runner over the FULL es2020-normative profile (suite=$SUITE_PATH)"
fi
# The runner exits non-zero when the release gate is "blocked" (any unwaived
# failure), which is expected on a real low-pass-rate slice; the per-case results
# and summary are still emitted, so we capture the log and parse the summary
# regardless of the exit code.
runner_rc=0
"$RUNNER_BIN" "${runner_args[@]}" >"$RUN_LOG" 2>&1 || runner_rc=$?
cat "$RUN_LOG" >&2
log "runner exit=$runner_rc, log=$RUN_LOG"
test262_verify_tree "$SUITE_PATH" "$PINNED_COMMIT" || refuse "corpus changed during execution"

GENERATED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RATCHET="$SCRIPT_DIR/run_test262_ratchet_gate.sh" \
RUN_LOG="$RUN_LOG" RUNNER_RC="$runner_rc" RUNNER_BIN="$RUNNER_BIN" PROFILE="$PROFILE" PINS="$PINS" WAIVERS="$WAIVERS" \
SUITE_PATH="$SUITE_PATH" GENERATED_UTC="$GENERATED_UTC" \
PINNED_COMMIT="$PINNED_COMMIT" SAMPLE_COUNT="$SAMPLE_COUNT" \
OUT_ARTIFACT="$OUT_ARTIFACT" \
python3 <<'PY' || refuse "incomplete or inconsistent measurement, see $RUN_LOG"
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import Path
import hashlib, json, os, re, subprocess, tempfile, tomllib

def require(condition, detail):
    if not condition:
        raise SystemExit(f"test262: {detail}")

def unique(pairs):
    fields = {}
    for key, value in pairs:
        require(key not in fields, f"duplicate field {key}")
        fields[key] = value
    return fields

def decode(line):
    return json.loads(line, object_pairs_hook=unique)

log = Path(os.environ["RUN_LOG"])
text = log.read_text(encoding="utf-8")
summary = unique(re.findall(r"^test262 (\w+)=(.*)$", text, re.M))
require(summary.get("execution_mode") == "live_case_vectors", "no live case execution")
run_id = summary["run_id"]
require(re.fullmatch(r"test262-[0-9a-f]+", run_id), "invalid run ID")
root = log.parent.resolve() / run_id
require(not root.is_symlink(), "linked result directory")
def result(key, name):
    path = root / name
    require(Path(summary[key]).resolve() == path, f"unexpected {key} path")
    return path

manifest = decode(result("run_manifest", "run_manifest.json").read_bytes())
keys = ("total_profile_tests", "passed", "failed", "waived", "timed_out", "crashed", "blocked_failures")
for key in keys:
    require(type(manifest[key]) is int and manifest[key] >= 0 and str(manifest[key]) == summary[key],
            f"inconsistent {key}")
total, passed, failed, waived, timed_out, crashed, blockers = (manifest[k] for k in keys)
require(total > 0 and blockers == failed + timed_out + crashed, "invalid blocking count")
require(summary["blocked"] == str(bool(blockers)).lower(), "wrong blocked flag")
require(int(os.environ["RUNNER_RC"]) == int(bool(blockers)), "unexpected runner exit")
if blockers:
    require(f"FE-T262-1005: test262 release gate blocked with {blockers} blocking outcome(s)" in text,
            "missing release block diagnostic")

with result("evidence", "test262_evidence.jsonl").open(encoding="utf-8") as evidence:
    header = decode(next(evidence))
    for key in (*keys, "run_id", "profile_hash", "pin_hash", "waiver_hash", "env_fingerprint"):
        require(header[key] == manifest[key] and str(header[key]) == summary[key], f"wrong {key}")
    outcomes = unique((row["test_id"], row["outcome"]) for row in map(decode, evidence))
require(len(outcomes) == total and Counter(outcomes.values()) == Counter(
    {"pass":passed, "fail":failed, "waived":waived, "timeout":timed_out, "crash":crashed}),
    "gate events disagree with totals")

observed_ids = set(outcomes)
versions = set()
sources = {}
with result("case_execution", "test262_case_execution.jsonl").open(encoding="utf-8") as cases:
    for row in map(decode, cases):
        test = row["test_id"]
        outcome = outcomes.pop(test, None)
        require(outcome is not None, f"duplicate or unexpected case {test}")
        version = row["harness_version"]
        versions.add(version)
        if version == "franken-engine.test262-live-harness.v2":
            sources[test] = (row["variant"], row["original_source_sha256"], row["guest_source_sha256"])
        else:
            require(version == "franken-engine.test262-live-harness.v1", "unknown harness version")
        if outcome == "waived":
            require(row["outcome"] in ("fail", "timeout", "crash") and row.get("waiver_id"),
                    f"unexplained waiver for {test}")
        else:
            require(row["outcome"] == outcome and not row.get("waiver_id"), f"wrong outcome for {test}")
require(not outcomes, "missing case executions")
require(len(versions) == 1, "mixed harness versions")

profile = tomllib.loads(Path(os.environ["PROFILE"]).read_text(encoding="utf-8"))
pins = tomllib.loads(Path(os.environ["PINS"]).read_text(encoding="utf-8"))
waivers = tomllib.loads(Path(os.environ["WAIVERS"]).read_text(encoding="utf-8"))
require(pins["test262_commit"] == os.environ["PINNED_COMMIT"], "pin changed during execution")
# The runner hashes ordered struct fields via serde_json, independent of TOML key order.
def fields(obj, *names):
    return {key: obj[key] for key in names}

def verify_hash(key, obj):
    encoded = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == manifest[key], f"wrong {key}")

verify_hash("pin_hash", fields(pins, "schema_version", "source_repo", "es_profile", "test262_commit"))
rules = fields(profile, "schema_version", "profile_name", "es_profile")
for group in ("include", "exclude"):
    rules[group + "s"] = [fields(r, "pattern", "rationale", "normative_clause")
                          for r in profile.get(group, [])]
verify_hash("profile_hash", rules)
verify_hash("waiver_hash", {"schema_version": waivers["schema_version"], "waivers": [
    fields(w, "test_id", "reason_code", "es2020_clause", "tracking_bead", "expiry_date", "reviewer")
    for w in waivers.get("waiver", [])]})

def selected(name):
    return ("_FIXTURE" not in Path(name).name
            and any(fnmatchcase(name, r["pattern"]) for r in profile["include"])
            and not any(fnmatchcase(name, r["pattern"]) for r in profile.get("exclude", [])))

def variant_ids(tests, files):
    # This pin spells flags as a single flow sequence. Refuse an unfamiliar
    # representation instead of guessing that both modes should have run.
    for name in files:
        raw = (tests / name).read_bytes()
        text = raw.decode("utf-8")
        _, start, rest = text.partition("/*---")
        meta, end, _ = rest.partition("---*/")
        require(start and end, f"missing metadata for {name}")
        declarations = re.findall(r"^flags[ \t]*:(.*)$", meta, re.M)
        require(len(declarations) <= 1, f"duplicate flags for {name}")
        flags = set()
        if declarations:
            match = re.fullmatch(r"\s*\[\s*(\w+(?:\s*,\s*\w+)*)?\s*\]\s*", declarations[0])
            require(match, f"unrecognized flags syntax for {name}")
            flags.update(re.findall(r"\w+", match[1] or ""))
        if "raw" in flags:
            modes = [(name, "raw")]
        elif "module" in flags:
            modes = [(name, "module")]
        elif "onlyStrict" in flags:
            modes = [(name, "strict")]
        else:
            modes = [(name, "non_strict")]
            if "noStrict" not in flags:
                modes.append((name + "#strict", "strict"))
        for test, mode in modes:
            if sources:
                guest = b'"use strict";\n' + raw if mode == "strict" else raw
                wanted = (mode, hashlib.sha256(raw).hexdigest(), hashlib.sha256(guest).hexdigest())
                require(sources.get(test) == wanted, f"wrong variant or source bytes for {test}")
            yield test

tests = Path(os.environ["SUITE_PATH"]) / "test"
limit = int(os.environ["SAMPLE_COUNT"]) if os.environ["SAMPLE_COUNT"] else None
files = sorted(name for p in tests.rglob("*.js") if p.is_file()
               and selected(name := p.relative_to(tests).as_posix()))[:limit]
expected = set(variant_ids(tests, files))
require(observed_ids == expected, f"expected {len(expected)} cases for {len(files)} files, "
        f"missing {sorted(expected - observed_ids)[:3]}, unexpected {sorted(observed_ids - expected)[:3]}")
if baseline := os.environ.get("TEST262_BASELINE_EVIDENCE"):
    # Compare only after the actual source variants, gate events, case
    # executions and totals agree. A lost test must not replace the last run.
    checked = subprocess.run(["bash", os.environ["RATCHET"], baseline, root / "test262_evidence.jsonl"])
    require(checked.returncode == 0, "Test262 pass-set check failed")
pass_rate_millionths = passed * 1_000_000 // total
with open(os.environ["RUNNER_BIN"], "rb") as runner:
    runner_hash = hashlib.file_digest(runner, "sha256").hexdigest()
body = {
    "schema_version": "franken-engine.test262-real-corpus-pass-rate.v1",
    "generated_at_utc": os.environ["GENERATED_UTC"],
    "component": "franken_test262_runner --suite-path",
    "owning_bead": "bd-sde5e.4.2",
    "proof_state": "real_corpus_measured",
    "claim_scope": "real_tc39_test262_es2020_normative",
    "test262_source_repo": pins["source_repo"],
    "test262_commit": os.environ.get("PINNED_COMMIT", ""),
    "selected_profile": profile["profile_name"],
    "runner_sha256": runner_hash,
    "harness_version": next(iter(versions)),
    "guest_source_hashes_verified": bool(sources),
    "run_id": run_id,
    "selected_files": len(files),
    "blocked_failures": blockers,
    "sampling": (
        "deterministic path-sorted prefix of " + os.environ["SAMPLE_COUNT"] + " files before variant expansion"
        if os.environ.get("SAMPLE_COUNT")
        else "full ES2020-normative profile (no sampling)"
    ),
    "sample_count_requested": (
        int(os.environ["SAMPLE_COUNT"]) if os.environ.get("SAMPLE_COUNT") else None
    ),
    "runner_command": (
        "franken_test262_runner --pins crates/franken-engine/tests/test262_conformance_pins.toml "
        "--profile crates/franken-engine/tests/test262_es2020_profile.toml "
        "--waivers crates/franken-engine/tests/test262_conformance_waivers.toml "
        "--suite-path <tc39/test262 checkout>"
        + (" --sample-count " + os.environ["SAMPLE_COUNT"] if os.environ.get("SAMPLE_COUNT") else "")
        + " --output-root <run-root>"
    ),
    "denominator": total,
    "passed": passed,
    "failed": failed,
    "skipped": 0,
    "waived": waived,
    "timed_out": timed_out,
    "crashed": crashed,
    "pass_rate_millionths": pass_rate_millionths,
    "full_suite_claim_allowed": False,
    "limitations": [
        (
            "deterministic path-sorted prefix of " + os.environ["SAMPLE_COUNT"]
            + " files of the ES2020-normative profile"
            if os.environ.get("SAMPLE_COUNT")
            else "every file selected by the path profile, with each executed variant counted separately"
        ),
        "tests requiring an isolated realm are limited by the harness implementation of $262.createRealm",
        "path selection alone does not exclude newer ECMAScript features within the selected directories",
    ],
}
if not sources:
    body["limitations"].append("Legacy runner lacks guest source digests and separate helper Scripts")
destination = Path(os.environ["OUT_ARTIFACT"])
with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent,
                                 prefix=destination.name + ".", delete=False) as fh:
    json.dump(body, fh, indent=2)
    fh.write("\n")
os.replace(fh.name, destination)
print(f"[t262-real] wrote {os.environ['OUT_ARTIFACT']} (denominator={total}, passed={passed}, "
      f"pass_rate={pass_rate_millionths/10000:.2f}%)")
PY

log "done. artifact: ${OUT_ARTIFACT#"$PROJECT_ROOT"/}  run bundle: ${RUN_ROOT#"$PROJECT_ROOT"/}"
