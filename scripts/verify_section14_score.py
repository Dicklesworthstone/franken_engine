"""Verify the calculator's bundle, then evaluate its eligibility for FE-CLAIM-010."""

import argparse
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
FLAGS = ("behavior_equivalent", "latency_envelope_ok", "error_envelope_ok", "execution_authentic")
CONTEXT = ("trace_id", "decision_id", "policy_id")
BASELINES = {"node_cases": "node_lts", "bun_cases": "bun_stable"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate_json_key")
    return result


def read(path):
    require(path.is_file() and not path.is_symlink(), "missing_or_aliased:" + path.name)
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def positive(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def check_grid(original, stored, problems):
    cases = read(DOCS / "extension_heavy_workload_matrix_v1.json")["cases"]
    expected = {case["workload_id"] for case in cases}
    require(len(expected) == len(cases) == 15, "invalid_normative_inventory")
    for key in BASELINES:
        rows = original[key]
        if sorted(row["workload_id"] for row in rows) != sorted(expected):
            problems.append(key + ":expected_15_workloads")
        for row in rows:
            cell = key + ":" + row["workload_id"]
            for flag in FLAGS:
                # The exploratory calculator defaults missing quality flags to true.
                if row.get(flag) is not True:
                    problems.append(cell + ":" + flag)
            if row.get("weight") != 1 / 15:
                problems.append(cell + ":weight")
        if rows != stored["input"][key]:
            problems.append(key + ":original_input_mismatch")
    for key in ("native_coverage_progression", "replacement_lineage_ids"):
        if not original[key] or original[key] != stored["input"][key]:
            problems.append(key + ":original_input_mismatch")
    return cases


def check_scores(original, claimed):
    for key, baseline in BASELINES.items():
        ratios = []
        for row in original[key]:
            a, b = row["throughput_franken_tps"], row["throughput_baseline_tps"]
            require(positive(a) and positive(b), key + ":invalid_throughput")
            ratios.append(Fraction(str(a)) / Fraction(str(b)))
        # Equal fixed weights allow an exact threshold test, even when the
        # calculator's serialized 12-place mean rounds up to 3.000000000000.
        product = math.prod(ratios)
        require(product >= 3 ** 15, key + ":below_threshold")
        mean = math.exp(math.fsum(math.log(r) for r in ratios) / 15)
        score = claimed["score_vs_" + baseline.split("_")[0]]
        require(math.isclose(mean, score, rel_tol=0, abs_tol=1e-12), key + ":score_mismatch")


def check_observations(original, cases, env, run_id):
    run = original["section_14"]
    require(run["schema_version"] == "franken-engine.extension-heavy-workload-matrix.v1"
            and run["run_id"] == run_id and run["environment"] == {
                field: env[field] for field in ("host", "project", "toolchain", "policy")
            }, "measurement_context_mismatch")
    measured = datetime.fromisoformat(run["measured_at_utc"])
    scored = datetime.fromisoformat(env["captured_at_utc"])
    matrix = read(DOCS / "claim_to_proof_matrix_v1.json")
    claim, = (c for c in matrix["claims"] if c["claim_id"] == "FE-CLAIM-010")
    days = claim.get("freshness_days") or matrix.get("max_observed_freshness_days", 30)
    require(measured <= scored <= datetime.now(timezone.utc) <= measured + timedelta(days=days),
            "stale_or_out_of_order_measurement")
    require(env["project"]["dirty"] is False, "dirty_measurement")
    pins = run["runtime_pins"]
    runtimes = {"franken_engine", *BASELINES.values()}
    require(set(pins) == runtimes and all(isinstance(v, str) and v.strip() for v in pins.values()),
            "runtime_version_mismatch")
    goldens = {entry["workload_id"]: entry for entry in
               read(DOCS / "extension_heavy_golden_outputs_v1.json")["entries"]}
    measurements = run["measurements"]
    require(set(measurements) == {case["workload_id"] for case in cases}, "measurement_scope_mismatch")
    for case in cases:
        name = case["workload_id"]
        golden = goldens[name]
        records = measurements[name]
        require(set(records) == runtimes, name + ":incomplete_runtime_set")
        for runtime, result in records.items():
            require(result["runtime_version"] == pins[runtime]
                    and result["run_id"] == run_id and result["policy_id"] == env["policy"]["policy_id"]
                    and result["workload"] == case, name + ":measurement_identity_mismatch")
            for field in ("correctness_digest_sha256", "result_digest_sha256",
                          "canonical_output", "security_envelope"):
                require(json.dumps(result[field], sort_keys=True) == json.dumps(golden[field], sort_keys=True),
                        name + ":" + runtime + ":" + field)
            latencies = [result[f"latency_p{p}_ms"] for p in (50, 95, 99)]
            require(all(positive(v) for v in latencies) and latencies == sorted(latencies)
                    and positive(result["peak_memory_bytes"]) and positive(result["allocation_bytes"])
                    and positive(result["throughput"]), name + ":invalid_measurements")
        engine = records["franken_engine"]
        for key, baseline in BASELINES.items():
            row, = (r for r in original[key] if r["workload_id"] == name)
            require(row["throughput_franken_tps"] == engine["throughput"]
                    and row["throughput_baseline_tps"] == records[baseline]["throughput"],
                    name + ":unbound_throughput")
            for field in ("latency_p50_ms", "latency_p95_ms", "latency_p99_ms", "error_rate_ppm"):
                a, b = engine[field], records[baseline][field]
                require(type(a) in (int, float) and type(b) in (int, float) and 0 <= a <= b
                        and math.isfinite(b) and (field != "error_rate_ppm" or b <= 1_000_000),
                        name + ":" + field)
    slots = run["native_slots"]
    progression = original["native_coverage_progression"]
    require(all(0 < p["native_slots"] <= p["total_slots"] for p in progression)
            and progression[-1]["native_slots"] == len(slots)
            and all(isinstance(v, str) and v.strip() for v in slots.values())
            and len(set(slots.values())) == len(slots)
            and sorted(slots.values()) == sorted(original["replacement_lineage_ids"]),
            "replacement_lineage_mismatch")


def verify_signature(key, bundle, raw_input):
    # repro.lock binds the normalized Rust input. Bind the original bytes as
    # well, including omitted flags and measurement data ignored by serde.
    require(key is not None, "missing_operator_public_key")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    signature = bundle / "repro.lock.sig"
    require(signature.is_file() and not signature.is_symlink(), "missing_run_signature")
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
    payload = (b"FE-CLAIM-010/v1\0" + hashlib.sha256((bundle / "repro.lock").read_bytes()).digest()
               + hashlib.sha256(raw_input).digest())
    try:
        public.verify(signature.read_bytes(), payload)
    except InvalidSignature as exc:
        raise ValueError("invalid_run_signature") from exc


def evaluate(path, binary, key, report):
    score = read(path)
    claimed = score.get("claimed", score)
    node, bun = claimed["score_vs_node"], claimed["score_vs_bun"]
    require(positive(node) and positive(bun), "invalid_score")
    report.update(present=True, score_vs_node=node, score_vs_bun=bun,
                  publish_allowed=claimed.get("publish_allowed") is True,
                  meets_threshold=node >= 3 and bun >= 3)
    # No recursive lock search. Accept the calculator's named output or
    # results/stdout inside that exact output's sibling bundle.
    bundle = path.parent if path.parent.suffix == ".bundle" else path.with_suffix(".bundle")
    require(bundle.is_dir() and not bundle.is_symlink(), "missing_score_bundle")
    lock = read(bundle / "repro.lock")
    stored = read(bundle / "results.json")
    invocation = read(bundle / "benchmark_invocation_manifest.json")
    root = Path(invocation["bundle_root"])
    work = bundle.parent
    require((work / root).resolve() == bundle.resolve() and ".." not in root.parts, "bundle_root_mismatch")
    output = work / invocation["requested_output_path"]
    require(output.resolve().with_suffix(".bundle") == bundle.resolve(), "output_path_mismatch")
    if "claimed" in score:
        require(path.resolve() in (output.resolve(), bundle.resolve() / "results.json")
                and score == stored, "serialized_score_mismatch")
    else:
        require(score["schema_version"] == "franken-engine.frankenctl.v1"
                and score["bundle"] == invocation["bundle_root"]
                and score["output"] == invocation["requested_output_path"]
                and all(score[k] == stored[k] for k in CONTEXT)
                and all(score[k] == v for k, v in stored["claimed"].items()), "stdout_mismatch")
    result = subprocess.run([binary, "benchmark", "verify", "--bundle", invocation["bundle_root"]],
                            cwd=work, stdout=subprocess.PIPE, timeout=60)
    require(result.returncode == 0, "neutral_verification_failed")
    verified = json.loads(result.stdout, object_pairs_hook=unique)
    require(verified["verdict"] == "verified" and verified["claim_type"] == "benchmark"
            and verified["scope_limitations"] == [] and verified["checks"]
            and all(c["passed"] is True for c in verified["checks"]), "incomplete_verification")
    report.update(has_repro_lock=True, bundle_verified=True,
                  lock_sha256=hashlib.sha256((bundle / "repro.lock").read_bytes()).hexdigest())
    source = work / invocation["input_path"]
    require(source.resolve().parent == work.resolve() and not source.is_symlink()
            and source.is_file(), "input_path_mismatch")
    raw_input = source.read_bytes()
    report["input_sha256"] = hashlib.sha256(raw_input).hexdigest()
    original = json.loads(raw_input, object_pairs_hook=unique)
    problems = report["blockers"]
    cases = check_grid(original, stored, problems)
    if not report["publish_allowed"] or claimed["blockers"] or not report["meets_threshold"]:
        problems.append("calculator_refused")
    if problems:
        return
    check_scores(original, claimed)
    env = read(bundle / "env.json")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    require(lock["source_commit"] == env["project"]["commit"] == commit, "stale_source")
    require(lock["generated_at_utc"] == env["captured_at_utc"] == invocation["generated_at_utc"],
            "clock_mismatch")
    stamp = datetime.fromisoformat(lock["generated_at_utc"])
    require(stamp <= datetime.now(timezone.utc), "future_run")
    verify_signature(key, bundle, raw_input)
    check_observations(original, cases, env, stored["trace_id"])
    report["qualified"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("score")
    parser.add_argument("binary", type=Path)
    parser.add_argument("--public-key")
    args = parser.parse_args()
    report = dict(present=False, path=args.score or None, score_vs_node=None, score_vs_bun=None,
                  publish_allowed=False, has_repro_lock=False, meets_threshold=False,
                  bundle_verified=False, qualified=False, blockers=[])
    try:
        require(args.score, "missing_score")
        evaluate(Path(args.score).absolute(), args.binary.resolve(), args.public_key, report)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, ArithmeticError, ImportError,
            OSError, subprocess.SubprocessError) as error:
        report["blockers"].append(str(error))
    print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()
