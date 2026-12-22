#!/usr/bin/env python3
"""Decide whether an engine change makes ordinary programs faster (kbhh6.56).

Runs the build before and the build after the change, live Node and live Bun on
three sets of programs, and judges each set by itself:

- tuned: benchmarks/runtime_comparison/manifest.json, which the interpreter was
  optimized on;
- held_out: programs by an author who had not seen the interpreter;
- variant: a seeded variant of each tuned program (program_variant.cjs). The
  seed is drawn when measuring unless --seed is given, so nobody can tune to it.

Every sample is a fresh process, so times include startup, policy and the
report. The four runtimes run in a new random order in each round. A program's
ratio is the median over rounds of `before / after`. A set's ratio is the
geometric mean over its programs, with a 95% bootstrap range over programs:
more rounds do not make 20 programs say more about all programs. A set is faster
or slower only if the whole range lies beyond 2% and at least 10 programs were
timed. With three programs a build compared with itself often looked slower.

Decision:
  general_gain   held_out and variant are faster, and tuned is not slower
  tuned_only     tuned is faster, held_out or variant is not
  no_gain_shown  no set is slower, and none of the above
  regression     a set is slower, or a program that ran before no longer does
  partial        only some programs were selected, so nothing is decided

The sets are never averaged together. When someone profiles a held-out program
to optimize it, it no longer belongs in that set: move it and write another.

usage: compare_change.py --before FRANKENCTL --after FRANKENCTL --out NEW_DIR
           [--node node] [--bun bun] [--rounds 5] [--seed N] [--cpu N]
           [--set NAME]... [--case ID]...

NEW_DIR receives samples.jsonl, report.json and the variants. Exit 0 for
general_gain, 1 for any other decision, 2 when it cannot measure.
"""

import argparse
import json
import math
import os
import random
import secrets
import shutil
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_external_runtimes as external  # noqa: E402

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parents[1] / "benchmarks" / "runtime_comparison"
MANIFESTS = {"tuned": CORPUS / "manifest.json", "held_out": CORPUS / "held_out" / "manifest.json"}
SETS = ("tuned", "held_out", "variant")
ENGINES = ("before", "after")
PEERS = ("node", "bun")
VARIANT_ATTEMPTS = 5
RESAMPLES = 10_000
MIN_PROGRAMS = 10
MARGIN = 1.02


def runtime(role, binary):
    """The runtime, identified by the digest of the file that will run."""
    found = shutil.which(binary)
    if found is None:
        raise ValueError(f"no executable for {role} at `{binary}`")
    kind = "frankenengine" if role in ENGINES else role
    spec = external.runtime(kind, found, external.digest_file(Path(found).resolve()))
    if spec["status"] != "ready":
        raise ValueError(f"{role} is not usable: {spec['status']}")
    return spec


def run_peer(spec, source, timeout):
    return external.decode_observable(spec["name"], external.execute([spec["binary"], str(source)], timeout))


def make_variant(case, seed, directory, node, bun, timeout):
    """Write a variant of `case` that Node and Bun agree on.

    Returns the new case, or the reasons why there is none.
    """
    original = run_peer(node, case["source"], timeout)
    if original["status"] != "ok":
        return None, [f"the original fails in Node: {original['status']}"]
    refused = []
    for attempt in range(VARIANT_ATTEMPTS):
        chosen = (seed + attempt * 1_000_003) % 2**32
        paths = {}
        for stage in ("same", "full"):
            made = external.execute(
                [node["binary"], "--expose-internals", str(HERE / "program_variant.cjs"),
                 case["source"], str(chosen), stage], timeout)
            if made["status"] != "ok":
                raise ValueError(f"no variant of {case['benchmark_id']}: {made.get('stderr', made['status'])}")
            paths[stage] = directory / f"{case['benchmark_id']}.{chosen}.{stage}.js"
            paths[stage].write_bytes(made["stdout"])
        same = run_peer(node, paths["same"], timeout)
        full = [run_peer(peer, paths["full"], timeout) for peer in (node, bun)]
        if same.get("observable_sha256") != original["observable_sha256"]:
            refused.append(f"seed {chosen}: renaming and reordering changed the output")
        elif any(run["status"] != "ok" for run in full):
            refused.append(f"seed {chosen}: Node {full[0]['status']}, Bun {full[1]['status']}")
        elif full[0]["observable_sha256"] != full[1]["observable_sha256"]:
            refused.append(f"seed {chosen}: Node and Bun print different output")
        elif any(word in full[0]["observable_stdout"] and word not in original["observable_stdout"]
                 for word in ("NaN", "undefined")):
            # It read past an array or lost a value: no longer the same kind of work.
            refused.append(f"seed {chosen}: it prints NaN or undefined, which the original does not")
        else:
            made = dict(case, benchmark_id=f"variant-{case['benchmark_id']}", source=str(paths["full"]),
                        source_sha256=external.digest_file(paths["full"]), variant_of=case["benchmark_id"],
                        variant_seed=chosen, refused_seeds=refused)
            return made, refused
    return None, refused


def measure(case, specs, rounds, timeout, order, log):
    """Run one program in every runtime and return its row of the report."""
    row = {key: case[key] for key in ("benchmark_id", "source", "source_sha256")}
    row.update({key: case[key] for key in ("variant_of", "variant_seed", "refused_seeds") if key in case})
    options = argparse.Namespace(instruction_budget=10_000_000_000, max_heap_objects=None, max_heap_bytes=None)
    limits = external.engine_limits(case, options)
    times = {role: [] for role in specs}
    failed, expected = {}, None
    # Round 0 warms file caches and settles what the right output is.
    for number in range(rounds + 1):
        roles = [role for role in specs if role not in failed]
        order.shuffle(roles)
        if number == 0:
            roles.sort(key=lambda role: role in ENGINES)
        for role in roles:
            command = external.command_for(specs[role]["name"], specs[role], case["source"], limits)
            sample = external.decode_observable(specs[role]["name"], external.execute(command, timeout))
            if sample["status"] == "ok":
                expected = expected or sample["observable_sha256"]
                if sample["observable_sha256"] != expected:
                    sample["status"] = "different_output"
            sample.update(case=case["benchmark_id"], runtime=role, round=number, counted=number > 0)
            log.write(json.dumps(sample, sort_keys=True) + "\n")
            log.flush()
            if sample["status"] != "ok":
                failed[role] = sample["status"] + (f": {sample['detail']}" if sample.get("detail") else "")
            elif number > 0:
                times[role].append(sample["elapsed_ns"])
        if any(peer in failed for peer in PEERS):
            break
    row["failed"] = failed
    row["median_ms"] = {
        role: statistics.median(values) / 1e6 for role, values in times.items() if role not in failed and values
    }

    def ratio(over, under):
        return statistics.median(a / b for a, b in zip(times[over], times[under], strict=True))

    if not failed:
        row["ratio"] = {"before": ratio("before", "after"), **{peer: ratio(peer, "after") for peer in PEERS}}
    elif list(failed) == ["before"]:
        row["ratio"] = {peer: ratio(peer, "after") for peer in PEERS}
    return row


def summarize(ratios, seed=0):
    """Geometric mean, and a 95% percentile range from resampling programs."""
    if not ratios:
        return None
    logs = [math.log(ratio) for ratio in ratios]
    pick = random.Random(seed)
    means = sorted(statistics.fmean(pick.choices(logs, k=len(logs))) for _ in range(RESAMPLES))
    low, high = means[int(RESAMPLES * 0.025)], means[int(RESAMPLES * 0.975) - 1]
    return {"programs": len(logs), "geomean": math.exp(statistics.fmean(logs)),
            "range_95": [math.exp(low), math.exp(high)]}


def judge_set(rows):
    """What one set of programs says about the change."""
    result = {f"after_vs_{name}": summarize([row["ratio"][name] for row in rows if name in row.get("ratio", {})])
              for name in ("before", *PEERS)}
    result["newly_failing"] = sorted(
        row["benchmark_id"] for row in rows if "after" in row["failed"] and "before" not in row["failed"])
    result["newly_running"] = sorted(
        row["benchmark_id"] for row in rows if "before" in row["failed"] and "after" not in row["failed"])
    result["failing_in_both"] = sorted(
        row["benchmark_id"] for row in rows if set(ENGINES) <= row["failed"].keys())
    # Programs without a time stay in the denominator that a reader sees.
    result["programs"] = len(rows)
    change = result["after_vs_before"]
    if change is None or change["programs"] < MIN_PROGRAMS:
        result["verdict"] = "not_measured"
    elif change["range_95"][0] > MARGIN:
        result["verdict"] = "faster"
    elif change["range_95"][1] < 1 / MARGIN:
        result["verdict"] = "slower"
    else:
        result["verdict"] = "unclear"
    return result


def decide(sets, complete=True):
    """The keep decision. A gain on the tuned programs alone is not a gain."""
    if any(one["verdict"] == "slower" or one["newly_failing"] for one in sets.values()):
        return "regression"
    if not complete or set(sets) != set(SETS) or any(one["verdict"] == "not_measured" for one in sets.values()):
        return "partial"
    faster = {name for name, one in sets.items() if one["verdict"] == "faster"}
    if {"held_out", "variant"} <= faster:
        return "general_gain"
    return "tuned_only" if "tuned" in faster else "no_gain_shown"


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", required=True)
    parser.add_argument("--node", default="node")
    parser.add_argument("--bun", default="bun")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--set", action="append", choices=SETS, dest="sets")
    parser.add_argument("--case", action="append", default=[], help="a tuned or held-out benchmark_id")
    args = parser.parse_args(argv)
    if args.rounds < 1 or args.timeout <= 0 or not 0 <= (args.seed or 0) < 2**32:
        parser.error("--rounds and --timeout must be positive, and --seed must fit in 32 bits")
    return args


def main(argv=None, manifests=None):
    args = parse_args(argv)
    manifests = manifests or MANIFESTS
    if args.out.exists():
        raise ValueError("the output directory exists; choose a new one")
    if args.cpu is not None:
        os.sched_setaffinity(0, {args.cpu})
    specs = {role: runtime(role, getattr(args, role)) for role in (*ENGINES, *PEERS)}
    wanted = args.sets or list(SETS)
    # Variants are made from the tuned programs.
    needed = {"tuned" if name == "variant" else name for name in wanted}
    cases = {name: external.load_cases(manifests[name].resolve(), [], []) for name in sorted(needed)}
    unknown = set(args.case) - {case["benchmark_id"] for rows in cases.values() for case in rows}
    if unknown:
        raise ValueError(f"unknown cases: {sorted(unknown)}")
    if args.case:
        cases = {name: [case for case in rows if case["benchmark_id"] in args.case] for name, rows in cases.items()}

    seed = secrets.randbits(32) if args.seed is None else args.seed
    args.out.mkdir(parents=True)
    (args.out / "variants").mkdir()
    no_variant = {}
    if "variant" in wanted:
        cases["variant"] = []
        for case in cases["tuned"]:
            made, reasons = make_variant(
                case, seed, args.out / "variants", specs["node"], specs["bun"], args.timeout)
            if made:
                cases["variant"].append(made)
            else:
                no_variant[case["benchmark_id"]] = reasons

    report = {
        "seed": seed, "rounds": args.rounds, "runtimes": specs, "environment": external.environment(),
        "held_out_author": json.loads(manifests["held_out"].read_text()).get("author")
        if "held_out" in wanted else None,
        "programs_without_a_variant": no_variant, "sets": {}, "cases": {},
    }
    order = random.Random(seed)
    with (args.out / "samples.jsonl").open("w") as log:
        for name in wanted:
            rows = report["cases"][name] = []
            for case in cases[name]:
                row = measure(case, specs, args.rounds, args.timeout, order, log)
                rows.append(row)
                print(json.dumps({"set": name, **{key: row.get(key) for key in ("benchmark_id", "ratio", "failed")}}),
                      flush=True)
            report["sets"][name] = judge_set(rows)
    for role, spec in specs.items():
        if external.digest_file(Path(spec["binary"])) != spec["sha256"]:
            raise ValueError(f"{role} changed while it was measured")
    report["decision"] = decide(report["sets"], complete=not args.case and not no_variant)
    (args.out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"decision": report["decision"], "seed": seed, "sets": report["sets"]}, indent=2))
    return 0 if report["decision"] == "general_gain" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError) as error:
        print(f"cannot measure: {error}", file=sys.stderr)
        sys.exit(2)
