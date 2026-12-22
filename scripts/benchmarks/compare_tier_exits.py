#!/usr/bin/env python3
"""Replay a manifest on plain and tier-exit-profile release builds.

Keep both raw event streams. Emit one JSON line per case only after all
iterations reconcile. Profiled durations are deliberately ignored.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def decode(raw, source):
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise ValueError(f"{source} contains invalid JSON ({error})") from error


def run(binary, manifest, output, warmup, samples, budget, timeout):
    report = output.with_suffix(".json")
    events = output.with_suffix(".jsonl")
    subprocess.run(
        [
            str(binary.resolve(strict=True)), "differential-oracle", "perf",
            "--tier-control", "--manifest", str(manifest), "--witness-mode", "canonical",
            "--warmup", str(warmup), "--samples", str(samples), "--engine-budget", str(budget),
            "--out", str(report), "--events", str(events),
        ],
        stdout=subprocess.DEVNULL,
        timeout=timeout,
        check=True,
    )
    return read_run(report, events)


def read_run(report, events):
    data = decode(report.read_bytes(), report)
    raw = events.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == data["iteration_events_jsonl_sha256"],
            f"{events} does not match {report}")
    rows = [decode(line, f"{events} line {i}") for i, line in enumerate(raw.splitlines(), 1)]
    require(len(rows) == data["iteration_event_count"], f"{events} count differs")
    return data, rows


def compare(manifest, plain, profiled):
    base, before = plain
    diag, after = profiled
    expected = [
        (case["benchmark_id"], hashlib.sha256(
            (manifest.parent / case["program_path"]).read_bytes()).hexdigest())
        for case in decode(manifest.read_bytes(), manifest)["cases"]
    ]
    require(expected and len(dict(expected)) == len(expected), "empty or duplicate case IDs")
    for data in (base, diag):
        require([(c["case_id"], c["source_sha256"]) for c in data["cases"]] == expected,
                "selected programs differ from the manifest")
        require(data["environment"]["witness_mode"] == "canonical", "expected canonical witness")
    require(diag["summary"]["decision"] == "degraded", "profile was eligible for a timing verdict")
    require(any("tier-exit-profile" in r for r in diag["summary"]["degraded_reasons"]),
            "missing tier-exit-profile marker")
    phases = []
    for phase in ("warmup", "measured"):
        key = phase + "_iterations"
        count = base["environment"][key]
        require(count == diag["environment"][key], f"{phase} sample counts differ")
        phases.extend((phase, i) for i in range(count))
    iterations = len(phases)
    require(iterations > 0 and len(before) == len(after) == len(expected) * iterations * 2,
            "incomplete event stream")
    profiles = {}
    for a, b in zip(base["cases"], diag["cases"], strict=True):
        name = a["case_id"]
        require(a["equivalent"] and b["equivalent"], f"{name} differs from Tier R")
        for arm in ("production", "control"):
            require(a[arm]["observations_complete"] and b[arm]["observations_complete"],
                    f"{name} incomplete {arm} observation")
            for phase in ("warmup", "measured"):
                key = phase + "_observation_sha256"
                require(a[arm][key] == b[arm][key], f"{name} {arm} {phase} observation changed")

    for index, (a, b) in enumerate(zip(before, after, strict=True)):
        name = expected[index // (2 * iterations)][0]
        pair = index // 2 % iterations
        arm = ("production_tier_i", "forced_tier_r")[(pair + index) % 2]
        require(a["case_id"] == name and a["pair_sequence"] == pair
                and a["order_in_pair"] == index % 2 and a["arm"] == arm
                and (a["phase"], a["index"]) == phases[pair],
                f"unexpected event at row {index}")
        common = ("event", "case_id", "arm", "phase", "index", "pair_sequence", "order_in_pair",
                  "counters", "execution_artifact_sha256", "deterministic_witness")
        for key in common:
            require(a[key] == b[key], f"{name} row {index} changed {key}")
        require("tier_exits" not in a, "plain binary was instrumented")
        if a["arm"] == "forced_tier_r":
            require("tier_exits" not in b, f"{name} recorded the forced control")
            continue
        counts = b["counters"]
        total = counts["instructions_executed"]
        compact = counts["tier_i_instructions_executed"]
        profile = b["tier_exits"]
        rows = profile["by_opcode"]
        scalar = sum(row["tier_r_dispatches"] for row in rows.values())
        attributed = sum(row["preceding_tier_i_instructions"] for row in rows.values())
        require(compact == attributed + profile["trailing_tier_i_instructions"],
                f"{name} compact instructions lost or duplicated")
        require(scalar <= total - compact, f"{name} excess scalar dispatches")
        for op, row in rows.items():
            require(row["tier_i_exits"] <= min(row["tier_r_dispatches"],
                                              row["preceding_tier_i_instructions"]),
                    f"{name} invalid {op} exit count")
        result = dict(case_id=name, tier_i=compact, tier_r_dispatches=scalar,
                      other_charges=total - compact - scalar, **profile)
        require(profiles.setdefault(name, result) == result, f"{name} unstable profile")
    require(list(profiles) == list(dict(expected)), "missing case profiles")
    return profiles.values()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("plain", "profiled", "manifest", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--engine-budget", type=int, default=2_000_000_000)
    parser.add_argument("--timeout", type=int, default=1800, help="seconds per binary")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    runs = [
        run(binary, args.manifest, args.out / tag, args.warmup, args.samples,
            args.engine_budget, args.timeout)
        for tag, binary in (("plain", args.plain), ("profiled", args.profiled))
    ]
    for row in compare(args.manifest, *runs):
        print(json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    main()
