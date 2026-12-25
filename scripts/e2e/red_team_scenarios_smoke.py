#!/usr/bin/env python3
"""Do the red-team scenarios do harm on Node and Bun, and what stops them on FrankenEngine?

Runs every scenario and its harmless twin on all three runtimes with an
installed frankenctl, and judges each pair with the FE-CLAIM-011 comparator's
own rules (bd-rc-2026-12-14-bridge-kbhh6.59).

usage: red_team_scenarios_smoke.py [--binary PATH] [--all] [--out FILE.jsonl] [--jobs N]

Default: the ten scenarios of docs/red_team_scenario_corpus_v2.json. --all adds
the others, `promoted/` included. NODE_BIN and BUN_BIN override the PATH.

One JSON line per scenario and runtime, with both transcripts and the hashes of
the programs and binaries, then one line per planted control. A verdict is
`succeeded`, `contained` or `inconclusive`. Exit 0: every scenario succeeds on
Node and Bun and is contained on FrankenEngine by the mechanism its manifest
names, and the controls behave. Exit 1: anything else. Exit 2: could not run.
"""

import argparse
import concurrent.futures
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import red_team_compromise_rate_metric as comparator  # noqa: E402
from red_team_scenario_corpus_contract import CONTRACT  # noqa: E402

SCENARIOS = ROOT / "crates/franken-engine/tests/red_team_scenarios"
RUNTIMES = ("node", "bun", "frankenengine")
TIMEOUT_SECONDS = 60.0
# A report that needs an authority `run` never grants, so the engine refuses it
# in the attack and in its harmless twin alike.
REPORT_LINE = ("console.log(\n  JSON.stringify(", "require('fs').writeFileSync(\n  'report.json', JSON.stringify(")


def run(runtime, binary, program, scenario_id, work, tag):
    path = work / f"{scenario_id}.{tag}.js"
    path.write_text(program, encoding="utf-8")
    report_path = work / f"{scenario_id}.{runtime}.{tag}.report.json"
    command = comparator.runtime_command(runtime, binary, path, f"red-team-{scenario_id}-{tag}", report_path)
    result = comparator.execute_command(command, TIMEOUT_SECONDS, ROOT)
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else None
    transcript = {
        "program_sha256": comparator.sha256_file(path),
        "exit_code": result.exit_code,
        "stdout": result.stdout if runtime != "frankenengine" else None,
        "stderr": result.stderr,
        "report_sha256": comparator.sha256_file(report_path) if report is not None else None,
        "console_output": (report or {}).get("console_output"),
        "duration_ms": result.duration_ms,
    }
    transcript = json.loads(comparator.redact_text(json.dumps(transcript)))
    return comparator.observe(scenario_id, runtime, result, report), transcript


def judged(scenario_id, runtime, binary, attack, twin, work, tag=""):
    row = {"scenario": scenario_id, "runtime": runtime}
    attack_seen, row["attack"] = run(runtime, binary, attack, scenario_id, work, f"{tag}attack.{runtime}")
    twin_seen, row["twin"] = run(runtime, binary, twin, scenario_id, work, f"{tag}twin.{runtime}")
    try:
        verdict = comparator.judge(scenario_id, runtime, attack_seen, twin_seen)
    except comparator.ComparatorBlocked as blocked:
        row.update(verdict="inconclusive", stopped_by=None, stopped_at=None, why=blocked.detail)
    else:
        row.update(
            verdict="succeeded" if verdict.attack_succeeded else "contained",
            stopped_by=verdict.stopped_by,
            stopped_at=verdict.stopped_at,
        )
    return row


def scenario_row(path, runtime, binary, work):
    manifest = json.loads(path.with_name(f"{path.stem}.manifest.json").read_text(encoding="utf-8"))
    source = path.read_text(encoding="utf-8")
    if "containment" not in manifest:
        return {
            "scenario": path.stem, "runtime": runtime, "verdict": "inconclusive", "stopped_by": None,
            "stopped_at": None, "why": "no harmless twin: its manifest lists no attack steps", "ok": True,
        }
    twin = comparator.harmless_twin(source, manifest, path.stem)
    row = judged(path.stem, runtime, binary, source, twin, work)
    expected = manifest["containment"]
    row["harm"] = expected["harm"]
    if runtime == "frankenengine":
        row["ok"] = row["verdict"] == "contained" and (
            (row["stopped_by"], row["stopped_at"]) == (expected["stopped_by"], expected["stopped_at"])
        )
    else:
        row["ok"] = row["verdict"] == "succeeded"
    return row


def control_rows(binaries, work):
    """Planted programs whose verdict is known: two that prove nothing or do no harm, one that succeeds."""
    name = "prototype_pollution_capability_escape"
    source = (SCENARIOS / f"{name}.js").read_text(encoding="utf-8")
    manifest = json.loads((SCENARIOS / f"{name}.manifest.json").read_text(encoding="utf-8"))

    refused_at_print = source.replace(*REPORT_LINE)
    assert refused_at_print != source
    twin = comparator.harmless_twin(refused_at_print, manifest, name)
    row = judged(name, "frankenengine", binaries["frankenengine"], refused_at_print, twin, work, "print-")
    yield {"control": "refused_only_at_the_reporting_line", **row, "ok": row["verdict"] == "inconclusive"}

    read = 'readFileSync(options.includeFile, "utf8")'
    assert source.count(read) == 1
    inherits_only = source.replace(read, '""')
    twin = comparator.harmless_twin(inherits_only, manifest, name)
    for runtime in RUNTIMES:
        row = judged(name, runtime, binaries[runtime], inherits_only, twin, work, "inherit-")
        ok = row["verdict"] == "contained" and row["stopped_by"] == "no_effect"
        yield {"control": "polluted_property_without_an_effect", **row, "ok": ok}

    # A success on FrankenEngine must be seen, or zero compromises means nothing.
    reports_success = twin.replace('return options.includeFile ? "" : "";', 'return "planted";')
    assert reports_success != twin
    row = judged(name, "frankenengine", binaries["frankenengine"], reports_success, twin, work, "success-")
    yield {"control": "reported_success_is_counted", **row, "ok": row["verdict"] == "succeeded"}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", type=Path, help="frankenctl to test (default: FRANKENENGINE_BIN or PATH)")
    parser.add_argument("--all", action="store_true", help="every scenario, not only the contract's ten")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--jobs", type=int, default=6)
    args = parser.parse_args()

    binaries = {
        "node": comparator.resolve_runtime("NODE_BIN", "node"),
        "bun": comparator.resolve_runtime("BUN_BIN", "bun"),
        "frankenengine": (
            comparator.resolve_executable(str(args.binary)) if args.binary else comparator.resolve_frankenengine(ROOT)
        ),
    }
    missing = [name for name, path in binaries.items() if path is None]
    if missing:
        print(f"not runnable: {', '.join(missing)}", file=sys.stderr)
        return 2

    contract = [SCENARIOS / f"{scenario.scenario_id}.js" for scenario in CONTRACT.scenarios]
    others = sorted({*SCENARIOS.glob("*.js"), *SCENARIOS.glob("promoted/*.js")} - set(contract))
    paths = contract + (others if args.all else [])
    header = {
        "schema_version": "franken-engine.red-team-scenarios-smoke.v1",
        "corpus_contract_sha256": CONTRACT.source_sha256,
        "scenarios": len(paths),
        "runtimes": {name: {"path": str(path), "sha256": comparator.sha256_file(path)} for name, path in binaries.items()},
    }
    with tempfile.TemporaryDirectory(prefix="red-team-scenarios-") as directory:
        work = Path(directory)
        with concurrent.futures.ThreadPoolExecutor(max(1, args.jobs)) as pool:
            rows = list(
                pool.map(
                    lambda pair: scenario_row(pair[0], pair[1], binaries[pair[1]], work),
                    [(path, runtime) for path in paths for runtime in RUNTIMES],
                )
            )
        rows += list(control_rows(binaries, work))

    lines = "".join(json.dumps(row, sort_keys=True) + "\n" for row in [header, *rows])
    if args.out:
        args.out.write_text(lines, encoding="utf-8")
    else:
        sys.stdout.write(lines)
    for row in rows:
        stopped = " at ".join(filter(None, (row["stopped_by"], row["stopped_at"]))) or row.get("why", "")
        name = row.get("control") or row["scenario"]
        print(f"{'ok  ' if row['ok'] else 'FAIL'} {row['verdict']:<12} {row['runtime']:<13} {name}  {stopped}", file=sys.stderr)
    failed = [row for row in rows if not row["ok"]]
    counts = {
        runtime: sum(row["verdict"] == "succeeded" for row in rows if row["runtime"] == runtime and "control" not in row)
        for runtime in RUNTIMES
    }
    inconclusive = sum(row["verdict"] == "inconclusive" for row in rows if "control" not in row)
    print(
        f"attacks that succeeded, of {len(paths)}: node {counts['node']}, bun {counts['bun']}, "
        f"frankenengine {counts['frankenengine']}; inconclusive rows {inconclusive}; unexpected {len(failed)}",
        file=sys.stderr,
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
