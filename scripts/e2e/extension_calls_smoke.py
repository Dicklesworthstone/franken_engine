#!/usr/bin/env python3
"""Keep an extension loaded and call its exports through an installed frankenctl.

The host side is this script: it writes one JSON line per call to
`frankenctl run --calls -` and reads one JSON line back.

- State, errors, budgets, timers and labels behave as documented from one call
  to the next, and the run report replays. A changed call is found.
- A quarantine or revocation made by another process stops the program before
  its next call, pending timers included.
- 10,000 calls to one small stateful function, with Node and Bun answering the
  same calls over the same pipes from the same module, one block at a time in
  turn. They keep their state between calls too. They do no policy checks and
  sign nothing, so this is a cost comparison, not a win or loss at equal work.

Every timed call is one line of --out: runtime, latency, and for FrankenEngine
its budget, instructions and outcome.

usage: extension_calls_smoke.py [--binary PATH] [--calls N] [--out FILE.jsonl]

Exit 0 when every case holds, 1 when one does not, 2 when it cannot run.
"""

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from signed_package_smoke import Bench, Failed, expect  # noqa: E402

BLOCK = 500
BUDGET = 200_000
# Every call adds a record to the log that replay needs. This bound is about
# four times what such a record takes, so a leak of one heap object graph per
# call fails.
MAX_BYTES_PER_CALL = 4096

MODULE = """
const totals = new Map();
let calls = 0;
export function record(event) {
  calls += 1;
  let sum = 0;
  for (const item of event.items) sum += item.price * item.count;
  totals.set(event.user, (totals.get(event.user) ?? 0) + sum);
  return { user: event.user, sum, total: totals.get(event.user), calls };
}
export function boom(x) { throw new TypeError('no ' + x); }
export function spin(n) { let s = 0; for (let i = 0; i < n; i++) s += i; return s; }
export async function later(x) { await null; return x + 1; }
export function timer() { setTimeout(() => console.log('timer ran'), 5); return 'set'; }
export function choose(x) { if (x) calls += 1; }
export function say(x) { console.log('said ' + x); return x; }
"""

# The same protocol for Node and Bun: one line in, one line out.
PEER = """
import { createInterface } from 'node:readline';
const program = await import(process.argv[2]);
for await (const line of createInterface({ input: process.stdin })) {
  const call = JSON.parse(line);
  const value = await program[call.export](...(call.args ?? []));
  process.stdout.write(JSON.stringify({ id: call.id, outcome: 'returned', value }) + '\\n');
}
"""


class Session:
    """One loaded program behind two pipes."""

    def __init__(self, command, env=None):
        self.process = subprocess.Popen(
            [str(part) for part in command], env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def send(self, line):
        self.process.stdin.write(line + b"\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline()
        if not answer:
            stderr = self.process.communicate(timeout=60)[1].decode()
            raise Failed(f"no answer, exit {self.process.returncode}: {stderr[-600:]}")
        return json.loads(answer)

    def call(self, export, *args, **fields):
        return self.send(json.dumps({"export": export, "args": args, **fields}).encode())

    def resident_bytes(self):
        pages = Path(f"/proc/{self.process.pid}/statm").read_text().split()[1]
        return int(pages) * os.sysconf("SC_PAGE_SIZE")

    def close(self):
        out, err = self.process.communicate(timeout=120)
        return self.process.returncode, out.decode(), err.decode()


class Loaded(Session):
    """The module under `frankenctl run --calls -`, with a state directory of
    its own."""

    def __init__(self, bench, name, *flags, source=MODULE, command=None):
        self.bench = bench
        self.root = bench.directory / "calls" / name
        (self.root / "state").mkdir(parents=True)
        self.source = self.root / "extension.mjs"
        self.source.write_text(source)
        self.report = self.root / "report.json"
        env = {k: v for k, v in os.environ.items() if not k.startswith("FRANKENENGINE_")}
        env["XDG_STATE_HOME"] = str(self.root / "state")
        identity = command or ["--input", self.source, "--extension-id", name]
        super().__init__(
            [bench.binary, "run", *identity, "--calls", "-", "--out", self.report,
             "--instruction-budget", BUDGET, *flags], env,
        )

    def finish(self, code):
        """End the session, check the exit code, and return the report."""
        actual, out, err = self.close()
        expect(actual == code, f"exit {actual}, not {code}: {err[-600:]}")
        expect(out == "", f"more output than answers: {out[:200]}")
        return json.loads(self.report.read_text())

    def replay(self, report=None):
        return self.bench.frankenctl(
            "replay", "run", "--trace", report or self.report, "--mode", "strict",
            state=self.root / "state",
        )


def event(number):
    return {
        "user": f"user-{number % 50}",
        "items": [{"price": number % 7 + n, "count": n + 1} for n in range(3)],
    }


def outcome(answer, expected, **fields):
    expect(answer["outcome"] == expected, f"outcome is not {expected}: {answer}")
    for name, value in fields.items():
        expect(answer.get(name) == value, f"{name} is not {value!r}: {answer}")
    return answer


def answers_and_replays(bench):
    program = Loaded(bench, "answers")
    first = {"price": 2, "count": 3}
    outcome(program.call("record", {"user": "a", "items": [first]}, id="one"), "returned",
            id="one", value={"user": "a", "sum": 6, "total": 6, "calls": 1}, open=True)
    outcome(program.call("record", {"user": "a", "items": [first]}, id=[2]), "returned",
            id=[2], value={"user": "a", "sum": 6, "total": 12, "calls": 2})
    answer = outcome(program.call("boom", 7), "threw", open=True)
    expect("no 7" in answer["error"], f"another error: {answer}")
    outcome(program.call("absent"), "not_callable", open=True)
    outcome(program.send(b"{not json"), "invalid_call", open=True)
    outcome(program.call("record", spare=1), "invalid_call", open=True)
    outcome(program.call("later", 41), "returned", value=42)
    answer = outcome(program.call("say", "x"), "returned", value="x")
    expect([line["message"] for line in answer["console"]] == ["said x"], f"console: {answer}")
    report = program.finish(0)

    expect(report["calls"] == {"calls": 6, "head": answer["head"]}, f"chain: {report['calls']}")
    entries = report["evidence_chain_artifact"]["entries"]
    signed = [entry["metadata"] for entry in entries if "export_calls" in entry["metadata"]]
    expect(len(signed) == 1 and signed[0]["export_call_head"] == answer["head"],
           f"the evidence does not name the chain: {signed}")
    done = program.replay()
    expect(done.returncode == 0, f"strict replay: {done.stderr[-600:]}")

    records = report["replay_input"]["calls"]["records"]
    records[1]["call"]["arguments"] = records[1]["call"]["arguments"].replace("3", "4")
    changed = program.root / "changed.json"
    changed.write_text(json.dumps(report))
    done = program.replay(changed)
    expect(done.returncode != 0, "a report with a changed call was replayed as genuine")


def a_spent_budget_ends_only_its_instance(bench):
    program = Loaded(bench, "budget")
    for _ in range(20):
        outcome(program.call("spin", 5_000), "returned", value=12_497_500)
    outcome(program.call("spin", 100, instruction_budget=20), "ended", open=False)
    report = program.finish(2)
    expect("budget" in report["error"], report["error"])
    done = program.replay()
    expect(done.returncode == 0, f"strict replay of the failure: {done.stderr[-600:]}")


def protected_arguments_stay_labelled(bench):
    program = Loaded(bench, "labels")
    outcome(program.call("say", 1), "returned", label="Public")
    outcome(program.call("later", 1, label="Secret"), "returned", value=2, label="Secret")
    outcome(program.call("say", 2), "returned", label="Public")
    outcome(program.call("choose", True, label="Secret"), "returned")
    # Now a secret has steered the program, and the console is a sink.
    answer = outcome(program.call("say", 3), "ended", open=False)
    expect("confidentiality" in answer["error"], f"another reason: {answer}")
    program.finish(2)


def stopped(program, answer):
    """The next call was refused, and nothing of the program ran after it."""
    outcome(answer, "refused", open=False, id="next")
    report = program.finish(2)
    expect("timer ran" not in json.dumps(report["replay_input"].get("execution")),
           "a pending timer ran after the refusal")
    entry = report["committed_evidence_chain"]["entries"][-1]
    expect(entry["metadata"]["export_calls"] == "2", f"signed: {entry['metadata']}")
    expect(answer["error"] in report["error"], f"the report says: {report['error']}")
    done = program.replay()
    expect(done.returncode == 0, f"strict replay of the stop: {done.stderr[-600:]}")


def a_quarantine_stops_the_next_call(bench):
    program = Loaded(bench, "quarantined")
    outcome(program.call("record", event(1)), "returned")
    outcome(program.call("timer"), "returned", value="set")
    done = bench.frankenctl(
        "quarantine", "--input", program.source, "--extension-id", "another-name",
        state=program.root / "state",
    )
    expect(done.returncode == 0, f"quarantine: {done.stderr[-600:]}")
    stopped(program, program.call("record", event(2), id="next"))


def a_revocation_stops_the_next_call(bench):
    case = bench.case("calls-revoked", capabilities=["timer"], main=(
        "exports.one = () => 1;\n"
        "exports.timer = () => { setTimeout(() => console.log('timer ran'), 5); return 'set'; };\n"
    ))
    current = bench.revoke("calls-current.json", add_to=bench.first_list)
    newer = bench.revoke("calls-newer.json", "--package-id", case.signed["package_id"],
                         add_to=current)
    program = Loaded(bench, "revoked", command=[
        "--input", case.package / "main.js", "--goal", "commonjs",
        *case.flags(revocations=current),
    ])
    outcome(program.call("one"), "returned", value=1)
    outcome(program.call("timer"), "returned", value="set")
    os.replace(newer, current)
    answer = program.call("one", id="next")
    expect("revoked" in answer["error"], f"another reason: {answer}")
    stopped(program, answer)


CASES = [
    answers_and_replays,
    a_spent_budget_ends_only_its_instance,
    protected_arguments_stay_labelled,
    a_quarantine_stops_the_next_call,
    a_revocation_stops_the_next_call,
]


def quantiles(values):
    ordered = sorted(values)
    return {
        "median_us": round(statistics.median(ordered), 1),
        "p99_us": round(ordered[int(len(ordered) * 0.99)], 1),
    }


def measure(bench, count, log):
    """The same calls to every runtime, in turns of BLOCK calls."""
    peer = bench.directory / "peer.mjs"
    peer.write_text(PEER)
    started, programs = {}, {}

    def start(name, make):
        started[name] = time.perf_counter()
        programs[name] = make()

    start("frankenengine", lambda: Loaded(bench, "measured"))
    module = programs["frankenengine"].source
    for name in ("node", "bun"):
        if binary := shutil.which(name):
            start(name, lambda: Session([binary, peer, module]))
    lines = [json.dumps({"id": n, "export": "record", "args": [event(n)]}).encode()
             for n in range(count)]
    latency = {name: [] for name in programs}
    values = {name: [] for name in programs}
    first, memory = {}, []
    for begin in range(0, count, BLOCK):
        for name, program in programs.items():
            for line in lines[begin:begin + BLOCK]:
                sent = time.perf_counter()
                answer = program.send(line)
                now = time.perf_counter()
                outcome(answer, "returned")
                if not latency[name]:
                    first[name] = now - started[name]
                latency[name].append((now - sent) * 1e6)
                values[name].append(answer["value"])
                row = {"runtime": name, "call": len(latency[name]),
                       "latency_us": round(latency[name][-1], 1), "outcome": answer["outcome"]}
                if name == "frankenengine":
                    row |= {"budget": BUDGET, "instructions": answer["instructions"],
                            "head": answer["head"]}
                log.write(json.dumps(row) + "\n")
        memory.append(programs["frankenengine"].resident_bytes())
    for name in programs:
        expect(values[name] == values["frankenengine"], f"{name} gives other answers")
        if name != "frankenengine":
            programs[name].close()
    report = programs["frankenengine"].finish(0)
    expect(report["calls"]["calls"] == count, f"the report counts {report['calls']}")

    # The first half of the calls is warm-up for every runtime.
    half = count // 2
    summary = {"calls": count, "report_bytes": programs["frankenengine"].report.stat().st_size}
    for name in programs:
        summary[name] = {
            "start_to_first_answer_ms": round(first[name] * 1e3, 1),
            "first_call_us": round(latency[name][0], 1),
            "steady": quantiles(latency[name][half:]),
        }
        if name != "frankenengine":
            ratio = (summary["frankenengine"]["steady"]["median_us"]
                     / summary[name]["steady"]["median_us"])
            summary[name]["frankenengine_takes"] = f"{ratio:.1f}x as long"
    grown = (memory[-1] - memory[len(memory) // 2 - 1]) / (count - half)
    summary["resident_bytes_per_call"] = round(grown)
    expect(grown < MAX_BYTES_PER_CALL, f"memory grows by {grown:.0f} bytes per call: {summary}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN", "frankenctl"))
    parser.add_argument("--calls", type=int, default=10_000)
    parser.add_argument("--out", type=Path)
    options = parser.parse_args()
    binary = shutil.which(options.binary)
    if not binary:
        print(f"no executable frankenctl at `{options.binary}`", file=sys.stderr)
        return 2
    if options.calls < 2 * BLOCK:
        print(f"--calls must be at least {2 * BLOCK}", file=sys.stderr)
        return 2
    failed = 0
    with tempfile.TemporaryDirectory(prefix="extension-calls-") as directory:
        directory = Path(directory)
        try:
            bench = Bench(Path(binary).resolve(), directory)
        except Failed as error:
            print(f"cannot prepare: {error}", file=sys.stderr)
            return 2
        for case in CASES:
            try:
                case(bench)
                print(f"ok    {case.__name__}")
            except Failed as error:
                failed += 1
                print(f"FAIL  {case.__name__}: {error}")
        with open(options.out or directory / "calls.jsonl", "w") as log:
            try:
                print(json.dumps(measure(bench, options.calls, log), indent=2))
                print("ok    measure")
            except Failed as error:
                failed += 1
                print(f"FAIL  measure: {error}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
