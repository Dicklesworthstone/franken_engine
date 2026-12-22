#!/usr/bin/env python3
"""End runs of an installed frankenctl in every way the CLI can reach, and check
the signed record that says how each one ended.

For each ending the report must hold exactly one signed terminal record, of the
right type. Strict replay must then authenticate it and either reproduce the run
or name the signed reason why it cannot. With --old-binary, a report written by
that older release must still replay.

Endings that need an embedder (cancellation, a process spawn, a revoked witness,
an extension that is already quarantined) are covered by
every_ended_run_has_one_signed_terminal_record_of_the_right_type in
crates/franken-engine/src/execution_orchestrator.rs.

usage: terminal_records_smoke.py [--binary PATH] [--old-binary PATH] [--out FILE.jsonl]

Exit 0 when every case holds, 1 when one does not, 2 when it cannot run.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REFUSED = "the program was refused before it ran"
BRANCH = "const s = require('fs').readFileSync('key.txt', 'utf8'); if (s[0] === 'k') {} console.log('x');"

# ending: (program, run options, exit, record type, action, outcome, reason it has no replay)
ENDINGS = {
    "normal": ("40 + 2;", [], 0, "SecurityAction", "allow", None, None),
    "guest throw": ("throw new Error('x');", [], 2, "GuestFailure", "stop", "execution_failed", None),
    "guest type error": ("null.x;", [], 2, "GuestFailure", "stop", "execution_failed", None),
    "does not parse": ("let x = ;", [], 2, "ProgramRejected", "refuse", "rejected_before_run", REFUSED),
    "ambient authority": (
        "console.log(Object.keys(process.env).length);", [], 2, "ProgramRejected", "refuse", "rejected_at_lowering", REFUSED,
    ),
    "static flow refusal": (
        "console.log(process.env.SECRET);", [], 2, "ProgramRejected", "refuse", "rejected_at_lowering", REFUSED,
    ),
    "instruction limit": (
        "let n = 0; while (true) { n++; }", ["--instruction-budget", "2000"],
        2, "ResourceLimit", "stop", "execution_failed", None,
    ),
    "memory limit": (
        "const a = []; for (;;) a.push({ x: 'y' });", ["--max-heap-bytes", "1000000", "--instruction-budget", "100000000"],
        2, "ResourceLimit", "stop", "execution_failed", None,
    ),
    "stack limit": (
        "function f() { return 1 + f(); } f();", ["--instruction-budget", "100000000"],
        2, "ResourceLimit", "stop", "execution_failed", None,
    ),
    "guardplane stop": ("Function('return 1')();", [], 3, "SecurityAction", "suspend", None, None),
}
SANDBOX_ENDINGS = {
    "capability denial": (
        "require('fs').writeFileSync('out.txt', 'x');", ["builtin", "fs_read"], "fs:write",
    ),
    "confidentiality denial": (BRANCH, ["builtin", "fs_read"], "console:log:confidentiality"),
}


def entries(report):
    """Every signed entry of a run's report, wherever its kind of report puts them."""
    for holder in (report, report.get("replay") or {}):
        for key in ("evidence_chain_artifact", "committed_evidence_chain"):
            if holder.get(key):
                return holder[key]["entries"]
        if holder.get("uncommitted_evidence_chain"):
            return holder["uncommitted_evidence_chain"]["artifact"]["entries"]
    return []


class Bench:
    def __init__(self, binary, work):
        self.binary = str(binary)
        self.work = work
        self.rows = []

    def cli(self, *args, binary=None):
        return subprocess.run(
            [binary or self.binary, *map(str, args)], cwd=self.work, capture_output=True, text=True, timeout=120
        )

    def replay(self, name, digest):
        return self.cli(
            "replay", "run", "--trace", f"{name}.report.json", "--mode", "strict",
            "--trust-snapshot", f"{name}.trust.json", "--expected-trust-digest", digest,
        )

    def capture(self, name, program, *command, binary=None):
        (self.work / f"{name}.js").write_text(program)
        done = self.cli(
            *command, "--input", f"{name}.js", "--out", f"{name}.report.json", "--emit-evidence-trust", f"{name}.trust.json",
            binary=binary,
        )
        path = self.work / f"{name}.report.json"
        return done, json.loads(path.read_text()) if path.is_file() else {}

    def case(self, ending, done, report, want_exit, kind, action, outcome, gap, denied=None):
        name = ending.replace(" ", "-")
        records = [entry for entry in entries(report) if entry["metadata"].get("terminal_record") == "true"]
        record = records[0] if records else {"metadata": {}, "chosen_action": {}}
        metadata = record["metadata"]
        digest = report.get("evidence_trust_snapshot_digest")
        replayed = self.replay(name, digest) if digest else None
        if gap is None:
            facts = json.loads(replayed.stdout) if replayed and replayed.returncode == 0 else {}
            authentic = facts.get("evidence_authenticated") is True
            replay = "matched" if facts.get("complete") and facts.get("divergence_count") == 0 else "FAILED"
        else:
            said = replayed.stderr if replayed else ""
            authentic = "(authenticated record)" in said
            replay = gap if f"cannot be replayed: {gap}" in said and replayed.returncode != 0 else "FAILED"
        row = {
            "ending": ending,
            "run_id": report.get("trace_id"),
            "exit": done.returncode,
            "terminal_records": len(records),
            "record_type": record.get("decision_type"),
            "action": record["chosen_action"].get("action_name"),
            "outcome": metadata.get("outcome"),
            "signature_verified": authentic,
            "replay": replay,
        }
        row["ok"] = (
            done.returncode == want_exit
            and len(records) == 1
            and (row["record_type"], row["action"], row["outcome"]) == (kind, action, outcome)
            and metadata.get("denied_capability") == denied
            and metadata.get("replay_unavailable") == gap
            and authentic
            and replay != "FAILED"
        )
        if not row["ok"]:
            row["stderr"] = (done.stderr + (replayed.stderr if replayed else ""))[-600:]
        self.add(row)

    def add(self, row):
        self.rows.append(row)
        print(("ok   " if row["ok"] else "FAIL ") + json.dumps(row, sort_keys=True), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN") or shutil.which("frankenctl"))
    parser.add_argument("--old-binary", help="an earlier frankenctl whose reports must still replay")
    parser.add_argument("--out", type=Path, help="write one JSON object per case")
    args = parser.parse_args()
    if not args.binary or not os.access(args.binary, os.X_OK):
        print("no frankenctl binary: pass --binary or set FRANKENCTL_BIN", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="terminal-records-") as directory:
        work = Path(directory)
        bench = Bench(Path(args.binary).resolve(), work)
        for ending, (program, options, *want) in ENDINGS.items():
            name = ending.replace(" ", "-")
            done, report = bench.capture(name, program, "run", "--extension-id", name, *options)
            bench.case(ending, done, report, *want)

        (work / "root").mkdir()
        (work / "root/key.txt").write_text("k3y-m4terial")
        for ending, (program, grants, denied) in SANDBOX_ENDINGS.items():
            name = ending.replace(" ", "-")
            (work / f"{name}.manifest.json").write_text(
                json.dumps(
                    {
                        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
                        "agent_id": name,
                        "tool_grants": [{"tool_name": grant, "capability_tag": grant} for grant in grants],
                        "host_io_root": str(work / "root"),
                        "metadata": {"ifc.file_read_class": "credential"},
                    }
                )
            )
            done, report = bench.capture(name, program, "agent-sandbox", "--manifest", f"{name}.manifest.json")
            bench.case(ending, done, report, 2, "SecurityAction", "terminate", "capability_denied", None, denied)

        # Only stops by a security decision may be counted as containments.
        stops = [row for row in bench.rows if row["record_type"] == "SecurityAction" and row["action"] != "allow"]
        bench.add(
            {
                "ending": "count of containments",
                "containments": [row["ending"] for row in stops],
                "ok": len(stops) == 1 + len(SANDBOX_ENDINGS),
            }
        )

        if args.old_binary:
            old = str(Path(args.old_binary).resolve())
            for ending in ("normal", "guest throw", "instruction limit"):
                name = "old-" + ending.replace(" ", "-")
                program, options, *_ = ENDINGS[ending]
                done, report = bench.capture(name, program, "run", "--extension-id", name, *options, binary=old)
                replayed = bench.replay(name, report["evidence_trust_snapshot_digest"])
                schema = entries(report)[0]["schema_version"]
                bench.add(
                    {
                        "ending": f"{ending}, recorded by the old release",
                        "record_schema": f"{schema['major']}.{schema['minor']}",
                        "exit": done.returncode,
                        "replay_exit": replayed.returncode,
                        "stderr": replayed.stderr[-300:],
                        "ok": replayed.returncode == 0,
                    }
                )

    if args.out:
        args.out.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in bench.rows))
    failed = [row["ending"] for row in bench.rows if not row["ok"]]
    print(f"{len(bench.rows) - len(failed)} of {len(bench.rows)} cases hold" + (f"; failed: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
