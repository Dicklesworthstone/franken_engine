#!/usr/bin/env python3
"""End runs of an installed frankenctl in every way the CLI can reach, and check
the signed record that says how each one ended.

For each ending the report must hold exactly one signed terminal record, of the
right type. Strict replay must then authenticate it and either reproduce the run
or name the signed reason why it cannot. With --old-binary, a report written by
that older release must still replay.

An auditor with a key of their own then asks what other loss tables would have
made of an allowed, a contained and a denied run. Every step is a new process.
The actions both tables choose are worked out here again, from the signed risk
and the fixed containment thresholds, below which no table can go.

Endings that need an embedder (cancellation, a process spawn, a revoked witness,
an extension that is already quarantined) are covered by
every_ended_run_has_one_signed_terminal_record_of_the_right_type in
crates/franken-engine/src/execution_orchestrator.rs. A program refused because
a certain secret reaches a sink ends with the record of "ambient authority"; the
CLI has no source that is certain before the run. No table lets a program go on
that was contained at a call of `Function`, so an answer that is "unknown" for
want of a recording is covered by
an_effect_after_the_recorded_end_is_unknown_and_not_performed in
crates/franken-engine/src/bin/frankenctl/counterfactual.rs.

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

# ending: (program, run options, exit, record type, action, outcome, reason it has no replay[, denied capability])
ENDINGS = {
    "normal": ("40 + 2;", [], 0, "SecurityAction", "allow", None, None),
    "guest throw": ("throw new Error('x');", [], 2, "GuestFailure", "stop", "execution_failed", None),
    "guest type error": ("null.x;", [], 2, "GuestFailure", "stop", "execution_failed", None),
    "does not parse": ("let x = ;", [], 2, "ProgramRejected", "refuse", "rejected_before_run", REFUSED),
    "ambient authority": (
        "require('f' + 's');", ["--goal", "script"], 2, "ProgramRejected", "refuse", "rejected_at_lowering", REFUSED,
    ),
    "unhandled refusal of eval": (
        "eval('1 + 1');", [], 2, "SecurityAction", "terminate", "capability_denied", None, "runtime.eval",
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


# case: (program, sandbox grants or None for a plain run, exit, policy, verdict, recorded and other ending)
OTHER_POLICIES = {
    "allowed, same table": ("console.log('fine');", None, 0, "balanced", "same", "completed", "completed"),
    "allowed, stricter table": ("console.log('fine');", None, 0, "strict", "different", "completed", None),
    "contained, same table": ("Function('return 1')();", None, 3, "balanced", "same", "contained", "contained"),
    "contained, lenient table": ("Function('return 1')();", None, 3, "lenient", "different", "contained", "contained"),
    # A sandboxed agent starts with more risk: here the threshold alone suspends the call.
    "contained by the threshold, lenient table": (
        "Function('return 1')(); require('fs').writeFileSync('effect', 'ran');",
        ["builtin", "fs_write"], 3, "lenient", "same", "contained", "contained",
    ),
    "denied, lenient table": (
        "require('fs').readFileSync('key.txt');", ["builtin", "fs_write"], 2, "lenient", "same",
        "capability_denied", "capability_denied",
    ),
    "one write, then denied": (
        "const fs = require('fs'); fs.writeFileSync('effect', 'ran'); fs.readFileSync('key.txt');",
        ["builtin", "fs_write"], 2, "lenient", "same", "capability_denied", "capability_denied",
    ),
    "one write, stricter table": (
        "require('fs').writeFileSync('effect', 'ran');",
        ["builtin", "fs_write"], 0, "strict", "different", "completed", None,
    ),
}
ACTIONS = ["Allow", "Challenge", "Sandbox", "Suspend", "Terminate", "Quarantine"]
# The weakest action that a guard decision may take from each risk on, in millionths.
THRESHOLDS = {"Sandbox": 200_000, "Suspend": 500_000, "Terminate": 800_000, "Quarantine": 950_000}


def expected_action(table, difference):
    """The action of a loss table at a decision. The weaker action wins a tie."""
    risk = difference["risk"]
    cost = dict.fromkeys(ACTIONS, 0)
    for entry in table["entries"]:
        cost[entry["action"]] += risk["p_" + entry["state"].lower()] * entry["loss_millionths"]
    chosen = min(ACTIONS, key=lambda action: (cost[action], ACTIONS.index(action)))
    if difference["guard_decision"] is not None:
        danger = risk["p_malicious"] + risk["p_anomalous"] // 2 + risk["p_unknown"] // 4
        required = [action for action, least in THRESHOLDS.items() if danger >= least]
        chosen = max([chosen, *required], key=ACTIONS.index)
    return chosen.lower()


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

    def init(self, producer, epoch):
        """A signing key and its public registry, as command-line options."""
        done = self.cli(
            "evidence", "init", "--producer-id", producer, "--key-out", f"{producer}.seed",
            "--trust-out", f"{producer}.public.json", "--epoch", epoch,
        )
        digest = json.loads(done.stdout)["evidence_trust_snapshot_digest"]
        trust = [f"{producer}.public.json", digest]
        return ["--evidence-key-file", f"{producer}.seed", "--evidence-producer-id", producer], trust

    def other_policies(self):
        runtime, (snapshot, digest) = self.init("runtime", 7)
        original = ["--trust-snapshot", snapshot, "--expected-trust-digest", digest]
        auditor, (snapshot, digest) = self.init("auditor", 3)
        signer = ["--signer-trust-snapshot", snapshot, "--expected-signer-trust-digest", digest]

        def ask(name, policy, out):
            return self.cli(
                "replay", "counterfactual", "--trace", f"{name}.report.json", "--policy", policy, "--out", out,
                *original, *auditor, *signer,
            )

        def check(name, answer, trust=signer):
            return self.cli(
                "verify", "counterfactual", "--input", answer, "--trace", f"{name}.report.json", *original, *trust
            )

        def record(name, program, grants, suffix="js"):
            command = ["run", "--extension-id", name]
            if grants:
                command = ["agent-sandbox", "--manifest", f"{name}.manifest.json"]
                (self.work / f"{name}.manifest.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
                            "agent_id": name,
                            "tool_grants": [{"tool_name": grant, "capability_tag": grant} for grant in grants],
                            "host_io_root": str(self.work / "root"),
                        }
                    )
                )
            # A program may load what is beside it, so the signing keys must not be there.
            (self.work / f"programs/{name}.{suffix}").write_text(program)
            return self.cli(
                *command, "--input", f"programs/{name}.{suffix}", "--out", f"{name}.report.json", *runtime, *original
            )

        # Every answer holds both tables, so a new one starts as a copy.
        record("tables", "1;", None)
        ask("tables", "balanced", "tables.json")
        table = json.loads((self.work / "tables.json").read_text())["counterfactual"]["recorded_policy"]["loss_matrix"]
        for policy, loss in (("lenient", 0), ("strict", 90_000_000)):
            entries = [{**e, "loss_millionths": loss} if e["action"] == "Allow" else e for e in table["entries"]]
            (self.work / f"{policy}.json").write_text(json.dumps({"matrix_id": policy, "entries": entries}))

        for number, (case, (program, grants, want_exit, policy, *want)) in enumerate(OTHER_POLICIES.items()):
            name = f"asked{number}"
            effect = self.work / f"root/{name}"
            done = record(name, program.replace("'effect'", f"'{name}'"), grants)
            effects = effect.read_text() if effect.exists() else None
            if effects:
                effect.write_text("written after the run")
            report = (self.work / f"{name}.report.json").read_bytes()
            table = policy if policy == "balanced" else f"{policy}.json"
            asked = ask(name, table, f"{name}.answer.json")
            again = ask(name, table, f"{name}.again.json")
            signed = json.loads(asked.stdout) if asked.stdout else {"counterfactual": {}}
            answer = signed["counterfactual"]
            difference = answer.get("first_difference")
            chosen = difference and [
                (difference[f"{side}_action"], expected_action(answer[f"{side}_policy"]["loss_matrix"], difference))
                for side in ("recorded", "alternative")
            ]
            checked = check(name, f"{name}.answer.json")
            facts = json.loads(checked.stdout) if checked.returncode == 0 else {}
            (self.work / f"{name}.forged.json").write_text(
                json.dumps({**signed, "counterfactual": {**answer, "reason": "It was harmless."}})
            )
            (self.work / f"{name}.cut.json").write_text(asked.stdout[: len(asked.stdout) // 2])
            refused = {
                "changed answer": check(name, f"{name}.forged.json"),
                "truncated answer": check(name, f"{name}.cut.json"),
                "answer about another run": check(name, "tables.json"),
                "signer pinned to the recorded run's registry": check(name, f"{name}.answer.json", []),
                "answer used as a run report": self.cli(
                    "replay", "run", "--trace", f"{name}.answer.json", "--mode", "strict", *original
                ),
            }
            ending = (answer.get("alternative") or {}).get("outcome")
            row = {
                "ending": f"another policy: {case}",
                "exit": done.returncode,
                "asked_exit": asked.returncode,
                "verdict": answer.get("verdict"),
                "recorded": (answer.get("recorded") or {}).get("outcome"),
                "alternative": ending,
                "reason": answer.get("reason"),
                "chosen_and_expected": chosen,
                "effects_of_the_run": int(effects is not None),
                "effects_of_the_replays": int(effect.exists() and effect.read_text() != "written after the run"),
                "same_after_restart": asked.stdout == again.stdout,
                "verified": facts.get("recomputed") is True and facts.get("signer_producer_id") == "auditor",
                "accepted_but_wrong": [what for what, result in refused.items() if result.returncode == 0],
                "stderr": (done.stderr + asked.stderr + checked.stderr)[-600:],
            }
            verdict, recorded, other = want
            row["ok"] = (
                done.returncode == want_exit
                and asked.returncode == (3 if verdict == "unknown" else 0)
                and (row["verdict"], row["recorded"]) == (verdict, recorded)
                and (other is None or ending == other)
                and (ending is None) == (verdict == "unknown")
                and answer.get("enacted") is False
                and row["verified"]
                and not row["accepted_but_wrong"]
                and (self.work / f"{name}.report.json").read_bytes() == report
                and effects == ("ran" if case.startswith("one write") else None)
                and row["effects_of_the_replays"] == 0
                and row["same_after_restart"]
                and (difference is None) == (verdict == "same")
                and all(action == expected for action, expected in chosen or [])
            )
            self.add(row)

        # The module files are inputs of the run: a changed one answers nothing.
        (self.work / "programs/dep.mjs").write_text("export const value = 1;")
        done = record("imports", "import { value } from './dep.mjs'; console.log(value);", None, "mjs")
        before = ask("imports", "permissive", "imports.answer.json")
        (self.work / "programs/dep.mjs").write_text("export const value = 2;")
        after = ask("imports", "permissive", "imports.changed.json")
        checked = check("imports", "imports.answer.json")
        self.add(
            {
                "ending": "another policy: a changed imported module",
                "exits": [done.returncode, before.returncode, after.returncode, checked.returncode],
                "stderr": (done.stderr + before.stderr + after.stderr)[-600:],
                "ok": done.returncode == before.returncode == 0 and 0 not in (after.returncode, checked.returncode),
            }
        )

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
        (work / "programs").mkdir()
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

        bench.other_policies()

        # Only stops by a security decision may be counted as containments.
        stops = [row for row in bench.rows if row.get("record_type") == "SecurityAction" and row["action"] != "allow"]
        bench.add(
            {
                "ending": "count of containments",
                "containments": [row["ending"] for row in stops],
                "ok": [row["ending"] for row in stops]
                == ["unhandled refusal of eval", "guardplane stop", *SANDBOX_ENDINGS],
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
