#!/usr/bin/env python3
"""Drive signed packages and quarantine through an installed frankenctl.

Keys, packages, trust files and revocation lists are real files made with
`frankenctl package`. Every step is a separate process that shares only those
files and the default state database, which lives in a temporary directory.

- A signed program and its module run under `run` and `agent-sandbox`, and the
  report replays.
- Each way to break the package is refused with its own code and a signed
  record, even when the source does not parse. The program's output never
  appears.
- A quarantine made by one process is respected by the next: for the same
  program under another name, and for the same name with another program.
  Killing the process at any moment never leaves a state that cannot be read.

usage: signed_package_smoke.py [--binary PATH] [--out FILE.jsonl]

Exit 0 when every case holds, 1 when one does not, 2 when it cannot run.
"""

import argparse
import concurrent.futures
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MARK = "guest-ran-7731"
MAIN = f"const helper = require('./lib/helper.js'); console.log('{MARK} ' + helper.twice(21));\n"
HELPER = "exports.twice = (n) => n * 2;\n"
READER = (
    "const text = require('fs').readFileSync('note.txt', 'utf8'); "
    f"console.log('{MARK} ' + 1); text.length;\n"
)


class Failed(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failed(message)


class Bench:
    """Files made once and only read afterwards. `root()` gives a case its own
    copy of the package, and its own state directory."""

    def __init__(self, binary, directory):
        self.binary = binary
        self.directory = directory
        self.count = 0
        keys = {}
        for name in ("publisher", "stranger", "authority"):
            out = self.tool("package", "keygen", "--out", directory / f"{name}.seed")
            keys[name] = out["public_key"]
        self.keys = keys
        trust = self.tool(
            "package", "trust", "--publisher", "Acme", "--publisher-key", keys["publisher"],
            "--scope", "acme", "--valid-for-days", "1",
            "--revocation-authority", keys["authority"], "--out", directory / "trust.json",
        )
        self.digest = trust["expected_package_trust_digest"]
        self.first_list = self.revoke("list1.json")

    def frankenctl(self, *args, state=None, env=None):
        environment = {
            key: value for key, value in os.environ.items() if not key.startswith("FRANKENENGINE_")
        }
        environment["XDG_STATE_HOME"] = str(state or self.directory / "no-state")
        environment.update(env or {})
        return subprocess.run(
            [str(self.binary), *map(str, args)],
            env=environment, capture_output=True, text=True, timeout=120, check=False,
        )

    def tool(self, *args, **kwargs):
        done = self.frankenctl(*args, **kwargs)
        expect(done.returncode == 0, f"{args[:2]} failed: {done.stderr[-600:]}")
        return json.loads(done.stdout)

    def revoke(self, name, *entries, add_to=None):
        out = self.directory / name
        extra = ["--add-to", add_to] if add_to else []
        self.tool(
            "package", "revoke", *extra, *entries,
            "--signing-key", self.directory / "authority.seed", "--out", out,
        )
        return out

    def case(self, name, main=MAIN, capabilities=(), signer="publisher", scope="acme"):
        root = self.directory / "cases" / name
        (root / "package" / "lib").mkdir(parents=True)
        (root / "state").mkdir()
        (root / "package" / "main.js").write_text(main)
        (root / "package" / "lib" / "helper.js").write_text(HELPER)
        grants = [part for tag in capabilities for part in ("--capability", tag)]
        signed = self.tool(
            "package", "sign", "--root", root / "package", "--entry", "main.js",
            "--name", f"@{scope}/tool", "--version", "1.0.0", *grants,
            "--signing-key", self.directory / f"{signer}.seed",
        )
        return Case(self, root, signed)


class Case:
    def __init__(self, bench, root, signed):
        self.bench, self.root, self.signed = bench, root, signed
        self.package = root / "package"
        self.state = root / "state"
        self.manifest = self.package / "signed-extension.json"

    def flags(self, revocations=None, digest=None):
        return [
            "--package", self.manifest,
            "--package-trust", self.bench.directory / "trust.json",
            "--expected-package-trust-digest", digest or self.bench.digest,
            "--package-revocations", revocations or self.bench.first_list,
        ]

    def run(self, *extra, signed=True, revocations=None, digest=None, entry="main.js", env=None):
        flags = self.flags(revocations, digest) if signed else ["--extension-id", "local"]
        return self.bench.frankenctl(
            "run", "--input", self.package / entry, "--goal", "commonjs", *flags, *extra,
            state=self.state, env=env,
        )

    def sandbox(self, grants, *extra, signed=True, agent="agent", env=None, host_root=None):
        host = host_root or self.root / "host"
        host.mkdir(exist_ok=True)
        (host / "note.txt").write_text("hello")
        policy = self.root / f"policy-{agent}.json"
        policy.write_text(json.dumps({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": agent,
            "host_io_root": str(host),
            "network_allowlist": [],
            "tool_grants": [{"tool_name": tag, "capability_tag": tag} for tag in grants],
        }))
        return self.bench.frankenctl(
            "agent-sandbox", "--manifest", policy, "--input", self.package / "main.js",
            *(self.flags() if signed else []), *extra, state=self.state, env=env,
        )

    def edit_manifest(self, change):
        value = json.loads(self.manifest.read_text())
        change(value)
        self.manifest.write_text(json.dumps(value))


def console(done):
    report = json.loads(done.stdout)
    report = report.get("replay", report)
    return [entry["message"] for entry in report["console_output"]]


def ran(done, status="signed"):
    expect(done.returncode == 0, f"exit {done.returncode}: {done.stderr[-600:]}")
    expect(any(MARK in line for line in console(done)), "the program did not print")
    report = json.loads(done.stdout)
    expect(report["package"]["status"] == status, f"report says {report['package']}")
    return report


def refused(done, outcome, code=None):
    """The guest did not run, and the report carries one signed reason."""
    expect(done.returncode == 2, f"exit {done.returncode}: {(done.stderr or done.stdout)[-600:]}")
    expect(MARK not in done.stdout.replace("\\n", ""), "the program's text or output appears")
    report = json.loads(done.stdout)
    expect(report["outcome"] == outcome, f"outcome is {report['outcome']}: {report['error']}")
    entries = report["committed_evidence_chain"]["entries"]
    expect(len(entries) == 1, f"{len(entries)} evidence entries")
    entry = entries[0]
    expect(entry["decision_type"] == "SecurityAction" or "security" in str(entry["decision_type"]),
           f"recorded as {entry['decision_type']}")
    if code:
        expect(entry["metadata"].get("package_refusal") == code,
               f"code is {entry['metadata'].get('package_refusal')}: {report['error']}")
    return report


# --- packages ---------------------------------------------------------------


def signed_run_and_replay(bench):
    case = bench.case("signed-run")
    report = ran(case.run("--out", case.root / "report.json"))
    expect(report["extension_id"] == "@acme/tool", f"named {report['extension_id']}")
    expect(report["package"]["package_id"] == case.signed["package_id"], "another package id")
    expect(report["replay_input"]["package_id"] == case.signed["package_id"], "id is not signed")
    expect(any(MARK + " 42" in line for line in report_lines(report)), "the module did not load")
    replay = bench.frankenctl(
        "replay", "run", "--trace", case.root / "report.json", "--mode", "strict", state=case.state
    )
    expect(replay.returncode == 0, f"strict replay: {replay.stderr[-600:]}")


def report_lines(report):
    return [entry["message"] for entry in report["console_output"]]


def signed_sandbox(bench):
    case = bench.case("signed-sandbox", main=READER, capabilities=["fs_read"])
    ran(case.sandbox(["fs_read", "builtin"]))


def unsigned_is_marked_and_can_be_refused(bench):
    case = bench.case("unsigned")
    ran(case.run(signed=False), status="unsigned")
    policy = {"FRANKENENGINE_REQUIRE_SIGNED_PACKAGES": "1"}
    refused(case.run(signed=False, env=policy), "package_refused", "unsigned")
    refused(case.sandbox(["builtin"], signed=False, env=policy), "package_refused", "unsigned")
    ran(case.run(env=policy))


def undeclared_capabilities(bench):
    case = bench.case("undeclared", main=READER)
    refused(case.sandbox(["fs_read"]), "package_refused", "undeclared_capability")


def refusal(name, code, prepare):
    """A signed package that `prepare` breaks. Its source is not valid
    JavaScript, so only a check that comes before parsing gives this code."""

    def check(bench):
        case = bench.case(f"refusal-{name}", main=f"const = '{MARK}';\n")
        options = prepare(bench, case) or {}
        refused(case.run(**options), "package_refused", code)
        expect(case.run(**options).returncode == 2, "the second run was not refused")

    check.__name__ = f"refuses_{name}"
    return check


def unknown_publisher(bench):
    case = bench.case("unknown-publisher", signer="stranger")
    refused(case.run(), "package_refused", "unknown_publisher")


def foreign_scope(bench):
    case = bench.case("foreign-scope", scope="other")
    refused(case.run(), "package_refused", "scope_not_owned")


def forge(bench, case):
    other = bench.case(f"{case.root.name}-forged", main=f"const = '{MARK}';\n", signer="stranger")
    signature = json.loads(other.manifest.read_text())["signature"]
    case.edit_manifest(lambda value: value.update(signature=signature))


def add_capability(_bench, case):
    case.edit_manifest(lambda value: value["manifest"]["capabilities"].append(
        {"name": "network_egress", "justification": "", "optional": False}))


def withdraw(flag, value):
    def prepare(bench, case):
        name = f"{case.root.name}.json"
        return {"revocations": bench.revoke(name, flag, value(bench, case), add_to=bench.first_list)}

    return prepare


REFUSALS = [
    refusal("altered-entry", "file_changed",
            lambda _b, case: (case.package / "main.js").write_text(f"let = '{MARK}';\n") and None),
    refusal("altered-module", "file_changed",
            lambda _b, case: (case.package / "lib/helper.js").write_text("exports.x = 1;") and None),
    refusal("altered-manifest", "invalid_signature", add_capability),
    refusal("another-signature", "invalid_signature", forge),
    refusal("no-signature", "missing_signature",
            lambda _b, case: case.edit_manifest(lambda value: value.pop("signature")) and None),
    refusal("added-package-json", "unlisted_file",
            lambda _b, case: (case.package / "package.json").write_text("{}") and None),
    refusal("revoked-package", "package_revoked",
            withdraw("--package-id", lambda _b, case: case.signed["package_id"])),
    refusal("revoked-publisher", "publisher_revoked",
            withdraw("--publisher-key", lambda bench, _c: bench.keys["publisher"])),
    refusal("revoked-file", "file_revoked",
            withdraw("--file", lambda _b, case: case.package / "lib/helper.js")),
]


def an_older_list_does_not_bring_a_package_back(bench):
    case = bench.case("stale-list")
    ran(case.run())
    second = bench.revoke("stale-2.json", "--package-id", case.signed["package_id"],
                          add_to=bench.first_list)
    unrelated = bench.revoke("stale-2b.json", "--package-id", "0" * 64, add_to=bench.first_list)
    third = bench.revoke("stale-3.json", add_to=second)
    # The newest list is remembered even though it refuses the package.
    refused(case.run(revocations=second), "package_refused", "package_revoked")
    ran(case.run(revocations=unrelated))
    refused(case.run(), "package_refused", "stale_revocation_list")
    refused(case.run(revocations=second), "package_refused", "package_revoked")
    refused(case.run(revocations=third), "package_refused", "package_revoked")


def another_trust_file_is_an_error(bench):
    case = bench.case("trust-digest")
    done = case.run(digest="0" * 64)
    expect(done.returncode not in (0, 3), f"exit {done.returncode}")
    expect(MARK not in done.stdout, "the program ran")


def unlisted_modules_do_not_load(bench):
    case = bench.case("unlisted-module", main=f"require('./extra.js'); console.log('{MARK}');\n")
    (case.package / "extra.js").write_text("exports.x = 1;")
    done = case.run()
    expect(done.returncode == 2, f"exit {done.returncode}")
    expect("extra.js" in done.stderr and "not listed" in done.stderr, done.stderr[-400:])


# --- quarantine -------------------------------------------------------------


def quarantine(bench, case, name="first-name", **kwargs):
    return bench.frankenctl(
        "quarantine", "--input", case.package / "main.js", "--extension-id", name,
        state=case.state, **kwargs,
    )


def a_quarantine_holds_for_the_program_and_the_name(bench):
    case = bench.case("quarantine", main=f"console.log('{MARK}');\n")
    ran(case.run(signed=False), status="unsigned")
    expect(not any(case.state.iterdir()), "an ordinary run left state behind")
    done = quarantine(bench, case)
    expect(done.returncode == 0, done.stderr[-600:])
    receipt = json.loads(done.stdout)["receipt"]["receipt_id"]

    # Another name, another command, and the signed package of the same file.
    for attempt in (
        case.run(signed=False),
        case.run(),
        case.sandbox(["builtin"], signed=False, agent="other-agent"),
    ):
        report = refused(attempt, "refused_while_contained")
        metadata = report["committed_evidence_chain"]["entries"][0]["metadata"]
        expect(metadata.get("contained_as") == "first-name", f"linked to {metadata}")
        expect(metadata.get("contained_by_receipt") == receipt, "not linked to the quarantine")
    (case.package / "main.js").write_text(f"console.log('{MARK} changed');\n")
    changed = bench.frankenctl(
        "run", "--input", case.package / "main.js", "--extension-id", "first-name",
        state=case.state,
    )
    refused(changed, "refused_while_contained")
    ran(case.run(signed=False), status="unsigned")
    expect(quarantine(bench, case).returncode != 0, "a contained name was quarantined again")


def a_killed_quarantine_leaves_readable_state(bench):
    """Kill the command at different moments. What follows is either refused
    or runs; the state database is never unusable."""
    outcomes = {"refused": 0, "ran": 0}
    started = time.monotonic()
    probe = bench.case("kill-probe", main=f"console.log('{MARK}');\n")
    expect(quarantine(bench, probe).returncode == 0, "the probe was not quarantined")
    whole = time.monotonic() - started
    steps = 12
    for step in range(steps):
        case = bench.case(f"kill-{step}", main=f"console.log('{MARK}');\n")
        process = subprocess.Popen(
            [str(bench.binary), "quarantine", "--input", str(case.package / "main.js"),
             "--extension-id", "first-name"],
            env={**os.environ, "XDG_STATE_HOME": str(case.state)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(whole * step / (steps - 2))
        process.send_signal(signal.SIGKILL)
        printed, _ = process.communicate(timeout=60)
        done = case.run(signed=False)
        if done.returncode == 0:
            expect(not printed.strip(), "it reported a quarantine that did not last")
            ran(done, status="unsigned")
            outcomes["ran"] += 1
        else:
            refused(done, "refused_while_contained")
            outcomes["refused"] += 1
        # The database still works: the program can be quarantined now, or is.
        again = quarantine(bench, case, name="second-name")
        expect(again.returncode == 0 or "quarantined" in again.stderr, again.stderr[-400:])
        refused(case.run(signed=False), "refused_while_contained")
    return outcomes


def many_commands_share_the_state(bench):
    """Every run reads the shared state file. Commands that overlap wait for
    each other; none is refused because another one is busy."""
    count = 12
    case = bench.case("shared-state", main=f"console.log('{MARK}');\n")
    others = [bench.case(f"shared-{n}", main=f"console.log({n});\n") for n in range(count)]
    for other in others:
        other.state = case.state
    with concurrent.futures.ThreadPoolExecutor(count) as pool:
        made = pool.map(lambda other: quarantine(bench, other, name=other.root.name), others)
        for done in list(made):
            expect(done.returncode == 0, done.stderr[-400:])
        for done in list(pool.map(lambda _: case.run(signed=False), range(count))):
            ran(done, status="unsigned")
        for done in list(pool.map(lambda other: other.run(signed=False), others)):
            refused(done, "refused_while_contained")
    return {"commands": 3 * count}


def a_guest_cannot_reach_the_state(bench):
    case = bench.case("state-in-host-root", main=f"console.log('{MARK}');\n")
    done = case.sandbox(["fs_write", "builtin"], signed=False, host_root=case.state)
    expect(done.returncode not in (0, 3), f"exit {done.returncode}")
    expect("FRANKENENGINE_STATE_DB" in done.stderr, done.stderr[-400:])


CASES = [
    signed_run_and_replay,
    signed_sandbox,
    unsigned_is_marked_and_can_be_refused,
    undeclared_capabilities,
    unknown_publisher,
    foreign_scope,
    *REFUSALS,
    an_older_list_does_not_bring_a_package_back,
    another_trust_file_is_an_error,
    unlisted_modules_do_not_load,
    a_quarantine_holds_for_the_program_and_the_name,
    a_killed_quarantine_leaves_readable_state,
    many_commands_share_the_state,
    a_guest_cannot_reach_the_state,
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN", "frankenctl"))
    parser.add_argument("--out")
    args = parser.parse_args()
    binary = shutil.which(args.binary)
    if not binary:
        print(f"no executable frankenctl at `{args.binary}`", file=sys.stderr)
        return 2

    def execute(bench, case):
        started = time.monotonic()
        row = {"case": case.__name__, "holds": True}
        try:
            detail = case(bench)
            if detail:
                row["detail"] = detail
        except (Failed, KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
            row.update(holds=False, error=f"{type(error).__name__}: {error}")
        row["seconds"] = round(time.monotonic() - started, 2)
        return row

    with tempfile.TemporaryDirectory(prefix="signed-package-") as directory:
        try:
            bench = Bench(Path(binary).resolve(), Path(directory).resolve())
        except (Failed, OSError, ValueError) as error:
            print(f"cannot prepare keys and trust: {error}", file=sys.stderr)
            return 2
        workers = min(4, os.cpu_count() or 1)
        with concurrent.futures.ThreadPoolExecutor(workers) as pool:
            rows = list(pool.map(lambda case: execute(bench, case), CASES))
    lines = "".join(json.dumps(row) + "\n" for row in rows)
    sys.stdout.write(lines)
    if args.out:
        Path(args.out).write_text(lines)
    held = sum(row["holds"] for row in rows)
    print(f"{held} of {len(rows)} cases hold", file=sys.stderr)
    return 0 if held == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
