#!/usr/bin/env python3
"""Check that an installed frankenctl leaves no program text on disk.

The frontend keeps source, tokens, AST and IR in memory only, so there is no
stored copy to encrypt or expire. Each case runs the real loader under strace,
with a marker planted in every source file, and fails if the process opens any
file for writing other than the outputs named on its command line. HOME, TMPDIR
and the XDG directories are fresh and must stay empty, also after a kill. The
marker must not reach stderr either.

Whoever adds an on-disk cache will fail this test, and then owes the protection
listed in bd-performance-conformance-bridge-tu32j.23.10.

usage: source_text_residue_smoke.py [--binary PATH] [--out FILE.jsonl]

Exit 0 when every case holds, 1 when one does not, 2 when it cannot run.
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MARKER = "m4rk3r"
SOURCES = {
    "main.mjs": f"import {{ {MARKER}_dep }} from './dep.mjs';\nimport {{ typed }} from './typed.ts';\n"
    f"const {MARKER}_main = '{MARKER}_text' + {MARKER}_dep + typed;\n{MARKER}_main.length;\n",
    "dep.mjs": f"export const {MARKER}_dep = '{MARKER}_dep_text';\n",
    "typed.ts": f"export const typed: string = '{MARKER}_typed_text';\n",
    "ok.js": f"const {MARKER} = '{MARKER}_text'; {MARKER}.length;",
    "fails.js": f"const {MARKER} = '{MARKER}_text'; null.x;",
    "unparsable.js": f"const {MARKER} = '{MARKER}_text'; let = = ;",
    "endless.js": f"const {MARKER} = '{MARKER}_text'; while (true) {{}}",
}
RUN = ["run", "--extension-id", "residue"]
# name: (arguments, exit code, declared output)
CASES = {
    "run a script": ([*RUN, "--input", "ok.js", "--out", "OUT"], 0, True),
    "run a module that imports two files": (
        [*RUN, "--goal", "module", "--module-root", ".", "--input", "main.mjs", "--out", "OUT"], 0, True,
    ),
    "run without a report file": ([*RUN, "--input", "ok.js"], 0, False),
    "run a program that fails": ([*RUN, "--input", "fails.js", "--out", "OUT"], 2, True),
    "run a program that does not parse": ([*RUN, "--input", "unparsable.js"], 2, False),
    "check": (["check", "ok.js"], 0, False),
    "compile": (["compile", "--input", "ok.js", "--out", "OUT"], 0, True),
    "killed while running": (
        [*RUN, "--input", "endless.js", "--instruction-budget", "10000000000"], -signal.SIGKILL, False,
    ),
}
WRITES = re.compile(r"\b(?:open|openat|openat2)\(.*O_(?:WRONLY|RDWR|CREAT|TMPFILE)")
CREATES = re.compile(r"\b(?:creat|rename\w*|link|linkat|symlink\w*|mkdir\w*|mknod\w*|memfd_create|truncate)\(")


def written(trace, allowed):
    """Traced calls that create or write a path outside the allowed ones."""
    calls = []
    for line in trace.read_text(errors="replace").splitlines():
        if not (WRITES.search(line) or CREATES.search(line)) or " = -1 " in line:
            continue
        paths = re.findall(r'"([^"]*)"', line)
        if not paths or not all(path in allowed for path in paths):
            calls.append(line[:300])
    return calls


def run_case(binary, name, arguments, want_exit, declares_output, work):
    folder = work / re.sub(r"\W+", "-", name)
    private = [folder / part for part in ("home", "tmp", "cache", "config", "data", "state")]
    for path in private:
        path.mkdir(parents=True)
    for source, text in SOURCES.items():
        (folder / source).write_text(text)
    before = set(folder.iterdir()) | {folder / "trace"}
    environment = {
        "PATH": os.environ["PATH"],
        **dict(zip(("HOME", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"), map(str, private))),
    }
    command = ["strace", "-f", "-qq", "-e", "trace=%file,memfd_create", "-o", str(folder / "trace"), "--", binary, *arguments]
    process = subprocess.Popen(
        [part.replace("OUT", "out.json") for part in command],
        cwd=folder, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
    )
    if want_exit == -signal.SIGKILL:
        time.sleep(1.5)
        os.killpg(process.pid, signal.SIGKILL)
    _, stderr = process.communicate(timeout=60)
    allowed = {"/dev/null", "/dev/tty"} | ({"out.json", str(folder / "out.json")} if declares_output else set())
    stray = written(folder / "trace", allowed)
    left = sorted(str(path.relative_to(folder)) for path in folder.rglob("*") if path not in before and path.name != "out.json")
    row = {
        "case": name,
        "exit": process.returncode,
        "files_opened": (folder / "trace").read_text(errors="replace").count("open"),
        "undeclared_writes": stray,
        "left_behind": left,
        "marker_on_stderr": MARKER in stderr,
    }
    row["ok"] = (
        process.returncode == want_exit
        and row["files_opened"] > 0
        and (folder / "out.json").is_file() == declares_output
        and not (stray or left or row["marker_on_stderr"])
    )
    if not row["ok"]:
        row["stderr"] = stderr[-500:]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN") or shutil.which("frankenctl"))
    parser.add_argument("--out", type=Path, help="write one JSON object per case")
    args = parser.parse_args()
    if not args.binary or not os.access(args.binary, os.X_OK):
        print("no frankenctl binary: pass --binary or set FRANKENCTL_BIN", file=sys.stderr)
        return 2
    if not shutil.which("strace"):
        print("strace is required to see which files the process writes", file=sys.stderr)
        return 2
    binary = str(Path(args.binary).resolve())
    rows = []
    with tempfile.TemporaryDirectory(prefix="source-residue-") as directory:
        for name, case in CASES.items():
            row = run_case(binary, name, *case, Path(directory))
            rows.append(row)
            print(("ok   " if row["ok"] else "FAIL ") + json.dumps(row, sort_keys=True), file=sys.stderr)
    if args.out:
        args.out.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    failed = [row["case"] for row in rows if not row["ok"]]
    print(f"{len(rows) - len(failed)} of {len(rows)} cases hold" + (f"; failed: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
