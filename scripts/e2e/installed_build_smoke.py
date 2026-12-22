#!/usr/bin/env python3
"""Install a release frankenctl into a clean prefix and use it there.

The given binary is packed the way a release is and installed by the real
`install.sh --offline`. Installing and using it both happen in a bubblewrap
sandbox that has no network, no source tree, no /dp and an empty home, so
anything the build needs from this machine is missing.

- The installed build reports the features that /dsr builds with.
- The commands of the README's Quick Start run as written.
- A quarantine made by one process is respected by the next, and still is after
  a reinstall. With --previous, also after an upgrade from that binary and a
  downgrade to it. A binary that cannot read the database must say so and leave
  it as it was.

usage: installed_build_smoke.py [--binary PATH] [--previous PATH] [--out FILE.jsonl]

Exit 0 when every case holds, 1 when one does not, 2 when it cannot run.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "install.sh"
MARK = "guest-ran-5520"


class Failed(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failed(message)


class Machine:
    """A directory that a sandbox sees as /work, and nothing else of ours."""

    def __init__(self, directory, log):
        self.work = directory
        self.log = log
        for name in ("home", "in", "project"):
            (directory / name).mkdir()
        shutil.copy(INSTALLER, directory / "in" / "install.sh")

    def run(self, step, script):
        command = [
            "bwrap", "--unshare-all", "--die-with-parent", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--bind", self.work, "/work", "--chdir", "/work/project",
            "--setenv", "HOME", "/work/home",
            "--setenv", "PATH", "/work/prefix/bin:/usr/bin",
            "bash", "-euo", "pipefail", "-c", script,
        ]
        started = time.monotonic()
        done = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                              timeout=300, check=False)
        self.log.append({"step": step, "command": script, "exit": done.returncode,
                         "seconds": round(time.monotonic() - started, 2)})
        return done

    def ok(self, step, script):
        done = self.run(step, script)
        expect(done.returncode == 0,
               f"{step}: exit {done.returncode}: {(done.stderr or done.stdout)[-800:]}")
        return done

    def install(self, binary, name):
        """Pack `binary` like a release asset and install it."""
        asset = f"frankenctl-{name}.tar.xz"
        archive = self.work / "in" / asset
        if not archive.exists():
            staging = self.work / "in" / name
            staging.mkdir()
            shutil.copy(binary, staging / "frankenctl")
            (staging / "frankenctl").chmod(0o755)
            subprocess.run(["tar", "-C", staging, "-I", "xz -1 -T4", "-cf", archive, "frankenctl"],
                           check=True)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            Path(f"{archive}.sha256").write_text(f"{digest}  {asset}\n")
        return self.ok(
            f"install {name}",
            f"bash /work/in/install.sh --offline /work/in/{asset} --prefix /work/prefix "
            "--force --verify --no-gum",
        )

    def database(self, name):
        """Every byte that belongs to a state database."""
        return {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted((self.work / "project").glob(f"{name}*"))
        }


def dsr_features():
    """The feature list a /dsr release is built with."""
    recipe = (ROOT / "scripts/dsr/franken_engine.yaml").read_text()
    extra = re.findall(r"--features (?:frankenengine-engine/)?([\w,-]+)", recipe)[0].split(",")
    manifest = tomllib.loads((ROOT / "crates/franken-engine/Cargo.toml").read_text())
    return sorted({*manifest["features"]["default"], *extra})


def quick_start():
    """The README's Quick Start block, for a binary that is already installed.

    Its first step builds the binary and its last needs the source tree."""
    section = (ROOT / "README.md").read_text().split("\n## Quick Start\n", 1)[1]
    block = section.split("```bash\n", 1)[1].split("```", 1)[0]
    steps = re.split(r"(?m)^# \d+\) ", block)[1:]
    kept = [step.split("\n", 1)[1] for step in steps
            if "cargo build" not in step and "scripts/" not in step]
    expect(len(kept) == len(steps) - 2, f"the Quick Start changed: {len(steps)} steps")
    script = "".join(kept)
    expect(script.count("frankenctl") >= 5, "the Quick Start block was not understood")
    return script.replace("./target/release/frankenctl", "frankenctl")


def program(name):
    return f"printf \"console.log('{MARK} {name}');\\n\" > {name}.js"


def run_program(machine, name, database):
    return machine.run(
        f"run {name} with {database}",
        f"{program(name)}; frankenctl run --input {name}.js --extension-id {name} "
        f"--state-db {database}",
    )


def quarantine(machine, name, database):
    machine.ok(f"quarantine {name} in {database}",
               f"{program(name)}; frankenctl quarantine --input {name}.js "
               f"--extension-id {name} --state-db {database}")


def still_quarantined(machine, name, other, database):
    done = run_program(machine, name, database)
    expect(done.returncode == 2 and "quarantine" in (done.stdout + done.stderr).lower(),
           f"{name} was not refused, exit {done.returncode}: {(done.stderr or done.stdout)[-600:]}")
    expect(f'"message": "{MARK}' not in done.stdout, f"{name} ran")
    done = run_program(machine, other, database)
    expect(done.returncode == 0 and MARK in done.stdout,
           f"{other} did not run, exit {done.returncode}: {done.stderr[-600:]}")


def another_build_reads_it_or_leaves_it(machine, name, database, maker):
    """After a change of binary, the record of `maker` holds or is refused."""
    before = machine.database(database)
    done = run_program(machine, name, database)
    text = (done.stdout + done.stderr).lower()
    expect(done.returncode == 2 and f'"message": "{MARK}' not in done.stdout,
           f"a program that {maker} quarantined ran, exit {done.returncode}")
    if "quarantine" in text:
        return "respected"
    expect("state" in text and ("schema" in text or "version" in text or "persistence" in text),
           f"refused without a clear reason: {done.stderr[-600:]}")
    expect(machine.database(database) == before, f"the database that {maker} made was changed")
    return "refused clearly, database unchanged"


def check(machine, binary, previous, report):
    machine.install(binary, "current")
    try:
        build = json.loads(machine.ok("version", "frankenctl version --json").stdout)
    except ValueError as error:
        raise Failed("this build does not report its features") from error
    report["build"] = build
    expect(build["features"] == dsr_features(),
           f"features {build['features']}, but /dsr builds with {dsr_features()}")
    machine.ok("quick start", quick_start())

    quarantine(machine, "blocked", "state.db")
    still_quarantined(machine, "blocked", "honest", "state.db")
    machine.install(binary, "current")
    still_quarantined(machine, "blocked", "honest", "state.db")

    if not previous:
        report["upgrade"] = report["downgrade"] = "not checked: no --previous binary"
        return
    machine.install(previous, "previous")
    report["previous_build"] = machine.ok("previous version", "frankenctl version").stdout.split("\n")
    report["downgrade"] = another_build_reads_it_or_leaves_it(
        machine, "blocked", "state.db", "the newer binary")
    if machine.run("previous persistence", f"{program('blocked')}; frankenctl quarantine --input "
                   "blocked.js --extension-id blocked --state-db older.db").returncode:
        report["upgrade"] = "not checked: the older binary cannot store a quarantine"
        return
    machine.install(binary, "current")
    report["upgrade"] = another_build_reads_it_or_leaves_it(
        machine, "blocked", "older.db", "the older binary")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN", "frankenctl"))
    parser.add_argument("--previous", help="an older build that also has persistence")
    parser.add_argument("--out", type=Path)
    options = parser.parse_args()
    binary = shutil.which(options.binary)
    if not binary:
        print(f"no executable frankenctl at `{options.binary}`", file=sys.stderr)
        return 2
    if not shutil.which("bwrap"):
        print("this needs bubblewrap (bwrap) to hide the source tree", file=sys.stderr)
        return 2
    report = {"platform": f"{platform.system()} {platform.machine()}", "holds": True}
    log = []
    with tempfile.TemporaryDirectory(prefix="installed-build-") as directory:
        try:
            check(Machine(Path(directory).resolve(), log), Path(binary).resolve(),
                  options.previous, report)
        except (Failed, KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
            report.update(holds=False, error=f"{type(error).__name__}: {error}")
    lines = "".join(json.dumps(row) + "\n" for row in [*log, report])
    sys.stdout.write(lines)
    if options.out:
        options.out.write_text(lines)
    return 0 if report["holds"] else 1


if __name__ == "__main__":
    sys.exit(main())
