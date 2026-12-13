#!/usr/bin/env python3
"""CEI B.2 (bd-sde5e.2.2): re-emit *real* reproducibility receipts from live gate runs.

Replaces the `backfill_reproducibility_bundles.py` output (which stamped every
OBSERVED claim's manifest with ``verification_result = "pending"`` /
``generated_by = "backfill..."``) with receipts produced by actually running each
claim's ``verification_command``. Direct Cargo tests must also produce a nonempty
passing selection for each target, bound to the exact replay command and lock.

A non-zero exit is reported as one of *two* distinct states, never one (bd-566x4).
ADR-0012 §5 separates regression from staleness but names only those two outcomes;
there is a third, and collapsing it into "regression" points an operator at the
claim when the fault is the machine:

* ``regression``     -- the command ran and the claim did not hold. A real alarm.
* ``infrastructure`` -- the command could not be run to a verdict (build tree
  deleted underneath it, disk exhausted, stale crate metadata, timeout). Says
  nothing about the claim.

Both write no receipt, so the fail-closed property below is unchanged; they differ
only in what they tell the reader. An ``infrastructure`` result is retried once in
an isolated target directory before it can be reported at all, because the dominant
cause in this repo is target-tree contention between concurrent agents, and that is
exactly what isolation fixes.

For each OBSERVED claim in ``docs/claim_to_proof_matrix_v1.json`` this updates the
committed ``docs/evidence/<CLAIM>/manifest.json`` in place:

* ``outputs.verification_result``  -> ``"passed"``
* ``outputs.verification_command`` -> the (substituted) command that was run
* ``outputs.verified_at_utc``      -> real UTC timestamp of the run
* ``outputs.exit_code``            -> 0
* ``provenance.generated_by``      -> ``"reemit_evidence_receipts.py (live gate run)"``
* ``generated_at_utc``             -> real UTC timestamp
* ``source_revision.commit``       -> current HEAD

After this runs, re-run ``franken_evidence_manifest generate`` so the
content-addressed ``evidence_manifest.json`` picks up the new receipt, and the
advisory soundness lattice (``claim_evidence_lattice.rs``) will score the row as
``verification_passed`` (tier Reproduced -> ceiling Observed).

Substitutions applied to each command so the gates reuse this session's warm
build instead of a cold per-agent / rch target:

* ``<agent>``                    -> ``icydeer``
* ``rch exec -- env ``           -> stripped (run locally with RCH bypass)
* ``/tmp/rch_target_icydeer``    -> ``<repo>/target_icydeer``
* ``target/debug/frankenctl``    -> ``<repo>/target_icydeer/debug/frankenctl``
* ``CARGO_TARGET_DIR`` for bare-cargo commands -> ``<repo>/target_icydeer``

Usage:
    python3 scripts/reemit_evidence_receipts.py [--only FE-CLAIM-XXX,...] [--timeout N]
"""

from __future__ import annotations

import argparse
import json
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Both scripts live in scripts/, which is sys.path[0] when this is run as
# `python3 scripts/reemit_evidence_receipts.py`. Add it explicitly so the import
# also works when the script is invoked through a symlink or from a wrapper.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_evidence_drift import (  # noqa: E402
    INTEGRATION_TARGETS, TEST_BINDING, environment_fingerprint, integration_recipe,
    required_paths, script_recipe, sealed_hash, sha256, source_drift, validate_selection,
)

# bd-...tu32j.20.18 (BRIDGE-19.18) / ADR-0012: the agent id and warm-target path
# used to be hardcoded to "icydeer" -- the agent who first wrote this script.
# That is fine for a human running it by hand in that agent's tree and wrong for
# the scheduled, unattended job this is becoming: on any other machine the
# substituted path does not exist, and claims whose verification_command embeds a
# binary path fail with a *tooling* error that is easy to misread as the claim
# having regressed. FE-CLAIM-007 failed exactly that way ("frankenctl binary is
# not executable: .../target_icydeer/debug/frankenctl") while the claim itself was
# fine. Both are now overridable, and the default target is the ordinary cargo
# target directory rather than one agent's scratch dir.
AGENT = (
    os.environ.get("REEMIT_AGENT")
    or os.environ.get("AGENT_NAME")
    or os.environ.get("GITHUB_ACTOR")
    or "icydeer"
)
WARM_TARGET = os.environ.get("REEMIT_TARGET_DIR") or str(REPO / "target")
MATRIX = REPO / "docs" / "claim_to_proof_matrix_v1.json"
EVIDENCE_DIR = REPO / "docs" / "evidence"

# bd-566x4. The retry target dir is deliberately NOT a fresh mkdtemp per run: the
# whole point is a tree no other agent knows the name of, and a stable name stays
# warm across runs. A per-run temp dir would make every retry a cold ~30 GB build.
SIGNATURES_PATH = REPO / "docs" / "infrastructure_failure_signatures_v1.json"
RETRY_TARGET = os.environ.get("REEMIT_RETRY_TARGET_DIR") or str(
    REPO / "target_evidence_refresh"
)
# A retry allocates a build tree. Doing that unconditionally on a nearly-full disk
# turns one infrastructure failure into a worse one, so the retry declines itself
# and says so rather than pushing the machine over.
RETRY_MIN_FREE_GB = int(os.environ.get("REEMIT_RETRY_MIN_FREE_GB") or "60")


def head_commit() -> str:
    out = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30
    )
    return out.stdout.strip() if out.returncode == 0 else "unknown"


def dirty_covered_paths(covered: list[str]) -> list[str]:
    """Which of a claim's covered paths differ from HEAD right now.

    A receipt names a commit, and a reader is entitled to assume that checking out
    that commit and re-running the verification command reproduces the pass. That
    assumption is false whenever the covered paths were modified-but-uncommitted at
    run time: what ran was the working tree, not the commit.

    This is not hypothetical. FE-CLAIM-022's 2026-07-26 receipt recorded 49e4edd3b,
    but the lockstep pipeline's CARGO_TARGET_DIR fix was still uncommitted when the
    run started (it landed 34 seconds later as 818dbe700). At 49e4edd3b the very
    command in the receipt exits 127. The receipt attributed a pass to a commit that
    fails -- over-claiming, in the one direction the evidence system exists to
    prevent.
    """
    if not covered:
        return []
    out = subprocess.run(
        ["git", "-C", str(REPO), "--literal-pathspecs", "status", "--porcelain", "--", *covered],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if out.returncode != 0:
        # Cannot prove clean, so do not claim clean. Naming the whole covered set
        # keeps the receipt honest without inventing a path list we did not observe.
        return sorted(covered)
    paths = []
    for line in out.stdout.splitlines():
        if len(line) > 3:
            paths.append(line[3:].strip())
    return sorted(set(paths))


def observed_claims() -> list[dict]:
    matrix = json.loads(MATRIX.read_text())
    return [c for c in matrix["claims"] if c.get("allowed_state") == "observed"]


def load_covered_paths(claim_id: str) -> list[str]:
    """The claim's declared covered paths, read from its existing receipt.

    Same source `check_evidence_drift.py` reads, so the paths this script checks for
    uncommitted edits are exactly the paths the drift checker later scans for
    commits. Two different notions of "covered" would let a receipt pass one and
    fail the other for reasons no operator could act on.
    """
    manifest_path = EVIDENCE_DIR / claim_id / "manifest.json"
    if not manifest_path.is_file():
        return []
    try:
        manifest = json.loads(manifest_path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    declared = (manifest.get("inputs") or {}).get("source_files") or []
    command = next(c["verification_command"] for c in observed_claims() if c["claim_id"] == claim_id)
    return sorted(set(declared) | required_paths(claim_id, command))


def pinned_toolchain() -> str:
    """Read the pinned Rust toolchain from rust-toolchain.toml."""
    tc_path = REPO / "rust-toolchain.toml"
    if tc_path.is_file():
        m = re.search(
            r'^\s*channel\s*=\s*"([^"]+)"', tc_path.read_text(), flags=re.MULTILINE
        )
        if m:
            return m.group(1)
    return "nightly-2026-09-21"


def substitute(command: str, use_rch: bool = False, commit: str | None = None) -> str:
    """Rewrite a matrix verification_command for local hosted-CI or remote RCH runs."""
    cmd = command.replace("<agent>", AGENT)
    if use_rch:
        toolchain = os.environ.get("RUSTUP_TOOLCHAIN") or pinned_toolchain()
        base_rev = commit or head_commit()
        overlay_args = (
            f"--clean-overlay --no-overlay --base {base_rev} "
            if base_rev and base_rev != "unknown"
            else ""
        )
        build_jobs = (
            os.environ.get("REEMIT_CARGO_BUILD_JOBS")
            or os.environ.get("CARGO_BUILD_JOBS")
            or "2"
        )
        worker_raw = (os.environ.get("REEMIT_RCH_WORKER") or "").strip()
        worker_args = (
            f"--worker {worker_raw} "
            if worker_raw and re.fullmatch(r"[A-Za-z0-9._-]+", worker_raw)
            else ""
        )
        rch_prefix = (
            f"rch exec --require-remote {worker_args}{overlay_args}-- env RUSTUP_TOOLCHAIN={toolchain} "
            f"CARGO_BUILD_JOBS={build_jobs} CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0"
        )
        if "rch exec -- env " in cmd:
            cmd = cmd.replace("rch exec -- env ", f"{rch_prefix} ")
            cmd = re.sub(
                rf"\bCARGO_TARGET_DIR=(?:/tmp/rch_target_{re.escape(AGENT)}|/data/projects/franken_engine/target_{re.escape(AGENT)})\s+",
                "",
                cmd,
            )
            cmd = cmd.replace("CARGO_INCREMENTAL=0 CARGO_INCREMENTAL=0 ", "CARGO_INCREMENTAL=0 ")
        elif "rch exec -- " in cmd:
            cmd = cmd.replace("rch exec -- ", f"{rch_prefix} ")
        elif cmd.lstrip().startswith("cargo "):
            cmd = f"{rch_prefix} {cmd.lstrip()}"
    else:
        # Neutralize rch: run the cargo locally with the wrapper bypassed.
        cmd = cmd.replace("rch exec -- env ", "")
        cmd = cmd.replace("rch exec -- ", "")
        cmd = cmd.replace(f"/tmp/rch_target_{AGENT}", shlex.quote(WARM_TARGET))
        # FE-CLAIM-001 embeds `/data/projects/franken_engine/target_<agent>`; rewrite
        # it to WARM_TARGET so GitHub-hosted runners and alternate checkouts never
        # fail trying to create `/data/projects/franken_engine` (bd-pa12f).
        cmd = cmd.replace(f"/data/projects/franken_engine/target_{AGENT}", shlex.quote(WARM_TARGET))
    # Only redirect a binary path if the redirected binary actually exists.
    # Rewriting it unconditionally is how a present-and-working frankenctl gets
    # replaced by a path that was never built, turning a passing claim into a
    # spurious "regression" (BRIDGE-19.18).
    warm_ctl = Path(WARM_TARGET) / "debug" / "frankenctl"
    if warm_ctl.is_file() and os.access(warm_ctl, os.X_OK):
        cmd = cmd.replace("target/debug/frankenctl", shlex.quote(str(warm_ctl)))
    return cmd


def linker_policy_is_effective(rustflags: str) -> bool:
    """Return whether the final linker-features directive disables implicit LLD."""
    tokens = rustflags.split()
    effective_value: str | None = None
    for index, token in enumerate(tokens):
        if token.startswith("-Clinker-features="):
            effective_value = token.removeprefix("-Clinker-features=")
        elif (
            token == "-C"
            and index + 1 < len(tokens)
            and tokens[index + 1].startswith("linker-features=")
        ):
            effective_value = tokens[index + 1].removeprefix("linker-features=")
    return effective_value == "-lld"


def load_signatures() -> dict:
    """Load the shared infrastructure-failure contract (bd-566x4).

    Imported from a JSON contract rather than inlined for the same reason
    ``environment_fingerprint`` is imported from ``check_evidence_drift`` above:
    a second, drifting copy of the rules is how two parts of this system start
    disagreeing about what happened.
    """
    try:
        return json.loads(SIGNATURES_PATH.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        # Fail toward `regression`, the conservative direction: if the contract
        # cannot be read, nothing gets excused as infrastructure.
        print(f"warning: cannot read {SIGNATURES_PATH.name}: {exc}", file=sys.stderr)
        return {"exit_code_rules": [], "signatures": []}


def classify_failure(code: int, output: str, signatures: dict) -> tuple[str, str]:
    """Classify a non-zero exit as ``regression`` or ``infrastructure``.

    Returns ``(kind, reason)``. Per the contract's ``conservative_default``, a
    failure matching nothing is a regression: excusing a real regression as a
    machine problem is the dangerous error, so infrastructure carries the burden
    of proof.
    """
    if code == 0:
        return "ok", ""
    for rule in signatures.get("exit_code_rules", []):
        if code == rule.get("exit_code"):
            return "infrastructure", f"{rule['id']}: {rule['reason']}"
    for sig in signatures.get("signatures", []):
        pattern = sig.get("regex")
        if pattern and re.search(pattern, output, re.IGNORECASE):
            return "infrastructure", f"{sig['id']}: {sig['reason']}"
    return "regression", f"verification command exited {code}"


def free_gb(path: str) -> float:
    try:
        return shutil.disk_usage(path).free / (1024**3)
    except OSError:
        return 0.0


def passing_tests(cid: str, output: str, selected: str | None) -> dict[str, list[str]]:
    """Require each libtest summary and all its actual passing test names."""
    transcript = re.sub(r"\x1b\[[0-9;]*m", "", output)
    headers = list(re.finditer(r"(?m)^\s*Running (?:\S*/)?tests/([\w-]+)\.rs \(", transcript))
    passed = {}
    for i, header in enumerate(headers):
        target = header[1]
        end = headers[i + 1].start() if i + 1 < len(headers) else len(transcript)
        section = transcript[header.end():end]
        names = re.findall(r"(?m)^test (\S+) \.\.\. ok\s*$", section)
        summaries = re.findall(r"(?m)^test result: ok\. (\d+) passed; 0 failed;", section)
        if target in passed or summaries != [str(len(names))] or not names:
            raise ValueError(f"{target}: zero, repeated or incomplete libtest results")
        passed[target] = sorted(names)
    validate_selection(cid, passed, selected)
    return passed


def check_replayed_tests(lock: dict, command: str, output: str) -> None:
    """Neutral verifier entry point for locks emitted with a libtest selection."""
    expected = lock["expected_outputs"]["passed_tests"]
    cid = lock["expected_outputs"]["claim_id"]
    sequence, selected = integration_recipe(cid, lock["commands"]["verification"])
    if sequence != lock["replay"]["command_sequence"] or command != sequence[-1]:
        raise ValueError("replay command changed")
    # Allow a subsequent receipt-only commit and require unchanged code and tests.
    inputs = lock["inputs"]
    covered = inputs["source_files"]
    drift = source_drift({"source_revision": {"commit": lock["source_commit"]}, "inputs": inputs})
    if (not required_paths(cid).issubset(covered) or drift["status"] != "clean"
            or dirty_covered_paths(covered)):
        raise ValueError("replay requires clean inputs from the recorded revision")
    if passing_tests(cid, output, selected) != expected:
        raise ValueError("passing test names differ from the recorded selection")


def command_steps(command: str):
    """Run the matrix's simple && sequences as literal argv, including leading assignments."""
    argv = []
    for token in [*shlex.split(command), "&&"]:
        if token != "&&":
            argv.append(token)
            continue
        assignments = {}
        while argv and re.fullmatch(r"[A-Z_][A-Z_0-9]*=.*", argv[0]):
            key, value = argv.pop(0).split("=", 1)
            if key not in {"CARGO_TARGET_DIR", "CARGO_INCREMENTAL", "RUSTFLAGS", "FRANKENCTL_BIN"}:
                raise ValueError(f"unsupported matrix environment key {key}")
            assignments[key] = value
        if not argv or not (argv[0] in ("cargo", "rch") or
                            (re.fullmatch(r"\./scripts/[a-zA-Z0-9_./-]+\.sh", argv[0])
                             and ".." not in Path(argv[0]).parts)):
            raise ValueError("unsupported matrix verification executable")
        yield argv, assignments
        argv = []


def verification_programs(raw: str, use_rch: bool) -> list[str]:
    """Choose each executable from the unexpanded recipe before applying local settings."""
    programs = []
    for words, _ in command_steps(raw):
        if words[0] in ("cargo", "rch"):
            programs.append("rch" if use_rch else "cargo")
        else:
            script = (REPO / words[0]).resolve()
            if not script.is_relative_to(REPO / "scripts") or not script.is_file():
                raise ValueError(f"unavailable verification script: {words[0]}")
            programs.append(words[0])
    return programs


def run_command(
    command: str,
    timeout: int,
    *,
    raw: str,
    target_dir: str | None = None,
    use_rch: bool = False,
    commit: str | None = None,
) -> tuple[int, str, float, str]:
    """Run one verification command. Returns ``(code, tail, seconds, full_output)``.

    The full output is returned alongside the 3-line tail because
    ``classify_failure`` has to see the whole transcript: the line that proves a
    build died on a deleted target tree ("failed to write ...invoked.timestamp")
    sits well above cargo's final summary, so a tail-only classifier would call
    it a regression (bd-566x4).
    """
    started = time.monotonic()
    env = dict(os.environ)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    if use_rch:
        env.pop("RCH_CARGO_WRAPPER_BYPASS", None)
        env.setdefault("RUSTUP_TOOLCHAIN", pinned_toolchain())
        env.setdefault("RCH_REQUIRE_REMOTE", "1")
        if commit and commit != "unknown":
            env.setdefault("RCH_CLEAN_OVERLAY_BASE", commit)
        env.setdefault(
            "CARGO_BUILD_JOBS",
            os.environ.get("REEMIT_CARGO_BUILD_JOBS") or "2",
        )
    else:
        env["RCH_CARGO_WRAPPER_BYPASS"] = "1"
    if sys.platform == "linux":
        rustflags = env.get("RUSTFLAGS") or "-C linker=cc -Clinker-features=-lld"
        if not linker_policy_is_effective(rustflags):
            rustflags = f"{rustflags} -Clinker-features=-lld"
        env["RUSTFLAGS"] = rustflags
    env.setdefault("CARGO_INCREMENTAL", "0")
    env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    env.setdefault("CARGO_PROFILE_TEST_DEBUG", "0")
    # Pin the build tree for anything that does not pin its own.
    #
    # This used to test `"cargo" in command`, which silently exempted every
    # verification command that is a GATE SCRIPT -- `./scripts/run_rgc_*.sh ci`
    # contains no literal "cargo", so the ambient CARGO_TARGET_DIR leaked through
    # to the cargo invocations inside the script. On 2026-07-26 that put
    # FE-CLAIM-006 and FE-CLAIM-022 (the only two OBSERVED claims verified by a
    # bare gate script) into the shared /data/tmp/cargo-target, where a concurrent
    # agent deleted the tree mid-build and both were reported as regressions. The
    # test is now on the command's own text only.
    if not use_rch and "CARGO_TARGET_DIR" not in command:
        # An explicitly exported CARGO_TARGET_DIR is honoured. It used to be
        # overwritten unconditionally, which is a trap: CARGO_TARGET_DIR is the
        # obvious variable to reach for, the override is silent, and the build
        # lands in the shared default tree instead. That happened on 2026-07-26 --
        # FE-CLAIM-022 was launched with CARGO_TARGET_DIR set to a private warm
        # tree, ran in ./target anyway, picked up rlibs another agent had built
        # under different RUSTFLAGS, and died with "undefined reference to
        # core::fmt::write". It was then reported as a claim REGRESSION.
        #
        # Precedence is deliberate: an explicit REEMIT_TARGET_DIR still wins,
        # because that is this script's own knob and a caller who sets it means it.
        # `target_dir` (the bd-566x4 isolated retry) wins over both -- the whole
        # point of that retry is a tree nobody else shares.
        explicit = os.environ.get("CARGO_TARGET_DIR")
        chosen = target_dir or os.environ.get("REEMIT_TARGET_DIR") or explicit or WARM_TARGET
        if explicit and chosen != explicit:
            print(
                f"[target-dir] using {chosen} (ignoring exported "
                f"CARGO_TARGET_DIR={explicit})",
                flush=True,
            )
        env["CARGO_TARGET_DIR"] = chosen
    output = ""
    try:
        programs = verification_programs(raw, use_rch)
        steps = list(command_steps(command))
        if programs != [argv[0] for argv, _ in steps]:
            raise ValueError("executable sequence differs from the declared recipe")
        # A caller's alternate matrix must never qualify the canonical matrix
        # or inject the test-only exemption for an untracked lock.
        for key in ("CLAIM_TO_PROOF_MATRIX_PATH", "CLAIM_TO_PROOF_BEADS_ISSUES_PATH",
                    "CLAIM_TO_PROOF_MATRIX_ALLOW_UNTRACKED_REPRO_LOCK"):
            env.pop(key, None)
        for index, executable in enumerate(programs):
            argv, assignments = steps[index]
            # Cargo emits target names on stderr and test names on stdout.
            # Combining the streams after exit destroys the association.
            proc = subprocess.run(
                [executable, *argv[1:]], cwd=str(REPO), env=env | assignments, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, timeout=timeout - (time.monotonic() - started),
            )
            output += proc.stdout + "\n"
            if proc.returncode:
                break
        tail = output.strip().splitlines()[-3:]
        return proc.returncode, "\n".join(tail), time.monotonic() - started, output
    except (ValueError, OSError) as exc:
        return 126, str(exc), time.monotonic() - started, output + str(exc)
    except subprocess.TimeoutExpired as exc:
        def _as_text(chunk: str | bytes | None) -> str:
            if chunk is None:
                return ""
            if isinstance(chunk, bytes):
                return chunk.decode("utf-8", errors="replace")
            return chunk

        partial = _as_text(exc.stdout) + _as_text(exc.stderr)
        msg = f"TIMEOUT after {timeout}s"
        return 124, msg, time.monotonic() - started, f"{output}{partial}\n{msg}"


def bind_recipe(manifest: dict, lock: dict, cid: str, raw: str, command: str,
                commit: str, output: str, now: str) -> bytes:
    if (manifest["schema_version"] != "frankenengine.reproducibility.manifest.v1"
            or manifest["claim"]["id"] != cid
            or lock["schema_version"] != "frankenengine.reproducibility.lock.v1"
            or lock["manifest_id"] != manifest["manifest_id"]):
        raise ValueError("unsupported or unrelated manifest and lock")
    passed = None
    if cid in INTEGRATION_TARGETS:
        sequence, selected = integration_recipe(cid, raw)
        if integration_recipe(cid, command)[0] != sequence:
            raise ValueError("executed test command differs from the declared one")
        passed = passing_tests(cid, output, selected)
    else:
        sequence = script_recipe(cid, raw)
        if script_recipe(cid, command) != sequence or command != substitute(raw, True, commit):
            raise ValueError("executed script differs from the declared one")
    paths = sorted(set(manifest["inputs"]["source_files"]) | required_paths(cid, raw))
    if any(not (REPO / path).exists() for path in paths):
        raise ValueError("missing covered source or test target")
    primary = lock["inputs"]["primary_artifact"]
    if primary["path"].rstrip("/") not in {p.rstrip("/") for p in paths}:
        raise ValueError("unrelated lock input")
    source = REPO / primary["path"]
    if source.is_dir():
        # Directory primary artifacts cover a tree. Bind paths as well as bytes.
        files = sorted(p for p in source.rglob("*") if p.is_file())
        if not files:
            raise ValueError("empty primary source directory")
        entries = [(p.relative_to(source).as_posix(), sha256(p.read_bytes())) for p in files]
        content = json.dumps(entries, separators=(",", ":")).encode()
        primary.update(hash=hashlib.sha256(content).hexdigest(), size_bytes=sum(p.stat().st_size for p in files),
                       hash_format="sorted-relative-path-sha256-json")
    else:
        content = source.read_bytes()
        primary.update(hash=hashlib.sha256(content).hexdigest(), size_bytes=len(content))
    lock["inputs"]["source_files"] = paths
    lock["generated_at_utc"] = now
    lock["source_commit"] = commit
    lock["commands"]["verification"] = raw
    lock["replay"]["command_sequence"] = sequence
    lock["replay"]["environment_vars"]["RUSTFLAGS"] = "-Clinker-features=-lld"
    lock["replay"]["working_directory"] = "."
    lock["expected_outputs"]["claim_id"] = cid
    if passed is not None:
        lock["expected_outputs"]["passed_tests"] = passed
    if cid == "FE-CLAIM-007":
        binary = Path(shlex.split(command)[0].split("=", 1)[1])
        lock["inputs"]["frankenctl_sha256"] = sha256(binary.read_bytes())
    lock["schema_hash"] = sealed_hash(lock)
    data = (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode()
    manifest["inputs"]["source_files"] = paths
    manifest["outputs"]["repro_lock_sha256"] = sha256(data)
    if passed is not None:
        manifest["outputs"]["test_selection"] = dict(
            schema_version=TEST_BINDING, passed=passed, lock_sha256=hashlib.sha256(data).hexdigest())
    return data


def reemit(claim_id: str, command: str, commit: str, dirty: list[str], raw: str, output: str) -> None:
    manifest_path = EVIDENCE_DIR / claim_id / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    now = datetime.now(timezone.utc).isoformat()
    if dirty or commit == "unknown" or head_commit() != commit or dirty_covered_paths(load_covered_paths(claim_id)):
        raise ValueError("cannot bind verification to a clean, unchanged revision")
    lock_path = manifest_path.with_name("repro.lock")
    lock_data = bind_recipe(manifest, json.loads(lock_path.read_bytes()), claim_id, raw, command,
                            commit, output, now)

    outputs = manifest.setdefault("outputs", {})
    outputs["verification_result"] = "passed"
    outputs["verification_command"] = command
    outputs["verified_at_utc"] = now
    outputs["exit_code"] = 0
    # ADR-0012 §1 signal 2 (BRIDGE-19.18): record the environment this receipt was
    # actually produced under, so `check_evidence_drift.py` can later tell whether
    # the toolchain moved. The sibling env.json is NOT rewritten -- it is part of
    # the reproducibility contract and its retention block declares it immutable.
    #
    # Imported rather than reimplemented: two fingerprint functions that disagreed
    # by a single field would report drift on every claim forever.
    outputs["environment_fingerprint"] = environment_fingerprint()

    provenance = manifest.setdefault("provenance", {})
    provenance["generated_by"] = "reemit_evidence_receipts.py (live gate run)"

    manifest["generated_at_utc"] = now
    source_revision = manifest.setdefault("source_revision", {})
    source_revision["commit"] = commit
    # Recorded even when clean, so a reader can tell "verified against a clean
    # checkout of this commit" apart from "the field predates this check".
    source_revision["worktree_dirty"] = bool(dirty)
    if dirty:
        source_revision["dirty_covered_paths"] = dirty
    else:
        source_revision.pop("dirty_covered_paths", None)

    # bd-q0cwt: replace the inherited placeholder ``schema_hash`` with a seal
    # anyone can recompute from the committed bytes alone: sha256 over the
    # compact, key-sorted JSON of the manifest with the ``schema_hash`` key
    # itself removed. ``run_claim_to_proof_matrix_gate.sh`` enforces exactly
    # this computation, so a hand-edited receipt (or a legacy boilerplate one)
    # fails closed instead of reading as evidence.
    sealed = {k: v for k, v in manifest.items() if k != "schema_hash"}
    canonical = json.dumps(sealed, sort_keys=True, separators=(",", ":"))
    manifest["schema_hash"] = "sha256:" + hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    # A reader seeing a partial update will reject the lock digest.
    lock_path.write_bytes(lock_data)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Re-emit real reproducibility receipts by running each OBSERVED "
        "claim's verification_command."
    )
    ap.add_argument("--only", default="", help="comma-separated claim ids to run")
    ap.add_argument("--timeout", type=int, default=900)
    # ADR-0012 impl-note 1. The scheduled job needs two things this script did not
    # have: a way to run one shard so an expensive claim cannot gate the cheap
    # ones, and per-claim results, since a single aggregate exit code cannot say
    # WHICH claim regressed -- the thing an operator actually needs to know.
    ap.add_argument(
        "--tier",
        default="",
        help="only run claims in this freshness_tier (volatile|standard|frozen)",
    )
    ap.add_argument(
        "--json",
        dest="json_path",
        default="",
        help="write per-claim results (id, tier, exit code, duration) here",
    )
    ap.add_argument(
        "--no-retry",
        action="store_true",
        help="do not retry an infrastructure-classified failure in an isolated "
        "target dir (bd-566x4); still classifies and reports it as infrastructure",
    )
    ap.add_argument(
        "--use-rch",
        action="store_true",
        help="preserve and enforce remote `rch exec --require-remote` offloading "
        "with pinned rust-toolchain.toml instead of bypassing rch for local Cargo",
    )
    ap.add_argument(
        "--seal-only",
        action="store_true",
        help="bd-q0cwt bootstrap: for the selected claims, recompute and write "
        "schema_hash from the committed bytes WITHOUT running any producer and "
        "without touching any other field. Exists only because a claim whose "
        "verification_command IS the claim-to-proof gate cannot regenerate its "
        "own receipt until that receipt passes the gate's integrity check. A "
        "seal-only write asserts nothing about execution; the next real run "
        "rewrites the whole receipt.",
    )
    args = ap.parse_args()
    only = {s.strip() for s in args.only.split(",") if s.strip()}

    if args.seal_only:
        if not only:
            print("error: --seal-only requires --only", file=sys.stderr)
            return 2
        for cid in sorted(only):
            path = EVIDENCE_DIR / cid / "manifest.json"
            if not path.exists():
                print(f"[{cid}] seal-only skipped: no manifest at {path}")
                continue
            manifest = json.loads(path.read_text())
            sealed = {k: v for k, v in manifest.items() if k != "schema_hash"}
            canonical = json.dumps(sealed, sort_keys=True, separators=(",", ":"))
            manifest["schema_hash"] = (
                "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            )
            path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            print(f"[{cid}] sealed (content-only; no execution asserted)")
        return 0

    # Per-claim progress is the whole point of the --json/per-claim reporting this
    # script grew for the scheduled job (BRIDGE-19.18): one aggregate exit code
    # cannot say WHICH claim regressed. But Python block-buffers stdout when it is
    # redirected to a file, so a run whose claims each take 10-90 minutes wrote
    # nothing observable until it finished -- the reporting existed and was
    # invisible exactly when it mattered. Line-buffer it.
    sys.stdout.reconfigure(line_buffering=True)

    start_commit = head_commit()
    claims = observed_claims()
    if only:
        claims = [c for c in claims if c["claim_id"] in only]
        if {c["claim_id"] for c in claims} != only:
            print("error: --only must select existing OBSERVED claims", file=sys.stderr)
            return 2
    if args.tier:
        claims = [c for c in claims if c.get("freshness_tier") == args.tier]
        if not claims:
            print(f"error: no OBSERVED claim carries freshness_tier={args.tier!r}", file=sys.stderr)
            return 2

    signatures = load_signatures()
    results: list[dict] = []
    passed, failed, blocked = [], [], []
    for c in claims:
        cid = c["claim_id"]
        tier = c.get("freshness_tier")
        raw = c.get("verification_command", "")
        if not raw:
            print(f"[{cid}] SKIP (no verification_command)")
            results.append({"claim_id": cid, "freshness_tier": tier, "status": "skipped"})
            continue
        # Captured HERE, not once for the whole run. A claim can take 90 minutes,
        # and this script exists to run several of them back to back; stamping every
        # receipt with HEAD-as-of-process-start attributes each pass to whatever the
        # tree looked like before the earlier claims -- and to any commit that landed
        # while they ran. FE-CLAIM-022 hit exactly that: its receipt named a commit
        # made 34 seconds before the fix that let the command succeed at all.
        claim_commit = head_commit()
        command = substitute(raw, use_rch=args.use_rch, commit=claim_commit)
        covered = load_covered_paths(cid)
        dirty = dirty_covered_paths(covered)
        if dirty:
            print(
                f"[{cid}] WARNING: {len(dirty)} covered path(s) modified but not "
                f"committed; a pass here is not attributable to {claim_commit[:8]}"
            )
        print(f"[{cid}] running: {command[:110]}")
        code, tail, duration, output = run_command(
            command, args.timeout, raw=raw, use_rch=args.use_rch, commit=claim_commit
        )
        kind, reason = classify_failure(code, output, signatures)

        # bd-566x4: one retry, in a build tree no other agent shares. The dominant
        # infrastructure failure here is target-tree contention between concurrent
        # agents, and isolation is the actual remedy -- so retry before reporting
        # anything, rather than reporting a failure the retry would have cleared.
        retry: dict | None = None
        if kind == "infrastructure" and not args.no_retry:
            available = free_gb(str(REPO))
            if available < RETRY_MIN_FREE_GB:
                retry = {
                    "attempted": False,
                    "skipped_reason": (
                        f"only {available:.0f} GB free, below the "
                        f"{RETRY_MIN_FREE_GB} GB required to allocate an isolated "
                        "build tree"
                    ),
                }
                print(f"[{cid}] INFRA ({reason}); retry skipped: {retry['skipped_reason']}")
            else:
                print(f"[{cid}] INFRA ({reason}); retrying once in {RETRY_TARGET}")
                r_code, r_tail, r_duration, r_output = run_command(
                    command,
                    args.timeout,
                    raw=raw,
                    target_dir=RETRY_TARGET,
                    use_rch=args.use_rch,
                    commit=claim_commit,
                )
                duration += r_duration
                retry = {
                    "attempted": True,
                    "target_dir": RETRY_TARGET,
                    "exit_code": r_code,
                    "duration_seconds": round(r_duration, 1),
                    "first_attempt_reason": reason,
                }
                code, tail, output = r_code, r_tail, r_output
                kind, reason = classify_failure(code, output, signatures)

        result = {
            "claim_id": cid,
            "freshness_tier": tier,
            "owning_bead": c.get("owning_bead"),
            "exit_code": code,
            # Recorded so a future pass can shard by MEASURED cost. Sharding is by
            # freshness tier today because no per-claim cost data existed to shard
            # on; this is how that data starts existing.
            "duration_seconds": round(duration, 1),
            "command": command,
            "source_revision": claim_commit,
            "worktree_dirty": bool(dirty),
        }
        if dirty:
            result["dirty_covered_paths"] = dirty
        if retry is not None:
            result["retry"] = retry
        if code == 0:
            try:
                reemit(cid, command, claim_commit, dirty, raw, output)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                reason = f"receipt not qualified: {exc}"
                blocked.append((cid, reason))
                result.update(status="infrastructure", reason=reason,
                              truth_state="validation_environment_blocker")
                results.append(result)
                print(f"[{cid}] BLOCKED {reason}", file=sys.stderr)
                continue
            passed.append(cid)
            result["status"] = "passed"
            print(f"[{cid}] PASSED -> real receipt written")
        elif kind == "infrastructure":
            # NOT a regression, and NOT evidence either. The receipt is left
            # untouched exactly as it is for a regression -- the claim stays as
            # provisional as it was. All that differs is what the operator is told,
            # which is the whole point: "audit this claim" and "fix this machine"
            # are different work orders.
            blocked.append((cid, reason))
            result["status"] = "infrastructure"
            result["truth_state"] = "validation_environment_blocker"
            result["infrastructure_reason"] = reason
            result["output_tail"] = tail
            print(f"[{cid}] INFRASTRUCTURE ({reason}) -- claim NOT implicated\n    {tail}")
        else:
            failed.append((cid, code))
            result["status"] = "failed"
            result["output_tail"] = tail
            print(f"[{cid}] FAILED exit={code}\n    {tail}")
        results.append(result)

    if args.json_path:
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(
                {
                    "schema_version": "franken-engine.evidence-refresh-run.v1",
                    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                    # HEAD when the run began. Each claim also carries its own
                    # `source_revision`, captured immediately before its command ran,
                    # which is the one its receipt is stamped with.
                    "source_revision": start_commit,
                    "tier": args.tier or None,
                    "agent": AGENT,
                    "summary": {
                        "attempted": len(results),
                        "passed": len(passed),
                        # `failed` counts REGRESSIONS only. Infrastructure blockers
                        # are a separate count so a consumer cannot accidentally
                        # read "the machine broke" as "the claim broke" (bd-566x4).
                        "failed": len(failed),
                        "infrastructure": len(blocked),
                    },
                    "results": results,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        print(f"reemit_report={out}")

    print(
        f"\nreemit: {len(passed)} passed, {len(failed)} regressed, "
        f"{len(blocked)} infrastructure-blocked"
    )
    if failed:
        print("regressed:", ", ".join(f"{c}({code})" for c, code in failed))
    if blocked:
        print("infrastructure-blocked:", ", ".join(f"{c} [{r}]" for c, r in blocked))

    # Three exit codes for three outcomes (bd-566x4). Collapsing 3 into 1 is what
    # sends an operator to audit a claim membrane when the fix is a target dir.
    #   0 -- every attempted claim verified
    #   1 -- at least one REGRESSION. A real alarm; the claim did not hold.
    #   3 -- no regressions, but at least one claim could not be verified at all.
    if failed:
        return 1
    return 3 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
