#!/usr/bin/env python3
"""Compute source and environment drift for every OBSERVED claim.

ADR-0012 §1 defines an OBSERVED artifact as stale when ANY of three things holds:

  1. source drift       the source revision of the covered code moved since the receipt
  2. environment drift  the toolchain fingerprint moved since the receipt
  3. time backstop      the per-claim freshness window elapsed

Only (3) was implemented. That is why the ADR's own migration-risk clause forbids
calling the model "risk-weighted" in operator prose: a clock is not a risk model. It
cannot tell a receipt for code nobody has touched in six months (still perfectly
good) from a receipt for a file that changed an hour ago (already worthless).

This module implements (1) and (2). Both read data the receipts already carry:

  - `inputs.source_files`   the covered-paths list
  - `source_revision.commit` the revision the receipt was generated at
  - `outputs.environment_fingerprint` written by reemit_evidence_receipts.py

Deliberately conservative
-------------------------
Every case where drift cannot be *computed* is reported as `unknown`, never as
`fresh`. An evidence system that reports "no drift" when it means "I could not
check" is worse than one that reports nothing, because the first is trusted.

Usage
-----
    python3 scripts/check_evidence_drift.py [--json PATH] [--only IDS] [--fail-on-drift]

Exit codes
----------
    0  no drift (or drift found, without --fail-on-drift)
    1  drift found and --fail-on-drift was passed (ADR-0012 §4 release mode)
    2  usage / IO error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MATRIX = REPO / "docs" / "claim_to_proof_matrix_v1.json"
EVIDENCE_DIR = REPO / "docs" / "evidence"

# Direct Cargo integration lanes in the observed matrix. Their claim cannot
# be refreshed by a wrapper that accidentally drops a --test or a name filter.
INTEGRATION_TARGETS = {
    "FE-CLAIM-001": {"execution_orchestrator", "baseline_interpreter_conformance"},
    "FE-CLAIM-003": {"deterministic_replay_integration", "counterfactual_replay_engine_integration"},
    "FE-CLAIM-013": {"deterministic_replay_integration"},
    "FE-CLAIM-025": {"claim_evidence_adversarial_corpus"},
}
TEST_BINDING = "franken-engine.cargo-test-selection.v1"
# The neutral replay contract has additional checks for these three recipes.
# Preserve them when refreshing the live producer and when verifying the lock.
SCRIPT_REPLAYS = {
    "FE-CLAIM-006": ([], ["./scripts/e2e/rgc_capability_typed_compile_time_replay.sh ci"]),
    "FE-CLAIM-009": (["./scripts/e2e/claim_to_proof_matrix_repro_lock_smoke.sh run"], []),
    "FE-CLAIM-024": ([], ["./scripts/e2e/sibling_integration_smoke.sh run"]),
}


def script_recipe(cid: str, command: str) -> list[str]:
    args = shlex.split(command)
    if cid == "FE-CLAIM-007" and args and args[0].startswith("FRANKENCTL_BIN="):
        args.pop(0)
    if (not args or not re.fullmatch(r"\./scripts/[a-zA-Z0-9_./-]+\.sh", args[0])
            or ".." in Path(args[0]).parts
            or not all(re.fullmatch(r"[a-zA-Z0-9_./:-]+", arg) for arg in args)):
        raise ValueError("unsupported bare script recipe")
    before, after = SCRIPT_REPLAYS.get(cid, ([], []))
    return [*before, " ".join(args), *after]


def required_paths(claim_id: str, command: str = "") -> set[str]:
    """Include actual consumers even when the previous receipt named only a document."""
    if claim_id not in INTEGRATION_TARGETS:
        if not command:
            return set()
        paths = {step.split()[0].removeprefix("./") for step in script_recipe(claim_id, command)}
        if claim_id in ("FE-CLAIM-008", "FE-CLAIM-009"):
            paths.update({"README.md", "docs/claim_to_proof_matrix_v1.json",
                          "scripts/check_evidence_drift.py", "scripts/lib/proof_artifact_contract.sh"})
        return paths
    paths = {"Cargo.lock", "Cargo.toml", "rust-toolchain.toml", "crates/franken-engine/Cargo.toml",
             "crates/franken-engine/build.rs", "scripts/reemit_evidence_receipts.py",
             "scripts/check_evidence_drift.py", "scripts/third_party_repro_lock_verifier.sh"}
    for target in INTEGRATION_TARGETS[claim_id]:
        paths.add(f"crates/franken-engine/tests/{target}.rs")
    if claim_id == "FE-CLAIM-025":
        paths.add("crates/franken-engine/src/claim_evidence_lattice.rs")
    else:
        paths.update({"crates/franken-core/src", "crates/franken-core/Cargo.toml"})
        paths.update("crates/franken-engine/src/" + name for name in (
            "baseline_interpreter.rs", "baseline_interpreter", "execution_orchestrator.rs",
            "guardplane_adapter.rs", "evidence_ledger.rs", "lowering_pipeline.rs", "lowering_pipeline",
        ))
    if claim_id in ("FE-CLAIM-003", "FE-CLAIM-013"):
        paths.add("crates/franken-engine/src/bin/frankenctl.rs")
    if claim_id == "FE-CLAIM-003":
        paths.add("crates/franken-engine/src/counterfactual_replay_engine.rs")
    if claim_id == "FE-CLAIM-013":
        paths.update({"scripts/replay_coverage.py", "scripts/run_replay_coverage_metric_gate.sh",
                      "scripts/lib/proof_artifact_contract.sh"})
    return paths


def integration_recipe(claim_id: str, command: str) -> tuple[list[str], str | None]:
    """Strip transport and build-directory settings, preserve exact Cargo arguments."""
    steps = command.split(" && ")
    args = shlex.split(steps.pop())
    if steps != (["./scripts/run_replay_coverage_metric_gate.sh ci"] if claim_id == "FE-CLAIM-013" else []):
        raise ValueError("unexpected verification steps")
    cargo = args[args.index("cargo"):]
    if cargo[:4] != ["cargo", "test", "-p", "frankenengine-engine"]:
        raise ValueError("expected engine integration tests")
    names = []
    selected = None
    i = 4
    while i < len(cargo):
        if cargo[i] == "--no-default-features":
            i += 1
        elif cargo[i] in ("--features", "--test") and i + 1 < len(cargo):
            if cargo[i] == "--test":
                names.append(cargo[i + 1])
            i += 2
        elif i == len(cargo) - 1 and re.fullmatch(r"[a-zA-Z0-9_:]+", cargo[i]):
            selected = cargo[i]
            i += 1
        else:
            raise ValueError(f"unsupported test argument {cargo[i]!r}")
    if sorted(names) != sorted(INTEGRATION_TARGETS[claim_id]):
        raise ValueError("integration target set changed")
    if (claim_id == "FE-CLAIM-013") != bool(selected):
        raise ValueError("unexpected or absent named test filter")
    if not all(re.fullmatch(r"[a-zA-Z0-9_.,:-]+", arg) for arg in cargo):
        raise ValueError("test command cannot be replayed as bare argv")
    return [*steps, " ".join(cargo)], selected


def validate_selection(claim_id: str, selection: dict, selected: str | None) -> None:
    if not isinstance(selection, dict) or set(selection) != INTEGRATION_TARGETS[claim_id]:
        raise ValueError("missing or unexpected executed targets")
    for target, names in selection.items():
        if (not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names)
                or len(names) != len(set(names))):
            raise ValueError(f"{target}: missing or duplicate passing tests")
        if selected and names != [selected]:
            raise ValueError(f"{target}: exact named test did not pass")


def test_binding_error(claim: dict, manifest: dict, lock_path: Path | bytes) -> str | None:
    """A missing selection or a lock for another build is a material mismatch."""
    cid = claim["claim_id"]
    if cid not in INTEGRATION_TARGETS:
        return None
    try:
        if manifest["schema_version"] != "frankenengine.reproducibility.manifest.v1" or manifest["claim"]["id"] != cid:
            return "receipt schema or identity mismatch"
        outputs = manifest["outputs"]
        binding = outputs.get("test_selection")
        if not binding or binding.get("schema_version") != TEST_BINDING:
            return "missing or unsupported test selection evidence"
        sequence, selected = integration_recipe(cid, claim["verification_command"])
        if integration_recipe(cid, outputs["verification_command"])[0] != sequence:
            return "executed feature set or test recipe differs from the matrix"
        validate_selection(cid, binding["passed"], selected)
        if not required_paths(cid).issubset(manifest["inputs"]["source_files"]):
            return "receipt omits runtime or test sources"
        raw = lock_path if isinstance(lock_path, bytes) else lock_path.read_bytes()
        if binding["lock_sha256"] != hashlib.sha256(raw).hexdigest():
            return "repro.lock digest differs from the tested recipe"
        lock = json.loads(raw)
        if (lock["schema_version"] != "frankenengine.reproducibility.lock.v1"
                or lock["manifest_id"] != manifest["manifest_id"]
                or lock["source_commit"] != manifest["source_revision"]["commit"]
                or lock["inputs"]["source_files"] != manifest["inputs"]["source_files"]
                or lock["commands"]["verification"] != claim["verification_command"]
                or lock["replay"]["command_sequence"] != sequence
                or lock["expected_outputs"]["claim_id"] != cid
                or lock["expected_outputs"]["passed_tests"] != binding["passed"]):
            return "repro.lock does not identify the tested revision, recipe and tests"
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        return f"unverifiable test selection: {error}"
    return None

ENVIRONMENT_FINGERPRINT_SCHEMA = "franken-engine.evidence-environment-fingerprint.v1"

# ---------------------------------------------------------------------------
# Material vs advisory environment fields (ADR-0012 §5.3, BRIDGE-19.18)
# ---------------------------------------------------------------------------
# The first version of this check compared the whole fingerprint as one digest,
# so ANY difference in ANY field meant `drifted`. Measured consequence, less
# than a day after the 16 receipts were refreshed: `rustc 1.99.0-nightly
# (da86f4d07 2026-07-24)` became `(008fa22ce 2026-07-25)` and every claim that
# carried a fingerprint went stale at once.
#
# A floating nightly produced daily warnings across all claims. The workspace
# now pins its toolchain. ADR-0012 distinguishes changes to the release token
# from build ID changes even on hosts that use a different local toolchain.
#
# So each field is compared at the granularity at which a change plausibly
# changes a build's RESULT, not at the granularity at which the string changes:
#
#   verbatim       any difference is material (host triple, arch, platform)
#   release_token  the release+channel, without the build id
#                  `rustc 1.99.0-nightly (008fa22ce 2026-07-25)` -> `rustc 1.99.0-nightly`
#   kernel_series  major.minor, without the distro ABI suffix
#                  `6.17.0-41-generic` -> `6.17`
#
# What this deliberately gives up, and why that is affordable: a nightly bump
# CAN change codegen, and this projection no longer detects one. Two things
# bound that. (a) The time backstop is retained precisely for "environmental
# drift below the recorded granularity" (ADR-0012 §2), and advisory drift
# accumulates with the clock, so the backstop is the mechanism that eventually
# forces a re-verification. (b) If a toolchain bump actually breaks a claim,
# its verification command FAILS at the next scheduled refresh, and ADR-0012 §5
# reports that as a REGRESSION -- loud, and categorically distinct from
# staleness. The residual exposure is therefore "carrying an unverified but not
# known-broken OBSERVED for at most one freshness window", never "silently
# passing a claim known to fail".
#
# Advisory changes are still recorded per claim, so the demotion is visible
# rather than a silent hole.
MATERIAL_FIELD_RULES = {
    "platform": "verbatim",
    "architecture": "verbatim",
    "rustc_host_triple": "verbatim",
    "rustc_version": "release_token",
    "cargo_version": "release_token",
    "kernel_release": "kernel_series",
}


def _release_token(value: str) -> str:
    """`rustc 1.99.0-nightly (008fa22ce 2026-07-25)` -> `rustc 1.99.0-nightly`."""
    head, _, _ = value.partition(" (")
    return head.strip()


def _kernel_series(value: str) -> str:
    """`6.17.0-41-generic` -> `6.17`; anything unparseable is kept verbatim."""
    match = re.match(r"^(\d+)\.(\d+)", value.strip())
    return f"{match.group(1)}.{match.group(2)}" if match else value.strip()


def material_projection(fields: dict) -> dict:
    """Project a recorded fingerprint onto the fields compared for staleness.

    A field absent from MATERIAL_FIELD_RULES is compared verbatim: an unknown
    field is treated as material, so extending the fingerprint cannot silently
    widen what this check ignores.
    """
    projected = {}
    for key, value in fields.items():
        rule = MATERIAL_FIELD_RULES.get(key, "verbatim")
        text = "" if value is None else str(value)
        if rule == "release_token":
            projected[key] = _release_token(text)
        elif rule == "kernel_series":
            projected[key] = _kernel_series(text)
        else:
            projected[key] = text
    return projected


def material_digest(fields: dict) -> str:
    canonical = json.dumps(
        material_projection(fields), sort_keys=True, separators=(",", ":")
    ).encode()
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            argv, cwd=str(REPO), capture_output=True, text=True, timeout=timeout
        )
        return proc.returncode, proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def environment_fingerprint() -> dict:
    """Fingerprint the parts of the environment that can change a build's result.

    Shared with reemit_evidence_receipts.py by import rather than duplicated: two
    implementations that disagree by one field would report drift on every claim
    forever, which is indistinguishable from the noise this replaces.

    Deliberately excluded: wall clock, hostname, cwd, environment variables. Those
    vary between two runs that should be considered identical, and including them
    would make every fingerprint unique and the signal useless.
    """
    _, rustc_version = _run(["rustc", "--version"])
    _, rustc_verbose = _run(["rustc", "-vV"])

    host_triple = ""
    for line in rustc_verbose.splitlines():
        if line.startswith("host:"):
            host_triple = line.split(":", 1)[1].strip()
            break

    _, cargo_version = _run(["cargo", "--version"])

    fields = {
        "rustc_version": rustc_version,
        "cargo_version": cargo_version,
        "rustc_host_triple": host_triple,
        "kernel_release": platform.release(),
        "architecture": platform.machine(),
        "platform": platform.system().lower(),
    }
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return {
        "schema_version": ENVIRONMENT_FINGERPRINT_SCHEMA,
        # Identity of the exact environment, for forensics. NOT the staleness
        # comparand -- see MATERIAL_FIELD_RULES.
        "digest": "sha256:" + hashlib.sha256(canonical).hexdigest(),
        # The comparand. Recorded so a receipt states which environment identity
        # it was judged under, rather than leaving that to the reader's version
        # of this script.
        "material_digest": material_digest(fields),
        "fields": fields,
    }


def observed_claims(only: set[str], matrix_bytes: bytes | None = None) -> list[dict]:
    matrix = json.loads(matrix_bytes if matrix_bytes is not None else MATRIX.read_bytes())
    if matrix["schema_version"] != "franken-engine.claim-to-proof-matrix.v1":
        raise ValueError("unsupported claim matrix")
    rows = matrix["claims"]
    ids = [row["claim_id"] for row in rows]
    if (not ids or any(not isinstance(k, str) or not k.strip() for k in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError("missing or duplicate observed claim or matrix row")
    claims = [c for c in rows if c.get("allowed_state") == "observed"]
    if only:
        claims = [c for c in claims if c["claim_id"] in only]
    ids = {c["claim_id"] for c in claims}
    if len(ids) != len(claims) or (only and ids != only):
        raise ValueError("missing or duplicate observed claim")
    return claims


def source_drift(manifest: dict, claim: dict | None = None) -> dict:
    """Has any covered path changed since the receipt's recorded revision?"""
    source_revision = manifest.get("source_revision") or {}
    recorded = source_revision.get("commit") or ""
    covered = (manifest.get("inputs") or {}).get("source_files") or []
    if not isinstance(covered, list) or any(
        not isinstance(p, str) or not p or Path(p).is_absolute() or ".." in Path(p).parts
        for p in covered
    ):
        return {"status": "unknown", "reason": "invalid covered paths"}
    if claim:
        covered = sorted(set(covered) | required_paths(claim["claim_id"], claim.get("verification_command", "")))

    # A receipt produced while its covered paths were modified-but-uncommitted is
    # not attributable to any commit: a third party checking out `recorded` gets
    # different code than the one that passed. That is a stronger failure than "the
    # code moved since" -- the receipt was never true of the commit it names -- so
    # it must not be reported as clean no matter how recent it is. `drifted` rather
    # than a fourth verdict keeps ADR-0012 §1's three-state contract intact and
    # produces the correct gate behaviour (downgrade to provisional).
    if source_revision.get("worktree_dirty"):
        dirty_paths = source_revision.get("dirty_covered_paths") or []
        return {
            "status": "drifted",
            "reason": (
                "receipt was produced from a modified worktree; the pass is not "
                f"attributable to {recorded[:8] or 'the recorded revision'}"
            ),
            "covered_path_count": len(covered),
            "recorded_revision": recorded,
            "dirty_covered_paths": dirty_paths[:10],
        }

    if not covered:
        return {
            "status": "unknown",
            "reason": "receipt carries no inputs.source_files, so covered code is undeclared",
            "covered_path_count": 0,
        }
    if not isinstance(recorded, str) or not re.fullmatch(r"[a-f0-9]{40}", recorded):
        return {
            "status": "unknown",
            "reason": "receipt carries no source_revision.commit",
            "covered_path_count": len(covered),
        }

    # A recorded revision that is not an ancestor of HEAD (rebase, or a receipt
    # carried over from another branch) makes the range meaningless. Say so.
    code, _ = _run(["git", "merge-base", "--is-ancestor", recorded, "HEAD"])
    if code != 0:
        return {
            "status": "unknown",
            "reason": f"recorded revision {recorded[:8]} is not an ancestor of HEAD",
            "covered_path_count": len(covered),
            "recorded_revision": recorded,
        }

    code, out = _run(
        ["git", "--literal-pathspecs", "log", "--oneline", f"{recorded}..HEAD", "--", *covered], timeout=60
    )
    if code != 0:
        return {
            "status": "unknown",
            "reason": "git log over the covered paths failed",
            "covered_path_count": len(covered),
            "recorded_revision": recorded,
        }

    commits = [line for line in out.splitlines() if line.strip()]
    if not commits:
        code, changed = _run(
            ["git", "--no-optional-locks", "--literal-pathspecs", "status",
             "--porcelain", "--untracked-files=all", "--", *covered], timeout=60
        )
        if code or any(not (REPO / p).exists() for p in covered):
            return {"status": "unknown", "reason": "covered sources unavailable",
                    "recorded_revision": recorded, "covered_path_count": len(covered)}
        if changed:
            return {"status": "drifted", "reason": "covered inputs differ from HEAD",
                    "recorded_revision": recorded, "covered_path_count": len(covered),
                    "dirty_covered_paths": changed.splitlines()[:10]}
        return {
            "status": "clean",
            "covered_path_count": len(covered),
            "recorded_revision": recorded,
        }
    return {
        "status": "drifted",
        "reason": f"{len(commits)} commit(s) touched covered code since the receipt",
        "covered_path_count": len(covered),
        "recorded_revision": recorded,
        "commits": commits[:10],
    }


def environment_drift(manifest: dict, current: dict) -> dict:
    """Has the receipt's environment moved *materially* since it was written?

    Compares the material projection (see MATERIAL_FIELD_RULES), not the raw
    fingerprint. A change confined to advisory precision -- a nightly build id,
    a distro kernel ABI bump -- is reported under `advisory_drift` and does not
    force staleness, because on an unpinned nightly that fires daily on every
    claim and so distinguishes nothing.
    """
    recorded = (manifest.get("outputs") or {}).get("environment_fingerprint")
    if not recorded:
        return {
            "status": "unknown",
            "reason": (
                "receipt predates environment fingerprinting; re-emit it to make "
                "environment drift computable"
            ),
        }

    # Fast path: byte-identical environment. Nothing to project or explain.
    if recorded.get("digest") == current["digest"]:
        return {"status": "clean", "digest": current["digest"]}

    recorded_fields = recorded.get("fields") or {}
    if not recorded_fields:
        # A digest with no fields cannot be projected, so material and advisory
        # change are indistinguishable. Stay with the conservative verdict
        # rather than guessing which one this was.
        return {
            "status": "drifted",
            "reason": (
                "receipt records an environment digest but no fields, so material "
                "drift cannot be separated from advisory drift"
            ),
            "recorded_digest": recorded.get("digest"),
            "current_digest": current["digest"],
        }

    recorded_material = material_projection(recorded_fields)
    current_material = material_projection(current["fields"])

    # Union of keys: a field present on one side and absent on the other is a
    # change, and iterating only `current` would miss a dropped field.
    keys = sorted(set(recorded_material) | set(current_material))

    changed_material = {
        key: {
            "recorded": recorded_fields.get(key),
            "current": current["fields"].get(key),
            "compared_as": MATERIAL_FIELD_RULES.get(key, "verbatim"),
            "recorded_material": recorded_material.get(key),
            "current_material": current_material.get(key),
        }
        for key in keys
        if recorded_material.get(key) != current_material.get(key)
    }

    advisory = {
        key: {"recorded": recorded_fields.get(key), "current": current["fields"].get(key)}
        for key in keys
        if key not in changed_material and recorded_fields.get(key) != current["fields"].get(key)
    }

    if changed_material:
        return {
            "status": "drifted",
            "reason": (
                f"{len(changed_material)} material environment field(s) changed "
                "since the receipt"
            ),
            "changed_fields": changed_material,
            "advisory_drift": advisory,
        }

    # Material identity held. Say precisely that, not "the environment is
    # identical" -- it demonstrably is not, and the difference is recorded.
    return {
        "status": "clean",
        "digest": current["digest"],
        "material_digest": material_digest(current["fields"]),
        "reason": (
            f"{len(advisory)} environment field(s) changed below material "
            "precision (build id / kernel ABI); the time backstop covers this class"
        ),
        "advisory_drift": advisory,
    }


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sealed_hash(record: dict) -> str:
    payload = {k: v for k, v in record.items() if k != "schema_hash"}
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())


def deterministic_profile(policy: dict) -> bool:
    """The two lock formats must agree where their declarations overlap."""
    if not isinstance(policy, dict):
        return False
    flags = ("allow_network", "allow_wall_clock", "allow_randomness")
    skew = policy.get("max_clock_skew_seconds", 0)
    if (policy.get("reproducible_builds", True) is not True
            or policy.get("mode", "strict") != "strict"
            or type(skew) is not int or skew != 0
            or any(policy.get(k, False) is not False for k in flags)):
        return False
    return policy.get("mode") == "strict" or all(k in policy for k in flags)


def primary_fingerprint(path: str, covered: list[str]) -> dict:
    """Use one byte boundary for receipt emission, drift and neutral replay."""
    if (not path or Path(path).is_absolute() or ".." in Path(path).parts
            or path.rstrip("/") not in {p.rstrip("/") for p in covered}):
        raise ValueError("unrelated lock input")
    source = REPO / path
    if not source.resolve().is_relative_to(REPO):
        raise ValueError("primary artifact outside repository")
    if source.is_file():
        data = source.read_bytes()
        return {"hash": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    entries = []
    size = 0
    for member in sorted(source.rglob("*")):
        if member.is_symlink():
            raise ValueError("symlink in primary source directory")
        if member.is_file():
            data = member.read_bytes()
            entries.append((member.relative_to(source).as_posix(), sha256(data)))
            size += len(data)
    if not entries:
        raise ValueError("missing or empty primary source directory")
    encoded = json.dumps(entries, separators=(",", ":")).encode()
    return {"hash": hashlib.sha256(encoded).hexdigest(), "size_bytes": size,
            "hash_format": "sorted-relative-path-sha256-json"}


def check_claim_lock(lock: dict, claim: dict) -> None:
    """Select the recipe from the claim, never from the presence of passed_tests."""
    cid = claim["claim_id"]
    command = claim["verification_command"]
    expected = lock["expected_outputs"]
    covered = lock["inputs"]["source_files"]
    replay = lock["replay"]
    if (lock["schema_version"] != "frankenengine.reproducibility.lock.v1"
            or not deterministic_profile(lock["determinism"])
            or lock["schema_hash"] != sealed_hash(lock)
            or not re.fullmatch(r"[0-9a-f]{40}", lock["source_commit"])
            or expected["claim_id"] != cid
            or lock["commands"]["verification"] != command
            or not isinstance(covered, list)
            or not required_paths(cid, command).issubset(covered)):
        raise ValueError("unverified claim lock, recipe or source coverage")
    if (type(expected["exit_code"]) is not int or expected["exit_code"] != 0
            or expected["verification_success"] is not True):
        raise ValueError("claim lock must expect successful verification")
    # These are fixed by the neutral runner for every claim step.
    env = replay["environment_vars"]
    if (replay["working_directory"] != "." or env["CARGO_INCREMENTAL"] != "0"
            or env["RUSTFLAGS"] != "-Clinker-features=-lld"):
        raise ValueError("claim lock conflicts with the replay environment")
    if cid in INTEGRATION_TARGETS:
        sequence, selected = integration_recipe(cid, command)
        validate_selection(cid, expected.get("passed_tests"), selected)
    else:
        if "passed_tests" in expected:
            raise ValueError("script lock cannot declare Cargo test results")
        sequence = script_recipe(cid, command)
    if replay["command_sequence"] != sequence:
        raise ValueError("replay sequence differs from the declared recipe")
    primary = lock["inputs"]["primary_artifact"]
    actual = primary_fingerprint(primary["path"], covered)
    if any(primary.get(k) != actual.get(k) for k in ("hash", "size_bytes", "hash_format")):
        raise ValueError("primary artifact fingerprint mismatch")


def check_replay_inputs(lock: dict, binary: Path | None = None) -> None:
    """A neutral replay may use a later checkout only if its inputs did not move."""
    cid = lock["expected_outputs"]["claim_id"]
    claim, = observed_claims({cid})
    check_claim_lock(lock, claim)
    recorded = {"source_revision": {"commit": lock["source_commit"]}, "inputs": lock["inputs"]}
    if source_drift(recorded)["status"] != "clean":
        raise ValueError("unverified script recipe, lock or covered source")
    if cid == "FE-CLAIM-007" and (binary is None or sha256(binary.read_bytes()) != lock["inputs"]["frankenctl_sha256"]):
        raise ValueError("supply the recorded FRANKENCTL_BIN for the workflow replay")


def check_receipt(claim: dict, raw: bytes, lock_bytes: bytes, current: dict) -> dict:
    """Evaluate the exact bytes selected by the matrix, including historical copies."""
    manifest = json.loads(raw)
    if manifest["schema_version"] != "frankenengine.reproducibility.manifest.v1":
        raise ValueError("unsupported receipt schema")
    cid = claim["claim_id"]
    outputs = manifest["outputs"]
    if (manifest["claim"]["id"] != cid or manifest["claim"]["state"] != "observed"
            or manifest["schema_hash"] != sealed_hash(manifest)
            or outputs["verification_result"] != "passed"
            or type(outputs["exit_code"]) is not int or outputs["exit_code"] != 0):
        raise ValueError("receipt identity, result or seal mismatch")
    src = source_drift(manifest, claim)
    env = environment_drift(manifest, current)
    fingerprint = outputs.get("environment_fingerprint") or {}
    fields = fingerprint.get("fields") or {}
    if (fingerprint.get("schema_version") != ENVIRONMENT_FINGERPRINT_SCHEMA
            or any(not current["fields"].get(k) or not fields.get(k) for k in MATERIAL_FIELD_RULES)
            or fingerprint.get("digest") != sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode())
            or fingerprint.get("material_digest") != material_digest(fields)):
        env = {"status": "unknown", "reason": "incomplete or inconsistent environment fingerprint"}
    lock = json.loads(lock_bytes)
    problem = test_binding_error(claim, manifest, lock_bytes)
    if problem:
        src["test_selection_error"] = problem
    elif (lock.get("schema_version") != "frankenengine.reproducibility.lock.v1"
          or lock.get("manifest_id") != manifest["manifest_id"]
          or lock.get("source_commit") != manifest["source_revision"]["commit"]
          or lock["inputs"].get("source_files") != manifest["inputs"]["source_files"]
          or outputs.get("repro_lock_sha256") != sha256(lock_bytes)):
        problem = "repro.lock is not bound to this receipt, recipe and revision"
    elif cid not in INTEGRATION_TARGETS:
        recipe = script_recipe(cid, claim["verification_command"])
        if (recipe != script_recipe(cid, outputs["verification_command"])
                or (cid == "FE-CLAIM-007" and not re.fullmatch("sha256:[0-9a-f]{64}", lock["inputs"].get("frankenctl_sha256", "")))):
            problem = "executed script or covered paths differ from the replay recipe"
    if not problem:
        try:
            check_claim_lock(lock, claim)
        except (ValueError, KeyError, TypeError, OSError, AttributeError) as error:
            problem = f"invalid claim lock: {error}"
    if problem:
        src["reason"] = "; ".join(filter(None, [src.get("reason"), problem]))
        src["status"] = "drifted"
    statuses = {src["status"], env["status"]}
    verdict = "drifted" if "drifted" in statuses else "unknown" if "unknown" in statuses else "clean"
    return {"source_drift": src, "environment_drift": env, "verdict": verdict}


def evaluate_claim(claim: dict, current: dict) -> dict:
    row = {k: claim.get(k) for k in ("claim_id", "freshness_tier", "owning_bead")}
    try:
        # Same path semantics as the gate, which runs at the repository root.
        base = REPO / claim["artifact_path"]
        raw = (base / "manifest.json").read_bytes()
        lock = (base / "repro.lock").read_bytes()
        row.update(manifest_sha256=sha256(raw), lock_sha256=sha256(lock))
        row.update(check_receipt(claim, raw, lock, current))
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        unknown = {"status": "unknown", "reason": f"unverifiable receipt: {error}"}
        row.update(source_drift=unknown, environment_drift=unknown, verdict="unknown")
    return row


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compute ADR-0012 §1 source and environment drift per OBSERVED claim."
    )
    parser.add_argument("--json", dest="json_path", default="", help="write the report here")
    parser.add_argument("--matrix", type=Path, default=MATRIX, help="matrix used by the caller")
    parser.add_argument("--only", default="", help="comma-separated claim ids")
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="exit 1 when any claim has drifted (ADR-0012 §4 release mode)",
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    only = {s.strip() for s in args.only.split(",") if s.strip()}

    try:
        raw = args.matrix.read_bytes()
        claims = observed_claims(only, raw)
        if args.fail_on_drift and not claims:
            raise ValueError("no observed claims to verify")
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
        print(f"error: could not read the matrix: {exc}", file=sys.stderr)
        return 2

    code, revision = _run(["git", "rev-parse", "--verify", "HEAD"])
    current = environment_fingerprint()
    results = [evaluate_claim(claim, current) for claim in claims]
    if (code or not re.fullmatch(r"[a-f0-9]{40}", revision)
            or _run(["git", "rev-parse", "--verify", "HEAD"]) != (0, revision)
            or args.matrix.read_bytes() != raw):
        print("error: verification revision or matrix unavailable or changed", file=sys.stderr)
        return 2

    counts: dict[str, int] = {}
    for result in results:
        counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1

    # Claims whose environment moved, but only below material precision. Counted
    # separately so the ADR-0012 §5.3 demotion is auditable: "we saw N
    # environments move and deliberately did not call them stale" is a
    # reviewable statement; silence is not.
    advisory_only = sum(
        1
        for result in results
        if (result.get("environment_drift") or {}).get("advisory_drift")
        and (result.get("environment_drift") or {}).get("status") == "clean"
    )

    report = {
        "schema_version": "franken-engine.evidence-drift-report.v1",
        "owning_bead": "bd-performance-conformance-bridge-tu32j.20.18",
        "adr": "docs/adr/ADR-0012-evidence-freshness-model.md",
        "current_environment": current,
        "revision": revision,
        "matrix_sha256": sha256(raw),
        "summary": {
            "observed_total": len(results),
            "clean": counts.get("clean", 0),
            "drifted": counts.get("drifted", 0),
            "unknown": counts.get("unknown", 0),
            "environment_advisory_only": advisory_only,
        },
        "results": results,
    }

    if args.json_path:
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        encoded = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        out.write_bytes(encoded)
        if not args.quiet:
            print(f"drift_sha256={sha256(encoded)} revision={revision}")

    if not args.quiet:
        summary = report["summary"]
        print(
            f"evidence_drift=observed_total={summary['observed_total']} "
            f"clean={summary['clean']} drifted={summary['drifted']} "
            f"unknown={summary['unknown']} "
            f"env_advisory_only={summary['environment_advisory_only']} "
            f"env_digest={current['digest'][:19]}"
        )
        for result in results:
            env = result.get("environment_drift") or {}
            parts = []
            if result["source_drift"]["status"] != "clean":
                parts.append(f"source={result['source_drift']['status']}")
            if env.get("status") != "clean":
                parts.append(f"env={env.get('status')}")
            elif env.get("advisory_drift"):
                # Not stale, but not silent either.
                parts.append(f"env=advisory({len(env['advisory_drift'])})")
            if not parts:
                continue
            print(f"  {result['claim_id']}: {' '.join(parts)}", file=sys.stderr)

    return 1 if args.fail_on_drift and counts.get("clean", 0) != len(results) else 0


if __name__ == "__main__":
    sys.exit(main())
