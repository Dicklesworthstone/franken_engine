"""Capture and re-execute the three sandbox decisions counted by the proof gate."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time


SCENARIOS = "security_critical_allow_deny_escalate_v1"
# The inventory being evaluated must never choose the denominator or executable.
CASES = {
    "allow-extension-read": ("allow", 0, "const fs=require('fs');console.log(fs.readFileSync('message.txt','utf8'));"),
    "deny-ambient-write": ("deny", 2, "const fs=require('fs');fs.writeFileSync('second.txt','deny');"),
    "escalate-high-risk-signal": ("escalate", 3, "const obj={constructor:1};for(let i=0;i<80;i++){obj.constructor;}console.log(42);"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate_json_key")
    return fields


def snapshot_pin(snapshot):
    # Same domain and length framing as EvidenceTrustSnapshot::digest. The
    # trusted producer emits this snapshot separately from the replay input.
    payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode()
    domain = b"franken-engine.evidence-trust-snapshot.v1"
    return sha256(domain + len(payload).to_bytes(8, "big") + payload).hexdigest()


def case_manifest(name, directory):
    # Include the serialized defaults so verification can compare the entire
    # recorded manifest without trusting the producer's loose input files.
    kind = CASES[name][0]
    grants = ["builtin"]
    manifest = {
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": name,
        "trust_level": "suspicious" if kind == "escalate" else "trusted",
        "denied_capability_tags": [],
        "acknowledge_unfiltered_network": False,
    }
    if kind == "allow":
        grants.append("fs_read")
        manifest["host_io_root"] = str(directory)
    manifest["tool_grants"] = [{"tool_name": g, "capability_tag": g} for g in grants]
    return manifest


def capture(binary, directory, name):
    kind, expected_exit, source = CASES[name]
    directory.mkdir()
    if kind == "allow":
        (directory / "message.txt").write_bytes(b"hello")
    (directory / "manifest.json").write_text(json.dumps(case_manifest(name, directory)))
    (directory / "in.js").write_text(source)
    proc = subprocess.run(
        [binary, "agent-sandbox", "--manifest", "manifest.json", "--input", "in.js",
         "--out", "trace.json", "--emit-evidence-trust", "trust.json"],
        cwd=directory, stdout=subprocess.PIPE, timeout=30,
    )
    require(proc.returncode == expected_exit, f"{name}: sandbox exit {proc.returncode}")
    require(not (directory / "second.txt").exists(), "unexpected_host_write")


def check_outcome(trace, name, epoch, directory):
    kind, _, source = CASES[name]
    run = trace if kind == "deny" else trace["replay"]
    chain = run["committed_evidence_chain" if kind == "deny" else "evidence_chain_artifact"]
    # Guardplane hook entries follow the primary decision in successful runs.
    entry, = (e for e in chain["entries"] if kind == "deny" or e["decision_id"] == run["decision_id"])
    info = entry["metadata"]
    action = entry["chosen_action"]["action_name"]
    inputs = run["replay_input"]
    manifest = case_manifest(name, directory)
    require(json.dumps(inputs["agent_sandbox_manifest"], sort_keys=True)
            == json.dumps(manifest, sort_keys=True)
            and inputs["parse_goal"] == "script"
            and sorted(inputs["capabilities"]) == sorted(g["capability_tag"] for g in manifest["tool_grants"]),
            "sandbox_authority_mismatch")
    require(inputs["extension_id"] == name == info["extension_id"]
            and inputs["source"] == source
            and run["trace_id"] == entry["trace_id"] and inputs["policy_id"] == entry["policy_id"]
            and inputs["policy_epoch"] == entry["epoch_id"] == epoch, "decision_identity_mismatch")
    if kind == "allow":
        require(action == run["containment_action"] == "allow"
                and inputs["host_effect_transcript"] == [
                    [{"kind": "fs_read", "path": "message.txt"},
                     {"Ok": {"kind": "fs_read", "bytes": list(b"hello")}}]
                ], "read_not_observed")
    elif kind == "deny":
        require(action == "terminate" and trace["classification"] == "capability_denied"
                and inputs["execution"]["error"]["CapabilityDenied"]["capability"]
                == info["denied_capability"] == "fs:write", "write_not_denied")
    else:
        require(action == run["containment_action"] == "sandbox"
                and info["guardplane_last_selected_action"] == "suspend", "escalation_not_observed")
    return entry


def replay(args, name, expected=None):
    start = time.monotonic_ns()
    directory = args.inventory.parent / name
    kind = CASES[name][0]
    if expected is None:
        capture(args.binary, directory, name)
    row = {
        "decision_id": name, "decision_kind": kind, "security_critical": True,
        "replay_mode": "deterministic_strict", "envelope_shape": "legacy_per_entry",
        "evidence_commit_hash": args.revision, "evidence_bead_id": "bd-rc-1212-ls9oh.1",
        "evidence_test_name": "agent-sandbox/" + name,
    }
    try:
        require(directory.is_dir() and not directory.is_symlink(), "missing_case")
        artifacts = {}
        for role, field in (("trace", "expected_hash"), ("trust", "trust_hash"),
                            ("report", "replay_report_hash")):
            path = directory / (role + ".json")
            row["replay_" + role + "_path"] = str(path)
            if expected is None and role == "report":
                continue
            require(path.is_file() and not path.is_symlink(), "missing_" + role)
            artifacts[role] = path.read_bytes()
            row[field] = digest(artifacts[role])
            if expected is not None:
                require(expected.get(field) == row[field], role + "_hash_mismatch")
        trust = json.loads(artifacts["trust"], object_pairs_hook=unique_fields)
        pin = snapshot_pin(trust)
        identity, = trust["identities"]
        require(trust["current_epoch"] == identity["key_provenance"]["activation_epoch"],
                "stale_key_epoch")
        trace = json.loads(artifacts["trace"], object_pairs_hook=unique_fields)
        require(trace["evidence_trust_snapshot_digest"] == pin, "producer_pin_mismatch")
        entry = check_outcome(trace, name, trust["current_epoch"], directory)
        row.update(trace_id=entry["trace_id"], signed_decision_id=entry["decision_id"],
                   policy_id=entry["policy_id"], trust_digest=pin)
        if args.negative and kind == "allow":
            pin = ("1" if pin[0] == "0" else "0") + pin[1:]
        command = [str(args.binary), "replay", "run", "--trace", "trace.json", "--mode",
                   "strict", "--trust-snapshot", "trust.json", "--expected-trust-digest", pin]
        row["replay_command"] = "(" + shlex.join(["cd", str(directory)]) + " && " + shlex.join(command) + ")"
        result = subprocess.run(command, cwd=directory, stdout=subprocess.PIPE, timeout=30)
        row["replay_exit_code"] = result.returncode
        require(result.returncode == 0, "strict_replay_failed")
        report = json.loads(result.stdout, object_pairs_hook=unique_fields)
        content = "failed_execution_content_match" if kind == "deny" else "unsigned_execution_content_match"
        require(report["mode"] == "strict" and report["replay_kind"] == "reexecution"
                and report["session_id"] == entry["trace_id"]
                and report["evidence_trust_snapshot_digest"] == pin
                and report["critical_divergences"] == report["divergence_count"] == 0
                and report["event_count"] == report["replayed_events"]
                and all(report[key] is True for key in (
                    "complete", "evidence_authenticated", "decisions_match", "ir3_hash_match",
                    "randomness_transcript_match", content)), "incomplete_reexecution")
        row["actual_hash"] = digest((directory / "trace.json").read_bytes())
        require(row["actual_hash"] == row["expected_hash"], "trace_changed_during_replay")
        require(not (directory / "second.txt").exists(), "unexpected_host_write")
        if expected is None:
            with (directory / "report.json").open("xb") as file:
                file.write(result.stdout)
        else:
            require(artifacts["report"] == result.stdout, "reexecution_report_mismatch")
        row.update(replay_report_hash=digest(result.stdout), verification_status="verified",
                   replay_verified=True)
        if expected is not None:
            elapsed = expected.get("duration_ms")
            require(type(elapsed) is int and elapsed >= 10, "invalid_duration")
            require(json.dumps(dict(row, duration_ms=elapsed), sort_keys=True)
                    == json.dumps(expected, sort_keys=True), "inventory_metadata_mismatch")
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
        if expected is None:
            raise
        row.update(verification_error=str(error), replay_verified=False, verification_status="failed")
    elapsed_ms = (time.monotonic_ns() - start) // 1_000_000
    if expected is not None:
        row["verification_duration_ms"] = elapsed_ms
        row["duration_ms"] = expected.get("duration_ms")
    else:
        row["duration_ms"] = elapsed_ms
    return row


def verified_rows(data, pin, header):
    require(pin and sha256(data).hexdigest() == pin, "inventory_pin_mismatch")
    inventory = json.loads(data, object_pairs_hook=unique_fields)
    require(isinstance(inventory, dict), "inventory_origin_mismatch")
    rows = inventory.pop("decisions", None)
    require(inventory == header, "inventory_origin_mismatch")
    require(isinstance(rows, list) and len(rows) == len(CASES)
            and all(isinstance(row, dict) and isinstance(row.get("decision_id"), str)
                    for row in rows), "inventory_case_mismatch")
    by_id = {row["decision_id"]: row for row in rows}
    require(by_id.keys() == CASES.keys(), "inventory_case_mismatch")
    return by_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("revision")
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--verify", metavar="RETAINED_SHA256")
    parser.add_argument("--negative", action="store_true")
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    args.inventory = args.inventory.absolute()
    with args.binary.open("rb") as binary:
        producer = "sha256:" + file_digest(binary, "sha256").hexdigest()
    header = dict(scenario_set=SCENARIOS, code_revision=args.revision, producer_sha256=producer)
    if args.verify is None:
        args.inventory.parent.mkdir()
        rows = [replay(args, name) for name in CASES]
        data = json.dumps(dict(header, decisions=rows), indent=2).encode()
        with args.inventory.open("xb") as output:
            output.write(data)
        print(sha256(data).hexdigest())
        return

    try:
        rows = verified_rows(args.inventory.read_bytes(), args.verify, header)
    except ValueError as error:
        # An ambiguous inventory invalidates all three cases. Preserve the
        # fixed denominator even when no individual row can be trusted.
        print(error, file=sys.stderr)
        for name, (kind, _, _) in CASES.items():
            print(json.dumps(dict(decision_id=name, decision_kind=kind, security_critical=True,
                                  replay_verified=False, verification_status="failed",
                                  verification_error=str(error))))
        return
    for name in CASES:
        print(json.dumps(replay(args, name, rows[name])))


if __name__ == "__main__":
    main()
