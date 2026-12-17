"""Exercise the actual sandbox producer, replay command and published metric."""

import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from scripts.replay_coverage import snapshot_pin


ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts/run_replay_coverage_metric_gate.sh"
RELEASE = ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target") / "release/frankenctl"
BINARY = Path(os.environ.get("FRANKENCTL_BIN") or RELEASE).resolve()
FIXTURE = ROOT / "crates/franken-engine/tests/fixtures/replay_coverage_metric_input_v1.json"
ALLOW = "allow-extension-read"
DENY = "deny-ambient-write"
ESCALATE = "escalate-high-risk-signal"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fresh():
    base = ROOT / "artifacts/replay_coverage_metric"
    base.mkdir(exist_ok=True, parents=True)
    return Path(tempfile.mkdtemp(dir=base, prefix="probe with spaces "))


def run_gate(mode, inventory=None, pin="", *, target=None):
    out = fresh()
    env = os.environ.copy()
    env.update(REPLAY_COVERAGE_METRIC_RUN_DIR=str(out),
               REPLAY_COVERAGE_INVENTORY_SHA256=pin)
    if target is None:
        env["FRANKENCTL_BIN"] = str(BINARY)
    else:
        env.pop("FRANKENCTL_BIN", None)
        env["CARGO_TARGET_DIR"] = str(target)
    argv = [GATE, mode]
    if inventory:
        argv.append(inventory)
    proc = subprocess.run(
        argv, cwd=ROOT, text=True, capture_output=True, timeout=60, env=env,
    )
    return out, proc


class Coverage(unittest.TestCase):
    def capture(self, *, target=None):
        out, proc = run_gate("ci", target=target)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.check_report(out / "pass", set())
        self.check_report(out / "fail_closed", {ALLOW})
        selected = BINARY if target is None else target / "release/frankenctl"
        for variant in ("pass", "fail_closed"):
            command = (out / variant / "commands.txt").read_text().splitlines()[0]
            self.assertEqual(shlex.split(command)[0], f"FRANKENCTL_BIN={selected}")
        bad = json.loads((out / "fail_closed/events.jsonl").read_text().splitlines()[0])
        self.assertEqual(bad["reason"], "strict_replay_failed")
        self.assertEqual(bad["exit_code"], 2)
        inventory = out / "live/inventory.json"
        self.assertIn("replay_coverage_inventory_sha256=" + digest(inventory), proc.stdout)
        return inventory

    def check_report(self, out, missing):
        report = json.loads((out / "metric_report.json").read_bytes())
        count = 3 - len(missing)
        self.assertEqual(report["total_security_critical_decisions"], 3)
        self.assertEqual(report["replay_backed_security_critical_decisions"], count)
        self.assertEqual(report["coverage_millionths"], count * 1000000 // 3)
        self.assertEqual(set(report["uncovered_decision_ids"]), missing)
        self.assertEqual(report["decision"], "fail" if missing else "pass")
        self.assertEqual(len(report["events"]), 3)
        for event in report["events"]:
            self.assertEqual(event["coverage_numerator"], count)
            self.assertEqual(event["coverage_denominator"], 3)
            self.assertEqual(event["replay_verified"], event["decision_id"] not in missing)

    def verify(self, inventory, missing, pin=None):
        out, proc = run_gate("pass", inventory, digest(inventory) if pin is None else pin)
        self.assertEqual(proc.returncode, int(bool(missing)), proc.stdout + proc.stderr)
        self.check_report(out, missing)
        return json.loads((out / "metric_report.json").read_bytes())["events"]

    def test_old_fixture_cannot_certify_itself(self):
        self.verify(FIXTURE, {ALLOW, DENY, ESCALATE})

    def test_pinned_inventory_with_ambiguous_json_has_no_coverage(self):
        inv = self.capture()
        original = inv.read_text()
        for field in ("decisions", "decision_kind"):
            with self.subTest(field=field):
                variant = inv.with_name(f"ambiguous-{field}.json")
                # Last-key-wins parsers see exactly the original inventory.
                key = json.dumps(field) + ":"
                self.assertIn(key, original)
                variant.write_text(original.replace(key, key + " null, " + key, 1))
                events = self.verify(variant, {ALLOW, DENY, ESCALATE})
                self.assertEqual({e["reason"] for e in events}, {"duplicate_json_key"})

    def test_authenticated_denial_with_extra_authority_is_a_different_case(self):
        inv = self.capture()
        data = json.loads(inv.read_bytes())
        row = next(r for r in data["decisions"] if r["decision_id"] == DENY)
        work = inv.parent / DENY
        manifest = json.loads((work / "manifest.json").read_bytes())
        manifest["tool_grants"].append({"tool_name": "fs_read", "capability_tag": "fs_read"})
        (work / "broader.json").write_text(json.dumps(manifest))
        for role in ("trace", "trust", "report"):
            (work / f"{role}.json").rename(work / f"original-{role}.json")
        # Produce a genuine signature and report for the same denied write.
        proc = subprocess.run(
            [BINARY, "agent-sandbox", "--manifest", "broader.json", "--input", "in.js",
             "--out", "trace.json", "--emit-evidence-trust", "trust.json"],
            cwd=work, capture_output=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertFalse((work / "second.txt").exists())
        pin = snapshot_pin(json.loads((work / "trust.json").read_bytes()))
        replay = subprocess.check_output(
            [BINARY, "replay", "run", "--trace", "trace.json", "--mode", "strict",
             "--trust-snapshot", "trust.json", "--expected-trust-digest", pin],
            cwd=work, timeout=30,
        )
        report = json.loads(replay)
        self.assertTrue(report["evidence_authenticated"])
        self.assertTrue(report["failed_execution_content_match"])
        (work / "report.json").write_bytes(replay)
        row["replay_command"] = row["replay_command"].replace(row["trust_digest"], pin)
        row["trust_digest"] = pin
        row["actual_hash"] = row["expected_hash"] = "sha256:" + digest(work / "trace.json")
        row["trust_hash"] = "sha256:" + digest(work / "trust.json")
        row["replay_report_hash"] = "sha256:" + digest(work / "report.json")
        variant = inv.with_name("broader.json")
        variant.write_text(json.dumps(data))
        events = self.verify(variant, {DENY})
        self.assertEqual(events[1]["reason"], "sandbox_authority_mismatch")

    def test_imported_bytes_on_success_and_terminal_replay(self):
        for ext in ("cjs", "mjs"):
            for terminal in (False, True):
                with self.subTest(ext=ext, terminal=terminal):
                    work = fresh()
                    main, middle, leaf = (work / f"{stem}.{ext}" for stem in ("main", "middle", "leaf"))
                    if ext == "cjs":
                        source = "const a=require('./middle.cjs');console.log(a.answer);"
                        middle.write_text("module.exports=require('./leaf.cjs');")
                        leaf.write_text("module.exports={answer:42};")
                    else:
                        source = "import {answer} from './middle.mjs';console.log(answer);"
                        middle.write_text("import {value} from './leaf.mjs';export const answer=value;")
                        leaf.write_text("export const value=42;")
                    if terminal:
                        source += "const fs=require('fs');fs.writeFileSync('blocked.txt','hi');"
                    main.write_text(source)
                    proc = subprocess.run(
                        [BINARY, "run", "--input", main, "--extension-id", "nested",
                         "--out", "signed.json", "--emit-evidence-trust", "public.json"],
                        cwd=work, text=True, capture_output=True, timeout=30,
                    )
                    self.assertEqual(proc.returncode, 2 if terminal else 0, proc.stderr)
                    signed = json.loads((work / "signed.json").read_bytes())
                    inputs = signed["replay_input"]
                    if terminal:
                        self.assertEqual(signed["classification"], "capability_denied")
                        inputs = inputs["execution"]
                    self.assertEqual(inputs["imported_module_hashes"],
                                     {p.name: digest(p) for p in (middle, leaf)})
                    pin = snapshot_pin(json.loads((work / "public.json").read_bytes()))
                    argv = [BINARY, "replay", "run", "--trace", "signed.json", "--mode", "strict",
                            "--trust-snapshot", "public.json", "--expected-trust-digest", pin]
                    for step in ("restart", "unrelated", "changed", "missing"):
                        if step == "unrelated":
                            (work / f"unused.{ext}").write_text("throw 1;")
                        elif step == "changed":
                            with leaf.open("a") as out:
                                out.write("\n// still 42\n")
                        elif step == "missing":
                            leaf.rename(leaf.with_suffix(".missing"))
                        result = subprocess.run(argv, cwd=work, text=True, capture_output=True, timeout=30)
                        self.assertFalse((work / "blocked.txt").exists())
                        if step in ("restart", "unrelated"):
                            self.assertEqual(result.returncode, 0, result.stderr)
                            report = json.loads(result.stdout)
                            self.assertTrue(report["evidence_authenticated"])
                            self.assertTrue(report["decisions_match"])
                            self.assertEqual(report["replay_kind"], "reexecution")
                        else:
                            self.assertEqual(result.returncode, 2, result.stderr)
                            self.assertIn("content mismatch" if step == "changed" else "was not consumed",
                                          result.stderr)
                            self.assertIn(leaf.name, result.stderr)

    def test_rehashed_effect_and_unrelated_report_are_rejected(self):
        inv = self.capture()
        data = json.loads(inv.read_bytes())
        trace = inv.parent / ALLOW / "trace.json"
        changed = json.loads(trace.read_bytes())
        changed["replay"]["replay_input"]["host_effect_transcript"] *= 2
        trace.write_text(json.dumps(changed))
        data["decisions"][0].update(expected_hash="sha256:" + digest(trace),
                                    actual_hash="sha256:" + digest(trace))
        report = inv.parent / DENY / "report.json"
        report.write_bytes((inv.parent / ESCALATE / "report.json").read_bytes())
        data["decisions"][1]["replay_report_hash"] = "sha256:" + digest(report)
        changed = inv.with_name("rehashed.json")
        changed.write_text(json.dumps(data))
        events = self.verify(changed, {ALLOW, DENY})
        self.assertEqual(events[0]["reason"], "read_not_observed")
        self.assertEqual(events[1]["reason"], "reexecution_report_mismatch")

    def test_restart_and_changed_bytes(self):
        target = fresh()
        (target / "release").mkdir()
        (target / "release/frankenctl").symlink_to(BINARY)
        inv = self.capture(target=target)
        self.verify(inv, set())
        self.verify(inv, {ALLOW, DENY, ESCALATE}, "")
        self.verify(inv, {ALLOW, DENY, ESCALATE}, "0" * 64)
        self.assertFalse((inv.parent / DENY / "second.txt").exists())
        trace = inv.parent / ALLOW / "trace.json"
        with trace.open("ab") as dest:
            dest.write(b" ")
        self.assertEqual(self.verify(inv, {ALLOW})[0]["reason"], "trace_hash_mismatch")
        report = inv.parent / DENY / "report.json"
        report.rename(report.with_suffix(".original"))
        self.assertEqual(self.verify(inv, {ALLOW, DENY})[1]["reason"], "missing_report")
        report.write_bytes((inv.parent / ESCALATE / "report.json").read_bytes())
        self.assertEqual(self.verify(inv, {ALLOW, DENY})[1]["reason"], "report_hash_mismatch")
        trust = inv.parent / ESCALATE / "trust.json"
        snapshot = json.loads(trust.read_bytes())
        snapshot["current_epoch"] += 1
        trust.write_text(json.dumps(snapshot))
        self.verify(inv, {ALLOW, DENY, ESCALATE})

    def test_even_pinned_metadata_must_match_execution(self):
        inv = self.capture()
        for index, (field, value) in enumerate([
            ("replay_mode", "validate"), ("replay_command", None),
            ("replay_command", "touch SHOULD_NEVER_RUN"), ("decision_kind", "deny"),
            ("replay_verified", False), ("trace_id", "unrelated"),
            ("trust_digest", "0" * 64), ("evidence_commit_hash", "old"),
        ]):
            with self.subTest(field=field):
                data = json.loads(inv.read_bytes())
                first = data["decisions"][0]
                if value is None:
                    first.pop(field)
                else:
                    first[field] = value
                changed = inv.with_name(f"changed-{index}.json")
                changed.write_text(json.dumps(data))
                self.verify(changed, {ALLOW})
        self.assertFalse((ROOT / "SHOULD_NEVER_RUN").exists())
        for variant in ["duplicate", "omitted", "stale"]:
            data = json.loads(inv.read_bytes())
            if variant == "duplicate":
                data["decisions"].append(data["decisions"][0])
            elif variant == "omitted":
                data["decisions"].pop()
            else:
                data["code_revision"] = "old"
            changed = inv.with_name(variant + ".json")
            changed.write_text(json.dumps(data))
            self.verify(changed, {ALLOW, DENY, ESCALATE})
