"""Receipt and neutral-verifier regressions with isolated libtest transcripts.

The transcripts exercise parsing and binding only. No checked-in evidence or
Cargo result is produced by these tests.
"""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts import reemit_evidence_receipts as refresh
from scripts import check_evidence_drift as drift


ROOT = Path(__file__).resolve().parents[2]
CLAIMS = {c["claim_id"]: c for c in refresh.observed_claims()}
REPLAY = "FE-CLAIM-013"
TARGET = "deterministic_replay_integration"
FILTER = "frankenctl_compile_and_run_artifacts_are_deterministic_with_fixed_inputs"


def transcript(target, name, count=1):
    return (f"     Running tests/{target}.rs (target/debug/deps/{target}-123)\n"
            f"running {count} tests\ntest {name} ... ok\n"
            f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n")


class Selection(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="selection "))
        self.lock_path = self.dir / "repro.lock"
        self.revision = refresh.head_commit()

    def bind(self, cid, output):
        directory = drift.EVIDENCE_DIR / cid
        receipt = json.loads((directory / "manifest.json").read_bytes())
        lock = json.loads((directory / "repro.lock").read_bytes())
        raw = CLAIMS[cid]["verification_command"]
        command = refresh.substitute(raw, True, self.revision)
        data = refresh.bind_tests(receipt, lock, cid, raw, command, self.revision, output,
                                  "2026-12-12T00:00:00Z")
        receipt["source_revision"]["commit"] = self.revision
        receipt["outputs"]["verification_command"] = command
        self.lock_path.write_bytes(data)
        return receipt, lock

    def test_declared_commands_and_all_four_neutral_plans(self):
        for cid, claim in CLAIMS.items():
            raw = claim["verification_command"]
            for remote in (True, False):
                executed = refresh.substitute(raw, remote, self.revision)
                self.assertEqual(refresh.verification_programs(raw, remote),
                                 [argv[0] for argv, _ in refresh.command_steps(executed)])
                if cid in drift.INTEGRATION_TARGETS:
                    self.assertEqual(drift.integration_recipe(cid, raw), drift.integration_recipe(cid, executed))
        for cid, targets in drift.INTEGRATION_TARGETS.items():
            with self.subTest(claim=cid):
                receipt, lock = self.bind(cid, "".join(transcript(t, FILTER if cid == REPLAY else "unit")
                                                      for t in sorted(targets)))
                self.assertIsNone(drift.test_binding_error(CLAIMS[cid], receipt, self.lock_path))
                report = self.dir / (cid + ".json")
                proc = subprocess.run([ROOT / "scripts/third_party_repro_lock_verifier.sh", "--plan-only",
                                       "--lock", self.lock_path, "--report", report],
                                      capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(report.read_bytes())["verdict"], "planned")
                self.assertEqual(lock["source_commit"], self.revision)

    def test_zero_missing_wrong_or_partial_cannot_earn_credit(self):
        valid = transcript(TARGET, FILTER)
        self.assertEqual(refresh.passing_tests(REPLAY, valid, FILTER), {TARGET: [FILTER]})
        for bad in ["", "test result: ok. 0 passed; 0 failed;", transcript(TARGET, FILTER, 0),
                    valid + valid, valid.replace(FILTER, FILTER + "_renamed"), valid.replace("ok.", "FAILED."),
                    valid.replace(TARGET, "different_target"), valid.replace("1 passed", "2 passed")]:
            with self.subTest(result=bad), self.assertRaises(ValueError):
                self.bind(REPLAY, bad)
        with self.assertRaises(ValueError):
            self.bind("FE-CLAIM-003", valid)

    def test_lock_or_metadata_drift(self):
        manifest, lock = self.bind(REPLAY, transcript(TARGET, FILTER))
        claim = CLAIMS[REPLAY]
        self.assertIn("crates/franken-engine/src/baseline_interpreter", manifest["inputs"]["source_files"])
        self.assertNotIn("README.md", manifest["inputs"]["source_files"])
        for mutation in ("wrong-feature", "missing", "future", "old-schema", "uncovered", "empty"):
            altered = copy.deepcopy(manifest)
            outputs = altered["outputs"]
            if mutation == "wrong-feature":
                outputs["verification_command"] += " --features governance-surfaces"
            elif mutation == "missing":
                outputs.pop("test_selection")
            elif mutation == "future":
                outputs["test_selection"]["schema_version"] = "v999"
            elif mutation == "old-schema":
                altered["schema_version"] = "v0"
            elif mutation == "uncovered":
                altered["inputs"]["source_files"] = ["scripts/run_replay_coverage_metric_gate.sh"]
            else:
                outputs["test_selection"]["passed"][TARGET] = []
            self.assertTrue(drift.test_binding_error(claim, altered, self.lock_path), mutation)
        self.lock_path.rename(self.dir / "saved")
        self.assertTrue(drift.test_binding_error(claim, manifest, self.lock_path))
        for key in ("source_commit", "schema_version", "manifest_id", "replay"):
            changed = copy.deepcopy(lock)
            changed[key] = {"command_sequence": ["cargo test"]} if key == "replay" else "other"
            raw = json.dumps(changed).encode()
            self.lock_path.write_bytes(raw)
            manifest["outputs"]["test_selection"]["lock_sha256"] = hashlib.sha256(raw).hexdigest()
            self.assertTrue(drift.test_binding_error(claim, manifest, self.lock_path))

    def test_literal_execution_and_real_gate(self):
        with self.assertRaises(ValueError):
            list(refresh.command_steps("cargo test && unexpected-command"))
        raw = "./scripts/run_replay_coverage_metric_gate.sh ci"
        code, tail, _, text = refresh.run_command(raw, 45, raw=raw, use_rch=True, commit=self.revision)
        self.assertEqual(code, 0, tail)
        self.assertEqual(text.count("replay_coverage_proof_manifest="), 2)
        self.assertIn("trust snapshot digest does not match", text)
        code, tail, _, _ = refresh.run_command(raw, 10, raw="cargo test", use_rch=False)
        self.assertEqual(code, 126)
        self.assertIn("executable sequence differs", tail)
