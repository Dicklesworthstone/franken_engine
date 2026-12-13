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
        data = refresh.bind_recipe(receipt, lock, cid, raw, command, self.revision, output,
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

    def script_pair(self, cid):
        # Isolated bytes exercising the writer and reader, never a live receipt.
        original = drift.EVIDENCE_DIR / cid
        receipt = json.loads((original / "manifest.json").read_bytes())
        lock = json.loads((original / "repro.lock").read_bytes())
        raw = CLAIMS[cid]["verification_command"]
        command = refresh.substitute(raw, True, self.revision)
        encoded = refresh.bind_recipe(receipt, lock, cid, raw, command, self.revision, "",
                                      "2026-12-12T00:00:00Z")
        receipt["outputs"]["verification_command"] = command
        receipt["outputs"]["environment_fingerprint"] = drift.environment_fingerprint()
        receipt["source_revision"]["commit"] = self.revision
        receipt["schema_hash"] = drift.sealed_hash(receipt)
        return receipt, encoded

    def test_script_pair_and_environment(self):
        cid = "FE-CLAIM-002"
        receipt, lock = self.script_pair(cid)
        current = receipt["outputs"]["environment_fingerprint"]

        def verify(record, blob=lock, environment=current):
            record["schema_hash"] = drift.sealed_hash(record)
            return drift.check_receipt(CLAIMS[cid], json.dumps(record).encode(), blob, environment)

        self.assertEqual(verify(receipt)["verdict"], "clean")
        drift.check_replay_inputs(json.loads(lock))
        invalid = copy.deepcopy(receipt)
        invalid["outputs"]["exit_code"] = False
        with self.assertRaisesRegex(ValueError, "result or seal"):
            verify(invalid)
        changed = copy.deepcopy(current)
        changed["fields"]["rustc_version"] = "rustc 1.0"
        changed["digest"] = drift.sha256(json.dumps(changed["fields"], sort_keys=True, separators=(",", ":")).encode())
        self.assertEqual(verify(receipt, environment=changed)["environment_drift"]["status"], "drifted")
        damaged = copy.deepcopy(receipt)
        damaged["outputs"]["environment_fingerprint"]["fields"]["architecture"] = "changed"
        self.assertEqual(verify(damaged)["verdict"], "unknown")
        legacy = copy.deepcopy(receipt)
        legacy["outputs"].pop("environment_fingerprint")
        self.assertEqual(verify(legacy)["verdict"], "unknown")
        for field in ("repro_lock_sha256", "verification_command"):
            changed = copy.deepcopy(receipt)
            changed["outputs"][field] = "./scripts/other.sh"
            self.assertEqual(verify(changed)["verdict"], "drifted")
        for schema in ("v0", "frankenengine.reproducibility.manifest.v99"):
            with self.assertRaisesRegex(ValueError, "unsupported receipt"):
                verify(dict(receipt, schema_version=schema))
        for field in ("source_commit", "manifest_id"):
            other = json.loads(lock)
            other[field] = "0" * 40
            other["schema_hash"] = drift.sealed_hash(other)
            blob = json.dumps(other).encode()
            changed = copy.deepcopy(receipt)
            changed["outputs"]["repro_lock_sha256"] = drift.sha256(blob)
            self.assertEqual(verify(changed, blob)["verdict"], "drifted")
        altered = json.loads(lock)
        altered["replay"]["command_sequence"] = ["./scripts/unrelated.sh"]
        altered["schema_hash"] = drift.sealed_hash(altered)
        with self.assertRaises(ValueError):
            drift.check_replay_inputs(altered)

    def test_verifier_refuses_inconsistent_locks_before_any_step(self):
        cid = "FE-CLAIM-008"
        receipt, raw = self.script_pair(cid)
        template = json.loads(raw)
        # Reseal every case, so a failed hash check cannot mask recipe drift.
        for fault in ("not-reproducible", "network", "skew", "script-tests",
                      "omitted-test-step", "primary", "recipe", "missing-id",
                      "nonzero", "boolean-exit", "failure", "directory", "flags"):
            lock = copy.deepcopy(template)
            if fault == "not-reproducible":
                lock["determinism"]["reproducible_builds"] = False
            elif fault == "network":
                lock["determinism"]["allow_network"] = True
            elif fault == "skew":
                lock["determinism"]["max_clock_skew_seconds"] = 1
            elif fault == "nonzero":
                lock["expected_outputs"]["exit_code"] = 4
            elif fault == "boolean-exit":
                lock["expected_outputs"]["exit_code"] = False
            elif fault == "failure":
                lock["expected_outputs"]["verification_success"] = False
            elif fault == "directory":
                lock["replay"]["working_directory"] = "elsewhere"
            elif fault == "flags":
                lock["replay"]["environment_vars"]["RUSTFLAGS"] = "different"
            elif fault == "script-tests":
                lock["expected_outputs"]["passed_tests"] = {}
            elif fault == "omitted-test-step":
                lock["expected_outputs"].update(claim_id="FE-CLAIM-025",
                                                passed_tests={"claim_evidence_adversarial_corpus": ["never_ran"]})
            elif fault == "primary":
                lock["inputs"]["primary_artifact"]["hash"] = "0" * 64
            elif fault == "recipe":
                lock["commands"]["verification"] = "./scripts/run_claim_to_proof_matrix_gate.sh check"
                lock["replay"]["command_sequence"] = [lock["commands"]["verification"]]
            else:
                del lock["expected_outputs"]["claim_id"]
            lock["schema_hash"] = drift.sealed_hash(lock)
            data = json.dumps(lock).encode()
            self.lock_path.write_bytes(data)
            receipt["outputs"]["repro_lock_sha256"] = drift.sha256(data)
            receipt["schema_hash"] = drift.sealed_hash(receipt)
            result = drift.check_receipt(CLAIMS[cid], json.dumps(receipt).encode(), data,
                                         receipt["outputs"]["environment_fingerprint"])
            self.assertIn("invalid claim lock", result["source_drift"]["reason"])
            for mode in ([], ["--plan-only"]):
                with self.subTest(fault=fault, mode=mode):
                    report = self.dir / (fault + ("-plan" if mode else "-run") + ".json")
                    proc = subprocess.run([ROOT / "scripts/third_party_repro_lock_verifier.sh", "--lock",
                                           self.lock_path, "--report", report, *mode],
                                          capture_output=True, text=True, timeout=30)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    verdict = json.loads(report.read_bytes())
                    self.assertEqual((verdict["verdict"], verdict["executed_count"]), ("fail", 0))
                    self.assertEqual(verdict["deterministic_policy_ok"],
                                     fault not in {"not-reproducible", "network", "skew"})

    def test_legacy_claim_command_preview_cannot_count_as_execution(self):
        _, raw = self.script_pair("FE-CLAIM-008")
        lock = json.loads(raw)
        del lock["expected_outputs"]["claim_id"], lock["inputs"]["source_files"]
        lock["schema_hash"] = drift.sealed_hash(lock)
        self.lock_path.write_text(json.dumps(lock))
        for mode, verdict, code in [(["--plan-only"], "planned", 0), ([], "fail", 1)]:
            with self.subTest(mode=mode):
                report = self.dir / (verdict + ".json")
                proc = subprocess.run([ROOT / "scripts/third_party_repro_lock_verifier.sh",
                                       "--lock", self.lock_path, "--report", report, *mode],
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, code, proc.stderr)
                self.assertIn("unbound FE claim lock", proc.stderr)
                result = json.loads(report.read_bytes())
                self.assertEqual((result["verdict"], result["executed_count"]), (verdict, 0))

    def test_verifier_requires_one_intact_lock(self):
        _, raw = self.script_pair("FE-CLAIM-009")
        for fault, payload in (("multiple", raw + raw), ("nul", raw + b"\x00")):
            with self.subTest(fault=fault):
                self.lock_path.write_bytes(payload)
                report = self.dir / (fault + ".json")
                proc = subprocess.run([ROOT / "scripts/third_party_repro_lock_verifier.sh",
                                       "--plan-only", "--lock", self.lock_path, "--report", report],
                                      capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("invalid JSON repro.lock", proc.stderr)
                self.assertEqual(json.loads(report.read_bytes())["executed_count"], 0)

    def test_no_empty_or_ambiguous_drift_success(self):
        claim = CLAIMS["FE-CLAIM-008"]
        target = dict(claim, allowed_state="targeted")
        for rows in ([], [target], [claim, target]):
            matrix = self.dir / "matrix.json"
            matrix.write_text(json.dumps({"schema_version": "franken-engine.claim-to-proof-matrix.v1",
                                          "claims": rows}))
            proc = subprocess.run(["python3", ROOT / "scripts/check_evidence_drift.py",
                                   "--matrix", matrix, "--fail-on-drift"],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertRegex(proc.stderr, "no observed claims|missing or duplicate")

    def test_script_refresh_preserves_extra_verifier_steps(self):
        for cid in set(CLAIMS) - set(drift.INTEGRATION_TARGETS) - {"FE-CLAIM-007"}:
            with self.subTest(claim=cid):
                _, encoded = self.script_pair(cid)
                updated = json.loads(encoded)
                original = json.loads((drift.EVIDENCE_DIR / cid / "repro.lock").read_bytes())
                self.assertEqual(updated["replay"]["command_sequence"], original["replay"]["command_sequence"])
                self.assertEqual(updated["source_commit"], self.revision)
                self.assertEqual(updated["schema_hash"], drift.sealed_hash(updated))

    def test_drift_uses_selected_matrix_and_exact_bytes(self):
        cid = "FE-CLAIM-002"
        receipt, lock = self.script_pair(cid)
        self.lock_path.write_bytes(lock)
        claim = dict(CLAIMS[cid], artifact_path=str(self.dir))
        matrix = self.dir / "matrix.json"
        report = self.dir / "report.json"
        matrix.write_text(json.dumps({"schema_version": "franken-engine.claim-to-proof-matrix.v1", "claims": [claim]}))
        command = ["python3", str(ROOT / "scripts/check_evidence_drift.py"), "--matrix",
                   str(matrix), "--json", str(report), "--fail-on-drift"]
        for dirty in (False, True):
            receipt["source_revision"]["worktree_dirty"] = dirty
            receipt["schema_hash"] = drift.sealed_hash(receipt)
            manifest = self.dir / "manifest.json"
            manifest.write_text(json.dumps(receipt))
            proc = subprocess.run(command, cwd=self.dir, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, int(dirty), proc.stderr)
            self.assertIn(drift.sha256(report.read_bytes()), proc.stdout)
            data = json.loads(report.read_bytes())
            self.assertEqual(data["matrix_sha256"], drift.sha256(matrix.read_bytes()))
            self.assertEqual(data["revision"], self.revision)
            row, = data["results"]
            self.assertEqual(row["manifest_sha256"], drift.sha256(manifest.read_bytes()))
            self.assertEqual(row["lock_sha256"], drift.sha256(lock))
            self.assertEqual(row["verdict"], "drifted" if dirty else "clean")
        unknown = subprocess.run(["python3", str(ROOT / "scripts/check_evidence_drift.py"),
                                  "--matrix", str(matrix), "--only", "missing"],
                                 cwd=self.dir, capture_output=True, timeout=30)
        self.assertEqual(unknown.returncode, 2)
        self.assertIn(b"missing or duplicate observed claim", unknown.stderr)
