#!/usr/bin/env python3
"""Portable, real-script regressions; synthetic receipts are gate tests only.

Run with python3 scripts/tests/test_claim_to_proof_matrix_gate.py. Scratch
inputs and subprocess stdout/stderr remain under artifacts for diagnosis.
This does not establish any runtime performance or theorem claim.
"""

import copy
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts/run_claim_to_proof_matrix_gate.sh"
FIXTURE = ROOT / "scripts/testdata/claim_to_proof_matrix_repro_lock"


def read_artifact(path, *, lines=False):
    with path.open(encoding="utf-8") as stream:
        try:
            if lines:
                return [json.loads(line) for line in stream]
            return json.load(stream)
        except json.JSONDecodeError as error:
            raise AssertionError(f"Invalid JSON in {path}: {error}") from error


class ClaimGatePortability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        parent = ROOT / "artifacts/claim_to_proof_matrix_gate_tests"
        parent.mkdir(parents=True, exist_ok=True)
        cls.work = Path(tempfile.mkdtemp(prefix="portability-", dir=parent))
        print(f"claim_gate_test_artifacts={cls.work}", flush=True)
        cls.now = datetime.now(timezone.utc).replace(microsecond=0)
        cls.shells = [Path("/bin/bash")]
        homebrew = Path("/opt/homebrew/bin/bash")
        if homebrew.exists():
            cls.shells.append(homebrew)
        cls.template = read_artifact(FIXTURE / "claim_to_proof_matrix_fixture.json")["claims"][0]

    def receipt(self, directory, name="run_manifest.json", age=2, **fields):
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        generated = (self.now - timedelta(days=age)).strftime("%Y-%m-%dT%H:%M:%SZ")
        path.write_text(json.dumps({"generated_utc": generated, **fields}))
        return path

    def claim(self, name, artifact, scope="fixture", lock=True):
        if lock:
            # The explicit override below only bypasses git tracking for these
            # retained synthetic inputs; it does not bypass lock presence.
            artifact.mkdir(parents=True, exist_ok=True)
            (artifact / "repro.lock").write_text("synthetic portability regression\n")
        row = copy.deepcopy(self.template)
        row.update(claim_id=name, artifact_path=str(artifact), claim_scope=scope)
        return row

    def invoke(self, shell, matrix, mode, label, gate=GATE):
        outdir = self.work / label / shell.parent.parent.name / mode
        outdir.mkdir(parents=True, exist_ok=True)
        matrix_path = outdir / "matrix.json"
        matrix_path.write_text(json.dumps({
            "schema_version": "franken-engine.claim-to-proof-matrix.v1",
            "claims": matrix,
        }))
        env = dict(os.environ, CLAIM_TO_PROOF_MATRIX_PATH=str(matrix_path),
                   CLAIM_TO_PROOF_MATRIX_ARTIFACT_ROOT=str(outdir / "output"),
                   CLAIM_TO_PROOF_MATRIX_ALLOW_UNTRACKED_REPRO_LOCK="1")
        with (outdir / "stdout.log").open("w") as stdout, \
                (outdir / "stderr.log").open("w") as stderr:
            process = subprocess.Popen([str(shell), str(gate), mode], cwd=ROOT,
                                       env=env, stdout=stdout, stderr=stderr,
                                       start_new_session=True)
            try:
                code = process.wait(timeout=45)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
                self.fail(f"gate timed out: {shell}; logs: {outdir}")
        reports = list((outdir / "output").glob("*/claim_to_proof_gate_report.json"))
        self.assertEqual(len(reports), 1, f"complete report missing: {outdir}")
        report = self.check_bundle(reports[0], code, [row["claim_id"] for row in matrix])
        self.assertEqual(report["claim_count"], len(matrix))
        return code, {event["claim_id"]: event for event in report["events"]}

    def check_bundle(self, path, code, claim_ids):
        source = read_artifact(path)
        contract = read_artifact(path.parent / "report.json")
        manifest = read_artifact(Path(contract["manifest_path"]))
        summary = Path(contract["report_md_path"]).read_text()
        verdict = {0: "pass", 1: "fail"}[code]
        self.assertEqual(source["verdict"], verdict, path)
        self.assertEqual(contract["status"], verdict)
        self.assertEqual(manifest["status"], verdict)
        self.assertEqual(manifest["verifier_outputs"][0]["decision"], verdict)
        self.assertIn(f"- Status: `{verdict}`", summary)
        self.assertEqual(Path(contract["source_report_path"]), path)
        self.assertEqual(contract["bundle_id"], manifest["bundle_id"])
        self.assertEqual(manifest["claim_ids"], claim_ids)
        events = read_artifact(Path(source["events_path"]), lines=True)
        self.assertEqual(events, source["events"])
        self.assertEqual([e["claim_id"] for e in events], claim_ids)
        self.assertEqual(contract["event_count"], len(events))
        failed = sum(e["status"] == "fail" for e in events)
        self.assertEqual(source["failures"], failed)
        self.assertEqual(contract["failure_count"], failed)
        self.assertIn(f"- Failures: `{failed}`", summary)
        self.assertEqual(code, int(failed > 0))
        self.assertEqual(source["structural_failures"], sum(
            e["structural_status"] == "fail" for e in events))
        self.assertEqual(source["release_blockers"], sum(e["release_blocker"] for e in events))
        digests = {a["role"]: a["sha256"] for a in manifest["generated_artifacts"]}
        for role, artifact in [("source_machine_report", path),
                               ("structured_events", Path(source["events_path"]))]:
            self.assertEqual(digests[role], hashlib.sha256(artifact.read_bytes()).hexdigest())
        return source

    def test_release_bundle_counts_failed_rows_once(self):
        for label, stale, invalid in [
                ("fresh", set(), set()), ("one", {0}, set()),
                ("four", {0, 1, 2, 3}, set()), ("all", set(range(5)), set()),
                ("mixed", {0}, {1}), ("overlap", {0}, {0})]:
            rows = []
            for i in range(5):
                directory = self.work / "bundle-inputs" / label / str(i)
                self.receipt(directory, age=80 if i in stale else 2)
                rows.append(self.claim(f"row-{i}", directory, lock=i not in invalid))
            for shell in self.shells:
                with self.subTest(shell=shell, label=label):
                    code, events = self.invoke(shell, rows, "release", label)
                    self.assertEqual(code, int(bool(stale | invalid)))
                    for i in range(5):
                        event = events[f"row-{i}"]
                        self.assertEqual(event["status"] == "fail", i in stale | invalid)
                        self.assertEqual(event["structural_status"] == "fail", i in invalid)
                        self.assertEqual(event["release_blocker"], i in stale)
                        if i in invalid:
                            self.assertIn("MissingReproducibilityBundle", event["reason"])

    def test_shared_output_root_isolates_runs_and_early_refusal(self):
        parent = self.work / "concurrent"
        parent.mkdir()
        env = dict(os.environ, CLAIM_TO_PROOF_MATRIX_ARTIFACT_ROOT=str(parent / "output"),
                   CLAIM_TO_PROOF_MATRIX_ALLOW_UNTRACKED_REPRO_LOCK="1")

        def publish(label, age):
            directory = parent / label
            self.receipt(directory, age=age)
            path = directory / "matrix.json"
            path.write_text(json.dumps({
                "schema_version": "franken-engine.claim-to-proof-matrix.v1",
                "claims": [self.claim(label, directory)],
            }))
            with (directory / "stdout.log").open("wb") as out, (directory / "stderr.log").open("wb") as err:
                return subprocess.run(
                    ["/bin/bash", str(GATE), "release"], cwd=ROOT, stdout=out, stderr=err,
                    env=dict(env, CLAIM_TO_PROOF_MATRIX_PATH=str(path)),
                    timeout=45, check=False).returncode

        with ThreadPoolExecutor(max_workers=2) as pool:
            codes = pool.map(publish, ["current", "expired"], [2, 80])
            self.assertEqual(list(codes), [0, 1])
        missing = subprocess.run(
            ["/bin/bash", str(GATE), "release"], cwd=ROOT, capture_output=True, timeout=45, check=False,
            env=dict(env, CLAIM_TO_PROOF_MATRIX_PATH=str(parent / "missing.json")))
        self.assertEqual(missing.returncode, 1)
        self.assertIn(b"missing claim matrix", missing.stderr)
        self.assertEqual(len(list((parent / "output").iterdir())), 3)
        reports = list((parent / "output").glob("*/claim_to_proof_gate_report.json"))
        self.assertEqual(len(reports), 2)
        for label, code in [("current", 0), ("expired", 1)]:
            output = (parent / label / "stdout.log").read_text().splitlines()
            report, = [p for p in reports if f"claim_to_proof_matrix_gate_report={p}" in output]
            self.check_bundle(report, code, [label])

    def test_missing_drift_probe_is_not_advertised_as_live(self):
        # A partial installation has the gate and shared library but no drift script.
        install = self.work / "partial"
        scripts = install / "scripts"
        scripts.mkdir(parents=True)
        (install / "docs").symlink_to(ROOT / "docs")
        for name in ("testdata", "lib", GATE.name):
            (scripts / name).symlink_to(ROOT / "scripts" / name)
        directory = install / "input"
        self.receipt(directory, age=80)
        row = self.claim("expired", directory)
        code, events = self.invoke(Path("/bin/bash"), [row], "release", "drift", scripts / GATE.name)
        self.assertEqual(code, 1)
        self.assertEqual(events["expired"]["drift_status"], "unknown")
        report, = (self.work / "drift").rglob("claim_to_proof_gate_report.json")
        self.assertEqual(read_artifact(report)["freshness"]["signals_live"], {
            "time_backstop": True, "source_drift": False, "environment_drift": False})

    def test_manifest_discovery_dates_and_file_mtime(self):
        rows, expected = [], {}
        for name in ("iso", "compact", "nested", "empty", "malformed", "multiple",
                     "canonical-first", "skip-unreadable-json", "timestamp-field",
                     "malformed-newest", "empty-field-skips"):
            directory = self.work / "inputs" / f"{name} with spaces"
            rows.append(self.claim(name, directory))
            expected[name] = 2
            if name == "empty":
                expected[name] = 999
                continue
            if name == "nested":
                self.receipt(directory / "nested space", age=2)
                continue
            receipt = self.receipt(directory)
            if name == "compact":
                receipt.write_text(json.dumps({"generated_utc":
                    (self.now - timedelta(days=2)).strftime("%Y%m%dT%H%M%SZ")}))
            elif name == "malformed":
                receipt.write_text('{"generated_utc":"not a date"}')
                expected[name] = 999
            elif name == "multiple":
                older = self.receipt(directory / "older", "manifest.json", age=80)
                newer = self.receipt(directory / "newer", "manifest.json", age=2)
                os.utime(older, (100, 100))
                os.utime(newer, (200, 200))
            elif name == "canonical-first":
                older = self.receipt(directory, "manifest.json", age=80)
                newer = self.receipt(directory, "other_manifest.json", age=2)
                os.utime(older, (100, 100))
                os.utime(newer, (200, 200))
                expected[name] = 80
            elif name == "skip-unreadable-json":
                (directory / "manifest.json").write_text("{broken json")
            elif name == "timestamp-field":
                receipt.write_text(json.dumps({"freshness": {"generated_utc":
                    (self.now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}}))
            elif name == "empty-field-skips":
                self.receipt(directory, "manifest.json", age=80,
                             freshness={"generated_utc": ""})
            elif name == "malformed-newest":
                bad = self.receipt(directory / "bad", "manifest.json", generated_utc="invalid")
                self.receipt(directory / "old", "manifest.json", age=2)
                os.utime(bad, (time.time() + 10, time.time() + 10))
                expected[name] = 999
        filedir = self.work / "inputs/file artifact"
        row = self.claim("file-mtime", filedir)
        path = self.receipt(filedir, "evidence.json")
        old = time.time() - 80 * 86400
        os.utime(path, (old, old))
        row["artifact_path"] = str(path)
        rows.append(row)
        expected["file-mtime"] = 80
        for shell in self.shells:
            with self.subTest(shell=shell):
                code, events = self.invoke(shell, rows, "ci", "dates")
                self.assertEqual(code, 0)
                for name, age in expected.items():
                    event = events[name]
                    self.assertEqual(event["status"], "pass", event)
                    self.assertEqual(event["actual_freshness_days"], age, event)
                    self.assertEqual(event["freshness_status"], "stale" if age > 30 else "ok")

    def test_integrity_quality_missing_lock_and_source_span(self):
        rows = []
        for name in ("valid", "missing-lock", "missing-artifact", "tamper", "failed-receipt",
                     "fixture", "failed-latest", "bad-source"):
            directory = self.work / "negative-inputs" / name
            row = self.claim(name, directory, lock=name not in {"missing-lock", "missing-artifact"})
            rows.append(row)
            if name == "missing-artifact":
                continue
            self.receipt(directory)
            if name == "tamper":
                body = {"generated_utc": self.now.strftime("%Y-%m-%dT%H:%M:%SZ")}
                seal = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                body.update(schema_hash="sha256:" + seal, changed_after_seal=True)
                (directory / "manifest.json").write_text(json.dumps(body))
            elif name == "failed-receipt":
                self.receipt(directory, "manifest.json", outputs={"verification_result": "failed"})
            elif name in {"fixture", "failed-latest"}:
                row["claim_scope"] = "performance"
                if name == "fixture":
                    self.receipt(directory, "quality.json", outcome="pass", uses_placeholder_baselines=True)
                else:
                    self.receipt(directory, "older.json", age=10, outcome="pass")
                    self.receipt(directory, "latest.json", age=2, outcome="fail")
            elif name == "bad-source":
                row["source_span"]["must_contain"] = "absent regression sentinel"
                self.receipt(directory, age=80)
        for shell in self.shells:
            with self.subTest(shell=shell):
                code, events = self.invoke(shell, rows, "ci", "negative")
                self.assertEqual(code, 1)
                self.assertEqual(events["valid"]["status"], "pass")
                for name in (row["claim_id"] for row in rows if row["claim_id"] != "valid"):
                    self.assertEqual(events[name]["status"], "fail", events[name])
                self.assertIn("MissingReproducibilityBundle", events["missing-lock"]["reason"])
                self.assertIn("integrity failure", events["tamper"]["reason"])
                self.assertEqual(events["fixture"]["artifact_quality_status"], "placeholder")
                self.assertEqual(events["failed-latest"]["artifact_quality_status"], "failed")
                self.assertIn("source_span no longer contains required text", events["bad-source"]["reason"])
                self.assertIn("proof artifact is stale", events["bad-source"]["reason"])

    def test_release_rejects_staleness_without_changing_ci(self):
        directory = self.work / "stale-release"
        row = self.claim("stale-release", directory)
        self.receipt(directory, age=80)
        for shell in self.shells:
            with self.subTest(shell=shell):
                ci_code, ci = self.invoke(shell, [row], "ci", "release")
                release_code, release = self.invoke(shell, [row], "release", "release")
                self.assertEqual(ci_code, 0)
                self.assertEqual(release_code, 1)
                self.assertEqual(ci["stale-release"]["status"], "pass")
                self.assertFalse(ci["stale-release"]["release_blocker"])
                self.assertEqual(release["stale-release"]["status"], "fail")
                for events in (ci, release):
                    self.assertEqual(events["stale-release"]["decision"], "downgrade_stale_proof")

    def test_unpromoted_claim_rejects_closed_owning_bead(self):
        beads_path = self.work / "beads_owner_check.jsonl"
        beads_path.write_text(
            json.dumps({"id": "bd-closed-owner", "status": "closed"}) + "\n"
            + json.dumps({"id": "bd-open-owner", "status": "open"}) + "\n"
        )
        closed_row = copy.deepcopy(self.template)
        closed_row.update(
            claim_id="FE-CLAIM-UNPROMOTED-CLOSED",
            allowed_state="target",
            actual_wording_state="target",
            artifact_path=None,
            freshness_days=None,
            downgrade_text="Target: pending capability delivery.",
            owning_bead="bd-closed-owner",
        )
        open_row = copy.deepcopy(closed_row)
        open_row.update(
            claim_id="FE-CLAIM-UNPROMOTED-OPEN",
            owning_bead="bd-open-owner",
        )
        for shell in self.shells:
            with self.subTest(shell=shell):
                outdir = self.work / "closed-owner" / shell.parent.parent.name
                outdir.mkdir(parents=True, exist_ok=True)
                matrix_path = outdir / "matrix.json"
                matrix_path.write_text(json.dumps({
                    "schema_version": "franken-engine.claim-to-proof-matrix.v1",
                    "claims": [closed_row, open_row],
                }))
                env = dict(
                    os.environ,
                    CLAIM_TO_PROOF_MATRIX_PATH=str(matrix_path),
                    CLAIM_TO_PROOF_BEADS_ISSUES_PATH=str(beads_path),
                    CLAIM_TO_PROOF_MATRIX_ARTIFACT_ROOT=str(outdir / "output"),
                )
                result = subprocess.run(
                    [str(shell), str(GATE), "ci"],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=45,
                )
                self.assertEqual(result.returncode, 1)
                reports = list((outdir / "output").glob("*/claim_to_proof_gate_report.json"))
                self.assertEqual(len(reports), 1)
                report = self.check_bundle(reports[0], result.returncode, [
                    closed_row["claim_id"], open_row["claim_id"]])
                events = {event["claim_id"]: event for event in report["events"]}
                self.assertEqual(events["FE-CLAIM-UNPROMOTED-CLOSED"]["status"], "fail")
                self.assertIn(
                    "ClaimMatrixError::ClosedOwningBeadOnUnpromotedClaim",
                    events["FE-CLAIM-UNPROMOTED-CLOSED"]["reason"],
                )
                self.assertEqual(events["FE-CLAIM-UNPROMOTED-OPEN"]["status"], "pass")


class P1ClaimReports(unittest.TestCase):
    """Synthetic report checks use the real P1 consumer. They certify no claims."""

    @classmethod
    def setUpClass(cls):
        import yaml

        (ROOT / "artifacts").mkdir(exist_ok=True)
        cls.work = Path(tempfile.mkdtemp(prefix="p1-reports-", dir=ROOT / "artifacts"))
        cls.revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=15).strip()
        cls.config = yaml.safe_load((ROOT / "scripts/dsr/franken_engine.yaml").read_text())
        matrix = read_artifact(ROOT / "docs/claim_to_proof_matrix_v1.json")
        cls.ids = [row["claim_id"] for row in matrix["claims"] if row["allowed_state"] == "observed"]

    def setUp(self):
        self.out = Path(tempfile.mkdtemp(dir=self.work))
        repo = {k: self.config[k] for k in ("repo", "binary_name", "local_path", "build_cmd", "checks")}
        self.info = dict(status="success", exit_code=0, details=dict(repos=[dict(repo, name="franken_engine")]))
        env = "sha256:" + "a" * 64
        self.scan = dict(schema_version="franken-engine.dsr-claim-recert-report.v1", mode="--dry-run",
                         head_revision=self.revision, env_digest=env, observed_claims=len(self.ids),
                         recertified_count=0, results=[])
        self.result = dict(schema_version="franken-engine.matrix-truth-oracle.v1", mode="ci", env_digest=env,
                           observed_total=len(self.ids), fresh_count=len(self.ids), stale_count=0,
                           tamper_count=0, mmr_committed_ok=True, verdict="PASS", exit_code=0, claims=[])
        for cid in self.ids:
            root = hashlib.sha256(cid.encode()).hexdigest()
            row = dict(claim_id=cid, live_cone_root=root, covered_file_count=4)
            self.scan["results"].append(dict(row, action="unchanged", gate_exit_code=None, missing_files=[],
                                             primary_mismatch_before=False, recorded_cone_root_before=root))
            self.result["claims"].append(dict(row, allowed_state="observed", status={"status": "FRESH_VERIFIED"},
                                              exit_code=0, recorded_cone_root=root, repro_lock_sha256="b" * 64,
                                              primary_artifact_sha256="c" * 64))

    def verify(self, expected, codes=(0, 0, 0), *, missing=False, printed=None):
        data = {"registration.json": self.info, "recert_dry_run.json": self.scan, "recert.stdout": self.scan}
        if not missing:
            data["matrix_eval.json"] = self.result
            data["matrix.stdout"] = self.result if printed is None else printed
        attempt = Path(tempfile.mkdtemp(dir=self.out))
        for name, value in data.items():
            (attempt / name).write_text(json.dumps(value))
        command = [sys.executable, "-O", "scripts/e2e/p1_claim_reports.py", str(attempt), self.revision,
                   *map(str, codes)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
        (attempt / "stderr.log").write_bytes(result.stderr)
        (attempt / "stdout.log").write_bytes(result.stdout)
        summary = read_artifact(attempt / "summary.json")
        events = read_artifact(attempt / "events.jsonl", lines=True)
        self.assertEqual(len(events), 4)
        self.assertEqual({e["check"] for e in events if e["outcome"] == "fail"}, expected, result.stderr)
        self.assertEqual(summary["failed_checks"], len(expected))
        self.assertEqual(summary["skipped_checks"], 0)
        self.assertEqual(summary["verdict"], "FAIL" if expected else "PASS")
        self.assertEqual(result.returncode, int(bool(expected)), result.stderr)

    def test_p1_requires_real_success_and_fresh_reports(self):
        bad = {"frankenctl_claims_evaluate_matrix"}
        self.result["claims"].reverse()
        self.verify(set())
        self.verify(bad, (0, 0, 2))
        self.verify(bad, (0, 0, 127), missing=True)
        self.verify(bad, missing=True)
        self.verify(bad, printed=dict(self.result, fresh_count=0))
        for field, value in [("mmr_committed_ok", None), ("verdict", "FAIL_CLOSED_TAMPER"),
                             ("exit_code", False), ("mode", "release"), ("fresh_count", 0),
                             ("tamper_count", 1), ("env_digest", "sha256:" + "b" * 64)]:
            with self.subTest(field=field):
                old = self.result[field]
                self.result[field] = value
                self.verify(bad)
                self.result[field] = old
        self.result["claims"][0]["status"]["status"] = "STALE_CONE_DRIFT"
        self.verify(bad)
        self.result["verdict"] = "FAIL_CLOSED_TAMPER"
        self.verify(bad, (0, 0, 2))

    def test_p1_counts_do_not_replace_identity_or_audit(self):
        bad = {"m6_covered_cone_dry_run"}
        self.verify(bad, (0, 1, 0))
        row = self.scan["results"][0]
        for field, value in [("recorded_cone_root_before", None), ("primary_mismatch_before", True),
                             ("missing_files", ["Cargo.lock"]), ("recorded_cone_root_before", "a" * 64)]:
            with self.subTest(field=field):
                old = row[field]
                row[field] = value
                self.verify(bad)
                row[field] = old
        self.result["claims"][0] = self.result["claims"][1]
        self.verify({"frankenctl_claims_evaluate_matrix"})
        self.scan["results"][0] = self.scan["results"][1]
        self.verify(bad | {"frankenctl_claims_evaluate_matrix"})

    def test_p1_registration_checks_command_identity(self):
        repo = self.info["details"]["repos"][0]
        repo["checks"] = list(reversed(repo["checks"]))
        self.verify({"dsr_constitutional_registration"})

    def test_p1_refuses_stale_output_before_launch(self):
        sentinel = self.out / "matrix_eval.json"
        sentinel.write_text("earlier attempt")
        proc = subprocess.run(["bash", "scripts/e2e/p1_dsr_and_claim_matrix_smoke.sh"], cwd=ROOT,
                              env=dict(os.environ, OUT_DIR=str(self.out)), capture_output=True, timeout=15)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"already exists", proc.stderr)
        self.assertEqual(sentinel.read_text(), "earlier attempt")
        self.assertFalse((self.out / "summary.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
