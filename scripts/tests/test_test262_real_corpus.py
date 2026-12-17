"""Run with python3 -m unittest scripts.tests.test_test262_real_corpus.

Use a tiny local Git corpus for transport and measurement controls. Its scores
are never published. The executable is the real franken_test262_runner.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/lib/test262_pinned_tree.sh"
DRIVER = ROOT / "scripts/run_test262_real_corpus_pass_rate.sh"
AUDIT = ROOT / "scripts/audit_test262_yaml_differential.py"
RATCHET = ROOT / "scripts/run_test262_ratchet_gate.sh"
PACKAGED_GATE = ROOT / "scripts/run_test262_es2020_gate.sh"
CONFIG = Path("crates/franken-engine/tests")


class Test262Corpus(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="test262 corpus "))
        self.suite = self.base / "shared suite"
        self.suite.mkdir()
        self.git("init", "--quiet", "--initial-branch=main")
        tests = self.suite / "test/language"
        tests.mkdir(parents=True)
        for name, body in [("a.js", "1 + 1;"), ("b.js", "throw new Error();")]:
            (tests / name).write_text(
                "/*---\nesid: sec-scripts\ndescription: Check script outcome\nflags: [noStrict]\n---*/\n"
                + body + "\n"
            )
        (tests / "ignored_FIXTURE.js").write_text("throw 1;")
        (self.suite / "harness").mkdir()
        for name in ("sta.js", "assert.js"):
            (self.suite / "harness" / name).write_text("// local test helper\n")
        (self.suite / ".gitignore").write_text("hidden.js\n")
        self.git("add", "test", "harness", ".gitignore")
        self.git("commit", "-qm", "reference")
        self.pin = self.git("rev-parse", "HEAD")
        config = self.base / CONFIG
        config.mkdir(parents=True)
        self.pins = config / "test262_conformance_pins.toml"
        self.pins.write_text(
            'schema_version = "franken-engine.test262-pin.v1"\nsource_repo = "local/test262"\n'
            f'es_profile = "ES2020"\ntest262_commit = "{self.pin}"\n'
        )
        for name in ("test262_es2020_profile.toml", "test262_conformance_waivers.toml"):
            shutil.copyfile(ROOT / CONFIG / name, config / name)
        self.cache = self.base / "independent cache"
        self.env = {**os.environ, "TEST262_PINNED_TREE": str(self.cache), "TEST262_FETCH": "0",
                    "TEST262_BASELINE_EVIDENCE": ""}

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Test262", "-c", "user.email=test@example.invalid",
             "-c", "commit.gpgsign=false", *args], cwd=self.suite, text=True
        ).strip()

    def resolve(self, ok=True):
        proc = subprocess.run(
            ["bash", "-euc", 'source "$1"; test262_pinned_tree "$2" "$3"',
             "resolve", HELPER, self.suite, self.pins],
            env=self.env, text=True, capture_output=True, timeout=30
        )
        self.assertEqual(proc.returncode == 0, ok, proc.stderr)
        if not ok:
            self.assertEqual(proc.stdout, "")
        return proc

    def test_historical_checkout_and_reuse_do_not_touch_shared_files(self):
        path = self.suite / "test/language/a.js"
        path.write_text("changed at head")
        self.git("commit", "-qam", "later revision")
        path.write_text("local edits")
        head = self.git("rev-parse", "HEAD")
        for _ in range(2):
            self.assertEqual(Path(self.resolve().stdout.strip()), self.cache)
            self.assertTrue((self.cache / ".git").is_dir())
            self.assertIn("1 + 1", (self.cache / "test/language/a.js").read_text())
            self.assertEqual(self.git("rev-parse", "HEAD"), head)
            self.assertEqual(path.read_text(), "local edits")
        cached = self.cache / "harness/assert.js"
        cached.write_text("edited helper")
        self.assertIn("modified", self.resolve(False).stderr)
        self.assertEqual(cached.read_text(), "edited helper")

    def test_pinned_head_must_have_visible_unchanged_files(self):
        self.assertEqual(Path(self.resolve().stdout.strip()), self.suite)
        for flag in ("skip-worktree", "assume-unchanged"):
            self.git("update-index", "--" + flag, "test/language/a.js")
            self.assertIn("hidden", self.resolve(False).stderr)
            self.git("update-index", "--no-" + flag, "test/language/a.js")
        (self.suite / "test/language/hidden.js").write_text("42;")
        self.assertIn("hidden.js", self.resolve(False).stderr)

    def test_duplicate_and_truncated_pins_are_rejected(self):
        original = self.pins.read_text()
        for invalid in [original * 2, original.replace(self.pin, self.pin[:-1]),
                        original.replace(self.pin, self.pin + "f")]:
            self.pins.write_text(invalid)
            self.assertIn("one full", self.resolve(False).stderr)

    def test_metadata_audit_matches_runner_output_and_checks_independent_selection(self):
        test = self.suite / "test/language/b.js"
        # A legacy edition clause is distinct from a missing modern esid.
        # Helper order, original CRLF bytes and the negative descriptor matter.
        test.write_bytes(
            b"/*---\r\nes6id: 13.2\r\nflags: [noStrict]\r\n"
            b"includes: [sta.js, assert.js]\r\nfeatures: [Symbol.iterator]\r\n"
            b"negative: {phase: runtime, type: Error}\r\n---*/\r\nthrow new Error();\r\n"
        )
        self.git("commit", "-qam", "exercise independent metadata extraction")
        pin = self.git("rev-parse", "HEAD")
        self.pins.write_text(self.pins.read_text().replace(self.pin, pin))
        report = self.base / "metadata.json"
        command = [sys.executable, AUDIT, "--suite-root", self.suite, "--pins", self.pins,
                   "--runner-bin", self.binary(), "--out-report", report]
        result = subprocess.run(command, cwd=self.base, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        summary = json.loads(report.read_bytes())
        self.assertEqual((summary["test262_commit"], summary["verdict"]), (pin, "PASS"))
        self.assertEqual((summary["expected_files"], summary["total_files_audited"]), (2, 2))
        test.write_bytes(test.read_bytes() + b"\n")
        changed = subprocess.run(command, cwd=self.base, capture_output=True, text=True, timeout=30)
        self.assertEqual(changed.returncode, 2, changed.stderr)
        self.assertIn("modified or extra inputs", changed.stderr)

    def test_metadata_audit_rejects_repeated_missing_and_changed_records(self):
        from scripts.audit_test262_yaml_differential import audit, pinned_inputs

        pin, files = pinned_inputs(self.suite, self.pins)
        self.assertEqual(pin, self.pin)
        self.assertEqual(sorted(files), ["language/a.js", "language/b.js"])
        rows = [dict(test_id=key, source_sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
                     esid="sec-scripts", flags=["noStrict"], features=[], includes=[],
                     negative_phase=None, negative_type=None, parse_error=None)
                for key, file in sorted(files.items())]
        first, second = map(json.dumps, rows)
        self.assertEqual(audit(files, [first, second])["verdict"], "PASS")
        for records, error in [
            ([first], "missing_count"),
            ([first, first], "invalid_row_count"),
            ([first, second, first], "invalid_row_count"),
            ([first, second.replace("language/b", "../other")], "invalid_row_count"),
            ([first, '{"test_id":"unrelated",' + second[1:]], "invalid_row_count"),
            ([first, "{"], "invalid_row_count"),
            ([first, second.replace("sec-scripts", "sec-unrelated")], "discrepancy_count"),
            ([first, json.dumps(dict(rows[1], source_sha256="0" * 64))], "discrepancy_count"),
            ([first, json.dumps({k: v for k, v in rows[1].items() if k != "includes"})],
             "discrepancy_count"),
        ]:
            with self.subTest(records=records):
                result = audit(files, records)
                self.assertEqual((result["verdict"], result[error]), ("FAIL", 1), result)

    def measure(self, sample="", runner=None, expected=0):
        scripts = self.base / "scripts"
        (scripts / "lib").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HELPER, scripts / "lib" / HELPER.name)
        shutil.copyfile(DRIVER, scripts / DRIVER.name)
        shutil.copyfile(RATCHET, scripts / RATCHET.name)
        self.out = self.base / "full.json"
        self.runs = self.base / "runs"
        env = {**self.env, "TEST262_WORKER_COUNT": "1", "TEST262_ARTIFACT_ROOT": str(self.runs),
               "TEST262_SAMPLE_COUNT": sample, "TEST262_OUT_ARTIFACT": str(self.out),
               "TEST262_SUITE_PATH": str(self.suite),
               "TEST262_RUNNER_BIN": str(self.binary() if runner is None else runner)}
        proc = subprocess.run(["bash", scripts / DRIVER.name], cwd=self.base, env=env,
                              text=True, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        return proc

    def binary(self):
        release = ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target") / "release/frankenctl"
        cli = Path(os.environ.get("FRANKENCTL_BIN") or release).resolve()
        binary = Path(os.environ.get("TEST262_RUNNER_BIN") or cli.with_name("franken_test262_runner")).resolve()
        self.assertTrue(os.access(binary, os.X_OK), f"executable required: {binary}")
        return binary

    def test_driver_honors_relocated_target_and_refuses_a_missing_cli_sibling(self):
        target = self.base / "relocated target"
        release = target / "release"
        release.mkdir(parents=True)
        binary = self.binary()
        (release / "franken_test262_runner").symlink_to(binary)
        self.env.update(CARGO_TARGET_DIR=str(target), FRANKENCTL_BIN="")
        self.measure("1", runner="")
        sample, = self.runs.glob("*/test262_real_corpus_pass_rate_v1.json")
        report = json.loads(sample.read_bytes())
        self.assertEqual(report["runner_sha256"], hashlib.sha256(binary.read_bytes()).hexdigest())
        self.assertEqual((report["selected_files"], report["denominator"], report["passed"]), (1, 1, 1))

        # A stale runner is still available under CARGO_TARGET_DIR. Once a CLI
        # is selected the gate must fail if its own runner is absent.
        other = self.base / "another release"
        self.env["FRANKENCTL_BIN"] = str(other / "frankenctl")
        proc = self.measure("1", runner="", expected=2)
        self.assertIn(str(other / "franken_test262_runner"), proc.stderr)
        self.assertEqual(list(self.runs.glob("*/test262_real_corpus_pass_rate_v1.json")), [sample])
        self.assertFalse(self.out.exists())

    def test_packaged_gate_uses_selected_runner_and_retains_failures(self):
        release = self.base / "relocated target" / "release"
        release.mkdir(parents=True)
        runner = release / "franken_test262_runner"
        runner.symlink_to(self.binary())

        def verify(folder, selected_cli):
            root = self.base / folder
            env = {**self.env, "CARGO_TARGET_DIR": str(release.parent), "TEST262_RUNNER_BIN": "",
                   "FRANKENCTL_BIN": str(selected_cli), "TEST262_GATE_ARTIFACT_ROOT": str(root)}
            proc = subprocess.run(["bash", PACKAGED_GATE, "live"], cwd=self.base, env=env,
                                  text=True, capture_output=True, timeout=60)
            path, = root.glob("*/run_manifest.json")
            return proc, json.loads(path.read_bytes())

        failed, failure = verify("missing runner", self.base / "absent/frankenctl")
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(failure["outcome"], "fail")
        self.assertIn("absent/franken_test262_runner", Path(failure["failed_log"]).read_text())

        proc, manifest = verify("valid release", release / "frankenctl")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(manifest["outcome"], "pass")
        self.assertEqual(manifest["targets"], ["franken_test262_runner"])
        paths = {key: Path(path) for key, path in manifest["runner_artifacts"].items()}
        self.assertEqual(paths["canonical_high_water_mark"].read_bytes(),
                         paths["runner_high_water_mark"].read_bytes())
        rows = list(map(json.loads, paths["runner_case_execution"].read_bytes().splitlines()))
        expected = list(map(json.loads, (ROOT / CONFIG / "test262_case_vectors.jsonl").read_bytes().splitlines()))
        self.assertEqual(len(expected), 6)
        self.assertCountEqual([(r["test_id"], r["observed_value"], r["outcome"]) for r in rows],
                              [(r["test_id"], r["expected_value"], "pass") for r in expected])

    def test_live_blocked_run_and_clean_prefix_keep_distinct_evidence(self):
        proc = self.measure()
        self.assertIn("FE-T262-1005", proc.stderr)
        report = json.loads(self.out.read_bytes())
        self.assertEqual((report["selected_files"], report["denominator"], report["passed"],
                          report["failed"], report["blocked_failures"]), (2, 2, 1, 1, 1))
        self.assertEqual(report["runner_sha256"], hashlib.sha256(self.binary().read_bytes()).hexdigest())
        self.assertFalse(report["full_suite_claim_allowed"])
        prior = self.out.read_bytes()
        self.measure("1")
        self.assertEqual(self.out.read_bytes(), prior)
        sample, = self.runs.glob("*/test262_real_corpus_pass_rate_v1.json")
        prefix = json.loads(sample.read_bytes())
        self.assertEqual((prefix["selected_files"], prefix["denominator"], prefix["passed"]), (1, 1, 1))
        self.assertEqual(prefix["blocked_failures"], 0)
        self.assertFalse(prefix["full_suite_claim_allowed"])

    def test_ratchet_rechecks_real_variants_before_publishing(self):
        test = self.suite / "test/language/b.js"
        test.write_text(test.read_text().replace("flags: [noStrict]", "flags: []")
                        .replace("throw new Error();", "2 + 3;"))
        self.git("commit", "-qam", "exercise strict and non-strict variants")
        self.pins.write_text(self.pins.read_text().replace(self.pin, self.git("rev-parse", "HEAD")))
        self.measure()
        evidence, = self.runs.glob("*/*/test262_evidence.jsonl")
        self.assertEqual(json.loads(self.out.read_bytes())["passed"], 3)
        self.env["TEST262_BASELINE_EVIDENCE"] = str(evidence)
        self.assertIn('"regressed_count": 0', self.measure().stdout)
        full = self.out.read_bytes()
        truncated = self.measure("1", expected=2)
        self.assertIn("Test262 pass-set check failed", truncated.stderr)
        self.assertIn("language/b.js#strict", truncated.stderr)
        self.assertEqual(self.out.read_bytes(), full)
        self.assertFalse(list(self.runs.glob("*/test262_real_corpus_pass_rate_v1.json")))

    def test_ratchet_distinguishes_turnover_from_gains_and_rejects_bad_evidence(self):
        self.measure()
        actual, = self.runs.glob("*/*/test262_evidence.jsonl")
        header, *events = map(json.loads, actual.read_bytes().splitlines())
        self.assertEqual((header["passed"], header["failed"]), (1, 1))

        def compare(before, after, code):
            proc = subprocess.run(["bash", RATCHET, before, after], text=True,
                                  capture_output=True, timeout=30)
            self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
            return proc

        changed = self.base / "swapped.jsonl"
        swapped = [dict(event, outcome="fail" if event["outcome"] == "pass" else "pass")
                   for event in events]
        changed.write_text("".join(json.dumps(row) + "\n" for row in [header, *swapped]))
        report = json.loads(compare(actual, changed, 1).stdout)
        self.assertEqual((report["gained_count"], report["regressed_test_ids"]), (1, ["language/a.js"]))
        for index, (rows, message) in enumerate([
            ([header, *events, events[0]], "duplicate test ID"),
            ([header, events[0]], "inconsistent"),
            ([dict(header, pin_hash="f" * 64), *events], "same pin and profile"),
            ([dict(header, profile_hash="f" * 64), *events], "same pin and profile"),
        ]):
            with self.subTest(message=message):
                bad = self.base / f"bad-{index}.jsonl"
                bad.write_text("".join(json.dumps(row) + "\n" for row in rows))
                self.assertIn(message, compare(actual, bad, 2).stderr)
        for index, payload in enumerate([
            '{"passed_test_ids":[]}', '{"passed_test_ids":["a","a"]}',
            '{"passed_test_ids":[null]}', '{"passed_test_ids":["   "]}',
            '{"results":[{"test_id":"a","outcome":"Pass"}]}',
            '{"results":[],"passed_test_ids":["a"]}',
            '{"passed_test_ids":["a"],"passed_test_ids":["b"]}',
        ]):
            with self.subTest(payload=payload):
                bad = self.base / f"bad-{index}.json"
                bad.write_text(payload)
                self.assertIn("invalid Test262 evidence", compare(bad, actual, 2).stderr)

    def test_expired_and_semantic_waivers_are_not_release_evidence(self):
        waivers = self.base / CONFIG / "test262_conformance_waivers.toml"
        for reason, date, detail in [
            ("host_hook_missing", "2024-01-01", "expired"),
            ("not_yet_implemented", "2099-01-01", "NotYetImplemented"),
            ("intentional_divergence", "2099-01-01", "IntentionalDivergence"),
        ]:
            with self.subTest(reason=reason):
                waivers.write_text(
                    'schema_version = "franken-engine.test262-waiver.v1"\n[[waiver]]\n'
                    'test_id = "language/b.js"\nes2020_clause = "sec-scripts"\n'
                    f'reason_code = "{reason}"\nexpiry_date = "{date}"\n'
                    'tracking_bead = "bd-9vouw.4"\nreviewer = "local-control"\n'
                )
                proc = self.measure(expected=2)
                self.assertIn(detail, proc.stderr)
                self.assertFalse(self.out.exists())

    def test_file_cap_expands_both_script_modes(self):
        test = self.suite / "test/language/a.js"
        test.write_text(test.read_text().replace("flags: [noStrict]", "flags: []"))
        self.git("commit", "-qam", "exercise both modes")
        self.pins.write_text(self.pins.read_text().replace(self.pin, self.git("rev-parse", "HEAD")))
        self.measure("1")
        sample, = self.runs.glob("*/test262_real_corpus_pass_rate_v1.json")
        prefix = json.loads(sample.read_bytes())
        self.assertEqual((prefix["selected_files"], prefix["denominator"], prefix["passed"]), (1, 2, 2))
        path, = self.runs.glob("*/*/test262_case_execution.jsonl")
        self.assertEqual({row["test_id"] for row in map(json.loads, path.read_text().splitlines())},
                         {"language/a.js", "language/a.js#strict"})
        self.assertFalse(self.out.exists())

    def test_runner_rejects_the_wrong_exception_constructor(self):
        test = self.suite / "test/language/b.js"
        test.write_text(
            "/*---\nesid: sec-scripts\nflags: [noStrict]\nnegative:\n"
            "  phase: runtime\n  type: TypeError\n---*/\nthrow new RangeError();\n"
        )
        self.git("commit", "-qam", "wrong guest exception")
        self.pins.write_text(self.pins.read_text().replace(self.pin, self.git("rev-parse", "HEAD")))
        proc = self.measure()
        self.assertIn("FE-T262-1005", proc.stderr)
        path, = self.runs.glob("*/*/test262_case_execution.jsonl")
        cases = {row["test_id"]:row for row in map(json.loads, path.read_text().splitlines())}
        self.assertEqual(cases["language/b.js"]["outcome"], "fail")
        self.assertIn("RangeError", cases["language/b.js"]["error_detail"])

    def test_runner_error_and_mutated_real_outputs_cannot_publish(self):
        # Alter only the output of a real run. Keep both process status and
        # summary lines intact except for the explicit exit and count controls.
        for mode in ("unexpected-exit", "wrong-count", "duplicate-id", "missing-case",
                     "wrong-outcome", "wrong-input", "wrong-variant", "wrong-bytes"):
            with self.subTest(mode=mode):
                wrapper = self.base / ("alter-" + mode)
                wrapper.write_text(
                    "#!/usr/bin/env python3\nimport json, pathlib, subprocess, sys\n"
                    f"mode = {mode!r}\n"
                    f"proc = subprocess.run([{str(self.binary())!r}, *sys.argv[1:]], text=True, stdout=subprocess.PIPE)\n"
                    "log = proc.stdout\n"
                    "path = pathlib.Path(next(line.split('=', 1)[1] for line in log.splitlines() "
                    "if line.startswith('test262 case_execution=')))\n"
                    "rows = [json.loads(line) for line in path.read_text().splitlines()]\n"
                    "if mode == 'wrong-count': log = log.replace('test262 passed=1', 'test262 passed=2')\n"
                    "if mode == 'duplicate-id': rows.append(rows[0])\n"
                    "if mode == 'missing-case': rows.pop()\n"
                    "if mode == 'wrong-outcome': rows[0]['outcome'] = 'fail'\n"
                    "if mode == 'wrong-bytes':\n"
                    "    for row in rows:\n"
                    "        row.update(harness_version='franken-engine.test262-live-harness.v2',\n"
                    "                   variant='non_strict', original_source_sha256='0'*64, guest_source_sha256='0'*64)\n"
                    "if mode in ('wrong-input', 'wrong-variant'):\n"
                    "    new = 'language/x.js' if mode == 'wrong-input' else 'language/a.js#strict'\n"
                    "    evidence = path.with_name('test262_evidence.jsonl')\n"
                    "    evidence.write_text(evidence.read_text().replace('language/a.js', new))\n"
                    "    rows[0]['test_id'] = new\n"
                    "path.write_text(''.join(json.dumps(row) + '\\n' for row in rows))\n"
                    "print(log, end='')\n"
                    "sys.exit(9 if mode == 'unexpected-exit' else proc.returncode)\n"
                )
                wrapper.chmod(0o755)
                proc = self.measure(runner=wrapper, expected=2)
                self.assertIn("incomplete or inconsistent measurement", proc.stderr)
                self.assertIn("test262 execution_mode=live_case_vectors", proc.stderr)
                if mode == "wrong-variant":
                    self.assertRegex(proc.stderr, r"unexpected \['language/a.js#strict'\]|wrong variant or source bytes")
                if mode == "wrong-bytes":
                    self.assertIn("wrong variant or source bytes for language/a.js", proc.stderr)
                self.assertFalse(self.out.exists())
