"""Section 14 arithmetic and evidence checks. Synthetic data is confined to tests."""

import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.verify_section14_score import (
    BASELINES, DOCS, FLAGS, ROOT, check_grid, check_observations, check_scores, read, verify_signature,
)


class Section14(unittest.TestCase):
    def setUp(self):
        self.cases = read(DOCS / "extension_heavy_workload_matrix_v1.json")["cases"]
        rows = [dict.fromkeys(FLAGS, True) | dict(
            workload_id=c["workload_id"], throughput_franken_tps=3000,
            throughput_baseline_tps=1000, weight=1 / 15,
        ) for c in self.cases]
        self.now = datetime.now(timezone.utc).isoformat()
        self.original = dict(node_cases=rows, bun_cases=copy.deepcopy(rows),
                             native_coverage_progression=[dict(native_slots=1, total_slots=2,
                                                               recorded_at_utc=self.now)],
                             replacement_lineage_ids=["test-slot"])
        self.claimed = dict(score_vs_node=3.0, score_vs_bun=3.0)

    def test_denominators_and_exact_threshold(self):
        problems = []
        check_grid(self.original, {"input": self.original}, problems)
        self.assertEqual(problems, [])
        check_scores(self.original, self.claimed)
        for key in BASELINES:
            for mut in ["drop", "duplicate", "weight", *FLAGS]:
                with self.subTest(key=key, mutation=mut):
                    changed = copy.deepcopy(self.original)
                    rows = changed[key]
                    if mut == "drop":
                        rows.pop()
                    elif mut == "duplicate":
                        rows[0] = rows[1]
                    elif mut == "weight":
                        rows[0][mut] = 0
                    else:
                        rows[0].pop(mut)
                        rows[1][mut] = False
                    problems = []
                    check_grid(changed, {"input": changed}, problems)
                    self.assertTrue(problems)
            changed = copy.deepcopy(self.original)
            changed[key][0]["throughput_franken_tps"] = 2999.9999999999995
            with self.assertRaisesRegex(ValueError, "below_threshold"):
                check_scores(changed, self.claimed)

    def test_observations_require_the_same_run_and_golden_effects(self):
        env = dict(project={"dirty": False}, host={"arch": "test"}, toolchain={},
                   policy={"policy_id": "test"}, captured_at_utc=self.now)
        pins = dict(franken_engine="0.3.0", node_lts="22.13.1", bun_stable="1.1.43")
        recordings = {}
        run = dict(run_id="unit", runtime_pins=pins, native_slots={"one": "test-slot"},
                   environment={k: v for k, v in env.items() if k != "captured_at_utc"},
                   schema_version="franken-engine.extension-heavy-workload-matrix.v1",
                   measured_at_utc=self.now, measurements=recordings)
        self.original["section_14"] = run
        goldens = {g["workload_id"]: g for g in read(DOCS / "extension_heavy_golden_outputs_v1.json")["entries"]}
        for case in self.cases:
            name = case["workload_id"]
            recordings[name] = {runtime: dict(
                goldens[name], runtime_version=version, policy_id="test", run_id="unit",
                workload=case, latency_p50_ms=1, latency_p95_ms=2, latency_p99_ms=3,
                error_rate_ppm=0, allocation_bytes=1, peak_memory_bytes=1,
                throughput=3000 if runtime == "franken_engine" else 1000,
            ) for runtime, version in pins.items()}
        check_observations(self.original, self.cases, env, "unit")
        for field, value in [("runtime_version", "other"), ("run_id", "other"),
                             ("policy_id", "other"), ("workload", self.cases[1]),
                             ("canonical_output", {}), ("security_envelope", {}),
                             ("latency_p99_ms", 4), ("error_rate_ppm", 1), ("throughput", 3001)]:
            with self.subTest(field=field):
                altered = copy.deepcopy(self.original)
                altered["section_14"]["measurements"]["boot-storm-s"]["franken_engine"][field] = value
                with self.assertRaises(ValueError):
                    check_observations(altered, self.cases, env, "unit")
        for field, value in [("native_slots", {"one": "unrelated"}), ("environment", {}),
                             ("measured_at_utc", "1970-01-01T00:00:00Z"), ("schema_version", "future")]:
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    check_observations(dict(self.original, section_14=run | {field: value}), self.cases, env, "unit")

    def test_signature_binds_unmodified_input_and_exact_lock(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        work = Path(tempfile.mkdtemp())
        raw = json.dumps(self.original).encode()
        (work / "repro.lock").write_bytes(b"first")
        message = b"FE-CLAIM-010/v1\0" + hashlib.sha256(b"first").digest() + hashlib.sha256(raw).digest()
        (work / "repro.lock.sig").write_bytes(key.sign(message))
        verify_signature(public, work, raw)
        with self.assertRaisesRegex(ValueError, "invalid_run_signature"):
            verify_signature(public, work, raw + b" ")
        (work / "repro.lock").write_bytes(b"second")
        with self.assertRaisesRegex(ValueError, "invalid_run_signature"):
            verify_signature(public, work, raw)

    def test_real_calculator_and_neighboring_locks(self):
        base = ROOT / "artifacts/fe_claim_010_promotion"
        base.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(dir=base, prefix="two scores "))
        gate = ROOT / "scripts/run_fe_claim_010_promotion_gate.sh"
        release = ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target") / "release/frankenctl"
        binary = Path(os.environ.get("FRANKENCTL_BIN") or release).resolve(strict=True)
        env = os.environ.copy()
        env.pop("FE_CLAIM_010_SCORE_PATH", None)
        env.pop("FE_CLAIM_010_PUBLIC_KEY_HEX", None)
        env.update(FRANKENCTL_BIN=str(binary), FE_CLAIM_010_SCORE_SEARCH_ROOT=str(work),
                   FE_CLAIM_010_PROMOTION_ARTIFACT_ROOT=str(work / "out"))

        def inspect(score=None):
            options = env if score is None else dict(env, FE_CLAIM_010_SCORE_PATH=str(score))
            result = subprocess.run([gate, "ci"], cwd=ROOT, env=options, text=True,
                                    capture_output=True, timeout=30, check=True)
            decision = read(Path(result.stdout.splitlines()[0].split("=", 1)[1]))
            self.assertEqual(decision["decision"], "STAY_TARGET")
            return decision["live_score"]

        for name in ("first", "second"):
            if name == "second":
                target = work / "relocated target"
                (target / "release").mkdir(parents=True)
                (target / "release/frankenctl").symlink_to(binary)
                env.pop("FRANKENCTL_BIN")
                env["CARGO_TARGET_DIR"] = str(target)
            (work / f"{name}.json").write_text(json.dumps(self.original))
            proc = subprocess.run([binary, "benchmark", "score", "--input", f"{name}.json",
                                   "--trace-id", name, "--output", f"{name}-score.json"],
                                  cwd=work, capture_output=True, timeout=30, check=True)
            self.assertTrue(json.loads(proc.stdout)["publish_allowed"])
            result = inspect(work / f"{name}-score.json")
            self.assertEqual(result["blockers"], ["missing_operator_public_key"])
            self.assertTrue(result["bundle_verified"])
        # A good bundle cannot be verified by a different checkout's default
        # frankenctl when the selected target has no executable.
        missing = work / "absent target"
        env["CARGO_TARGET_DIR"] = str(missing)
        refused = inspect(work / "second-score.json")
        self.assertFalse(refused["bundle_verified"])
        self.assertIn(str(missing / "release/frankenctl"), " ".join(refused["blockers"]))
        env["CARGO_TARGET_DIR"] = str(target)
        first, second = (work / f"{name}-score.bundle" for name in ("first", "second"))
        # Control the recorded times, including a pair that both round to
        # the same floating-point second. Use a wider interval only when
        # the underlying filesystem itself cannot store distinct instants.
        epoch = max(p.stat().st_mtime_ns for p in work.rglob("*.json")) // 10**9
        stamp = (epoch + 4) * 10**9

        def place_after(path, earlier):
            os.utime(earlier, ns=(stamp, stamp))
            os.utime(path, ns=(stamp + 1, stamp + 1))
            if path.stat().st_mtime_ns == earlier.stat().st_mtime_ns:
                later = stamp + 2 * 10**9
                os.utime(path, ns=(later, later))
            self.assertGreater(path.stat().st_mtime_ns, earlier.stat().st_mtime_ns)

        for bundle in (first, second):
            os.utime(bundle / "results.json", ns=(stamp, stamp))
        self.assertEqual(inspect()["path"], str(first / "results.json"))
        for newer, older in [(first, second), (second, first)]:
            place_after(newer / "results.json", older / "results.json")
            self.assertEqual(inspect()["path"], str(newer / "results.json"))
            self.assertTrue(inspect(older / "results.json")["bundle_verified"])
        unrelated = work / "unrelated.json"
        unrelated.write_bytes(proc.stdout)
        place_after(unrelated, second / "results.json")
        observed = inspect()
        self.assertEqual(observed["path"], str(unrelated))
        self.assertFalse(observed["has_repro_lock"])
        self.assertFalse(observed["qualified"])
        place_after(second / "results.json", unrelated)
        self.assertTrue(inspect()["bundle_verified"])
        self.assertFalse(inspect(unrelated)["has_repro_lock"])
        (first / "repro.lock").rename(first / "original.lock")
        self.assertFalse(inspect(first / "results.json")["bundle_verified"])
        (first / "repro.lock").write_bytes((second / "repro.lock").read_bytes())
        self.assertFalse(inspect(first / "results.json")["bundle_verified"])
