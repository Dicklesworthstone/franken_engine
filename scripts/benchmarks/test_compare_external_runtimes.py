#!/usr/bin/env python3
"""Driver and real macro-workload regressions, not engine performance evidence."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "compare_external_runtimes", Path(__file__).with_name("compare_external_runtimes.py"))
assert SPEC and SPEC.loader
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)


class ComparisonTests(unittest.TestCase):
    def report(self, entries=None, **extra):
        document = {"schema_version": "franken-engine.frankenctl.run.v2",
                    "containment_action": "allow", "lane": "baseline_deterministic_profile",
                    "replay_input": {"randomness_transcript": {
                        "deterministic_witness": {"event_count": 1, "digest": 12}}},
                    "instructions_executed": 42, "console_output": entries or []}
        document.update(extra)
        return {"status": "ok", "elapsed_ns": 1000,
                "stdout": json.dumps(document).encode(), "stderr": b""}

    def manifest(self, root, cases=None):
        source = root / "work.js"
        source.write_text("console.log(42);\n")
        path = root / "manifest.json"
        path.write_text(json.dumps({"cases": cases if cases is not None else [
            {"benchmark_id": "case", "category": "macro", "program_path": "work.js", "args": []}]}))
        return path

    def arguments(self, manifest, out):
        binary = str(Path(sys.executable).resolve())
        digest = bench.digest_file(Path(binary))
        args = ["--manifest", str(manifest), "--out", str(out), "--samples", "2", "--warmups", "0"]
        for name in bench.NAMES:
            args.extend(["--" + name, binary, "--" + name + "-sha256", digest])
        return args

    def test_console_mapping_matches_exact_peer_streams(self):
        raw = self.report([{"level": "Log", "message": "hello\nworld"},
                           {"level": "Warn", "message": "warning"}])
        actual = bench.decode_observable("frankenengine", raw)
        peer = bench.decode_observable("quickjs", {"status": "ok", "elapsed_ns": 100,
                                                   "stdout": b"hello\nworld\n", "stderr": b"warning\n"})
        self.assertEqual(actual["observable_sha256"], peer["observable_sha256"])
        self.assertEqual(actual["lane"], "baseline_deterministic_profile")
        self.assertEqual(actual["instructions_executed"], 42)
        self.assertIn("stdout", raw, "decoding must not mutate caller-owned raw data")
        self.assertNotEqual(bench.output_digest(b"ab", b"c"), bench.output_digest(b"a", b"bc"))

    def test_malformed_reports_never_produce_timing_admission(self):
        for document in [None, [], 42, "not an object", {}, {"schema_version": "old"}]:
            raw = {"status": "ok", "stdout": json.dumps(document).encode(), "stderr": b""}
            result = bench.decode_observable("frankenengine", raw)
            self.assertEqual(result["status"], "invalid_report", document)
            self.assertNotIn("observable_sha256", result)
        malformed = {"status": "ok", "stdout": b"not JSON", "stderr": b""}
        self.assertEqual(bench.decode_observable("frankenengine", malformed)["status"], "invalid_report")

    def test_requires_full_evidence_and_unsigned_counts(self):
        complete = {"event_count": 0, "digest": 2**64 - 1}
        transcript = {"randomness_transcript": {"deterministic_witness": complete}}
        for mode in ("canonical", "composable-v1"):
            raw = self.report(replay_input=dict(transcript, witness_mode=mode))
            parsed = bench.decode_observable("frankenengine", raw)
            self.assertEqual(parsed["witness_mode"], mode)
            self.assertEqual(parsed["deterministic_witness"], complete)
        invalid = [self.report(replay_input=value) for value in (None, {}, {"randomness_transcript": {}})]
        for mode in ("boundary-only", "diagnostic-tuple", None, "unknown"):
            invalid.append(self.report(replay_input=dict(transcript, witness_mode=mode)))
        for value in (-1, True, 1.0, "12", 2**64, None):
            invalid.append(self.report(instructions_executed=value))
            for key in ("event_count", "digest"):
                replay = {"randomness_transcript": {"deterministic_witness": dict(complete, **{key: value})}}
                invalid.append(self.report(replay_input=replay))
        for raw in invalid:
            sample = bench.decode_observable("frankenengine", raw)
            self.assertEqual(sample["status"], "invalid_report", raw)
            self.assertNotIn("observable_sha256", sample)

    def test_containment_and_invalid_console_entries_are_refused(self):
        for raw in [self.report(dropped_console_entries=1),
                    self.report(containment_action="sandbox"),
                    self.report(containment_action="suspend"),
                    self.report(containment_action="terminate"),
                    self.report(containment_action="quarantine"),
                    self.report(containment_action="unknown"),
                    self.report(console_output="not an array"),
                    self.report([{"level": "Unknown", "message": "x"}]),
                    self.report([{"level": "Log", "message": 3}])]:
            self.assertEqual(bench.decode_observable("frankenengine", raw)["status"], "invalid_report")
        for non_containing in ("allow", "challenge"):
            decoded = bench.decode_observable(
                "frankenengine",
                self.report([{"level": "Log", "message": "ok"}], containment_action=non_containing),
            )
            self.assertEqual(decoded["status"], "ok")
            self.assertEqual(decoded["containment_action"], non_containing)
        failure = {"status": "exit_error", "exit_code": 2, "stderr": "failed"}
        self.assertEqual(bench.decode_observable("frankenengine", failure), failure)

    def test_real_subprocess_success_failure_and_timeout(self):
        success = bench.execute([sys.executable, "-c", "print(42)"], 5)
        self.assertEqual(success["status"], "ok")
        self.assertEqual(success["stdout"], b"42\n")
        self.assertGreater(success["elapsed_ns"], 0)
        failure = bench.execute([sys.executable, "-c", "import sys;sys.stderr.write('bad');sys.exit(3)"], 5)
        self.assertEqual(failure["status"], "exit_error")
        self.assertEqual(failure["exit_code"], 3)
        self.assertEqual(failure["stderr"], "bad")
        diagnostic = bench.execute([sys.executable, "-c",
                                    "import json,sys; print(json.dumps({'error':'x'*12000})); sys.exit(2)"], 5)
        self.assertEqual(diagnostic["status"], "exit_error")
        self.assertFalse(diagnostic["output_truncated"])
        self.assertEqual(json.loads(diagnostic["stdout"]), {"error": "x" * 12000})
        self.assertEqual(diagnostic["output_sha256"], bench.output_digest(diagnostic["stdout"].encode(), b""))
        timeout = bench.execute([sys.executable, "-c", "import time;time.sleep(10)"], 0.05)
        self.assertEqual(timeout["status"], "timeout")
        self.assertEqual(timeout["timeout_seconds"], 0.05)
        for result in (success, failure, timeout):
            self.assertIn("peak_rss_kib", result)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(subprocess.Popen, "_try_wait"),
                         "requires Linux CPython wait4 support")
    def test_peak_rss_is_per_child_and_excludes_the_launcher_floor(self):
        # A fresh driver avoids inheriting optional libraries from test discovery.
        driver = """
import json, sys
from compare_external_runtimes import execute
large = execute([sys.executable, "-c", "data=bytearray(64*1024*1024)"], 10)
assert large["status"] == "ok"
data = bytearray(32*1024*1024)
del data
small = execute([sys.executable, "-c", "raise SystemExit(3)"], 10)
assert small["exit_code"] == 3
print(json.dumps([large["peak_rss_kib"], small["wait4_peak_kib"],
                  small["launcher_peak_kib"], small["peak_rss_kib"]]))
"""
        output = subprocess.check_output([sys.executable, "-c", driver],
                                         cwd=Path(__file__).parent, timeout=30)
        large, small, launcher, reported = json.loads(output)
        self.assertGreaterEqual(large, 64 * 1024)
        self.assertGreater(small, 0)
        self.assertLess(small, large)
        self.assertLessEqual(small, launcher)
        self.assertIsNone(reported)

    def test_checksum_and_availability_precede_any_execution(self):
        with patch.object(bench, "execute", side_effect=AssertionError("must not execute")):
            self.assertEqual(bench.runtime("quickjs", sys.executable, "bad")["status"], "invalid_checksum")
            self.assertEqual(bench.runtime("quickjs", sys.executable, "0" * 64)["status"], "checksum_mismatch")
            self.assertEqual(bench.runtime("quickjs", "/not/a/real/runtime", "0" * 64)["status"], "unavailable")

    def test_manifest_selection_and_duplicate_ids_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.manifest(root)
            selected = bench.load_cases(manifest, ["case"], ["macro"])
            self.assertEqual(selected[0]["source_sha256"], bench.digest_file(root / "work.js"))
            for requested, categories in [(["missing"], []), ([], ["missing"])]:
                with self.assertRaises(ValueError):
                    bench.load_cases(manifest, requested, categories)
            case = {"benchmark_id": "same", "category": "macro", "program_path": "work.js"}
            self.manifest(root, [case, case])
            with self.assertRaises(ValueError):
                bench.load_cases(manifest, [], [])

    def test_manifest_shape_paths_and_guest_arguments_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for cases in [None, [], [None], [7]]:
                path = root / "manifest.json"
                path.write_text(json.dumps({"cases": cases}))
                with self.assertRaises(ValueError):
                    bench.load_cases(path, [], [])
            for case in [{"benchmark_id": "escape", "program_path": "../escape.js"},
                         {"benchmark_id": "args", "program_path": "work.js", "args": ["extra"]}]:
                path = self.manifest(root, [case])
                with self.assertRaises(ValueError):
                    bench.load_cases(path, [], [])
            path.write_text("[]")
            with self.assertRaises(ValueError):
                bench.load_cases(path, [], [])

    def test_case_limits_are_local_and_cannot_raise_a_run_cap(self):
        opts = SimpleNamespace(instruction_budget=2000, max_heap_objects=200, max_heap_bytes=None)
        case = {"resource_envelope": {"instruction_budget": 1500, "max_heap_objects": 501,
                                      "max_heap_bytes": 2048}}
        limits = bench.engine_limits(case, opts)
        self.assertEqual(limits, {"instruction_budget": 1500, "max_heap_objects": 200,
                                  "max_heap_bytes": 2048})
        spec = {"binary": "runtime"}
        self.assertEqual(bench.command_for("frankenengine", spec, "work.js", limits),
                         ["runtime", "run", "--input", "work.js", "--extension-id", "runtime-comparison",
                          "--goal", "commonjs", "--instruction-budget", "1500",
                          "--max-heap-objects", "200", "--max-heap-bytes", "2048"])
        for peer in ("node", "quickjs", "bun"):
            self.assertEqual(bench.command_for(peer, spec, "work.js", limits), ["runtime", "work.js"])
        self.assertEqual(bench.engine_limits({}, opts), {"instruction_budget": 2000, "max_heap_objects": 200})

    def test_manifest_rejects_malformed_or_unrepresentable_case_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            for envelope in [None, [], {"max_heap_object": 12}, {"max_heap_objects": 2**32},
                             {"max_heap_objects": True}, {"instruction_budget": 0},
                             {"max_heap_bytes": -1}, {"instruction_budget": 1.5},
                             {"max_heap_bytes": "10"}, {"instruction_budget": 2**64}]:
                with self.subTest(envelope=envelope):
                    path = self.manifest(Path(directory), [{"benchmark_id": "limits", "program_path": "work.js",
                                                            "resource_envelope": envelope}])
                    with self.assertRaisesRegex(ValueError, "resource_envelope"):
                        bench.load_cases(path, [], [])

    def test_stats_never_mix_warmup_or_failure_with_measured_samples(self):
        rows = [{"runtime": "node", "phase": phase, "status": status, "elapsed_ns": value}
                for phase, status, value in [("warmup", "ok", 99_000_000),
                                              ("preflight", "ok", 99_000_000),
                                              ("measured", "ok", 1_000_000),
                                              ("measured", "ok", 3_000_000),
                                              ("measured", "timeout", 10_000_000)]]
        stats = bench.summarize(rows)
        self.assertEqual(stats["node"]["count"], 2)
        self.assertEqual(stats["node"]["median_ms"], 2)
        self.assertNotIn("quickjs", stats)
        for row, peak in zip(rows, (900, 900, 30, 20, 800)):
            row["peak_rss_kib"] = peak
        stats = bench.summarize(rows)["node"]
        self.assertEqual(stats["peak_rss_count"], 2)
        self.assertEqual(stats["peak_rss_kib"], 30)
        rows[2]["peak_rss_kib"] = None
        stats = bench.summarize(rows)["node"]
        self.assertEqual(stats["peak_rss_count"], 1)
        self.assertIsNone(stats["peak_rss_kib"])
        self.assertEqual(stats["median_ms"], 2)

    def test_checkpoint_expands_completed_cases_without_retaining_the_decoded_lists(self):
        samples = [{"status": "ok", "iteration": i, "elapsed_ns": 10**9 + i,
                    "observable_stdout": "λ\n🍎", "peak_rss_kib": None,
                    "deterministic_witness": {"digest": 2**64 - 1}} for i in range(99)]
        packed = bench._PackedSamples(samples)
        self.assertLess(len(packed.data), len(json.dumps(samples)))
        failed = [{"status": "exit_error", "stderr": "bad\ninput"}]
        cases = [{"samples": packed}, {"samples": bench._PackedSamples(failed)}, {"samples": []}]
        for _ in range(2):
            stream = io.StringIO()
            json.dump(cases, stream, indent=2, sort_keys=True, default=bench._checkpoint_value)
            self.assertEqual([row["samples"] for row in json.loads(stream.getvalue())],
                             [samples, failed, []])
            self.assertIs(cases[0]["samples"], packed)
        with self.assertRaises(TypeError):
            json.dumps(b"unexpected raw output", default=bench._checkpoint_value)

    def test_measurement_failure_stays_visible_and_all_peers_are_attempted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.manifest(root)
            binary = str(Path(sys.executable).resolve())
            digest = bench.digest_file(Path(binary))
            counter = 0

            def fake_execution(command, timeout):
                nonlocal counter
                counter += 1
                raw = self.report() if command[1] == "run" else {
                    "status": "ok", "stdout": b"different" if counter == 5 else b"", "stderr": b""}
                return dict(raw, elapsed_ns=counter * 1_000_000)

            with patch.object(bench, "runtime", side_effect=lambda name, *_: {
                "name": name, "status": "ready", "binary": binary, "sha256": digest}), \
                patch.object(bench, "execute", side_effect=fake_execution), \
                patch.object(bench, "environment", return_value={}), contextlib.redirect_stdout(io.StringIO()):
                code = bench.main(self.arguments(manifest, root / "result"))
            report = json.loads((root / "result/report.json").read_text())
            row = report["cases"][0]
            self.assertEqual(code, 2)
            self.assertEqual(counter, 6)
            self.assertEqual(row["status"], "not_comparable")
            self.assertNotIn("frankenengine_elapsed_ratio", row)
            self.assertEqual(report["coverage"], {"selected": 1, "comparable": 0, "not_comparable": 1})
            self.assertEqual(len((root / "result/samples.jsonl").read_text().splitlines()), 6)

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.manifest(root)
            output = root / "existing"
            output.mkdir()
            marker = output / "marker"
            marker.write_text("retain evidence")
            with self.assertRaises(ValueError):
                bench.main(self.arguments(manifest, output))
            self.assertEqual(marker.read_text(), "retain evidence")

    def test_consistent_output_cannot_hide_a_different_replay(self):
        binary = str(Path(sys.executable).resolve())
        digest = bench.digest_file(Path(binary))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.manifest(root)
            for field in ("witness_mode", "digest", "event_count", "instructions_executed"):
                with self.subTest(field=field):
                    observed = json.loads(self.report()["stdout"])
                    replay = observed["replay_input"]
                    if field == "witness_mode":
                        replay[field] = "composable-v1"
                    elif field == "instructions_executed":
                        observed[field] += 1
                    else:
                        replay["randomness_transcript"]["deterministic_witness"][field] += 1
                    engine = iter((self.report(), self.report(), self.report(**observed)))

                    def execute(command, timeout):
                        if command[1] == "run":
                            return next(engine)
                        return {"status": "ok", "stdout": b"", "stderr": b"", "elapsed_ns": 2000}

                    out = root / field
                    args = self.arguments(manifest, out) + ["--warmups", "1"]
                    with patch.object(bench, "runtime", side_effect=lambda name, *_: {
                        "name": name, "status": "ready", "binary": binary, "sha256": digest}), \
                        patch.object(bench, "execute", side_effect=execute), \
                        contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(bench.main(args), 2)
                    report = json.loads((out / "report.json").read_text())
                    row, = report["cases"]
                    self.assertNotIn("summary", report)
                    self.assertEqual(row["status"], "not_comparable")
                    self.assertEqual(len(row["samples"]), 9)
                    error, = [s for s in row["samples"] if s["status"] != "ok"]
                    self.assertEqual((error["runtime"], error["phase"]), ("frankenengine", "measured"))
                    self.assertEqual(error["status"], "witness_mode_mismatch" if field == "witness_mode"
                                     else "replay_evidence_mismatch")

    def test_optional_bun_flag_requires_paired_sha256_and_checks_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.manifest(root)
            base_args = self.arguments(manifest, root / "out")
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    bench.parse_args(base_args + ["--bun", sys.executable])
                with self.assertRaises(SystemExit):
                    bench.parse_args(base_args + ["--bun-sha256", "0" * 64])
        with patch.object(bench, "execute", side_effect=AssertionError("must not execute")):
            self.assertEqual(bench.runtime("bun", sys.executable, "bad")["status"], "invalid_checksum")
            self.assertEqual(bench.runtime("bun", sys.executable, "0" * 64)["status"], "checksum_mismatch")
            self.assertEqual(bench.runtime("bun", "/not/a/real/bun", "0" * 64)["status"], "unavailable")
        binary = str(Path(sys.executable).resolve())
        digest = bench.digest_file(Path(binary))
        spoofed_node = {
            "status": "ok",
            "elapsed_ns": 100,
            "exit_code": 0,
            "stdout": json.dumps({"isBun": False, "version": None, "versions": {"node": "26.3.0"}}).encode(),
            "stderr": b"",
        }
        with patch.object(bench, "execute", return_value=spoofed_node):
            self.assertEqual(bench.runtime("bun", binary, digest)["status"], "wrong_runtime")

    def test_four_runtime_mode_includes_bun_ratios_geomean_and_parity_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.manifest(root)
            binary = str(Path(sys.executable).resolve())
            digest = bench.digest_file(Path(binary))
            args = self.arguments(manifest, root / "ok") + ["--bun", binary, "--bun-sha256", digest]
            elapsed_by_runtime = {
                "frankenengine": 12_000_000,
                "node": 6_000_000,
                "quickjs": 3_000_000,
                "bun": 4_000_000,
            }
            def fake_command(name, spec, source, limits, mode):
                return [name, source]

            def fake_execute(command, timeout, mismatch=False):
                name = command[0]
                raw = self.report() if name == "frankenengine" else {
                    "status": "ok", "stdout": b"bun-diff" if name == "bun" and mismatch else b"", "stderr": b""}
                return dict(raw, elapsed_ns=elapsed_by_runtime[name])

            with patch.object(bench, "runtime", side_effect=lambda name, *_: {
                "name": name, "status": "ready", "binary": binary, "sha256": digest}), \
                patch.object(bench, "command_for", side_effect=fake_command), \
                patch.object(bench, "execute", side_effect=fake_execute) as executions, \
                patch.object(bench, "environment", return_value={}), contextlib.redirect_stdout(io.StringIO()):
                code = bench.main(args)
            self.assertEqual(code, 0)
            order = ["frankenengine", "node", "quickjs", "bun"]
            self.assertEqual([call.args[0][0] for call in executions.call_args_list],
                             order + order + order[1:] + order[:1])
            report = json.loads((root / "ok/report.json").read_text())
            self.assertEqual(report["protocol"]["runtimes"], ["frankenengine", "node", "quickjs", "bun"])
            row = report["cases"][0]
            self.assertEqual(row["status"], "comparable")
            self.assertAlmostEqual(row["frankenengine_elapsed_ratio"]["node"], 2.0)
            self.assertAlmostEqual(row["frankenengine_elapsed_ratio"]["quickjs"], 4.0)
            self.assertAlmostEqual(row["frankenengine_elapsed_ratio"]["bun"], 3.0)
            geomean = report["summary"]["geomean_frankenengine_elapsed_ratio"]
            self.assertAlmostEqual(geomean["bun"], 3.0)

            # A Bun output mismatch must mark the case not_comparable and fail closed.
            mismatch_args = self.arguments(manifest, root / "mismatch") + [
                "--bun", binary, "--bun-sha256", digest
            ]
            with patch.object(bench, "runtime", side_effect=lambda name, *_: {
                "name": name, "status": "ready", "binary": binary, "sha256": digest}), \
                patch.object(bench, "command_for", side_effect=fake_command), \
                patch.object(bench, "execute", side_effect=lambda cmd, t: fake_execute(cmd, t, True)), \
                patch.object(bench, "environment", return_value={}), contextlib.redirect_stdout(io.StringIO()):
                mismatch_code = bench.main(mismatch_args)
            self.assertEqual(mismatch_code, 2)
            mismatch_report = json.loads((root / "mismatch/report.json").read_text())
            self.assertEqual(mismatch_report["cases"][0]["status"], "not_comparable")
            self.assertNotIn("summary", mismatch_report)

    def test_live_bun_and_node_runtime_probes_reject_cross_spoofing(self):
        bun_path = shutil.which("bun")
        node_path = shutil.which("node")
        if not bun_path or not node_path:
            self.skipTest("live bun and node required")
        bun_real = str(Path(bun_path).resolve())
        node_real = str(Path(node_path).resolve())
        bun_sha = bench.digest_file(Path(bun_real))
        node_sha = bench.digest_file(Path(node_real))
        bun_spec = bench.runtime("bun", bun_real, bun_sha)
        self.assertEqual(bun_spec["status"], "ready")
        self.assertTrue(bun_spec["bun_version"])
        self.assertEqual(bench.runtime("bun", node_real, node_sha)["status"], "wrong_runtime")
        self.assertEqual(bench.runtime("node", bun_real, bun_sha)["status"], "wrong_runtime")


@unittest.skipUnless(shutil.which("node"), "macro algorithm regressions require Node")
class MacroWorkloadTests(unittest.TestCase):
    def run_workload_probe(self, filename, probe):
        source = Path(__file__).resolve().parents[2] / "benchmarks" / "macro" / filename
        harness = r"""
const fs = require('node:fs'), vm = require('node:vm');
const source = fs.readFileSync(process.argv[1], 'utf8');
vm.runInThisContext("const assert = require('node:assert/strict');\n" + source +
                    '\n' + process.argv[2], {filename: process.argv[1], timeout: 2000});
"""
        result = subprocess.run(
            [shutil.which("node"), "-e", harness, str(source), probe],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "", "loading a workload must not run its full benchmark")

    def test_quicksort_terminates_on_duplicates_and_matches_independent_sort(self):
        self.run_workload_probe("recursive_algorithms.js", r"""
function check(input) {
    const original = input.slice();
    const expected = input.slice().sort((a, b) => a - b);
    const sorter = new QuickSort(input);
    for (let repeat = 0; repeat < 2; repeat++) {
        const result = sorter.sort();
        assert.deepEqual(result.sortedArray, expected, JSON.stringify(input));
        assert.equal(result.isSorted, true);
        assert.deepEqual(input, original, 'sorting must not mutate the input');
    }
}
// Exhaust every small duplicate/pivot arrangement, including the three equal
// values that previously left i == j forever. The reference is Node's sort.
for (let length = 0; length <= 7; length++) {
    for (let code = 0; code < 3 ** length; code++) {
        let value = code;
        const input = [];
        for (let i = 0; i < length; i++, value = Math.floor(value / 3)) {
            input.push(value % 3 - 1);
        }
        check(input);
    }
}
let seed = 911;
for (let length = 8; length <= 256; length += 8) {
    const input = Array.from({length}, () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed % 21 - 10;
    });
    check(input);
    check(input.slice().sort((a, b) => a - b));
    check(input.slice().sort((a, b) => b - a));
    check(Array(length).fill(1));
}
""")

    def test_tree_builder_visits_every_heap_position_once_at_the_requested_depth(self):
        self.run_workload_probe("tree_traversal.js", r"""
for (const depth of [0, 1, 2, 3, 4, 8, 15]) {
    const count = 2 ** depth - 1;
    const generated = [];
    const root = buildBalancedBinaryTree(depth, index => {
        generated.push(index);
        return index;
    });
    const expected = Array.from({length: count}, (_, i) => i + 1);
    assert.deepEqual(generated, expected);
    assert.equal(getDepth(root), depth);
    const queue = root ? [root] : [];
    let leaves = 0;
    // An independent indexed walk checks unique nodes and exact child ranges.
    for (let i = 0; i < queue.length; i++) {
        const node = queue[i];
        assert.equal(node.value, i + 1);
        if (2 * i + 1 < count) {
            assert.equal(node.left.value, 2 * i + 2);
            assert.equal(node.right.value, 2 * i + 3);
            queue.push(node.left, node.right);
        } else {
            assert.equal(node.left, null);
            assert.equal(node.right, null);
            leaves++;
        }
    }
    assert.equal(new Set(queue).size, count);
    assert.equal(queue.length, count);
    assert.equal(leaves, depth ? 2 ** (depth - 1) : 0);
    assert.deepEqual(breadthFirstSearch(root).result, expected);
    assert.equal(depthFirstSearch(root).result.length, count);
}
""")


class PairedColdTests(unittest.TestCase):
    def test_collection_metrics_require_a_complete_matching_profile(self):
        row = {"source": "case.js", "source_sha256": hashlib.sha256(b"1").hexdigest(),
               "frankenengine_limits": {"instruction_budget": 40, "max_heap_objects": 512}}
        run = {"extension_id": "runtime-comparison", "trace_id": "t", "lane": "baseline",
               "replay_input": {"source_label": "case.js", "profile_execution": True,
                                "source": "1", "instruction_budget": 40, "max_heap_objects": 512}}
        data = {"benchmark_name": "case.js", "config": {"enable_memory_profiling": True},
                "memory_stats": {"gc_cycles": 2, "gc_time_ns": 10, "max_gc_pause_ns": 7}}
        profile = {"schema_version": "franken-engine.runtime-profile.v1", "execution_status": "completed",
                   "execution_tier": "canonical_tier_r", "extension_id": "runtime-comparison",
                   "trace_id": "t", "profile": data}
        self.assertEqual(bench.gc_metrics(run, profile, row), data["memory_stats"])
        for change in (dict(schema_version="other"), dict(execution_status="failed"),
                       dict(execution_tier="tier_i"), dict(trace_id="different"), dict(extension_id="other"),
                       dict(profile=dict(data, benchmark_name="other.js")),
                       dict(profile=dict(data, config={"enable_memory_profiling": False}))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bench.gc_metrics(run, dict(profile, **change), row)
        for change in (dict(profile_execution=False), dict(source_label="other.js"), dict(source="2"),
                       dict(instruction_budget=41), dict(max_heap_objects=1024)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bench.gc_metrics(dict(run, replay_input=dict(run["replay_input"], **change)), profile, row)
        for cycles, total, longest in [(0, 0, 0), (0, 1, None), (1, 1, None), (2, 10, 4), (2, 10, 11),
                                        (True, 1, 1), (2, False, 0), (2, 1, True), (2, -1, 0),
                                        (1, 2**64, 2**64)]:
            with self.subTest(cycles=cycles, total=total, longest=longest), self.assertRaises(ValueError):
                data["memory_stats"] = dict(gc_cycles=cycles, gc_time_ns=total, max_gc_pause_ns=longest)
                bench.gc_metrics(run, profile, row)

    def test_profile_replay_drift_or_missing_file_refuses_the_whole_probe_set(self):
        source = Path(__file__).resolve()
        run = {"schema_version": "franken-engine.frankenctl.run.v2", "instructions_executed": 57,
               "lane": "baseline", "containment_action": "allow", "console_output": [],
               "replay_input": {"randomness_transcript": {
                   "deterministic_witness": {"event_count": 1, "digest": 22}}}}

        def raw(doc):
            return dict(status="ok", stdout=json.dumps(doc).encode(), stderr=b"")

        sample = bench.decode_observable("frankenengine", raw(run))
        sample.update(runtime="frankenengine", command=["engine", "run", "--input", str(source)])
        row = dict(samples=[sample], source=str(source), source_sha256=bench.digest_file(source))
        for field, value in (("instructions_executed", 56), ("lane", "other"),
                             ("containment_action", "challenge"), ("console_output", [{"level": "Log", "message": "1"}]),
                             ("replay_input", dict(run["replay_input"], witness_mode="composable-v1")),
                             ("replay_input", {"randomness_transcript": {
                                 "deterministic_witness": {"event_count": 1, "digest": 23}}}), (None, None)):
            doc = dict(run)
            if field:
                doc[field] = value
            with self.subTest(field=field), patch.object(bench, "execute", return_value=raw(doc)) as execute:
                result = bench.collect_gc_probes(row, source / "absent", 2, 10)
                self.assertEqual(result["status"], "failed")
                self.assertNotIn("max_gc_pause_ns", result)
                failed, = result["runs"]
                self.assertEqual(failed["status"], "profile_mismatch" if field else "invalid_profile")
                execute.assert_called_once()

    def test_late_gc_failure_preserves_earlier_observations_without_a_partial_maximum(self):
        source = Path(__file__).resolve()
        row = dict(source=str(source), source_sha256=bench.digest_file(source), frankenengine_limits={})
        run = {"schema_version": "franken-engine.frankenctl.run.v2", "instructions_executed": 57,
               "extension_id": "runtime-comparison", "trace_id": "t", "lane": "baseline",
               "containment_action": "allow", "console_output": [],
               "replay_input": {"profile_execution": True, "source_label": str(source),
                                "source": source.read_text(), "randomness_transcript": {
                                    "deterministic_witness": {"event_count": 1, "digest": 22}}}}
        raw = dict(status="ok", stdout=json.dumps(run).encode(), stderr=b"")
        sample = bench.decode_observable("frankenengine", raw)
        row["samples"] = [dict(sample, runtime="frankenengine", command=["engine", "run"])]
        profile = {"schema_version": "franken-engine.runtime-profile.v1", "execution_status": "completed",
                   "execution_tier": "canonical_tier_r", "extension_id": "runtime-comparison", "trace_id": "t",
                   "profile": {"benchmark_name": str(source), "config": {"enable_memory_profiling": True},
                               "memory_stats": {"gc_cycles": 1, "gc_time_ns": 10, "max_gc_pause_ns": 10}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "0.json").write_text(json.dumps(profile))
            with patch.object(bench, "execute", side_effect=[raw, {"status": "timeout"}]):
                result = bench.collect_gc_probes(row, path, 3, 10)
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("max_gc_pause_ns", result)
        self.assertEqual([p["status"] for p in result["runs"]], ["ok", "timeout"])
        self.assertEqual(result["runs"][0]["max_gc_pause_ns"], 10)

    def test_profile_phase_keeps_completed_and_refused_cases_packed(self):
        source = Path(__file__).resolve()
        samples = [dict(runtime="frankenengine", command=["engine", "run"])]
        timed = bench._PackedSamples(samples)
        refused = bench._PackedSamples([{"status": "exit_error", "stderr": "bad input"}])
        rows = [dict(status="running", samples=timed, source=str(source),
                     source_sha256=bench.digest_file(source)),
                dict(status="not_comparable", samples=refused),
                dict(status="running", samples=timed, source=str(source), source_sha256="changed")]
        # A failed profile must be checkpointed, even if a subsequent
        # workload is skipped or has changed on disk.
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(bench, "execute", return_value={"status": "timeout"}) as execute:
                bench.profile_cases(rows, Path(directory), 2, 10)
            execute.assert_called_once_with(
                ["engine", "run", "--emit-profile", str(Path(directory) / "0" / "0.json")], 10)
        self.assertEqual([row["samples"] for row in rows], [timed, refused, timed])
        for i in (0, 2):
            self.assertIsInstance(rows[i]["gc_probes"]["runs"], bench._PackedSamples)
            self.assertEqual(rows[i]["reason"], "GC probe failed")
        restored = json.loads(json.dumps(rows, default=bench._checkpoint_value))
        self.assertEqual([row["status"] for row in restored], ["not_comparable"] * 3)
        self.assertEqual([row["samples"] for row in restored], [samples, refused.unpack(), samples])
        self.assertEqual([row["gc_probes"] for row in restored], [
            {"status": "failed", "runs": [{"status": "timeout"}]},
            {"status": "skipped", "runs": []},
            {"status": "failed", "runs": [{"status": "source_changed"}]}])

    def observations(self):
        samples = []
        for phase, times in (("preflight", [1000]), ("warmup", [1, 2000]), ("measured", [85, 100, 115])):
            for i, duration in enumerate(times):
                for factor, name in enumerate(bench.COLD_NAMES, start=1):
                    samples.append(dict(benchmark_id="constant", runtime=name, phase=phase, iteration=i,
                                        pid=len(samples) + 1, elapsed_ns=duration * factor * 1_000_000,
                                        observable_sha256="b" * 64, source_sha256="c" * 64,
                                        exit_code=0, status="ok"))
        return samples

    def test_incomplete_or_inconsistent_rounds_rejected(self):
        samples = self.observations()
        for invalid in [samples[:-1], samples + samples[-1:], samples[1:] + samples[-1:]]:
            with self.assertRaises(ValueError):
                bench.cold_blocks(invalid, 3, 2)
        for change in (dict(pid=1), dict(iteration=0), dict(phase="warmup"), dict(runtime="quickjs"),
                       dict(benchmark_id="other"), dict(source_sha256="d" * 64), dict(elapsed_ns=0),
                       dict(observable_sha256="a" * 64), dict(exit_code=1), dict(status="timeout")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bench.cold_blocks(samples[:-1] + [dict(samples[-1], **change)], 3, 2)

    @unittest.skipUnless(importlib.util.find_spec("scipy"), "cold bootstrap requires SciPy")
    def test_paired_estimates_match_scalar_log_ratios_exactly(self):
        import math
        import numpy as np

        bootstrap = bench.load_bootstrap()
        rng = np.random.default_rng(413)
        for n in (2, 31, 60):
            blocks = {name: rng.integers(1, 10**10, n).tolist() for name in bench.COLD_NAMES}
            if n == 2:
                blocks["bun"] = blocks["frankenengine"].copy()
            actual = bench.paired_estimates(blocks, bootstrap)
            for name in ("node", "bun"):
                with self.subTest(peer=name, pairs=n):
                    mid, lo, hi = bootstrap(blocks["frankenengine"], blocks[name],
                                            lambda a, b: np.mean(np.log(b) - np.log(a)))
                    self.assertEqual(actual[name], {
                        "throughput_ratio": math.exp(mid), "bca_95": [math.exp(lo), math.exp(hi)],
                        "independent_pairs": n})

    @unittest.skipUnless(importlib.util.find_spec("scipy"), "cold bootstrap requires SciPy")
    def test_cv_boundary_and_matched_intervals_ignore_preparation_and_log_order(self):
        bca_ci = bench.load_bootstrap()

        def summarize(samples):
            row = dict(samples=samples, stats=bench.summarize(samples, bench.COLD_NAMES))
            bench.cold_case(row, SimpleNamespace(samples=3, warmups=2), bca_ci)
            return row

        samples = self.observations()
        row = summarize(samples)
        self.assertEqual(row["status"], "comparable")
        self.assertEqual(row["stats"]["frankenengine"]["cv"], 0.15)
        self.assertEqual(row["stats"]["frankenengine"]["p95_ms"], 115)
        self.assertEqual(row["paired_estimates"], summarize(samples[::2] + samples[1::2])["paired_estimates"])
        packed = bench._PackedSamples(samples)
        restored = dict(samples=packed, stats=bench.summarize(samples, bench.COLD_NAMES))
        bench.cold_case(restored, SimpleNamespace(samples=3, warmups=2), bca_ci)
        self.assertIs(restored["samples"], packed)
        self.assertEqual(json.loads(json.dumps(restored, default=bench._checkpoint_value)), row)
        for peer, ratio in (("node", 2), ("bun", 3)):
            paired = row["paired_estimates"][peer]
            self.assertEqual(paired["independent_pairs"], 3)
            for value in [paired["throughput_ratio"], *paired["bca_95"]]:
                self.assertAlmostEqual(value, ratio)
        samples[-3]["elapsed_ns"] += 1
        noisy = summarize(samples)
        self.assertEqual(noisy["status"], "noisy")
        self.assertEqual(noisy["noisy_runtimes"], ["frankenengine"])

    @unittest.skipUnless(importlib.util.find_spec("scipy"), "cold bootstrap requires SciPy")
    def test_live_state_reset_budget_and_missing_peer(self):
        names = ("frankenengine", "node", "bun")
        binaries = {name: shutil.which(os.getenv("FRANKENCTL_BIN", "frankenctl")
                                       if name == "frankenengine" else name) for name in names}
        if not all(binaries.values()):
            self.skipTest("requires FRANKENCTL_BIN, Node and Bun")
        root = Path(tempfile.mkdtemp(prefix="cold-pair-"))
        source = root / "state.js"
        source.write_text("var count = (typeof count === 'undefined' ? 0 : count) + 1; console.log(count);\n")
        manifest = root / "manifest.json"
        pins = {key: subprocess.check_output([binaries[name], "--version"], text=True).strip().lstrip("v")
                for name, key in [("node", "node_lts"), ("bun", "bun_stable")]}
        envelope = {"max_heap_objects": 524288, "instruction_budget": 50000000}
        manifest.write_text(json.dumps({"runtime_pins": pins, "fairness_policy": {},
                                        "cases": [{"benchmark_id": "state", "program_path": source.name,
                                                   "resource_envelope": envelope}]}))
        driver = Path(__file__).resolve().with_name("compare_external_runtimes.py")
        flags = [sys.executable, str(driver), "--paired-cold", "--samples", "3", "--warmups", "1"]
        for name, binary in binaries.items():
            with Path(binary).open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            flags.extend(["--" + name, str(Path(binary).absolute()), "--" + name + "-sha256", digest])

        def run(label, *extra, corpus=manifest, mode=None):
            out = root / label
            if mode:
                extra += ("--witness-mode", mode)
            proc = subprocess.run([*flags, "--manifest", str(corpus), "--out", str(out), *extra], cwd=root,
                                  text=True, capture_output=True, timeout=90)
            self.assertIn(proc.returncode, (0, 2), proc.stderr)
            self.assertTrue((out / "report.json").is_file(), proc.stderr)
            report = json.loads((out / "report.json").read_text())
            self.assertFalse(report["publication_allowed"])
            self.assertEqual(report["protocol"]["frankenengine_witness_mode"], mode or "canonical")
            self.assertNotIn("summary", report)
            self.assertEqual(proc.returncode, 0 if report["status"] == "complete" else 2, proc.stderr)
            row, = report["cases"]
            printed = json.loads(proc.stdout)
            self.assertEqual(printed["case"], row["benchmark_id"])
            self.assertEqual(printed["status"], row["status"])
            self.assertEqual(printed["paired"], row.get("paired_estimates"))
            events = (out / "samples.jsonl").read_text().splitlines()
            self.assertEqual([json.loads(line) for line in events], row["samples"])
            return row

        row = run("state")
        self.assertNotIn("gc_probes", row)
        self.assertIn(row["status"], {"comparable", "noisy"})
        self.assertEqual(row["frankenengine_limits"], envelope)
        for sample in row["samples"]:
            if sample["runtime"] == "frankenengine":
                self.assertEqual(sample["command"][-4:], ["--instruction-budget", "50000000",
                                                         "--max-heap-objects", "524288"])
            else:
                self.assertEqual(len(sample["command"]), 2)
        self.assertEqual(len({s["pid"] for s in row["samples"]}), 15)
        self.assertEqual({(s["observable_stdout"], s["observable_stderr"]) for s in row["samples"]},
                         {("1\n", "")})
        expected = hashlib.sha256((2).to_bytes(8, "big") + b"1\n").hexdigest()
        self.assertEqual({s["observable_sha256"] for s in row["samples"]}, {expected})
        for name in ("node", "bun"):
            self.assertEqual(row["paired_estimates"][name]["independent_pairs"], 3)
        other = run("composed", mode="composable-v1")
        proofs = []
        for case, mode in ((row, "canonical"), (other, "composable-v1")):
            self.assertIn(case["status"], {"comparable", "noisy"})
            self.assertEqual({s["observable_sha256"] for s in case["samples"]}, {expected})
            engine = [s for s in case["samples"] if s["runtime"] == "frankenengine"]
            self.assertEqual([s["phase"] for s in engine], ["preflight", "warmup"] + ["measured"] * 3)
            for sample in case["samples"]:
                if sample["runtime"] == "frankenengine":
                    self.assertEqual(sample["witness_mode"], mode)
                    self.assertEqual("--witness-mode" in sample["command"], mode == "composable-v1")
                else:
                    self.assertNotIn("deterministic_witness", sample)
                    self.assertEqual(len(sample["command"]), 2)
            unique = {(s["instructions_executed"], s["deterministic_witness"]["event_count"],
                       s["deterministic_witness"]["digest"]) for s in engine}
            self.assertEqual(len(unique), 1)
            proofs.append(unique.pop())
        self.assertGreater(proofs[0][0], 0)
        self.assertEqual(proofs[0][1], 3)
        self.assertEqual(proofs[0][:2], proofs[1][:2])
        self.assertNotEqual(proofs[0][2], proofs[1][2])
        idle = run("idle", "--gc-probes", "1", mode="composable-v1")
        self.assertEqual(idle["gc_probes"]["status"], "complete")
        self.assertEqual(idle["gc_probes"]["gc_cycles"], 0)
        self.assertIsNone(idle["gc_probes"]["max_gc_pause_ns"])
        pressure = root / "pressure.js"
        pressure.write_text("let sum=0; for(let i=0;i<1500;i++){const o={n:i}; sum+=o.n;} console.log(sum);")
        corpus = root / "pressure.json"
        corpus.write_text(json.dumps({"runtime_pins": pins, "fairness_policy": {},
                                      "cases": [{"benchmark_id": "pressure", "program_path": pressure.name}]}))
        measured = run("collections", "--gc-probes", "2", "--max-heap-objects", "512", corpus=corpus)
        self.assertIn(measured["status"], {"comparable", "noisy"})
        self.assertEqual(len(measured["samples"]), 15)
        self.assertTrue(all("--emit-profile" not in s["command"] for s in measured["samples"]))
        self.assertEqual(measured["stats"]["frankenengine"]["count"], 3)
        probes = measured["gc_probes"]
        self.assertEqual(probes["runs_with_gc"], 2)
        self.assertGreaterEqual(probes["gc_cycles"], 2)
        self.assertGreater(probes["max_gc_pause_ns"], 0)
        engine = next(s for s in measured["samples"] if s["runtime"] == "frankenengine")
        raw = []
        for probe in probes["runs"]:
            self.assertEqual(probe["command"][:-2], engine["command"])
            self.assertEqual(probe["command"][-2], "--emit-profile")
            self.assertEqual(probe["deterministic_witness"], engine["deterministic_witness"])
            path = Path(probe["command"][-1])
            self.assertEqual(probe["profile_sha256"], bench.digest_file(path))
            raw.append(json.loads(path.read_bytes())["profile"]["memory_stats"])
        self.assertEqual(probes["gc_cycles"], sum(m["gc_cycles"] for m in raw))
        self.assertEqual(probes["gc_time_ns"], sum(m["gc_time_ns"] for m in raw))
        self.assertEqual(probes["max_gc_pause_ns"], max(m["max_gc_pause_ns"] for m in raw))
        for label, args, expected in (("budget", ["--instruction-budget", "1"], "exit_error"),
                                      ("missing", ["--bun", str(root / "absent")], "unavailable")):
            failed = run(label, "--gc-probes", "1", *args)
            self.assertEqual(failed["gc_probes"], {"status": "skipped", "runs": []})
            if label == "budget":
                self.assertEqual(failed["frankenengine_limits"]["instruction_budget"], 1)
            self.assertEqual(failed["status"], "not_comparable")
            self.assertNotIn("paired_estimates", failed)
            self.assertEqual({s["runtime"] for s in failed["samples"]}, set(names))
            self.assertEqual({s["status"] for s in failed["samples"]}, {"ok", expected})

        source = root / "mismatch.js"
        source.write_text("console.log(typeof Bun === 'undefined' ? 'standard' : 'alternate');\n")
        mismatch = root / "mismatch.json"
        mismatch.write_text(json.dumps({"runtime_pins": pins, "fairness_policy": {},
                                        "cases": [{"benchmark_id": "mismatch", "program_path": source.name}]}))
        refused = run("disagree", corpus=mismatch)
        self.assertEqual(refused["status"], "not_comparable")
        self.assertNotIn("paired_estimates", refused)
        self.assertEqual({s["phase"] for s in refused["samples"]}, {"preflight"})
        self.assertEqual({s["status"] for s in refused["samples"]}, {"ok", "behavior_mismatch"})
        self.assertEqual({s["runtime"]: s["observable_stdout"] for s in refused["samples"]},
                         {"frankenengine": "standard\n", "node": "standard\n", "bun": "alternate\n"})

        mixed = root / "mixed.json"
        mixed.write_text(json.dumps({"runtime_pins": pins, "fairness_policy": {}, "cases": [
            {"benchmark_id": "first", "program_path": "state.js"},
            {"benchmark_id": "mismatch", "program_path": source.name},
            {"benchmark_id": "last", "program_path": "state.js"}]}))
        out = root / "mixed"
        proc = subprocess.run([*flags, "--manifest", str(mixed), "--out", str(out), "--gc-probes", "1"],
                              cwd=root, text=True, capture_output=True, timeout=90)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["status"], "degraded")
        rows = report["cases"]
        self.assertEqual([r["benchmark_id"] for r in rows], ["first", "mismatch", "last"])
        self.assertEqual([len(r["samples"]) for r in rows], [15, 3, 15])
        self.assertEqual([r["gc_probes"]["status"] for r in rows], ["complete", "skipped", "complete"])
        self.assertEqual(rows[1]["status"], "not_comparable")
        self.assertEqual({s["status"] for s in rows[1]["samples"]}, {"ok", "behavior_mismatch"})
        self.assertEqual([s for r in rows for s in r["samples"]],
                         [json.loads(line) for line in (out / "samples.jsonl").read_text().splitlines()])


if __name__ == "__main__":
    if sys.argv[1:2] != ["--require-live"]:
        unittest.main()
    else:
        # A skipped peer or missing bootstrap dependency leaves DSR without
        # a live comparison. Keep optional discovery for local development.
        if not os.getenv("FRANKENCTL_BIN"):
            sys.exit("--require-live needs FRANKENCTL_BIN pointing to the release build")
        result = unittest.main(argv=[sys.argv[0], *sys.argv[2:]], exit=False).result
        if result.skipped:
            for test, reason in result.skipped:
                print(f"Required benchmark check skipped {test.id()} ({reason})", file=sys.stderr)
        sys.exit(0 if result.testsRun and result.wasSuccessful() and not result.skipped else 1)
