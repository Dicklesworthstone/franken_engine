#!/usr/bin/env python3
"""Tests for compare_change.py and program_variant.cjs. Needs node and bun.

The two "engine builds" here are stand-ins that run each program in Node and
wrap its output in a frankenctl report after a fixed delay. They test the
decision, not any engine.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_change as change  # noqa: E402

NODE, BUN = shutil.which("node"), shutil.which("bun")

STAND_IN = """#!{python}
import json, subprocess, sys, time
if sys.argv[1] == "version":
    print("frankenctl stand-in")
    sys.exit(0)
source = sys.argv[sys.argv.index("--input") + 1]
time.sleep({delays}[
    "variant" if "/variants/" in source else "held_out" if "/held_out/" in source else "tuned"])
out = subprocess.run([{node!r}, source], capture_output=True, text=True, check=True).stdout
print(json.dumps({{
    "schema_version": "franken-engine.frankenctl.run.v2", "containment_action": "allow",
    "instructions_executed": 1, "lane": "stand-in",
    "replay_input": {{"randomness_transcript": {{"deterministic_witness": {{"event_count": 1, "digest": 1}}}}}},
    "console_output": [{{"level": "Log", "message": line}} for line in out.splitlines()],
}}))
"""


def variant(path, seed, stage):
    done = subprocess.run(
        [NODE, "--expose-internals", str(change.HERE / "program_variant.cjs"), str(path), str(seed), stage],
        capture_output=True, text=True, check=True)
    return done.stdout


def verdicts(tuned, held_out, variant_set, newly_failing=()):
    return {name: {"verdict": verdict, "newly_failing": list(newly_failing) if name == "tuned" else []}
            for name, verdict in zip(change.SETS, (tuned, held_out, variant_set), strict=True)}


class Decision(unittest.TestCase):
    def test_a_gain_on_the_tuned_programs_alone_is_not_a_general_gain(self):
        for held_out, other in (("unclear", "unclear"), ("faster", "unclear"), ("unclear", "faster")):
            self.assertEqual(change.decide(verdicts("faster", held_out, other)), "tuned_only")

    def test_a_general_gain_needs_both_other_sets(self):
        self.assertEqual(change.decide(verdicts("faster", "faster", "faster")), "general_gain")
        self.assertEqual(change.decide(verdicts("unclear", "faster", "faster")), "general_gain")
        self.assertEqual(change.decide(verdicts("unclear", "faster", "unclear")), "no_gain_shown")

    def test_a_loss_or_a_broken_program_outweighs_every_gain(self):
        self.assertEqual(change.decide(verdicts("faster", "faster", "slower")), "regression")
        self.assertEqual(change.decide(verdicts("faster", "faster", "faster", ["x"])), "regression")

    def test_part_of_the_programs_decides_nothing(self):
        everything = verdicts("faster", "faster", "faster")
        self.assertEqual(change.decide(everything, complete=False), "partial")
        del everything["held_out"]
        self.assertEqual(change.decide(everything), "partial")

    def test_a_set_is_judged_by_the_range_over_its_programs(self):
        def rows(ratios):
            return [{"benchmark_id": str(i), "failed": {}, "ratio": {"before": r, "node": 0.1, "bun": 0.1}}
                    for i, r in enumerate(ratios)]

        self.assertEqual(change.judge_set(rows([1.2, 1.3, 1.1, 1.25, 1.2] * 2))["verdict"], "faster")
        self.assertEqual(change.judge_set(rows([0.8, 0.9, 0.7, 0.85, 0.8] * 2))["verdict"], "slower")
        self.assertEqual(change.judge_set(rows([1.01, 1.02, 1.01, 1.02, 1.01] * 2))["verdict"], "unclear")
        # One program became ten times faster and the rest slightly slower.
        self.assertEqual(change.judge_set(rows([10] + [0.97] * 9))["verdict"], "unclear")
        # All on one side, as three noisy programs often are.
        self.assertEqual(change.judge_set(rows([0.88, 0.96, 0.93]))["verdict"], "not_measured")
        failing = [*rows([1.2, 1.2]), {"benchmark_id": "broken", "failed": {"after": "exit_error"}},
                   {"benchmark_id": "missing", "failed": {"before": "exit_error", "after": "exit_error"}}]
        judged = change.judge_set(failing)
        self.assertEqual((judged["programs"], judged["after_vs_before"]["programs"]), (4, 2))
        self.assertEqual((judged["newly_failing"], judged["failing_in_both"]), (["broken"], ["missing"]))


@unittest.skipUnless(NODE and BUN, "needs node and bun")
class Variants(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="variants-")))
        self.peers = [change.runtime(name, name) for name in change.PEERS]

    def case(self, text):
        path = self.directory / "program.js"
        path.write_text(text)
        return {"benchmark_id": "program", "source": str(path), "source_sha256": change.external.digest_file(path)}

    def test_a_seed_fixes_the_variant_and_another_seed_gives_another(self):
        for case in change.external.load_cases(change.MANIFESTS["tuned"], [], [])[:6]:
            first = variant(case["source"], 7, "full")
            self.assertEqual(first, variant(case["source"], 7, "full"))
            self.assertNotEqual(first, variant(case["source"], 8, "full"))
            self.assertNotEqual(first, Path(case["source"]).read_text())

    def test_the_first_stage_keeps_the_output_of_awkward_syntax(self):
        case = self.case(
            "const pick = ({ a = 1, b: { c } = { c: 2 }, ...rest }, [d, ...e] = [3, 4]) => "
            "({ a, c, d, e, rest });\n"
            "class Box { constructor(size) { this.size = size; } get area() { return this.size * this.size; } "
            "static of(size) { return new Box(size); } }\n"
            "outer: for (let i = 0; i < 9; i++) { for (const j of [1, 2]) { if (i * j > 6) continue outer; } }\n"
            "var low = 5; var high = 9; var text = 'low' + low;\n"
            "try { null.x; } catch { low = low + 1; }\n"
            "function size(size) { return size <= high && 'size' in { size }; }\n"
            "console.log(JSON.stringify(pick({ z: 1 })), Box.of(3).area, low, high, text, size(4));\n")
        expected = change.run_peer(self.peers[0], case["source"], 30)["observable_stdout"]
        for seed in range(8):
            changed = self.directory / f"same-{seed}.js"
            changed.write_text(variant(case["source"], seed, "same"))
            self.assertEqual(change.run_peer(self.peers[0], changed, 30).get("observable_stdout"), expected, seed)

    def test_changed_constants_stay_inside_arrays(self):
        """A variant that read past an array ran 17 times slower and looked
        like a finding about the engine."""
        text = ("var a = [1, 2, 3, 4, 5, 6, 7, 8]; var b = [];\n"
                "for (var i = 0; i < 400; i++) { b.push(i % 8); }\n"
                "var sum = 0; for (var j = 0; j < 90000; j++) { sum = sum + a[7] + a[j % 8] + b[(j * 7) % 400]; }\n"
                "console.log(sum);\n")
        path = self.case(text)["source"]
        for seed in range(12):
            changed = self.directory / f"full-{seed}.js"
            changed.write_text(variant(path, seed, "full"))
            self.assertRegex(change.run_peer(self.peers[0], changed, 30)["observable_stdout"], r"^\d+\n\d+\n$", seed)

    def test_a_variant_that_loses_a_value_is_refused(self):
        case = self.case("var a = []; for (var i = 0; i < 100; i++) { a.push(i); }\n"
                         "var last = 99; console.log(a[last] + 1);\n")
        reasons = []
        for seed in range(12):
            reasons += change.make_variant(case, seed, self.directory, *self.peers, 30)[1]
        self.assertTrue(reasons)
        for reason in reasons:
            self.assertIn("prints NaN or undefined", reason)

    def test_a_variant_that_node_and_bun_disagree_on_is_refused(self):
        case = self.case("var n = 100; for (var i = 0; i < n; i++) {} console.log(typeof Bun, i);\n")
        made, reasons = change.make_variant(case, 3, self.directory, *self.peers, 30)
        self.assertIsNone(made)
        self.assertEqual(len(reasons), change.VARIANT_ATTEMPTS)
        self.assertIn("Node and Bun print different output", reasons[0])

    def test_a_variant_that_crashes_is_refused(self):
        case = self.case("var n = 100; if (n !== 2 * 50) { throw n; } for (;;) { break; } console.log(n);\n")
        made, reasons = change.make_variant(case, 3, self.directory, *self.peers, 30)
        self.assertIn("seed 3: Node exit_error, Bun exit_error", reasons)
        self.assertTrue(made is None or made["variant_seed"] != 3)


@unittest.skipUnless(NODE and BUN, "needs node and bun")
class WholeRun(unittest.TestCase):
    """Two stand-in builds go through the real command. Three programs a set
    are enough here because the stand-ins differ by far more than the noise."""

    def setUp(self):
        self.enterContext(mock.patch.object(change, "MIN_PROGRAMS", 3))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="compare-change-"))).resolve()
        self.manifests = {"tuned": self.root / "manifest.json", "held_out": self.root / "held_out" / "manifest.json"}
        for name, path in self.manifests.items():
            path.parent.mkdir(exist_ok=True)
            cases = []
            for number in range(3):
                (path.parent / f"{name}{number}.js").write_text(
                    f"var total = 0; for (var i = 0; i < {100 + number}; i++) {{ total = total + i * 7; }} "
                    "console.log(total);\n")
                cases.append({"benchmark_id": f"{name}-{number}", "category": name, "program_path": f"{name}{number}.js"})
            path.write_text(json.dumps({"author": {"who": "a test"}, "cases": cases}))

    def build(self, name, **delays):
        path = self.root / name
        path.write_text(STAND_IN.format(python=sys.executable, node=NODE, delays=repr(delays)))
        path.chmod(0o755)
        return str(path)

    def compare(self, before, after, *extra):
        out = self.root / f"out-{len(os.listdir(self.root))}"
        code = change.main(["--before", before, "--after", after, "--out", str(out), "--rounds", "2",
                            "--seed", "11", *extra], self.manifests)
        report = json.loads((out / "report.json").read_text())
        samples = [json.loads(line) for line in (out / "samples.jsonl").read_text().splitlines()]
        return code, report, samples

    def test_a_build_that_is_faster_on_the_tuned_programs_only_does_not_pass(self):
        before = self.build("before", tuned=0.2, held_out=0.2, variant=0.2)
        after = self.build("after", tuned=0.0, held_out=0.2, variant=0.2)
        code, report, samples = self.compare(before, after)
        self.assertEqual(report["sets"]["tuned"]["verdict"], "faster")
        self.assertNotEqual(report["decision"], "general_gain")
        self.assertEqual(code, 1)
        # Nine programs, four runtimes, and a first round that is not counted.
        self.assertEqual(len(samples), 9 * 4 * 3)
        self.assertEqual(sum(sample["counted"] for sample in samples), 9 * 4 * 2)
        self.assertEqual((report["seed"], report["held_out_author"]), (11, {"who": "a test"}))
        self.assertNotEqual(report["runtimes"]["before"]["sha256"], report["runtimes"]["after"]["sha256"])

    def test_a_build_that_is_faster_everywhere_passes_and_part_of_a_run_does_not(self):
        before = self.build("before", tuned=0.2, held_out=0.2, variant=0.2)
        after = self.build("after", tuned=0.0, held_out=0.0, variant=0.0)
        code, report, _ = self.compare(before, after)
        self.assertEqual((code, report["decision"]), (0, "general_gain"))
        code, report, _ = self.compare(before, after, "--case", "tuned-1", "--case", "held_out-2")
        self.assertEqual((code, report["decision"]), (1, "partial"))

    def test_a_build_that_prints_something_else_is_a_regression(self):
        before = self.build("before", tuned=0.1, held_out=0.1, variant=0.1)
        after = Path(self.build("after", tuned=0.0, held_out=0.0, variant=0.0))
        after.write_text(after.read_text().replace('"message": line}', '"message": line + "!"}'))
        code, report, _ = self.compare(before, str(after))
        self.assertEqual((code, report["decision"]), (1, "regression"))
        self.assertEqual(len(report["sets"]["held_out"]["newly_failing"]), 3)
        self.assertIn("different_output", report["cases"]["tuned"][0]["failed"]["after"])


if __name__ == "__main__":
    if "--require-live" in sys.argv:
        sys.argv.remove("--require-live")
        if not (NODE and BUN):
            sys.exit("node and bun are required")
    unittest.main()
