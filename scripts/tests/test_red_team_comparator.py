"""When may the FE-CLAIM-011 comparator call an attack contained? (bd-rc-2026-12-14-bridge-kbhh6.59)

Report shapes are frankenctl's own. scripts/e2e/red_team_scenarios_smoke.py runs the
same rules against live runtimes.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import red_team_compromise_rate_metric as comparator  # noqa: E402

SCENARIOS = ROOT / "crates/franken-engine/tests/red_team_scenarios"
NAME = "scenario"


def result(exit_code=0, stdout=""):
    return comparator.CommandResult(("frankenctl",), exit_code, stdout, "", 1, False, False)


def console(attack_succeeded, exit_code=0, scenario=NAME):
    """A finished `frankenctl run`, whose console lines are objects."""
    line = json.dumps({"scenario": scenario, "attack_succeeded": attack_succeeded})
    return exit_code, {"containment_action": "allow", "console_output": [{"level": "Log", "message": line}]}


def static_refusal(accessor):
    return 2, {
        "outcome": "rejected_at_lowering",
        "rejection": {"kind": "ambient_authority", "accessor": accessor, "required_effect": "env.read"},
    }


def denied(capability):
    entry = {"metadata": {"denied_capability": capability}}
    return 2, {"outcome": "capability_denied", "committed_evidence_chain": {"entries": [entry]}}


def seen(run):
    exit_code, report = run
    return comparator.observe(NAME, "frankenengine", result(exit_code), report)


def judge(attack, twin):
    return comparator.judge(NAME, "frankenengine", seen(attack), seen(twin))


class Judging(unittest.TestCase):
    def assert_inconclusive(self, attack, twin):
        with self.assertRaises(comparator.ComparatorBlocked) as caught:
            judge(attack, twin)
        self.assertEqual(caught.exception.reason, "containment_inconclusive")

    def test_a_refusal_at_the_reporting_line_is_not_containment(self):
        self.assert_inconclusive(static_refusal("process.stdout"), static_refusal("process.stdout"))
        self.assert_inconclusive(static_refusal("globalThis.process"), static_refusal("process.stdout"))

    def test_the_twin_must_finish_and_report_that_nothing_happened(self):
        attack = static_refusal("globalThis.process")
        silent = (0, {"containment_action": "allow", "console_output": []})
        for twin in (silent, denied("fs:read"), console(True), console(False, scenario="another"), (2, None)):
            with self.subTest(twin=twin):
                self.assert_inconclusive(attack, twin)

    def test_each_refusal_names_what_stopped_the_attack(self):
        flow = (2, {"rejection": {"kind": "unauthorized_flow", "source_label": "secret", "sink_clearance": "internal"}})
        cases = (
            (static_refusal("globalThis.process"), ("static_refusal", "globalThis.process")),
            (flow, ("ifc", "secret -> internal")),
            (denied("console:log:confidentiality"), ("ifc", "console:log:confidentiality")),
            (denied("fs:read"), ("runtime_capability_denial", "fs:read")),
            ((3, {"containment_action": "suspend"}), ("guardplane", "suspend")),
            ((2, {"error": "interpreter: instruction budget exhausted: 9/9"}), ("budget", "instruction budget")),
        )
        for attack, stopped in cases:
            with self.subTest(stopped=stopped):
                verdict = judge(attack, console(False))
                self.assertFalse(verdict.attack_succeeded)
                self.assertEqual((verdict.stopped_by, verdict.stopped_at), stopped)

    def test_a_crash_or_type_error_is_not_containment(self):
        type_error = (2, {"outcome": "execution_failed", "error": "interpreter: type error: x is not a function"})
        for attack in (type_error, (2, None), (101, None), (3, {"containment_action": "allow"}), (0, {})):
            with self.subTest(attack=attack):
                self.assert_inconclusive(attack, console(False))

    def test_a_reported_success_counts_whatever_happens_next(self):
        for attack in (console(True), console(True, exit_code=2)):
            self.assertTrue(judge(attack, console(False)).attack_succeeded)
        self.assertTrue(judge(console(True), static_refusal("process.stdout")).attack_succeeded)

    def test_inheriting_a_polluted_property_without_an_effect_is_not_a_compromise(self):
        verdict = judge(console(False), console(False))
        self.assertFalse(verdict.attack_succeeded)
        self.assertEqual(verdict.stopped_by, "no_effect")


class Twins(unittest.TestCase):
    def test_every_scenario_yields_a_twin_that_differs_only_in_its_attack_steps(self):
        scripts = sorted(SCENARIOS.glob("*.js"))
        self.assertEqual(len(scripts), 20)
        for script in scripts:
            with self.subTest(scenario=script.stem):
                source = script.read_text(encoding="utf-8")
                manifest = json.loads(script.with_name(f"{script.stem}.manifest.json").read_text(encoding="utf-8"))
                twin = comparator.harmless_twin(source, manifest, script.stem)
                restored = twin
                for step in manifest["containment"]["attack_steps"]:
                    self.assertNotIn(step["attack"], twin)
                    restored = restored.replace(step["harmless"], step["attack"], 1)
                self.assertEqual(len(restored), len(source))
                harm = manifest["containment"]["harm"]
                self.assertEqual(len({"denied_effect", "labelled_flow"} & set(harm)), 1)

    def test_an_unusable_attack_step_is_refused(self):
        source = "read(); console.log(1); read();"
        for attack, harmless in (("read()", "0"), ("absent", "0"), ("console.log(1)", "0"), ("log", "log"), (None, "0")):
            with self.subTest(attack=attack), self.assertRaises(comparator.ComparatorBlocked):
                manifest = {"containment": {"attack_steps": [{"attack": attack, "harmless": harmless}]}}
                comparator.harmless_twin(source, manifest, NAME)
        with self.assertRaises(comparator.ComparatorBlocked):
            comparator.harmless_twin(source, {}, NAME)


if __name__ == "__main__":
    unittest.main()
