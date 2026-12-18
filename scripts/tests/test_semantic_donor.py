"""Fail-closed input and comparison checks. The behavior mode runs the actual engines."""

from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

from scripts.e2e import semantic_donor as donor


DECLARED = [case.name for case in donor.CASES] + sorted(donor.NATIVE)
WAIVERS = {"schema_version": "franken-engine.test262-waiver.v1"}
SCRIPT = donor.CASES[0]
MODULE = next(c for c in donor.CASES if c.name == "SEM-MOD-001")


def validate(declarations=DECLARED, cases=donor.CASES, pin=donor.COMMIT, waivers=WAIVERS):
    donor.validate_inventory(declarations, cases, pin, waivers)


def frontmatter(fields=""):
    return "/*---\ndescription: Check binding\n" + fields + "\n---*/\n"


class InventoryTests(unittest.TestCase):
    def test_exact_coverage(self):
        validate()
        self.assertEqual(len(DECLARED), 30)
        for selection in ([], DECLARED[:-1], DECLARED[1:], DECLARED + ["SEM-NEW-001"],
                          DECLARED + [DECLARED[0]], [None, *DECLARED[1:]]):
            with self.subTest(selection=selection), self.assertRaisesRegex(ValueError, "semantic ID"):
                validate(declarations=selection)

    def test_duplicate_bindings(self):
        other = donor.CASES[1]
        for field in ("upstream", "probe", "suffix"):
            changed = replace(SCRIPT, **{field: getattr(other, field)})
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(cases=(changed, *donor.CASES[1:]))

    def test_unimplemented_modes_and_duplicate_includes(self):
        for change in (dict(flags=("onlyStrict",)), dict(flags=("module",)),
                       dict(includes=("assert.js", "assert.js")), dict(probe=" "),
                       dict(expected=""), dict(upstream="")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(cases=(replace(SCRIPT, **change), *donor.CASES[1:]))

    def test_stale_pin_and_waiver(self):
        with self.assertRaisesRegex(ValueError, "pin changed"):
            validate(pin="0" * 40)
        with self.assertRaisesRegex(ValueError, "unwaived"):
            validate(waivers={**WAIVERS, "waivers": [{"test": SCRIPT.upstream, "expiry": "2024-01-01"}]})

    def test_reject_incomplete_and_malformed_metadata(self):
        donor.metadata(SCRIPT, frontmatter())
        for data in ("", frontmatter() * 2, frontmatter("description: duplicate"),
                     frontmatter("flags: [module]"), frontmatter("flags: ["),
                     frontmatter("includes: [extra.js]"), frontmatter("negative: null"),
                     frontmatter("unknown: !!python/object:builtins.object {}")):
            with self.subTest(data=data), self.assertRaises((ValueError, yaml.YAMLError)):
                donor.metadata(SCRIPT, data)

    def test_negative_requires_exact_phase_and_type(self):
        header = "flags: [module]\nnegative:\n  phase: resolution\n  type: SyntaxError"
        donor.metadata(MODULE, frontmatter(header))
        for data in ("flags: [module]", header.replace("resolution", "runtime"),
                     header.replace("SyntaxError", "TypeError"), header + "\n  type: SyntaxError"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                donor.metadata(MODULE, frontmatter(data))


class ClosureTests(unittest.TestCase):
    def setUp(self):
        self.program = donor.Program(MODULE, "probe", "probe.js", MODULE.probe,
                                     MODULE.expected, ("peer.js", MODULE.dependency[1]))

    def test_missing_dangling_and_escaping_paths(self):
        tree = Path(tempfile.mkdtemp()).resolve()
        (tree / "test").mkdir()
        (tree / "test/link.js").symlink_to(tree / "outside.js")
        for path in ("test/absent.js", "test/link.js", "test/../outside.js", "/outside.js"):
            with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                donor.pinned(tree, path)
        (tree / "outside.js").write_text("1")
        with self.assertRaisesRegex(ValueError, "unsafe"):
            donor.pinned(tree, "test/link.js")

    def test_changed_program_missing_or_extra_files(self):
        tree = Path(tempfile.mkdtemp())
        files = self.program.files()
        for name, data in files.items():
            (tree / name).write_bytes(data)
        donor.check_files(tree, files)
        with self.assertRaises(ValueError):
            donor.check_files(tree, {**files, "missing.js": b"1"})
        with self.assertRaises(ValueError):
            donor.check_files(tree, {"probe.js": files["probe.js"]})
        (tree / "peer.js").write_text("export const absent=0")
        with self.assertRaises(ValueError):
            donor.check_files(tree, files)

    def test_unbound_peer_or_unsafe_entry(self):
        for name in ("probe.js", "../peer.js", "another.js", "package.json"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                replace(self.program, peer=(name, "1")).files()
        with self.assertRaises(ValueError):
            replace(self.program, entry="../entry.js").files()
        with self.assertRaisesRegex(ValueError, "missing module peer"):
            replace(self.program, peer=None).files()

    def test_wrong_resolution_closure(self):
        hashes = {k: donor.digest(v) for k, v in self.program.files().items() if k != "probe.js"}
        donor.check_imports(self.program, hashes)
        for imports in ({}, {"peer.js": hashes["peer.js"]}, {**hashes, "peer.js": "0"*64},
                        {**hashes, "unexpected.js": "0"*64}):
            with self.subTest(imports=imports), self.assertRaises(ValueError):
                donor.check_imports(self.program, imports)


class VerdictTests(unittest.TestCase):
    def test_driver_and_guest_isolation(self):
        # Exercise the same fresh-process launcher as the live comparisons.
        directory = Path(tempfile.mkdtemp()).resolve()
        (directory / "probe.js").write_text("1")
        command = [sys.executable, "-I", "-B", "-c",
                   "import os;print(os.getcwd());print(os.getenv('PATH'));print(os.getenv('TZ'))"]
        result = donor.external.execute(command, 10, cwd=directory, env=donor.reference_env())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["stdout"].decode().splitlines(), [str(directory), "None", "UTC"])
        self.assertEqual(result["stderr"], b"")
        donor.check_files(directory, {"probe.js": b"1"})

    def test_only_authenticated_agreement_passes(self):
        good = dict(matches=True, exit=0, stdout="ok")
        base = dict(node=good, bun=good, matches=True, authenticated_replay=True)
        self.assertEqual(donor.comparison_outcome(base), "matched")
        for edit, expected in (
            (dict(authenticated_replay=False), "unverified"),
            (dict(failure="incomplete report"), "unverified"),
            (dict(matches=False), "engine_mismatch"),
            (dict(node=dict(matches=False, exit=0, stdout="other")), "reference_disagreement"),
            (dict(node=dict(matches=False, exit=1, stdout="", failure="exit_error")), "reference_disagreement"),
            (dict(bun=dict(matches=False, failure="timeout")), "reference_failure"),
            (dict(classification="rejected_at_lowering", failure="no signature"), "policy_refusal"),
            (dict(classification="capability_denied", matches=False), "policy_refusal"),
            (dict(classification="unsupported_runtime_module_resolution"), "unsupported"),
        ):
            with self.subTest(edit=edit):
                self.assertEqual(donor.comparison_outcome({**base, **edit}), expected)


if __name__ == "__main__":
    unittest.main()
