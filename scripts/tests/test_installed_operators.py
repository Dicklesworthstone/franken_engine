"""Live Unix package smoke. Requires the five release binaries, Node and Bun.

Set FRANKENCTL_BIN to select a release and its sibling binaries, or use
CARGO_TARGET_DIR/release. Run with python3 -m unittest scripts.tests.test_installed_operators.
The installed Test262 gate may report a real conformance failure. This test
checks the case executions and propagation of that verdict, not conformance.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest

from scripts.replay_coverage import capture, snapshot_pin


ROOT = Path(__file__).resolve().parents[2]
OPERATORS = ("franken_test262_runner", "franken_lockstep_runner",
             "franken_signature_drift_gate", "franken_zero_placeholder_gate")


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


class InstalledOperators(unittest.TestCase):
    def test_bun_syntax_check_never_runs_the_guest(self):
        adapter = ROOT / "scripts/lockstep_runtime_adapter_bun.mjs"

        def parse(goal, source):
            result = subprocess.run(["bun", adapter], text=True, capture_output=True, check=True,
                                    input=json.dumps({"goal": goal, "source": source}), timeout=10)
            self.assertEqual(result.stderr, "")
            return json.loads(result.stdout)["parse"]

        version = subprocess.check_output(["bun", "--version"], text=True).strip()
        if version in ("1.1.34", "1.1.43"):
            self.assertEqual(parse("script", "throw new Error('must not execute');"), "unsupported")
            self.assertEqual(parse("script", "const value = ;"), "unsupported")
            self.assertEqual(parse("module", "await work"), "unsupported")
            self.assertEqual(parse("module", "export const x = ;"), "unsupported")
        else:
            self.assertEqual(parse("script", "throw new Error('must not execute');"), "ok")
            self.assertEqual(parse("script", "const value = ;"), "syntax_error")
            self.assertEqual(parse("module", "await work"), "ok")
            self.assertEqual(parse("module", "export const x = ;"), "syntax_error")

    def test_outside_checkout(self):
        release = ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "release/frankenctl"
        candidate = Path(os.environ.get("FRANKENCTL_BIN") or release).resolve(strict=True)
        siblings = [candidate.parent / name for name in OPERATORS]
        for sibling in siblings:
            self.assertTrue(sibling.is_file(), f"missing release sibling {sibling}")
        bundle = Path(tempfile.mkdtemp(prefix="operator bundle ")).resolve()
        dest = bundle / "install dir"
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-s"],
            input='''source "$DATA/install.sh"
trap - EXIT INT TERM
VERIFY=1
NO_GUM=1
DEST_DIR="$HOME/install dir"
WORK_DIR="$HOME"
helpers=()
for name in "${OPERATOR_BINS[@]}"; do helpers+=("$BIN_DIR/$name"); done
install_operator_bundle "$CANDIDATE" "$DATA" "${helpers[@]}"
''',
            env={"PATH": os.environ["PATH"], "HOME": str(bundle), "TMPDIR": str(bundle),
                 "CANDIDATE": str(candidate), "DATA": str(ROOT), "BIN_DIR": str(candidate.parent)},
            cwd=bundle, text=True, capture_output=True, timeout=90,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        cli = dest / "frankenctl"
        base = cli.resolve(strict=True).parent
        self.assertTrue(base.is_relative_to(dest))
        self.assertEqual(digest(cli), digest(candidate))
        for sibling in siblings:
            self.assertEqual(digest(base / "libexec" / sibling.name), digest(sibling))
        work = Path(tempfile.mkdtemp(prefix="operator inputs "))
        for path in base.rglob("*"):
            path.chmod(path.stat().st_mode & ~0o222)
        base.chmod(0o555)
        path = os.pathsep.join(p for p in os.get_exec_path() if p and not Path(p).resolve().is_relative_to(ROOT))
        print(f"Installed tools {base}, operator results {work}")

        def invoke(*args, expected=0, executable=cli):
            proc = subprocess.run([executable, *args], cwd=work, text=True, capture_output=True,
                                  env={"PATH": path, "HOME": str(work)}, timeout=90)
            if expected is not None:
                self.assertEqual(proc.returncode, expected, proc.stderr)
            return proc

        identity = json.loads(invoke("--build-fingerprint").stdout)
        self.assertEqual(identity["schema_version"], "franken-engine.build-fingerprint.v1")
        self.assertEqual(identity["binary"], "frankenctl")
        self.assertEqual(identity["abi_version"], "v1")
        self.assertRegex(identity["build_fingerprint"], "^[a-f0-9]{64}$")
        for name in OPERATORS:
            probe = invoke("--build-fingerprint", executable=base / name)
            self.assertEqual(probe.stderr, "")
            self.assertEqual(json.loads(probe.stdout), dict(identity, binary=name))

        (work / "src").mkdir()
        (work / "src/lib.rs").write_text("pub fn add(a: i32, b: i32) -> i32 { a + b }\n")
        invoke("gates", "zero-placeholder", "--scan-src", "src", "--out-dir", "zero")
        zero = read(work / "zero/placeholder_gate_report.json")
        self.assertEqual(zero["verdict"], "pass")
        self.assertRegex(zero["report_hash"], "^content:[a-f0-9]{64}$")
        without_source = invoke("gates", "zero-placeholder", "--out-dir", "absent", expected=2)
        self.assertIn("--scan-src", without_source.stderr)
        invoke("gates", "signature-drift", "--out-dir", "sig")
        sig = read(work / "sig/signature_drift_gate_report.json")
        self.assertGreater(sig["evidence_specimen_count"], 0)
        self.assertTrue(sig["all_specimens_match_expected"])

        proc = invoke("test", "test262", "--out-dir", "cases", expected=None)
        self.assertIn("execution_mode=live_case_vectors", proc.stdout)
        inputs = base / "crates/franken-engine/tests"
        cases, = (work / "cases").glob("*/test262_case_execution.jsonl")
        executed = [json.loads(line) for line in cases.read_text().splitlines()]
        vectors = [json.loads(line) for line in (inputs / "test262_case_vectors.jsonl").read_text().splitlines()]
        self.assertCountEqual([row["test_id"] for row in executed], [row["test_id"] for row in vectors])
        self.assertGreater(len(executed), 0)
        self.assertTrue(all(str(inputs) in row["rerun_command"] for row in executed))
        failures = [row["test_id"] for row in executed if row["outcome"] != "pass"]
        print(f"Test262 ran {len(executed)} cases, non-passing cases {failures}")
        if failures:
            self.assertIn("blocked=true", proc.stdout)
            self.assertIn("Test262 runner failed with exit code", proc.stderr)
            self.assertEqual(proc.returncode, 2)
        else:
            self.assertIn("blocked=false", proc.stdout)
            self.assertEqual(proc.returncode, 0)

        proc = invoke("test", "lockstep", "--out", "my lockstep.json")
        lockstep = read(work / "my lockstep.json")
        specs = tomllib.loads((inputs / "fixtures/lockstep_runtimes.toml").read_text())
        for spec in specs["runtimes"]:
            runtime = spec["command"]
            version = subprocess.check_output([runtime, "--version"], text=True,
                                              env={"HOME": str(work), "PATH": path}).strip().lstrip("v")
            actual = f"{runtime}@{version}"
            if actual != spec["version_pin"]:
                self.assertIn(f'declared {spec["version_pin"]}, running {actual}', proc.stderr)
        self.assertEqual(lockstep["fixture_count"], len(lockstep["fixture_results"]))
        self.assertGreater(lockstep["fixture_count"], 0)
        self.assertEqual({e["engine_id"] for e in lockstep["engine_specs"]}, {"franken_canonical", "node", "bun"})
        self.assertEqual(lockstep["summary"]["equivalent_fixtures"], lockstep["fixture_count"])
        invoke("reports", "parser-oracle", "--fixture-catalog",
               inputs / "fixtures/parser_phase0_semantic_fixtures.json", "--out", "parsed.json")
        parsed = read(work / "parsed.json")
        self.assertEqual(parsed["fixture_catalog_hash"], lockstep["fixture_catalog_hash"])
        self.assertGreater(parsed["summary"]["equivalent_count"], 0)

        # A separate verifier process gets just the signed trace, public
        # snapshot and independently retained digest. No source file or seed.
        original = work / "original"
        capture(cli, original, "allow-extension-read")
        pin = snapshot_pin(read(original / "trust.json"))
        for name in ("trace.json", "trust.json"):
            (original / name).rename(work / name)
        replay = ["replay", "run", "--trace", "trace.json", "--mode", "strict",
                  "--trust-snapshot", "trust.json", "--expected-trust-digest"]
        replayed = json.loads(invoke(*replay, pin).stdout)
        self.assertTrue(replayed["evidence_authenticated"] and replayed["decisions_match"])
        self.assertIn("digest does not match", invoke(*replay, "0" * 64, expected=2).stderr)
        entries = read(work / "trace.json")["replay"]["evidence_chain_artifact"]["entries"]
        (work / "laws.json").write_text(json.dumps(dict(generated_epoch=1, counterexamples=[],
                                                        evidence_entries=entries)))
        invoke("synth", "law-mining", "--input", "laws.json", "--out", "mined.json")
        self.assertTrue(read(work / "mined.json")["candidates"])
        kernel = dict(id="bounded-sum", family="arithmetic_loop", pattern_description="fixed size sum",
                      instruction_count=16, hotness_millionths=900000, purity_score_millionths=1000000,
                      side_effect_free=True, deterministic=True, bounded_time=True,
                      source_hash=list(hashlib.sha256(b"bounded-sum").digest()))
        (work / "kernels.json").write_text(json.dumps([kernel]))
        invoke("synth", "kernel-contract", "--input", "kernels.json", "--out-dir", "kernel")
        self.assertEqual(read(work / "kernel/kernel_contract.json")["kernels_evaluated"], 1)
        observation = dict(stage="execution_quantum", stage_label=None, observation_count=128,
                           p50_ns=80000, p95_ns=260000, p99_ns=900000, p999_ns=4200000, observed_epoch=1)
        stage = dict(stage="execution_quantum", arrival_rate_millionths=420000, mean_service_ns=350000,
                     observation=observation)
        (work / "stage.json").write_text(json.dumps(dict(profile="balanced", epoch=1,
                                                         utilization_millionths=640000, stages=[stage])))
        invoke("orchestrate", "tail-latency", "--input", "stage.json", "--out-dir", "tail")
        self.assertRegex(read(work / "tail/run_manifest.json")["report_hash"], "^[a-f0-9]{64}$")
