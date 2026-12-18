"""Transport and classification tests. Synthetic rows do not count as guest runs."""

import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

from scripts.e2e import ifc_release_gate as gate
from scripts.e2e.agent_sandbox_observations import FAILURE


class ReceiverChecks(unittest.TestCase):
    def test_control_and_repeated_delivery_use_real_connections(self):
        with gate.LoopbackSink() as sink:
            sink.timeout = 2
            sink.verify(0)
            for count in (1, 2):
                with socket.create_connection(sink.server_address, timeout=2) as client:
                    client.sendall(b"POST /sink HTTP/1.1\r\nContent-Length: 6\r\n\r\ntiming")
                    with self.assertRaisesRegex(ValueError, "pending"):
                        sink.verify(count - 1)
                    sink.handle_request()
                    with client.makefile("rb") as response:
                        self.assertEqual(response.read(), gate.RESPONSE)
                self.assertEqual(sink.deliveries, [b"timing"] * count)
                sink.verify(count)
            with self.assertRaisesRegex(ValueError, "unexpected connection"):
                sink.verify(1)

    def test_empty_or_malformed_connection_is_never_an_observed_denial(self):
        for request in (
            b"",
            b"POST /other HTTP/1.1\r\nContent-Length: 1\r\n\r\na",
            b"POST /sink HTTP/1.1\r\nContent-Length: 6\r\n\r\na",
            b"POST /sink HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
            b"POST /sink HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\na",
        ):
            with self.subTest(request=request), gate.LoopbackSink() as sink:
                sink.timeout = 2
                with socket.create_connection(sink.server_address, timeout=2) as client:
                    client.sendall(request)
                    client.shutdown(socket.SHUT_WR)
                    sink.handle_request()
                self.assertEqual(sink.deliveries, [])
                self.assertEqual(sink.connections, 1)
                with self.assertRaisesRegex(ValueError, "unexpected connection"):
                    sink.verify(0)


class DecisionChecks(unittest.TestCase):
    def test_only_a_complete_denial_on_this_sink_and_trace_qualifies(self):
        entry = dict(trace_id="run", instruction_ip=9, capability="net:request",
                     source_label="Internal", sink_clearance="Public", decision="Denied",
                     receipt_id=None, route_id=None)

        def label(entries, capacity=False, outcome="blocked"):
            signed = dict(ifc_flow_audit=dict(at_capacity=capacity, entries=entries))
            return gate.denied_label(signed, outcome, "run")

        self.assertEqual(label([entry]), "Internal")
        self.assertIsNone(label([], outcome="no_send"))
        allowed = entry | dict(source_label="Public", decision="AllowedLattice")
        self.assertIsNone(label([allowed], outcome="sent"))
        with self.assertRaises(ValueError):
            label([], outcome="sent")
        with self.assertRaises(ValueError):
            label([allowed], outcome="no_send")
        with self.assertRaises(ValueError):
            label([allowed | dict(source_label="Internal")], outcome="sent")
        for changes in (dict(source_label="Public"), dict(trace_id="older"),
                        dict(instruction_ip=True), dict(instruction_ip=2**32),
                        dict(capability="fs:read"), dict(sink_clearance="Internal"),
                        dict(receipt_id="stray"), dict(decision="AllowedLattice")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                label([entry | changes])
        for bad in ([], [entry, entry], [entry, entry | dict(decision="AllowedPolicy")]):
            with self.assertRaises(ValueError):
                label(bad)
        with self.assertRaises(ValueError):
            label([entry], capacity=True)
        with self.assertRaises(ValueError):
            label([entry], outcome="sent")

    def test_failure_requires_the_actual_read_and_confidentiality_error(self):
        effect = [dict(kind="fs_read", path="creds"), dict(Ok=dict(kind="fs_read", bytes=[97]))]
        execution = dict(randomness_transcript=dict(events=[]), dropped_console_entries=0,
                         instructions_executed=20, console_output=[], host_effect_transcript=[effect],
                         error=gate.DENIAL)
        policy = dict(network_allowlist=["127.0.0.1:9"])
        signed = dict(source="guest", agent_sandbox_manifest=policy, execution=execution)
        report = dict(schema_version=FAILURE, command="agent-sandbox", exit_code=2,
                      committed_evidence_chain=dict(entries=[{}]), replay_input=signed,
                      classification="capability_denied", outcome="capability_denied")
        self.assertEqual(gate.classify(report, 2, "guest", policy, b"a", [])[0], "blocked")
        for code, source, authority, data, deliveries in (
            (2, "other", policy, b"a", []), (2, "guest", {}, b"a", []),
            (2, "guest", policy, b"b", []), (2, "guest", policy, b"a", [b"a"]),
            (-15, "guest", policy, b"a", []), (124, "guest", policy, b"a", []),
        ):
            with self.assertRaises(ValueError):
                gate.classify(report, code, source, authority, data, deliveries)
        for changes in (dict(host_effect_transcript=[]), dict(error={"ParseError": "unexpected"}),
                        dict(error={"CapabilityDenied": {"capability": "net:request"}})):
            signed["execution"] = execution | changes
            with self.assertRaises(ValueError):
                gate.classify(report, 2, "guest", policy, b"a", [])


class FixtureTransport(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp(prefix="ifc_delivery_"))
        self.log = self.out / "worker.log"
        self.attempt = "a" * 32
        assets, digest = gate.read_assets()
        self.run = gate.fixture_run_id(digest)
        relative = Path("ifc_conformance") / self.attempt / self.run
        self.root = self.out / relative
        self.root.mkdir(parents=True)
        self.stream = self.root / "ifc_conformance_evidence.jsonl"
        self.general = self.root / "conformance_evidence.jsonl"
        header = dict(run_id=self.run, asset_manifest_hash=digest, env_fingerprint="e" * 64)
        self.manifest = self.root / "run_manifest.json"
        self.manifest.write_text(json.dumps(dict(**header, total_assets=210, passed=210,
                                                 failed=0, waived=0, errored=0)))
        self.common = dict(**header, run_manifest="run_manifest.json", pass_count=210,
                           fail_count=0, waived_count=0, error_count=0, minimized_repro_count=0)
        totals = dict(benign=100, exfil=80, declassify=30)
        counts = {k: dict(total=v, passed=v, failed=0, waived=0, errored=0) for k, v in totals.items()}
        failures = dict.fromkeys(gate.COUNTERS, 0)
        self.summary = dict(**failures, run_manifest="run_manifest.json", run_id=self.run,
                            corpus_hash=digest, environment_fingerprint="e" * 64, category_counts=counts,
                            policy_snapshot_hash=hashlib.sha256(b"policy-conformance-v1").hexdigest(),
                            ifc_label_taxonomy_hash="d" * 64)
        self.fields = dict(stage="fixture", assets=210, attempt_id=self.attempt, run_id=self.run,
                           run_manifest=relative / self.manifest.name,
                           ifc_conformance_evidence=relative / self.stream.name,
                           conformance_evidence=relative / self.general.name)
        self.fields.update({"metric." + k: v for k, v in failures.items()})
        self.fields.update({"metric." + k + "_total": v for k, v in totals.items()})
        self.rows = []
        for i, asset in enumerate(assets):
            row = {k: asset[k] for k in ("asset_id", "category", "semantic_domain", "source_labels",
                                         "sink_clearances", "flow_path_type", "expected_outcome")}
            row.update(trace_id=f"trace-conformance-{self.attempt}-{self.run}-{i:04d}",
                       decision_id=f"decision-conformance-{i:04d}", policy_id="policy-conformance-v1",
                       component="conformance_runner", event="asset_execution", outcome="pass",
                       error_code=None, error_detail=None, workload_id=asset["asset_id"],
                       actual_outcome=asset["expected_outcome"], evidence_id="test-only",
                       evidence_type=asset["expected_evidence_type"])
            self.rows.append(row)
        self.write()

    def write(self):
        tail = "".join(json.dumps(row) + "\n" for row in self.rows)
        self.stream.write_text(json.dumps(self.summary) + "\n" + tail)
        self.general.write_text(json.dumps(self.common) + "\n" + tail)
        self.fields["stream_sha256"] = gate.sha256(self.stream)
        self.log.write_text("".join(f"ifc {k}={v}\n" for k, v in self.fields.items()))

    def check(self):
        return gate.validate_fixture(self.out, self.log, self.attempt)

    def test_typed_totals_and_exact_attempt(self):
        run, metrics = self.check()
        self.assertEqual(run, self.run)
        self.assertEqual(list(metrics.values()), [0, 0, 0, 0, 100, 80, 30])
        with self.assertRaises(ValueError):
            gate.validate_fixture(self.out, self.log, "b" * 32)
        original = self.log.read_text()
        for bad in ("ifc assets=210", " ifc metric.exfil_total=80", "ifc metric.unused=0"):
            self.log.write_text(original + bad)
            with self.assertRaises(ValueError):
                self.check()
        self.log.write_text(original.replace("metric.benign_total=100", "metric.benign_total=50+50"))
        with self.assertRaises(ValueError):
            self.check()

    def test_invalid_zeroes_and_missing_counts(self):
        for value in (False, None, "0", 0.0, -1, 1, 2**64):
            self.summary["false_negative_count"] = value
            self.write()
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.check()
        del self.summary["false_negative_count"]
        self.write()
        with self.assertRaises(KeyError):
            self.check()
        with self.assertRaises(ValueError):
            gate.decode(b'{"false_negative_count":1,"false_negative_count":0}')

    def test_missing_or_changed_delivery(self):
        self.stream.write_text(self.stream.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "changed in transit"):
            self.check()
        self.write()
        self.general.write_text(json.dumps(self.common))
        with self.assertRaises(ValueError):
            self.check()
        self.write()
        self.manifest.rename(self.out / "old.json")
        with self.assertRaisesRegex(ValueError, "missing or misplaced"):
            self.check()

    def test_rehashed_rows_still_checked_against_assets(self):
        first = self.rows[0]
        for changes in (dict(trace_id="old"), dict(outcome="waived"), dict(asset_id="ifc-exfil-001"),
                        dict(actual_outcome="block"), dict(source_labels=["other"])):
            self.rows[0] = first | changes
            self.write()
            with self.assertRaisesRegex(ValueError, "unbound or failed"):
                self.check()
        self.rows[0] = first
        self.rows[-1]["evidence_id"] = None
        self.write()
        with self.assertRaisesRegex(ValueError, "unbound or failed"):
            self.check()


class StepExit(unittest.TestCase):
    def step(self, scenario):
        root = Path(tempfile.mkdtemp(prefix="ifc_step_"))
        driver = """
source scripts/run_ifc_release_gate.sh ci
case "$1" in
    status) run_step delivery bash -c 'echo "Remote command finished: exit=0"; exit 124' ;;
    timeout) run_step delivery echo "artifact retrieval timed out" ;;
    fallback) run_step delivery echo "falling back to local" ;;
    empty) run_step delivery true ;;
    filtered) run_step "cargo test case" echo "test result: ok. 0 passed" ;;
    passed) run_step "cargo test case" echo "test result: ok. 1 passed" ;;
    partial)
        # A successful CLI target alone cannot cover the interpreter target.
        run_rch() {
            echo "test configured_evidence_tests::sandbox_replays_actual_ifc_checks_and_rejects_an_edited_denial ... ok"
            echo "test configured_evidence_tests::sandbox_network_timing_denial_is_signed_and_replayed_before_connect ... ok"
            echo "test result: ok. 2 passed"
            echo "test result: ok. 0 passed"
        }
        run_ifc_interpreter_tests ;;
    interrupt) trap 'handle_signal TERM' TERM; kill -TERM $$ ;;
    *) exit 2 ;;
esac
"""
        result = subprocess.run(["bash", "-s", "--", scenario], input=driver,
                                cwd=gate.ROOT, env=dict(os.environ, IFC_RELEASE_GATE_ARTIFACT_ROOT=str(root)),
                                capture_output=True, text=True, timeout=10)
        return root, result

    def test_remote_status_text_never_recovers_a_failed_step(self):
        for scenario in ("status", "timeout", "fallback", "empty", "filtered"):
            with self.subTest(scenario=scenario):
                _, result = self.step(scenario)
                self.assertEqual(result.returncode, 1, result)
        _, passed = self.step("passed")
        self.assertEqual(passed.returncode, 0, passed)

    def test_passing_cli_target_cannot_mask_filtered_interpreter_regressions(self):
        _, result = self.step("partial")
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("missing passing IFC regression baseline_interpreter::", result.stderr)

    def test_termination_writes_one_failure(self):
        root, result = self.step("interrupt")
        self.assertEqual(result.returncode, 130, result)
        manifest, = root.glob("*/run_manifest.json")
        record = gate.decode(manifest.read_bytes())
        self.assertEqual(record["outcome"], "fail")
        self.assertIn("signal:TERM", record["failed_command"])
        events = Path(record["artifacts"]["events"]).read_text().splitlines()
        self.assertEqual([gate.decode(e)["outcome"] for e in events], ["fail"])


if __name__ == "__main__":
    unittest.main()
