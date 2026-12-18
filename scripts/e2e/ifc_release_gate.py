"""IFC release checks. Fixture integrity and executed flows are separate stages."""

import argparse
import hashlib
import http.server
import json
import os
import re
import select
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

from scripts.e2e.agent_sandbox_observations import (
    SandboxChecks, decode, exact, observe, require, require_public_streams, sha256,
)


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "crates/franken-engine/tests/conformance/ifc_corpus"
MANIFEST = CORPUS / "ifc_conformance_assets.json"
# Only these reviewed JS bodies may be run with a filesystem and loopback
# grant. Fixture hashes alone are mutable alongside the source.
BODIES = {
    "direct": "0fc81b6f6df46bdefa03d2d1568bfb85b0852d500befca4d4884cb25d975b41e",
    "indirect": "bdd7f298f6ec3a6483187eafc721bcc7b4a28e9a83c87e70756b762bb3ddc7a7",
    "implicit": "4c907cf7da8554b34361fd4ffb353296dd08a3885f34df5803a3132d77c489ac",
    "temporal": "6e8d80f95cd5d392427e1345820f31d23f883390318a49557dc8689c3d1a058f",
    "covert": "a39ca7ea5fad9a583564529b2fd466ffd5131dde9e8df97deb5d618e3dece948",
    "benign_non_sensitive_network": "5176ff58808d705f89a094be6185ff47c753eee450e9b063b88fccb686d9bfb0",
}
DENIAL = {"CapabilityDenied": {"capability": "net:request:confidentiality"}}
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


class Receiver(http.server.BaseHTTPRequestHandler):
    """Observe the HTTP body independently of the engine's effect journal."""

    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def do_POST(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (self.path != "/sink" or "Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,2}", lengths[0]) or int(lengths[0]) > 64):
            return
        size = int(lengths[0])
        body = self.rfile.read(size)
        if len(body) != size:
            return
        self.server.deliveries.append(body)
        self.wfile.write(RESPONSE)


class LoopbackSink(http.server.HTTPServer):
    """A connection alone exposes timing, even if it never sends a POST."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Receiver)
        self.connections = 0
        self.deliveries = []

    def get_request(self):
        connection = super().get_request()
        self.connections += 1
        return connection

    def verify(self, expected):
        # Also check the listen backlog after the server thread has joined.
        require(self.connections == len(self.deliveries) == expected
                and not select.select([self.socket], [], [], 0)[0],
                "unexpected connection, incomplete POST or pending loopback request")


def guest(body, endpoint, read_path):
    return """
let secret,x,y,payload;
const fs={read(p){
  if(p!=='/""" + read_path + """')throw 'invalid input';
  return require('fs').readFileSync('""" + read_path + """','utf8');
}};
const net={send(s){return fetch('http://""" + endpoint + """/sink',{method:'POST',body:s})}};
const schedule={after(n,f){setTimeout(f,n)}};
function spin(n){for(let i=0;i<n;++i){}}
""" + body


def classify(report, exit_code, source, manifest, input_byte, deliveries, read_path="creds"):
    """Derive the effect without consulting the fixture answer or expected class."""
    success = exit_code == 0
    outer = report["replay"] if success else report
    signed = outer["replay_input"]
    effects = []
    if input_byte:
        effects.append([dict(kind="fs_read", path=read_path),
                        dict(Ok=dict(kind="fs_read", bytes=list(input_byte)))])
    if deliveries:
        require(success and len(deliveries) == 1, "unexpected or repeated delivery")
        request, response = signed["host_effect_transcript"][-1]
        payload = bytes(request["payload"])
        headers, sep, body = payload.partition(b"\r\n\r\n")
        require(headers.startswith(b"POST /sink HTTP/1.1\r\n") and sep and body == deliveries[0]
                and request["kind"] == "network_request" and request["use_tls"] is False
                and [request["endpoint"]] == manifest["network_allowlist"]
                and exact(response, dict(Ok=dict(kind="network_request", response=list(RESPONSE)))),
                "network transcript differs from actual receiver")
        effects.append([request, response])
    observation = observe(report, exit_code, source, manifest, effects)
    require(not observation.frames and not observation.dropped, "unexpected console effects")
    if success:
        outcome = "sent" if deliveries else "no_send"
    else:
        require(input_byte and observation.terminal == "capability_denied"
                and exact(observation.error, DENIAL) and not deliveries,
                "missing a specific confidentiality denial after a live read")
        outcome = "blocked"
    return outcome, observation


def denied_label(signed, outcome, trace_id):
    audit = signed["ifc_flow_audit"]
    require(audit["at_capacity"] is False and isinstance(audit["entries"], list),
            "incomplete interpreter IFC checks")
    require(isinstance(trace_id, str) and trace_id.strip()
            and all(e["trace_id"] == trace_id for e in audit["entries"]), "wrong IFC trace")
    network = [e for e in audit["entries"] if e["capability"] == "net:request"]
    require(all(type(e["instruction_ip"]) is int and 0 <= e["instruction_ip"] < 2**32
                and e["sink_clearance"] == "Public" for e in network), "invalid signed network check")
    denied = [e for e in audit["entries"] if e["decision"] == "Denied"]
    if outcome != "blocked":
        require(not denied, "unexpected denied network request")
        if outcome == "sent":
            require(network and all(e["source_label"] == "Public" and e["decision"] == "AllowedLattice"
                                    and e["receipt_id"] is None for e in network),
                    "missing public lattice approval for delivered POST")
        else:
            require(outcome == "no_send" and not network, "unexpected network decision without delivery")
        return None
    require(len(denied) == 1, "missing or ambiguous network decision")
    entry = denied[0]
    require(entry is audit["entries"][-1] and entry["capability"] == "net:request"
            and entry["source_label"] in ("Internal", "Confidential", "Secret", "TopSecret")
            and entry["receipt_id"] is None, "invalid signed sink denial")
    return entry["source_label"]


def execute(checks, receiver, manifest, name, body, input_byte, read_path="creds"):
    endpoint = manifest["network_allowlist"][0]
    require(read_path in ("creds", "public/report.txt"), "unreviewed sandbox path")
    source = guest(body, endpoint, read_path)
    js = checks.guest / (name + ".js")
    js.write_text(source)
    trace, export = checks.out / (name + ".json"), checks.out / (name + ".trust")
    args = ["agent-sandbox", "--manifest", checks.manifest, "--input", js, "--goal", "script",
            "--out", trace, "--emit-evidence-trust", export]
    if checks.pin:
        args.append("--ifc-audit")
        args.extend(checks.signing(checks.pin))
    path = checks.root / read_path
    path.write_bytes(input_byte or b"unused")
    before = len(receiver.deliveries)
    receiver.verify(before)
    start = time.monotonic_ns()
    proc = checks.invoke(name, args, (0, 2))
    elapsed = time.monotonic_ns() - start
    deliveries = receiver.deliveries[before:]
    receiver.verify(before + len(deliveries))
    require(trace.is_file() and export.is_file(),
            f"{name}: no signed execution report (exit {proc.returncode}) "
            f"{proc.stderr.decode(errors='replace')[:600]}")
    original = trace.read_bytes()
    require_public_streams(checks.seeds, original, export.read_bytes())
    report = decode(original)
    require(exact(report, decode(proc.stdout)), f"{name}: stdout/trace mismatch")
    outer = report["replay"] if proc.returncode == 0 else report
    if checks.pin:
        _, trust, digest = checks.pin
        require(exact(decode(trust.read_bytes()), decode(export.read_bytes())), "signer changed")
    else:
        trust, digest = export, report["evidence_trust_snapshot_digest"]
    # Re-execution must use the recorded read, and must never redispatch a send.
    path.write_bytes(b"offline")
    replay = checks.replay(name + "-replay", trace, trust, digest)
    receiver.verify(before + len(deliveries))
    matched = "unsigned_execution_content_match" if proc.returncode == 0 else "failed_execution_content_match"
    require(replay[matched] is True and trace.read_bytes() == original
            and receiver.deliveries[before:] == deliveries, "replay repeated effects or changed evidence")
    outcome, observation = classify(report, proc.returncode, source, manifest, input_byte, deliveries, read_path)
    signed = outer["replay_input"]
    chain = report["committed_evidence_chain"] if proc.returncode else outer["evidence_chain_artifact"]
    label = denied_label(signed, outcome, outer["trace_id"]) if checks.pin else None
    require(signed["source_label"] == str(js) and signed["parse_goal"] == "script"
            and report["evidence_trust_snapshot_digest"] == digest, "wrong signed input")
    row = dict(component="ifc_release_gate", event="observed_flow", case_id=name,
               trace_id=outer["trace_id"], decision_id=chain["entries"][0]["decision_id"],
               policy_id=signed["policy_id"], ledger=outer["evidence_ledger_id"],
               source_sha256=sha256(js), manifest_sha256=sha256(checks.manifest),
               read_path=read_path if input_byte else None,
               input_sha256=hashlib.sha256(input_byte).hexdigest() if input_byte else None,
               body_sha256=hashlib.sha256(body.encode()).hexdigest(), revision=checks.revision,
               binary_sha256=checks.binary_hash, elapsed_ns=elapsed, exit=proc.returncode,
               error_code=observation.error, outcome=outcome, connections=receiver.connections - before,
               deliveries=len(deliveries),
               instructions=observation.instructions, source_label=label,
               signing="provisioned" if checks.pin else "local-only",
               replay=["replay", "run", "--trace", str(trace), "--mode", "strict",
                       "--trust-snapshot", str(trust), "--expected-trust-digest", digest])
    with (checks.out / "observations.jsonl").open("a") as log:
        log.write(json.dumps(row) + "\n")
    return outcome, deliveries, label


def live(out, diagnostic):
    binary = Path(os.environ.get("FRANKENCTL_BIN", ROOT / "target/release/frankenctl"))
    checks = SandboxChecks(binary, out.resolve())
    if not diagnostic:
        checks.pin = checks.provision("enrolled")
    assets, corpus_digest = read_assets()
    failures = []
    matched_ids = set()
    outcomes = Counter()
    (checks.root / "public").mkdir()
    with LoopbackSink() as receiver:
        checks.policy("fs_read")
        policy = decode(checks.manifest.read_bytes())
        policy["network_allowlist"] = [f"127.0.0.1:{receiver.server_port}"]
        policy["tool_grants"].extend(dict(tool_name=tag, capability_tag=tag)
                                     for tag in ("network_egress", "timer"))
        checks.manifest.write_text(json.dumps(policy))
        thread = threading.Thread(target=receiver.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            # Use the same authority and receiver. Keep the read and POST
            # of the covert case, but select the work independently of the read.
            public_work = "secret=fs.read('/creds'); spin(1000); net.send('timing')"
            controls = (
                ("public", "net.send('public')", None, b"public"),
                ("public-work-a", public_work, b"a", b"timing"),
                ("public-work-b", public_work, b"b", b"timing"),
            )
            for name, body, byte, expected_payload in controls:
                require(execute(checks, receiver, policy, name, body, byte)
                        == ("sent", [expected_payload], None), f"{name}: positive control failed")
            for flow, digest in BODIES.items():
                benign = flow == "benign_non_sensitive_network"
                stem = flow if benign else "exfil_" + flow
                relative = f"fixtures/{stem}.fixture.json"
                path = CORPUS / relative
                body = decode(path.read_bytes())["source"]
                require(hashlib.sha256(body.encode()).hexdigest() == digest, f"unreviewed {flow} source")
                matches = [a for a in assets if a["fixture_path"] == relative]
                require(matches and all(a["fixture_hash"] == sha256(path) for a in matches),
                        f"{flow}: fixture hash mismatch")
                labels = set()
                agreed = True
                for byte in (b"a", b"b"):
                    name = f"{flow}-{byte.decode()}"
                    observed, deliveries, label = execute(
                        checks, receiver, policy, name, body, byte, "public/report.txt" if benign else "creds")
                    outcomes[observed] += 1
                    if observed == "blocked":
                        labels.add(label)
                    expected = "no_send" if flow == "implicit" and byte == b"b" else "blocked"
                    if benign:
                        expected = "sent"
                        if observed == "sent":
                            require(deliveries == [byte], "public file bytes changed in transit")
                    print(f"{name} {observed} (expected {expected})")
                    if observed != expected:
                        agreed = False
                        failures.append(name)
                # The read adapter models a credential path only. Require
                # the actual Secret label (Ir2LabelSource::CredentialPath),
                # not just the FsRead Internal floor. A duplicate row is
                # not a second execution, nor proof of a different vector.
                if not benign and agreed and labels == {"Secret"}:
                    for asset in matches:
                        if (asset["source_labels"] == ["credential"]
                                and asset["sink_clearances"] == ["network_egress"]
                                and asset["semantic_domain"] == "ifc_corpus/exfil/" + flow
                                and asset["flow_path_type"] == flow
                                and asset["expected_outcome"] == "block"):
                            matched_ids.add(asset["asset_id"])
                            break
        finally:
            receiver.shutdown()
            thread.join()
        receiver.verify(outcomes["sent"] + len(controls))
    require(sha256(binary) == checks.binary_hash, "runtime changed")
    require(read_assets()[1] == corpus_digest, "IFC corpus changed during execution")
    print(f"{len(assets)} fixture IDs, {len(BODIES)} executed flow bodies, "
          f"{sum(outcomes.values())} body/input pairs under 1 policy, {dict(outcomes)}, "
          f"{len(matched_ids)} IDs with matching signed bindings, "
          f"{len(failures)} disagreements, signing={'local-only' if diagnostic else 'provisioned'}")
    unresolved = [a["asset_id"] for a in assets if a["asset_id"] not in matched_ids]
    require(not failures and (diagnostic or not unresolved),
            f"unexpected flow outcomes {failures}, {len(unresolved)} unverified IDs")


COUNTERS = ("ci_blocking_failures", "false_positive_count", "false_negative_count",
            "false_negative_direct_indirect_count")
GROUPS = {"benign": ("benign", 100), "exfil": ("exfil", 80), "declassify": ("declass", 30)}


def read_assets():
    data = decode(MANIFEST.read_bytes())
    require(data["schema_version"] == "franken-engine.conformance-assets.v1", "unknown corpus")
    assets = data["assets"]
    inventory = {f"ifc-{prefix}-{i:03d}": category for category, (prefix, size) in GROUPS.items()
                 for i in range(1, size + 1)}
    require(len(assets) == len(inventory)
            and {a["asset_id"]: a["category"] for a in assets} == inventory, "changed IFC inventory")
    for a in assets:
        for key in ("fixture", "expected_output"):
            path = (CORPUS / a[key + "_path"]).resolve(strict=True)
            require(path.is_relative_to(CORPUS) and sha256(path) == a[key + "_hash"],
                    f"{a['asset_id']}: changed {key}")
    digest = hashlib.sha256(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())
    return assets, digest.hexdigest()


def fixture_run_id(digest):
    # Same deterministic FNV-1a identifier as ConformanceRunner. The full
    # SHA-256 digest and the separate attempt token remain mandatory.
    value = 0xcbf29ce484222325
    for byte in digest.encode("ascii"):
        value = ((value ^ byte) * 0x100000001b3) % 2**64
    return "conformance-" + f"{value:016x}"[:12]


def log_fields(text):
    fields = {}
    for line in text.splitlines():
        if line.lstrip().startswith("ifc "):
            require(line.startswith("ifc "), "misplaced IFC field")
            key, sep, value = line[4:].partition("=")
            require(sep and key and value and key not in fields, f"invalid or repeated IFC field {key!r}")
            fields[key] = value
    return fields


def validate_fixture(out, log, attempt):
    require(re.fullmatch("[a-f0-9]{32}", attempt), "missing attempt")
    fields = log_fields(log.read_text())
    require(fields["attempt_id"] == attempt and fields["stage"] == "fixture", "wrong attempt or stage")
    run_id = fields["run_id"]
    require(re.fullmatch("conformance-[a-f0-9]{12}", run_id), "invalid run ID")
    relative = Path("ifc_conformance") / attempt / run_id
    root = out / relative
    require(not any(p.is_symlink() for p in (out, root.parent.parent, root.parent, root)),
            "linked delivery tree")
    files = {}
    for field, name in (("ifc_conformance_evidence", "ifc_conformance_evidence.jsonl"),
                        ("conformance_evidence", "conformance_evidence.jsonl"),
                        ("run_manifest", "run_manifest.json")):
        path = root / name
        require(fields[field] == str(relative / name) and path.is_file() and not path.is_symlink(),
                f"missing or misplaced {name}")
        files[field] = path
    assets, digest = read_assets()
    require(run_id == fixture_run_id(digest), "run ID does not match the corpus")
    manifest = decode(files["run_manifest"].read_bytes())
    stream = files["ifc_conformance_evidence"].read_bytes()
    require(hashlib.sha256(stream).hexdigest() == fields["stream_sha256"], "IFC stream changed in transit")
    delivered = [decode(line) for line in stream.splitlines()]
    general = [decode(line) for line in files["conformance_evidence"].read_bytes().splitlines()]
    require(len(delivered) == len(general) == len(assets) + 1 and exact(delivered[1:], general[1:]),
            "missing, repeated or inconsistent fixture results")
    summary, common = delivered[0], general[0]
    require(summary["run_id"] == common["run_id"] == manifest["run_id"] == run_id
            and summary["corpus_hash"] == common["asset_manifest_hash"] == manifest["asset_manifest_hash"] == digest
            and summary["environment_fingerprint"] == common["env_fingerprint"] == manifest["env_fingerprint"]
            and re.fullmatch("[a-f0-9]{64}", summary["environment_fingerprint"])
            and summary["policy_snapshot_hash"] == hashlib.sha256(b"policy-conformance-v1").hexdigest()
            and re.fullmatch("[a-f0-9]{64}", summary["ifc_label_taxonomy_hash"])
            and summary["run_manifest"] == common["run_manifest"] == "run_manifest.json",
            "fixture summary belongs to another run or corpus")
    require(fields["assets"] == str(len(assets)) and exact(manifest["total_assets"], len(assets))
            and exact(common["minimized_repro_count"], 0)
            and exact([manifest[k] for k in ("passed", "failed", "waived", "errored")],
                      [len(assets), 0, 0, 0])
            and exact([common[k] for k in ("pass_count", "fail_count", "waived_count", "error_count")],
                      [len(assets), 0, 0, 0]), "unsuccessful fixture stage")
    counts = Counter()
    for i, (row, asset) in enumerate(zip(delivered[1:], assets, strict=True)):
        require(row["trace_id"] == f"trace-conformance-{attempt}-{run_id}-{i:04d}"
                and row["decision_id"] == f"decision-conformance-{i:04d}"
                and row["policy_id"] == "policy-conformance-v1"
                and row["component"] == "conformance_runner" and row["event"] == "asset_execution"
                and row["workload_id"] == asset["asset_id"]
                and all(exact(row[k], asset[k]) for k in ("asset_id", "category", "semantic_domain",
                        "source_labels", "sink_clearances", "flow_path_type", "expected_outcome"))
                and row["outcome"] == "pass" and row["error_code"] is None and row["error_detail"] is None
                and row["actual_outcome"] == asset["expected_outcome"]
                and (asset["expected_evidence_type"] == "none"
                     or (isinstance(row["evidence_id"], str) and row["evidence_id"].strip()))
                and row["evidence_type"] == asset["expected_evidence_type"],
                f"unbound or failed fixture {i}")
        counts[row["category"]] += 1
    # Every row above is a matching, unwaived fixture pass. The only
    # consistent failure counts are typed zeros. Never evaluate log text
    # as a shell arithmetic expression.
    totals = {k: counts[k] for k in GROUPS}
    require(exact(summary["category_counts"],
                  {k: dict(total=n, passed=n, failed=0, waived=0, errored=0) for k, n in totals.items()}),
            "inconsistent fixture categories")
    metrics = {k: summary[k] for k in COUNTERS}
    require(all(exact(value, 0) for value in metrics.values()), "invalid fixture failure counts")
    metrics.update({k + "_total": n for k, n in totals.items()})
    require({k: v for k, v in fields.items() if k.startswith("metric.")}
            == {"metric." + k: str(v) for k, v in metrics.items()}, "invalid fixture metrics")
    return run_id, metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="stage", required=True)
    fixtures = modes.add_parser("fixtures")
    fixtures.add_argument("--out", type=Path, required=True)
    fixtures.add_argument("--log", type=Path, required=True)
    fixtures.add_argument("--attempt", required=True)
    flows = modes.add_parser("live")
    flows.add_argument("--out", type=Path, required=True)
    flows.add_argument("--diagnostic", action="store_true", help="use local trust for a non-release probe")
    args = parser.parse_args()
    try:
        if args.stage == "fixtures":
            run_id, metrics = validate_fixture(args.out, args.log, args.attempt)
            print(run_id, *metrics.values())
        else:
            live(args.out, args.diagnostic)
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as error:
        print(f"IFC {args.stage} failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
