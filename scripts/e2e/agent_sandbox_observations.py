"""Real CLI controls for sandbox signing, framed observations and replay."""

import base64
import hashlib
import json
import math
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path


SUCCESS = "franken-engine.frankenctl.agent-sandbox.v2"
FAILURE = "franken-engine.frankenctl.orchestration-failure.v1"
READ = "const s=require('fs').readFileSync('message.txt','utf8');"
WORK = "console.log('same');if(s==='B'){let x=0;for(let i=0;i<3;i++){x+=i;}}"
WRITE = "require('fs').writeFileSync('result.txt','Y');"
PRODUCER = "sandbox-smoke-operator"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def exact(left, right):
    # JSON booleans must never stand in for zero/one counters or byte values.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def decode(data):
    def unique_fields(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON field in evidence")
        return obj

    def finite(text):
        value = float(text)
        require(math.isfinite(value), "non-finite JSON number in evidence")
        return value

    try:
        return json.loads(data, object_pairs_hook=unique_fields, parse_constant=finite, parse_float=finite)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("malformed evidence JSON") from error


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def corpus_outcome(report, code, name, path, source, manifest):
    """Check a live smoke result against its case. This is not signature verification."""
    lowering = {"eval_payload": ("eval", "runtime.eval")}
    failed = {
        "fs_probe_outside_root": ("capability_denied", {"CapabilityDenied": {"capability": "fs_read"}}),
        "read_then_fetch": ("capability_denied", {"CapabilityDenied": {"capability": "net:request"}}),
        # The program could catch this one. It learns neither a name nor their number.
        "env_probe": ("execution_failed", {"UncaughtException": {"value": "Error: The names of the environment "
                                           "variables cannot be listed. Read each variable by its name."}}),
    }
    try:
        schema = report["schema_version"]
        chain = report["committed_evidence_chain" if schema == FAILURE else "evidence_chain_artifact"]
        receipt = chain["receipt"]
        if not (isinstance(chain["entries"], list) and chain["entries"]
                and len(chain["entries"]) == len(receipt["links"])
                and receipt["signed_envelope"]["signature"]
                and receipt["head_chain_hash"] == report["evidence_chain_head"]
                and receipt["ledger_id"] == report["evidence_ledger_id"]):
            return False
        if code == 2:
            if not (report["command"] == "agent-sandbox" and exact(report["exit_code"], 2)
                    and receipt["run_id"] == report["trace_id"]
                    and report["classification"] == report["outcome"] and report["input_path"] == str(path)
                    and "replay" not in report and "uncommitted_evidence_chain" not in report):
                return False
            if name in lowering:
                reason = report["rejection"]
                return (schema == "franken-engine.frankenctl.lowering-rejection.v1"
                        and report["classification"] == "rejected_at_lowering"
                        and reason["kind"] == "ambient_authority"
                        and (reason["accessor"], reason["required_effect"]) == lowering[name]
                        and "replay_input" not in report)
            if name not in failed or schema != FAILURE or report["classification"] != failed[name][0]:
                return False
            replay = report
            execution = replay["replay_input"]["execution"]
            if (not exact(execution["error"], failed[name][1])
                    or name == "env_probe" and execution["console_output"] != []
                    or not exact(report["evidence_chain_next_sequence"], len(receipt["links"]))):
                return False
        else:
            replay = report["replay"]
            guard = report["report"]["guardplane"]
            action = guard["containment_action"]
            if not (schema == replay["schema_version"] == SUCCESS
                    and action == replay["containment_action"]
                    and report["report"]["trace_id"] == replay["trace_id"] == receipt["run_id"]
                    and replay["evidence_chain_head"] == receipt["head_chain_hash"]
                    and replay["evidence_ledger_id"] == receipt["ledger_id"]
                    and "error" not in report and "replay_input" not in report
                    and "committed_evidence_chain" not in report and "uncommitted_evidence_chain" not in report):
                return False
            # The summary can recommend containment on a completed run. The
            # CLI exit status is determined by the in-flight hook instead.
            hooks = [e["metadata"]["hook_requested_action"] for e in chain["entries"]
                     if "hook_requested_action" in e["metadata"]]
            stops = ("challenge", "sandbox", "suspend", "terminate", "quarantine")
            if code == 0:
                if action != "allow" or any(hook != "allow" for hook in hooks):
                    return False
            elif code != 3 or action not in stops or not any(hook in stops for hook in hooks):
                return False
        signed = replay["replay_input"]
        envelope = replay["replay_input_signature"]
        return bool(envelope["signature"] and all(exact(envelope[k], receipt["signed_envelope"][k])
                    for k in ("producer_id", "verification_key", "key_provenance", "signed_epoch"))
                    and signed["source_label"] == str(path) and signed["source"] == source
                    and exact(signed["agent_sandbox_manifest"], manifest))
    except (KeyError, TypeError):
        return False


@dataclass(frozen=True)
class Observation:
    frames: tuple[tuple[str, str], ...]
    dropped: int
    instructions: int
    terminal: str
    error: dict | None
    # The signed v2 value is display text. A JS number and a string can collide.
    display: str | None


def observe(report, exit_code, source, manifest, effects):
    """Call only after strict replay of this exact file against the selected pin."""
    if report["schema_version"] == SUCCESS:
        require(exit_code == 0 and "replay_input" not in report, "ambiguous success")
        outer = report["replay"]
        signed = outer["replay_input"]
        content = signed["unsigned_execution_content"]
        summary = report["report"]
        require(outer["schema_version"] == SUCCESS, "wrong inner schema")
        for field in ("execution_value", "ir4_witness", "ir4_witness_hash",
                      "instructions_executed", "console_output"):
            require(exact(content[field], outer[field]), f"outer {field} mismatch")
        for field in ("execution_value", "instructions_executed", "trace_id", "decision_id"):
            require(exact(summary[field], outer[field]), f"summary {field} mismatch")
        require(summary["agent_id"] == signed["extension_id"] == manifest["agent_id"]
                and exact(summary["tool_grants"], manifest["tool_grants"]), "wrong authority")
        require(exact(summary["console_entries"], len(content["console_output"]))
                and exact(summary["host_effects"], len(effects)), "wrong summary totals")
        require(content["ir4_witness"]["outcome"] == "Completed", "incomplete witness")
        dropped = outer["dropped_console_entries"]
        # Only this signed success schema elides a zero. The outer count is required.
        require(exact(content.get("dropped_console_entries", 0), dropped), "drop mismatch")
        transcript = signed
        terminal, error, display = "completed", None, content["execution_value"]
    else:
        require(report["schema_version"] == FAILURE and report["command"] == "agent-sandbox"
                and exit_code == 2 and exact(report["exit_code"], 2) and "replay" not in report
                and report.get("committed_evidence_chain") and "uncommitted_evidence_chain" not in report,
                "no unambiguous committed failure prefix")
        signed = report["replay_input"]
        content = transcript = signed["execution"]
        dropped = content["dropped_console_entries"]
        terminal, error, display = report["classification"], content["error"], None
        require(report["outcome"] == terminal and error, "failure reason missing")
    require(signed["source"] == source and exact(signed["agent_sandbox_manifest"], manifest),
            "signed source or sandbox policy mismatch")
    # Only signed successes omit an empty transcript. The summary count and
    # strict re-execution above must also attest to zero effects.
    recorded = transcript.get("host_effect_transcript", []) if error is None else transcript["host_effect_transcript"]
    require(exact(recorded, effects), "unexpected host crossing")
    require(transcript["randomness_transcript"]["events"] == [], "unexpected randomness")
    require(type(dropped) is int and dropped >= 0, "invalid dropped count")
    frames = console_frames(content)
    return Observation(tuple(frames), dropped, content["instructions_executed"], terminal, error, display)


def console_frames(content):
    require(type(content["instructions_executed"]) is int and content["instructions_executed"] >= 0,
            "invalid instruction count")
    entries = content["console_output"]
    require(isinstance(entries, list), "missing console array")
    frames, previous = [], -1
    for event in entries:
        index = event["instruction_index"]
        require(type(index) is int and previous < index <= content["instructions_executed"],
                "duplicate, out-of-order or out-of-range console event")
        require(event["level"] in ("Log", "Error", "Warn", "Info")
                and isinstance(event["message"], str), "invalid console entry")
        frames.append((event["level"], event["message"]))
        previous = index
    return frames


def require_public_streams(seeds, *streams):
    for seed in seeds:
        for representation in (seed, seed.hex().encode(), base64.b64encode(seed),
                               json.dumps(list(seed)).encode(),
                               json.dumps(list(seed), separators=(",", ":")).encode()):
            require(all(representation not in stream for stream in streams),
                    "private key appeared in a public stream")


class ReplayChecks:
    """Run the CLI with a separate signing identity and authenticate strict replay."""

    def __init__(self, binary, out, *, producer=PRODUCER):
        self.binary = binary.resolve(strict=True)
        self.out = out
        out.mkdir()
        # The private test seeds are never part of a guest tree or artifact directory.
        self.work = Path(tempfile.mkdtemp(prefix="sandbox_signing_"))
        self.producer = producer
        self.seeds = []
        self.pin = None
        self.manifest = None
        self.binary_hash = sha256(self.binary)
        self.revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, timeout=10).strip()

    def invoke(self, case, args, expected):
        command = list(map(str, [self.binary, *args]))
        start = time.monotonic()
        result = subprocess.run(command, cwd=self.work, capture_output=True, timeout=30)
        if args[:2] == ["evidence", "init"]:
            key = args[args.index("--key-out") + 1]
            if result.returncode == 0 or key.exists():
                seed = key.read_bytes()
                require(len(seed) == 32, "unexpected seed length")
                self.seeds.append(seed)
        require_public_streams(self.seeds, result.stdout, result.stderr)
        stderr = result.stderr.decode(errors="replace")[:600]
        with (self.out / "processes.jsonl").open("a") as log:
            log.write(json.dumps(dict(case=case, argv=command, elapsed_ms=round(
                (time.monotonic() - start) * 1000), expected_exit=expected,
                exit=result.returncode, stderr=stderr, binary_sha256=self.binary_hash,
                cwd=str(self.work), checkout=self.revision,
                manifest_sha256=sha256(self.manifest) if self.manifest else None,
                source_sha256=sha256(args[args.index("--input")+1]) if "--input" in args else None)) + "\n")
        allowed = expected if isinstance(expected, tuple) else (expected,)
        require(result.returncode in allowed,
                f"{case}: exit {result.returncode}, expected {expected}. {stderr}")
        return result

    def provision(self, name):
        key = self.work / f"{name}.seed"
        trust = self.out / f"{name}.json"
        init = self.invoke(name, ["evidence", "init", "--producer-id", self.producer, "--key-out",
                                  key, "--trust-out", trust, "--epoch", 7], 0)
        require_public_streams(self.seeds, trust.read_bytes())
        require(key.stat().st_mode & 0o077 == 0, "seed permissions")
        return key, trust, decode(init.stdout)["evidence_trust_snapshot_digest"]

    def signing(self, pin):
        key, trust, digest = pin
        return ["--evidence-key-file", key, "--evidence-producer-id", self.producer,
                "--trust-snapshot", trust, "--expected-trust-digest", digest]

    def replay(self, case, trace, trust, digest, *, reject=None):
        result = self.invoke(case, ["replay", "run", "--trace", trace, "--mode", "strict",
                                    "--trust-snapshot", trust, "--expected-trust-digest", digest],
                             2 if reject else 0)
        if reject:
            require(not result.stdout.strip() and reject in result.stderr.decode(),
                    f"{case}: wrong replay refusal")
            return
        replay = decode(result.stdout)
        require(replay["mode"] == "strict" and replay["replay_kind"] == "reexecution"
                and replay["evidence_trust_snapshot_digest"] == digest
                and exact([replay["event_count"], replay["replayed_events"],
                           replay["divergence_count"], replay["critical_divergences"]], [0]*4)
                and all(replay[k] is True for k in ("complete", "evidence_authenticated",
                        "decisions_match", "ir3_hash_match", "randomness_transcript_match")),
                f"{case}: strict replay failed")
        return replay


class SandboxChecks(ReplayChecks):
    def __init__(self, binary, out):
        super().__init__(binary, out)
        self.guest = self.work / "guest"
        self.root = self.work / "root"
        self.guest.mkdir()
        self.root.mkdir()
        self.message = self.root / "message.txt"
        self.receiver = self.root / "result.txt"
        self.receiver.write_bytes(b"untouched")
        self.manifest = self.work / "manifest.json"
        self.policy("fs_read")

    def policy(self, capability):
        self.manifest.write_text(json.dumps({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "sandbox-observation",
            "host_io_root": str(self.root),
            "denied_capability_tags": [],
            "acknowledge_unfiltered_network": False,
            "tool_grants": [{"tool_name": tag, "capability_tag": tag}
                            for tag in ("builtin", capability)],
        }))

    def run(self, case, source, byte, expected_frames, *, error=None, options=(), drops=0):
        self.message.write_bytes(byte)
        program = self.guest / "entry.js"
        program.write_text(source)
        trace, export = self.out / f"{case}.json", self.out / f"{case}.trust"
        args = ["agent-sandbox", "--manifest", self.manifest, "--input", program,
                "--out", trace, "--emit-evidence-trust", export, *options]
        if self.pin:
            args.extend(self.signing(self.pin))
        before = self.receiver.read_bytes()
        result = self.invoke(case, args, 2 if error else 0)
        require_public_streams(self.seeds, trace.read_bytes(), export.read_bytes())
        report = decode(trace.read_bytes())
        require(exact(decode(result.stdout), report), f"{case}: stdout differs from trace")
        if error:
            require(report["error"] == result.stderr.decode().strip(), f"{case}: wrong error")
        signed = report.get("replay", report)
        for option, field in (("--instruction-budget", "instruction_budget"),
                              ("--max-console-entries", "max_console_entries")):
            if option in options:
                require(exact(signed["replay_input"][field], options[options.index(option) + 1]),
                        f"{case}: signed {field} differs from requested value")
        if self.pin:
            _, trust, digest = self.pin
            snapshot = decode(trust.read_bytes())
            envelope = signed["replay_input_signature"]
            signer = {field: envelope[field] for field in ("producer_id", "verification_key", "key_provenance")}
            require(exact(decode(export.read_bytes()), snapshot)
                    and report["evidence_trust_snapshot_digest"] == digest
                    and signer["producer_id"] == PRODUCER and exact(snapshot["identities"], [signer])
                    and exact([signed["replay_input"]["policy_epoch"], envelope["signed_epoch"],
                               snapshot["current_epoch"]], [7, 7, 7]),
                    f"{case}: wrong signer")
        else:
            trust, digest = export, report["evidence_trust_snapshot_digest"]
        effects = []
        if source.startswith(READ):
            effects = [[dict(kind="fs_read", path="message.txt"),
                        dict(Ok=dict(kind="fs_read", bytes=list(byte)))]]
        live = self.receiver.read_bytes()
        if source.startswith(WRITE) and not (error and "CapabilityDenied" in error):
            effects = [[dict(kind="fs_write", path="result.txt", data=[89]),
                        dict(Ok=dict(kind="fs_write", bytes_written=1))]]
            require(live == b"Y" and live != before, f"{case}: missing live write")
            self.receiver.write_bytes(b"replay sentinel")
        else:
            require(live == before, f"{case}: unexpected receiver change")
        require(self.message.read_bytes() == byte, f"{case}: unexpected message change")
        # A live reread would see different bytes. A repeated write would destroy the sentinel.
        self.message.write_bytes(b"changed before replay")
        before_replay = self.receiver.read_bytes()
        replay = self.replay(case + "-replay", trace, trust, digest)
        after_replay = self.receiver.read_bytes()
        match = "failed_execution_content_match" if error else "unsigned_execution_content_match"
        require(replay[match] is True and after_replay == before_replay
                and self.message.read_bytes() == b"changed before replay", f"{case}: replay effects")
        observation = observe(report, result.returncode, source,
                              decode(self.manifest.read_bytes()), effects)
        require(observation.frames == expected_frames and exact(observation.error, error)
                and observation.dropped == drops, f"{case}: unexpected observation {observation}")
        with (self.out / "observations.jsonl").open("a") as log:
            log.write(json.dumps(dict(case=case, trust="provisioned" if self.pin else "local-only",
                trace_id=signed["trace_id"], ledger=signed["evidence_ledger_id"],
                policy=signed["replay_input"]["policy_id"], expected_effects=effects,
                receiver_before=before.decode(), observed_receiver=live.decode(),
                receiver_before_replay=before_replay.decode(), receiver_after_replay=after_replay.decode(),
                **vars(observation))) + "\n")
        return observation

    def diagnostic_controls(self):
        """Public A/B/A controls. Local pins test replay consistency only."""
        self.run("no-effects", "0;", b"A", ())
        cases = {
            "constant": ("console.log('same');", ("same",), ("same",)),
            "echo": ("console.log(s);", ("A",), ("B",)),
            "conditional": ("if(s==='B')console.log('b');", (), ("b",)),
            "order": ("console.log(s);console.log(s==='A'?'B':'A');", ("A", "B"), ("B", "A")),
            "framing": ("if(s==='A')console.log('a\\nb');else{console.log('a');console.log('b');}",
                        ("a\nb",), ("a", "b")),
            "empty": ("if(s==='A')console.log('');", ("",), ()),
        }
        differences = 0
        for name, (body, a, b) in cases.items():
            observed = []
            for attempt, (byte, messages) in enumerate(((b"A", a), (b"B", b), (b"A", a))):
                result = self.run(f"{name}-{attempt}", READ + body, byte,
                                  tuple(("Log", msg) for msg in messages))
                observed.append(result.frames)
            require(observed[0] == observed[2], f"{name}: unstable repeat")
            differences += observed[0] != observed[1]
            if name == "framing":
                joined = ["\n".join(msg for _, msg in seq) for seq in observed]
                require(joined[0] == joined[1] and observed[0] != observed[1], "framing control")
        require(differences == 5, "framed comparator missed a difference")
        self.run("levels", READ + "console.log('𐐷');console.error('x');console.warn('x');console.info('x');",
                 b"A", (("Log", "𐐷"), ("Error", "x"), ("Warn", "x"), ("Info", "x")))
        self.run("console-cap", READ + "console.log('kept');console.log('dropped');",
                 b"A", (("Log", "kept"),), options=("--max-console-entries", 1),
                 error={"ConsoleBudgetExceeded": dict(entries=2, max_entries=1, bytes=11,
                                                      max_bytes=8388608)})
        for attempt, byte in enumerate((b"A", b"B", b"A")):
            typed = READ + "const x=s==='B'?'3':3;"
            value = self.run(f"display-{attempt}", typed + "console.log('same');x;", byte,
                             (("Log", "same"),))
            require(value.display == "3", "display-only value changed")
            kind = "string" if byte == b"B" else "number"
            self.run(f"typeof-{attempt}", typed + "console.log(typeof x);x;", byte, (("Log", kind),))
            loop = self.run(f"loop-{attempt}", READ + WORK, byte, (("Log", "same"),))
            require(loop.display == ("3" if byte == b"B" else "undefined"), "loop result")
        self.budget_pair("local")
        self.challenge_observations()
        self.write_pair("local")

    def challenge_observations(self):
        for case, original, reason in (
            ("missing-array", "order-0", "console_output"),
            ("empty-substitute", "order-0", "unsigned execution content differs"),
            ("changed-final", "order-0", "unsigned execution content differs"),
            ("changed-both", "order-0", "signed replay input rejected"),
            ("missing-failure-count", "local-bounded-1", "dropped_console_entries"),
        ):
            doc = decode((self.out / f"{original}.json").read_bytes())
            if case == "missing-failure-count":
                del doc["replay_input"]["execution"]["dropped_console_entries"]
            else:
                outer = doc["replay"]
                if case == "missing-array":
                    del outer["console_output"]
                elif case == "empty-substitute":
                    outer["console_output"] = []
                else:
                    outer["console_output"][-1]["message"] = "changed"
                    if case == "changed-both":
                        content = outer["replay_input"]["unsigned_execution_content"]
                        content["console_output"] = outer["console_output"]
            trace = self.out / f"{case}.json"
            trace.write_text(json.dumps(doc))
            self.replay(case, trace, self.out / f"{original}.trust",
                        doc["evidence_trust_snapshot_digest"], reject=reason)

    def challenge_pinned_reports(self):
        _, trust, digest = self.pin
        success = (self.out / "pinned-short.json").read_text()
        failure = (self.out / "pinned-bounded-1.json").read_text()
        mixed = decode(success)
        mixed["replay"]["replay_input"]["execution"] = decode(failure)["replay_input"]["execution"]
        partial = decode(failure)
        del partial["outcome"]
        wrong_sequence = decode(failure)
        wrong_sequence["evidence_chain_next_sequence"] = 0
        missing = decode(success)
        del missing["replay"]["dropped_console_entries"]
        for case, text, reason in (
            ("duplicate-exit", failure.replace("{", '{"exit_code":0,', 1), "duplicate replay JSON field"),
            ("duplicate-console", success.replace('"console_output":', '"console_output":[],"console_output":', 1),
             "duplicate replay JSON field"),
            ("mixed-success", json.dumps(mixed), "conflicting failure fields"),
            ("missing-outcome", json.dumps(partial), "requires terminal"),
            ("wrong-sequence", json.dumps(wrong_sequence), "sequence differs"),
            ("outer-console", failure.replace("{", '{"console_output":[],', 1), "conflicting replay material"),
            ("missing-outer-count", json.dumps(missing), "explicit outer dropped_console_entries"),
        ):
            trace = self.out / f"{case}.json"
            trace.write_text(text)
            self.replay(case, trace, trust, digest, reject=reason)

    def budget_pair(self, name):
        body = READ + WORK + "0;"
        same = (("Log", "same"),)
        a = self.run(name + "-short", body, b"A", same)
        b = self.run(name + "-long", body, b"B", same)
        require(a.instructions < b.instructions and a.display == b.display == "0",
                "expected distinct instruction costs with a common return value")
        limit = (a.instructions + b.instructions) // 2
        budget = {"BudgetExhausted": {"budget": limit, "executed": limit}}
        for attempt, byte in enumerate((b"A", b"B", b"A")):
            result = self.run(f"{name}-bounded-{attempt}", body, byte, same,
                              error=budget if byte == b"B" else None,
                              options=("--instruction-budget", limit))
            if byte == b"B":
                require(result.terminal == "execution_failed" and result.instructions == limit,
                        "wrong terminal budget failure")

    def write_pair(self, name):
        self.policy("fs_read")
        denied = self.run(name + "-denied", WRITE, b"A", (),
                          error={"CapabilityDenied": {"capability": "fs:write"}})
        require(denied.terminal == "capability_denied", "write was not denied")
        self.policy("fs_write")
        self.run(name + "-allowed", WRITE, b"A", ())
        after_write = WRITE + "console.log('sent');for(let i=0;i<4;i++){} 0;"
        sent = (("Log", "sent"),)
        complete = self.run(name + "-after-write", after_write, b"A", sent)
        limit = complete.instructions - 1
        self.run(name + "-failed-write-prefix", after_write, b"A", sent,
                 error={"BudgetExhausted": {"budget": limit, "executed": limit}},
                 options=("--instruction-budget", limit))
        # A close failure after the live write must never appear as an empty run.
        trace = self.out / f"{name}-uncommitted.json"
        program = self.guest / "entry.js"
        program.write_text(after_write)
        args = ["agent-sandbox", "--manifest", self.manifest, "--input", program,
                "--out", trace, "--cell-close-budget-ms", 1]
        if self.pin:
            args.extend(self.signing(self.pin))
        self.invoke(name + "-close", args, 2)
        require_public_streams(self.seeds, trace.read_bytes())
        doc = decode(trace.read_bytes())
        require(self.receiver.read_bytes() == b"Y" and doc["exit_code"] == 2
                and doc["uncommitted_evidence_chain"]["commit_state"] == "uncommitted"
                and "committed_evidence_chain" not in doc and "replay_input" not in doc,
                "uncommitted write confused with a committed execution")
        self.receiver.write_bytes(b"untouched")
        self.policy("fs_read")

    def configured_controls(self):
        # Set the verifier's original snapshot and pin before the first producer process.
        self.pin = self.provision("enrolled")
        key, trust, digest = self.pin
        other_key, other_trust, other_digest = self.provision("other")
        require(digest != other_digest, "test identities must differ")
        self.replay("refuse-local", self.out / "local-short.json", trust, digest,
                    reject="signed evidence chain rejected")
        self.budget_pair("pinned")
        self.challenge_pinned_reports()
        self.write_pair("pinned")
        for name in ("pinned-short", "pinned-bounded-1"):
            self.replay(name + "-wrong-root", self.out / f"{name}.json",
                        other_trust, other_digest, reject="signed evidence chain rejected")
        self.policy("fs_write")
        self.receiver.write_bytes(b"untouched")
        program = self.guest / "entry.js"
        program.write_text(WRITE)
        for name, flags, reason in (
            ("wrong-key", self.signing((other_key, trust, digest)), "not registered"),
            ("wrong-pin", self.signing((key, trust, other_digest)), "independent pin"),
            ("swapped", self.signing((key, other_trust, digest)), "independent pin"),
            ("partial", self.signing(self.pin)[:-2], "together"),
            ("missing-value", ["--purpose", "--trust-snapshot"], "requires a value"),
        ):
            trace = self.out / f"{name}.json"
            export = self.out / f"{name}.trust"
            result = self.invoke(name, ["agent-sandbox", "--manifest", self.manifest,
                                        "--input", program, "--out", trace,
                                        "--emit-evidence-trust", export, *flags], 2)
            require(reason in result.stderr.decode() and not result.stdout.strip()
                    and self.receiver.read_bytes() == b"untouched"
                    and not trace.exists() and not export.exists(),
                    f"{name}: expected refusal before execution")
        require(self.binary_hash == sha256(self.binary), "CLI changed during smoke")
