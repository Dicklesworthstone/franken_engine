"""Live JSON.parse controls. Run with python3 -m scripts.e2e.json_parse_replay.

By default compare both copy modes against unmodified dispatch, Node and Bun.
--baseline-only exercises ordinary installed behavior without qualifying a path.
--cold-pairs adds matched cold processes for the two manifest loops after all
controls pass. Run on one Linux CPU with taskset and GNU time installed.
These programs are correctness controls outside the throughput manifest.
"""

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from scripts.benchmarks.compare_external_runtimes import (
    command_for, decode_observable, execute, load_cases, output_digest, runtime,
)
from scripts.e2e.agent_sandbox_observations import (
    console_frames, decode, exact, require, require_public_streams, sha256,
)


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "benchmarks/runtime_comparison/manifest.json"
PRODUCER = "json-parse-control"
PADDED = "const t=JSON.stringify({v:1,pad:'q'.repeat(1024)});const a=JSON.parse(t);"
PAIR = PADDED + "const b=JSON.parse(t);a.v=2;console.log(a!==b,a.v,b.v);"
# The global compare_external_runtimes.py limit, shared by both full loops.
COMPARISON_BUDGET = 2_000_000_000
COLD_ARMS = ("ordinary", "eager", "watched", "node", "bun")


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    lines: tuple[str, ...]
    copies: int | None = 0
    containers: int = 0
    miss: str | None = None
    calls: int = 2
    budget: int | None = None
    registrations: int | None = None
    no_render: int | None = None
    no_parse: int | None = None


def cases():
    for path in ("a.a", "c"):
        yield Case("direct" if path == "a.a" else "alias",
                   """let t='{"a":{"v":1}}',a=JSON.parse(t),b=JSON.parse(t),c=a.a;"""
                   + path + ".v=2;console.log(a!==b,a.a!==b.a,a.a===c,a.a.v,b.a.v);",
                   ("true true true 2 1",))
    yield Case("keys", """
        const a=JSON.parse('{"1":1,"a":2,"01":3,"__proto__":{"b":1},"2":2,"a":4}');
        console.log(Object.keys(a).join(','),a.a,a.__proto__.b,
                    Object.getPrototypeOf(a)===Object.prototype,typeof a.b);
        """, ("1,2,a,01,__proto__ 4 1 true undefined",), calls=1)
    yield Case("numbers", """
        const a=JSON.parse('[-0,1e400,9007199254740993,-1e-500,0.100000000000000005,1.7976931348623157e308]');
        console.log(Object.is(a[0],-0),a[1]===Infinity,a[2]===9007199254740992,
                    Object.is(a[3],-0),JSON.stringify(a));
        """, ("true true true true [0,null,9007199254740992,0,0.1,1.7976931348623157e+308]",), calls=1)
    yield Case("surrogates", r"""
        const a=JSON.parse('{"\\ud800":"\\udfff"}');
        console.log(Object.keys(a)[0].charCodeAt(0),a['\ud800'].charCodeAt(0),JSON.stringify(a));
        """, (r'55296 57343 {"\ud800":"\udfff"}',), calls=1)
    yield Case("reviver", """
        const seen=[];
        const a=JSON.parse('{"b":2,"a":1}',function(k,v){
            if(k==='b'){this.a=7;this.c=6;}
            seen.push(k+':'+(k===''?'root':v)); return v;
        });
        console.log(seen.join('|'),JSON.stringify(a));
        """, ('b:2|a:7|:root {"b":2,"a":7,"c":6}',), calls=1)
    yield Case("coercion", """
        let n=0; const obj={toString(){n++;throw new Error('marker')}};
        try{JSON.parse(obj)}catch(e){console.log(e.name,e.message,n)}
        console.log(n,JSON.parse('{"v":7}').v);
        """, ("Error marker 1", "1 7"))
    yield Case("getter", """
        let called=0;
        const a=JSON.parse('{"a":1,"b":2}',function(k,v){
            if(k==='a')Object.defineProperty(this,'b',{
                get(){called++;return 8;},configurable:true,enumerable:true
            });
            return v;
        });
        console.log(a.b,called,JSON.stringify(a));
        """, ('8 1 {"a":1,"b":8}',), calls=1)
    yield Case("same-owner", PAIR, ("true 2 1",), 1, 1)
    # A slice covering a whole rope child can recover the tracked header.
    # Build equal bytes independently and require an actual owner miss.
    yield Case("slice-owner", PADDED + """
        const fresh=('!'+t).slice(1);const b=JSON.parse(fresh);
        console.log(t===fresh,a!==b,b.v);
        """, ("true true 1",), 1, 1, registrations=2)
    yield Case("fresh-owner", PADDED + """
        const fresh=['{"v":1,"pad":"','q'.repeat(1024),'"}'].join('');const b=JSON.parse(fresh);
        console.log(t===fresh,a!==b,b.v);
        """, ("true true 1",), miss="owner_misses", registrations=1)
    yield Case("dirty", PADDED + """
        a.v=7;const b=JSON.parse(t);console.log(a!==b,a.v,b.v);
        """, ("true 7 1",), miss="invalidated")
    # Materializing the prototype inside the watched interval makes even
    # an inherited-property write invalidate the proof. Exercise both orders.
    yield Case("prototype-invalidated", PADDED + """
        Object.prototype.hidden=17;const b=JSON.parse(t);console.log(b.hidden,b!==a,b.v);
        """, ("17 true 1",), miss="invalidated", registrations=1)
    yield Case("prototype", "const proto=Object.prototype;" + PADDED + """
        proto.hidden=17;const b=JSON.parse(t);console.log(b.hidden,b!==a,b.v);
        """, ("17 true 1",), 1, 1, registrations=2)
    yield Case("prototype-hook", PADDED + """
        const b=JSON.parse(t);let hits=0;
        Object.prototype.toJSON=function(){hits++;return this.v+1;};
        console.log(JSON.stringify(a),JSON.stringify(b),hits);
        """, ("2 2 2",), 1, 1)
    # Generate independent reference trees, including nested array and
    # dictionary edges. Check each identity before mutating an escaped leaf.
    for seed, depth in enumerate((1, 2, 5, 9)):
        tree = {"v": seed}
        steps = []
        for i in range(depth):
            if (i + seed) % 2:
                tree = [None, tree, False]
                steps.append("[1]")
            else:
                tree = {f"k{i}": tree, "tag": i}
                steps.append(f".k{i}")
        source = "const input={tree:" + json.dumps(tree) + ",pad:'x'.repeat(1024)};"
        source += "const t=JSON.stringify(input),a=JSON.parse(t),b=JSON.parse(t);"
        checks = ["a!==b", "input!==a", "input!==b"]
        path = ""
        for step in (".tree", *reversed(steps)):
            path += step
            checks += [f"a{path}!==b{path}", f"input{path}!==a{path}", f"input{path}!==b{path}"]
        source += "const distinct=" + "&&".join(checks) + ";"
        source += f"const escaped=a{path};escaped.v=99;console.log(distinct,a{path}.v,b{path}.v,input{path}.v);"
        yield Case(f"nested-{seed}", source, (f"true 99 {seed} {seed}",), 1, depth + 2, calls=2)
    yield Case("zero-containers", """
        const t=JSON.stringify('q'.repeat(1024));
        const a=JSON.parse(t),b=JSON.parse(t);console.log(a===b,a.length);
        """, ("true 1024",), calls=2)
    for padding in (1400, 34000):
        # A second render completes the data walk. Keep the original and
        # both parsed graphs live across unrelated allocations, on either
        # side of the collection threshold. The late alias write must stay
        # local even when a chunk also contains earlier versions.
        source = """
            const rows = JSON.parse('[' + '{"id":7,"tags":["a","b"]},'.repeat(144) +
                '{"id":9,"tags":["a","b"]}]');
            const wire = JSON.stringify(rows);
            const again = JSON.stringify(rows);
            const old = JSON.parse(wire);
            const live = JSON.parse(again);
            const padding = [];
            """ + f"for (let i = 0; i < {padding}; ++i) padding.push({{}});" + """
            const fresh = JSON.parse(wire);
            live[144].tags[0] = "changed";
            console.log(padding.length, old !== live, live !== fresh, fresh[144].tags !== live[144].tags);
            console.log(live[144].tags[0], old[144].tags[0], fresh[144].tags[0], rows[144].tags[0]);
            console.log(JSON.stringify(fresh) === wire, JSON.stringify(live) === wire);
            """
        yield Case(f"live-trees-{padding}", source,
                   (f"{padding} true true true", "changed a a a", "true false"),
                   copies=2, containers=582, calls=4, registrations=3,
                   no_render=1, no_parse=1, budget=COMPARISON_BUDGET)
    for count in (16383, 16384, 16385):
        # With two full graphs plus builtins the 32768-object GC trigger
        # clears the one-off render watch. Keep that case and also stringify
        # the same bytes from shared leaves so the second lookup sees a live
        # graph. Every occurrence must still parse to its own fresh object.
        hit = int(count <= 16384)
        prefix = f"const n={count - 1};"
        body = """
            const t=JSON.stringify(input),a=JSON.parse(t),b=JSON.parse(t);
            a[n-1].v=1;
            console.log(t.length,a.length,a!==b,a[0]!==b[0],a[n-1]!==b[n-1],
                        a[n-1].v,typeof b[n-1].v,typeof input[n-1].v);
            """
        lines = (f"{3 * count - 2} {count - 1} true true true 1 undefined undefined",)
        yield Case(f"containers-sweep-{count}", prefix + """
            const input=JSON.parse('['+'{},'.repeat(n-1)+'{}]');""" + body,
                   lines, calls=3, budget=COMPARISON_BUDGET, registrations=hit, no_render=2, no_parse=1)
        yield Case(f"containers-{count}", prefix + """
            const input=Array(n).fill({});""" + body, lines, hit, count * hit,
                   budget=COMPARISON_BUDGET, registrations=2*hit, no_render=0, no_parse=2-hit)
    for size in (1023, 1024, 1025, 262143, 262144, 262145):
        hit = int(1024 <= size <= 262144)
        yield Case(f"text-{size}", f"const input={{v:1,pad:'q'.repeat({size}-16)}};" + """
            const t=JSON.stringify(input);const a=JSON.parse(t);const b=JSON.parse(t);
            a.v=2;console.log(t.length,a!==b,a.v,b.v,input.v);
            """, (f"{size} true 2 1 1",), hit, hit)
    # Reuse the literal setup in the unchanged workload. A changed loop or
    # missing payload must fail here instead of silently selecting other JS.
    decode(MANIFEST.read_bytes())  # Reject duplicate fields before resolving guest sources.
    catalog = load_cases(MANIFEST, ["micro-json-roundtrip", "macro-json-roundtrip"], [])
    for scale, count, loop, name, size, before, last in (
        ("micro", 100, "while (i < 5000)", "payload", 2236, "0", "198"),
        ("macro", 2000, "while (j < 200)", "data", 55781, "v0", "v1999"),
    ):
        key = scale + "-json-roundtrip"
        [item] = [row for row in catalog if row["benchmark_id"] == key]
        require(item["program_path"] == f"programs/{scale}_json_roundtrip.js"
                and not item.get("resource_envelope"), f"{key}: review changed path or limits")
        path = Path(item["source"])
        program = path.read_bytes().decode("utf-8")
        require(sha256(path) == item["source_sha256"], f"{key}: source changed")
        setup, sep, body = program.partition(loop)
        require(sep and f"JSON.stringify({name})" in body and "JSON.parse(text)" in body,
                f"{key} workload no longer matches")
        yield Case(key, setup + f"const input={name};" + """
            const t=JSON.stringify(input),a=JSON.parse(t),b=JSON.parse(t),n=input.length;
            const alias=a[0];alias.value='changed';
            console.log(t.length,n,a!==b,a[0]!==b[0],a[n-1]!==b[n-1],alias===a[0],
                        a[0].value,b[0].value,input[0].value,b[n-1].value);
            """, (f"{size} {count} true true true true changed {before} {before} {last}",),
                   1, count + 1)
        # Sweeps may reset watches in the full program. Require positive
        # copies, count them, and verify every completed tree's size.
        iterations = 5000 if scale == "micro" else 200
        yield Case(key + "-loop", program, (str(count * iterations),), None, count + 1,
                   calls=iterations, budget=COMPARISON_BUDGET)


def check_path(probe, mode, case):
    if mode is None:
        require(probe is None, "ordinary dispatch unexpectedly changed")
        return
    outcomes = ("no_render", "no_parse", "config_misses", "owner_misses", "invalidated", "watch_hits")
    # Rust omits zero-valued declines. A watch can match even when a
    # subsequent guard requires the ordinary reader.
    declines = ("profile_misses", "state_misses", "instruction_misses",
                "allocation_misses", "slot_misses", "shape_misses", "field_misses")
    counters = (*outcomes, "calls", "container_attempts", "registrations", "scratch_misses",
                "interrupted_copies", "interrupted_work", "copied_trees", "copied_containers",
                "copied_work", "polled_work", "copied_heap_bytes")
    require(mode in ("eager", "watched") and isinstance(probe, dict) and probe.get("mode") == mode
            and all(type(probe.get(key)) is int and 0 <= probe[key] < 2**64 for key in counters)
            and all(type(probe.get(key, 0)) is int and 0 <= probe.get(key, 0) < 2**64
                    for key in declines),
            f"{case.name}: malformed JSON.parse path counters")
    require(probe["calls"] == case.calls > 0
            and probe["registrations"] <= probe["container_attempts"] <= probe["calls"]
            and probe["interrupted_copies"] == probe["interrupted_work"] == 0
            and probe["polled_work"] <= probe["copied_work"],
            f"{case.name}: inconsistent JSON.parse counters {probe}")
    lookups = probe["container_attempts"] if mode == "watched" else 0
    require(sum(probe[key] for key in outcomes) == lookups, f"{case.name}: unaccounted lookups")
    finished = probe["copied_trees"] + probe["interrupted_copies"] + probe["scratch_misses"]
    require(finished + sum(probe.get(key, 0) for key in declines) == probe["watch_hits"],
            f"{case.name}: unaccounted or double-counted watch hits {probe}")
    if case.registrations is not None:
        require(probe["registrations"] == case.registrations and probe["container_attempts"] == case.calls,
                f"{case.name}: wrong registration count or eligibility {probe}")
    elif case.copies != 0 or case.miss:
        require(probe["registrations"] > 0 and probe["container_attempts"] == case.calls,
                f"{case.name}: missing eligible parse or registration")
    else:
        require(probe["registrations"] == 0, f"{case.name}: unexpected registration")
    expected = [0, 0]
    if mode == "watched":
        if case.copies is None:
            require(0 < probe["copied_trees"] < case.calls
                    and probe["copied_containers"] == case.containers * probe["copied_trees"],
                    f"{case.name}: missing repeated copies or incomplete trees")
        else:
            expected = [case.copies, case.containers]
            hits = case.copies + int(case.miss in (*declines, "scratch_misses"))
            require(probe["watch_hits"] == hits, f"{case.name}: unexpected live watch count {probe}")
        for field in ("no_render", "no_parse"):
            count = getattr(case, field)
            if count is not None:
                require(probe[field] == count, f"{case.name}: expected {count} {field} outcomes {probe}")
    if mode == "eager" or case.copies is not None:
        require([probe["copied_trees"], probe["copied_containers"]] == expected,
                f"{case.name}: expected copies and containers {expected}, got {probe}")
    if mode == "watched" and case.miss:
        require(exact(probe.get(case.miss), 1), f"{case.name}: missing {case.miss}")
    if probe["copied_trees"]:
        require(probe["registrations"] >= 1 and probe["watch_hits"] >= expected[0]
                and probe["copied_work"] > 0 and probe["copied_heap_bytes"] > 0,
                "copy reported without a measured tree")
    else:
        require(probe["copied_heap_bytes"] == probe["copied_work"] == 0, "work without a copy")


def cold_rounds():
    """Keep process order independent of the previous round's results."""
    rng = random.Random(42)
    for phase, count in (("preflight", 1), ("warmup", 2), ("measured", 30)):
        for index in range(count):
            yield phase, index, rng.sample(COLD_ARMS, len(COLD_ARMS))


def check_cold_engine(case, arm, report, row):
    """Require the ordinary workload, full witness and a conserved probe."""
    signed = report["replay_input"]
    content = signed["unsigned_execution_content"]
    mode = None if arm == "ordinary" else arm
    require(arm in ("ordinary", "eager", "watched")
            and signed["source"] == case.source and exact(signed["instruction_budget"], case.budget)
            and signed["extension_id"] == "runtime-comparison" and signed["parse_goal"] == "script"
            and signed.get("profile_execution", False) is False
            and signed.get("safe_mode", False) is False
            and ("json_parse_probe" in signed) == (mode is not None)
            and content["ir4_witness"]["outcome"] == "Completed"
            and exact(content.get("dropped_console_entries", 0), 0)
            and exact(signed.get("host_effect_transcript", []), [])
            and exact(signed["randomness_transcript"]["events"], [])
            and row["witness_mode"] == "canonical"
            and type(row["instructions_executed"]) is int
            and 0 < row["instructions_executed"] <= case.budget
            and row["lane"] and exact(row["instructions_executed"], content["instructions_executed"]),
            f"{case.name}/{arm}: unexpected execution")
    probe = signed.get("json_parse_probe")
    check_path(probe, mode, case)
    frames = console_frames(content)
    require(frames == [("Log", line) for line in case.lines]
            and exact(report["console_output"], content["console_output"]),
            f"{case.name}/{arm}: wrong console events")
    return {key: row[key] for key in ("instructions_executed", "deterministic_witness",
                                      "lane", "containment_action")}


class Run:
    def __init__(self, out, baseline):
        self.out = out.resolve()
        self.out.mkdir(mode=0o700, parents=True)
        self.modes = (None,) if baseline else (None, "eager", "watched")
        self.tools = {}
        for name, env, default in (("engine", "FRANKENCTL_BIN", str(ROOT / "target/release/frankenctl")),
                                   ("node", "NODE_BIN", "node"), ("bun", "BUN_BIN", "bun")):
            binary = shutil.which(os.environ.get(env, default))
            require(binary, f"missing {name}")
            self.tools[name] = Path(binary).resolve(strict=True)
        self.hashes = {k: sha256(v) for k, v in self.tools.items()}
        require(len(set(self.hashes.values())) == 3, "runtime binaries must be distinct")
        self.manifest_hash = sha256(MANIFEST)
        self.checkout = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10, text=True).strip()
        for name, tool in self.tools.items():
            spec = runtime("frankenengine" if name == "engine" else name, str(tool), self.hashes[name])
            self.log(runtime=name, status=spec["status"], version=spec.get("version_output"),
                     binary_sha256=self.hashes[name], checkout=self.checkout)
            require(spec["status"] == "ready", f"{name}: {spec['status']}")
        private = Path(tempfile.mkdtemp(prefix="franken-json-key-"))
        self.key = private / "private.seed"
        self.seeds = []
        self.trust = self.out / "trust.json"
        init = self.invoke("init", "engine", ["evidence", "init", "--producer-id", PRODUCER,
                           "--key-out", self.key, "--trust-out", self.trust, "--epoch", 7])
        require(not self.key.stat().st_mode & 0o077, "seed must be owner-only")
        self.snapshot = self.trust.read_bytes()
        require_public_streams(self.seeds, self.snapshot)
        self.digest = decode(init)["evidence_trust_snapshot_digest"]
        self.verify = ["--trust-snapshot", self.trust, "--expected-trust-digest", self.digest]
        self.sign = ["--evidence-key-file", self.key, "--evidence-producer-id", PRODUCER, *self.verify]

    def log(self, **row):
        with (self.out / "events.jsonl").open("a") as stream:
            stream.write(json.dumps(row, allow_nan=False) + "\n")

    def invoke(self, case, runtime, argv, expected=0, rejection=None):
        cmd = list(map(str, (self.tools[runtime], *argv)))
        start = time.monotonic()
        result = subprocess.run(cmd, cwd=self.out, capture_output=True, timeout=60)
        if case == "init" and self.key.is_file():
            seed = self.key.read_bytes()
            require(len(seed) == 32, "unexpected seed length")
            self.seeds.append(seed)
        require_public_streams(self.seeds, result.stdout, result.stderr)
        stderr = result.stderr.decode(errors="replace")[:600]
        self.log(case=case, runtime=runtime, argv=cmd, exit=result.returncode, expected=expected,
                 elapsed_ms=round(1000 * (time.monotonic() - start)), stderr=stderr,
                 checkout=self.checkout, binary_sha256=self.hashes[runtime],
                 manifest_sha256=self.manifest_hash, cwd=str(self.out),
                 source_sha256=sha256(Path(cmd[cmd.index("--input")+1])) if "--input" in cmd else None)
        require(result.returncode == expected, f"{case}/{runtime} exit {result.returncode}: {stderr}")
        if rejection:
            require(not result.stdout and rejection in stderr, f"{case}: wrong rejection {stderr}")
        elif not expected:
            require(not result.stderr, f"{case}/{runtime}: unexpected stderr {stderr}")
        return result.stdout

    def replay(self, name, trace, failure):
        result = decode(self.invoke(name + "-replay", "engine",
                        ["replay", "run", "--trace", trace, "--mode", "strict", *self.verify]))
        matched = "failed_execution_content_match" if failure else "unsigned_execution_content_match"
        require(result["mode"] == "strict" and result["replay_kind"] == "reexecution"
                and result["evidence_trust_snapshot_digest"] == self.digest
                and all(result[k] is True for k in ("complete", "evidence_authenticated",
                        "decisions_match", "randomness_transcript_match", "ir3_hash_match", matched))
                and exact(result["divergence_count"], 0), f"{name}: strict replay failed")

    def reject_edits(self, name, original, changes):
        # Edit a fresh copy for each field. A mismatch in one must never
        # hide a missing authentication check in another.
        for field, change in changes.items():
            altered = decode(original)
            change(altered["replay_input"])
            edited = self.out / f"{name}-altered-{field}.json"
            edited.write_text(json.dumps(altered))
            self.invoke(edited.stem, "engine",
                        ["replay", "run", "--trace", edited, "--mode", "strict", *self.verify],
                        expected=2, rejection="signed replay input rejected")

    def engine(self, case, path, mode, budget=None, error=None):
        name = f"{case.name}-{mode or 'default'}" + (f"-cut-{budget}" if budget else "")
        trace = self.out / (name + ".json")
        flags = ["--json-parse-mode", mode] if mode else []
        if budget is not None:
            flags += ["--instruction-budget", budget]
        raw = self.invoke(name, "engine", ["run", "--extension-id", "json-control",
                          "--goal", "script", "--input", path, "--out", trace, *self.sign, *flags],
                          expected=2 if error else 0)
        original = trace.read_bytes()
        require_public_streams(self.seeds, original)
        doc = decode(original)
        require(exact(doc, decode(raw)), f"{name}: stdout differs from trace")
        self.replay(name, trace, bool(error))
        require(trace.read_bytes() == original, f"{name}: trace changed during replay")
        signed = doc["replay_input"]
        envelope = doc["replay_input_signature"]
        signer = {field: envelope[field] for field in ("producer_id", "verification_key", "key_provenance")}
        require(signer["producer_id"] == PRODUCER and self.trust.read_bytes() == self.snapshot
                and exact(decode(self.snapshot)["identities"], [signer])
                and exact(envelope["signed_epoch"], 7), f"{name}: signer changed")
        require(signed["source"] == case.source and signed["source_label"] == str(path)
                and signed["parse_goal"] == "script"
                and signed["extension_id"] == "json-control" and exact(signed["policy_epoch"], 7)
                and doc["evidence_trust_snapshot_digest"] == self.digest
                and exact(signed.get("instruction_budget"), budget)
                and signed.get("profile_execution", False) is False
                and signed.get("safe_mode", False) is False
                and ("json_parse_probe" in signed) == (mode is not None),
                f"{name}: wrong signed input")
        if error:
            content = signed["execution"]
            entries = doc["committed_evidence_chain"]["entries"]
            require(doc["command"] == "run" and doc["classification"] == doc["outcome"] == "execution_failed"
                    and exact(doc["exit_code"], 2) and exact(content["error"], error)
                    and exact(content["dropped_console_entries"], 0)
                    and exact(content["host_effect_transcript"], []), f"{name}: wrong failure prefix")
        else:
            content = signed["unsigned_execution_content"]
            entries = doc["evidence_chain_artifact"]["entries"]
            # A completed run can recommend sandboxing. Compare the signed
            # decision across modes and check separately for a hook stop.
            require(entries and doc["containment_action"] == entries[0]["chosen_action"]["action_name"]
                    and all(entry["metadata"].get("hook_requested_action", "allow") == "allow"
                            for entry in entries)
                    and content["ir4_witness"]["outcome"] == "Completed"
                    and exact(doc["console_output"], content["console_output"])
                    and exact(doc["dropped_console_entries"], 0)
                    and exact(content.get("dropped_console_entries", 0), 0)
                    and exact(signed.get("host_effect_transcript", []), []), f"{name}: incomplete success")
        require(entries, f"{name}: missing decision")
        frames = console_frames(content)
        instructions = content["instructions_executed"]
        require(instructions > 0 and exact((content if error else signed)["randomness_transcript"]["events"], []),
                f"{name}: missing work or unexpected randomness")
        if budget is not None:
            require(instructions <= budget, f"{name}: over budget")
        expected = [("Log", v) for v in case.lines]
        probe = signed.get("json_parse_probe")
        self.log(case=name, source_sha256=sha256(path), policy=signed["policy_id"],
                 trace_id=doc["trace_id"], decision_id=entries[0]["decision_id"],
                 ledger=doc["evidence_ledger_id"], expected=expected, observed=frames,
                 instructions=content["instructions_executed"], error=content.get("error"), path=probe,
                 lane=doc.get("lane"), action=doc.get("containment_action"))
        require(frames == expected, f"{name}: {frames!r} != {expected!r}")
        check_path(probe, mode, case)
        if mode == "watched" and case.miss == "instruction_misses":
            self.reject_edits(name, original, {
                "decline": lambda s: s["json_parse_probe"].pop("instruction_misses"),
            })
        if budget is None and case.name == "same-owner":
            if mode is None:
                self.reject_edits(name, original, {
                    "identity": lambda s: s["unsigned_execution_content"]["console_output"][0].update(
                        message="false 2 1"),
                    "charge": lambda s: s["unsigned_execution_content"].update(
                        instructions_executed=instructions - 1),
                    "label": lambda s: s.update(source_label="other.js"),
                })
            else:
                self.reject_edits(name, original, {
                    "counter": lambda s: s["json_parse_probe"].update(copied_trees=99),
                })
        if mode is None and case.name == "coercion":
            self.reject_edits(name, original, {
                "order": lambda s: s["unsigned_execution_content"]["console_output"].reverse(),
            })
        if mode is None and case.name == "throw-after-parse":
            self.reject_edits(name, original, {
                "exception": lambda s: s["execution"]["error"]["UncaughtException"].update(value="changed"),
            })
        # Compare the entire signed request, including the randomness
        # transcript and overrides. Only diagnostics may vary by mode.
        decisions = [(entry["decision_id"], entry["decision_type"], entry["chosen_action"],
                      entry["metadata"].get("hook_requested_action")) for entry in entries]
        comparable = {key: value for key, value in signed.items() if key != "json_parse_probe"}
        return instructions, (comparable, doc.get("lane"), decisions)

    def check(self, case):
        path = self.out / (case.name + ".js")
        path.write_text(case.source, encoding="utf-8")
        expected = "".join(line + "\n" for line in case.lines).encode()
        references = [self.invoke(case.name, runtime, [path]) for runtime in ("node", "bun")]
        self.log(case=case.name, expected=case.lines,
                 references=[v.decode(errors="replace")[:800] for v in references])
        control = self.engine(case, path, None, case.budget)
        require(references == [expected, expected], f"{case.name}: reference disagreement {references!r}")
        for mode in self.modes[1:]:
            require(exact(self.engine(case, path, mode, case.budget), control),
                    f"{case.name}: {mode} changed execution")
        if case.name == "same-owner":
            total = control[0]
            for cut in (total - 1, total, total + 1):
                error = {"BudgetExhausted": {"executed": cut, "budget": cut}} if cut < total else None
                attempts = [self.engine(case, path, mode, cut, error) for mode in self.modes]
                require(all(exact(item, attempts[0]) for item in attempts[1:]),
                        f"{case.name}: copy changed budget behavior at {cut}")
                require(attempts[0][0] == min(cut, total), "lost logical work")
            # PAIR reaches its second lookup at 55 charged instructions and
            # needs nine more to finish the read. Check zero remaining work,
            # one short and an exact fit, all before the first console event.
            limited = Case(case.name, case.source, (), miss="instruction_misses", registrations=1, no_parse=1)
            copied = Case(case.name, case.source, (), 1, 1, registrations=2, no_parse=1)
            for cut, prefix in ((55, limited), (63, limited), (64, copied)):
                error = {"BudgetExhausted": {"executed": cut, "budget": cut}}
                attempts = [self.engine(prefix, path, mode, cut, error) for mode in self.modes]
                require(attempts[0][0] == cut and all(exact(row, attempts[0]) for row in attempts[1:]),
                        f"instruction guard changed the failed parse prefix at {cut}")
            terminal = Case("throw-after-parse", PAIR + "throw 'after parse';", case.lines, 1, 1)
            thrown = self.out / (terminal.name + ".js")
            thrown.write_text(terminal.source)
            failures = [self.engine(terminal, thrown, mode,
                        error={"UncaughtException": {"value": "after parse"}}) for mode in self.modes]
            require(all(exact(row, failures[0]) for row in failures[1:]), "copy changed thrown prefix")

    def cold_pairs(self, case):
        # Use the same signed-control source file in every process. Keep
        # report decoding, path checks and logging outside the timed interval.
        path = self.out / (case.name + ".js")
        require(path.read_bytes() == case.source.encode(), f"{case.name}: changed source")
        source_hash = sha256(path)
        expected = output_digest("".join(line + "\n" for line in case.lines).encode(), b"")
        rss = self.out / (case.name + ".rss")
        reference = None
        probes = {}
        for phase, index, arms in cold_rounds():
            for position, arm in enumerate(arms):
                tool = arm if arm in ("node", "bun") else "engine"
                name = "frankenengine" if tool == "engine" else tool
                cmd = command_for(name, {"binary": str(self.tools[tool])}, str(path),
                                  {"instruction_budget": case.budget})
                if arm in ("eager", "watched"):
                    cmd.extend(["--json-parse-mode", arm])
                with rss.open("a+b") as stream:
                    offset = stream.tell()
                    raw = execute(["/usr/bin/time", "-q", "-a", "-o", str(rss), "-f", "%M", *cmd],
                                  60, cwd=self.out)
                    stream.seek(offset)
                    peak = stream.read().strip()
                if raw["status"] == "ok":
                    require_public_streams(self.seeds, raw["stdout"], raw["stderr"])
                else:
                    # The common process runner returns text excerpts on failure.
                    require_public_streams(self.seeds, raw.get("stdout", "").encode(),
                                           raw.get("stderr", "").encode())
                row = decode_observable(name, raw)
                report = decode(raw["stdout"]) if tool == "engine" and row["status"] == "ok" else {}
                request = report.get("replay_input", {})
                probe = request.get("json_parse_probe")
                self.log(case=case.name, phase=phase, index=index, position=position, arm=arm,
                         cpu=next(iter(os.sched_getaffinity(0))), peak_kib=int(peak) if peak.isdigit() else None,
                         checkout=self.checkout, binary_sha256=self.hashes[tool], source_sha256=source_hash,
                         manifest_sha256=self.manifest_hash, trace_id=report.get("trace_id"),
                         policy=request.get("policy_id"), path=probe, expected_sha256=expected, **row)
                require(peak.isdigit() and int(peak) > 0 and row["status"] == "ok"
                        and row["observable_sha256"] == expected and sha256(path) == source_hash,
                        f"{case.name}/{arm}/{phase}/{index}: failed cold observation")
                if tool == "engine":
                    observed = check_cold_engine(case, arm, report, row)
                    if reference is None:
                        reference = observed
                    require(exact(observed, reference), f"{case.name}/{arm}: execution diverged")
                    require(exact(probes.setdefault(arm, probe), probe),
                            f"{case.name}/{arm}: JSON.parse counters changed between rounds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new directory for retained runs")
    parser.add_argument("--baseline-only", action="store_true", help="no copy attribution")
    parser.add_argument("--cold-pairs", action="store_true", help="add diagnostic 5-way cold rounds")
    args = parser.parse_args()
    if args.cold_pairs and (args.baseline_only or not sys.platform.startswith("linux")
                            or len(os.sched_getaffinity(0)) != 1):
        parser.error("--cold-pairs needs all three engine modes and one pinned Linux CPU")
    try:
        run = Run(args.out, args.baseline_only)
        selected = list(cases())
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"JSON.parse controls could not start: {error}", file=sys.stderr)
        return 1
    require(len({case.name for case in selected}) == len(selected) > 0, "empty or duplicate cases")
    failures = []
    for case in selected:
        try:
            run.check(case)
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
            failures.append(case.name)
            print(f"{case.name}: {error}", file=sys.stderr)
    cold_failures = []
    if args.cold_pairs and not failures:
        loops = [case for case in selected if case.name.endswith("-roundtrip-loop")]
        require([case.name for case in loops] == ["micro-json-roundtrip-loop", "macro-json-roundtrip-loop"],
                "expected both original JSON loops")
        for case in loops:
            try:
                run.cold_pairs(case)
            except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
                cold_failures.append(case.name)
                print(f"{case.name} cold comparison: {error}", file=sys.stderr)
    require(all(run.hashes[k] == sha256(v) for k, v in run.tools.items()), "runtime changed")
    require(run.manifest_hash == sha256(MANIFEST), "benchmark manifest changed")
    scope = "ordinary dispatch only" if args.baseline_only else "ordinary, eager and watched"
    print(f"{scope}: {len(selected)-len(failures)}/{len(selected)} cases passed, {run.out}")
    if args.cold_pairs:
        if failures:
            print("Cold comparisons skipped because controls failed", file=sys.stderr)
        else:
            print(f"{len(loops)-len(cold_failures)}/{len(loops)} cold comparisons completed")
    return int(bool(failures or cold_failures))


if __name__ == "__main__":
    sys.exit(main())
