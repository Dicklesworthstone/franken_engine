"""Exercise the release CLI with real files, Node and Bun. Retain reports for replay.

Run after the DSR release build with python3 -m unittest scripts.tests.test_release_cli.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from scripts.replay_coverage import snapshot_pin


ROOT = Path(__file__).resolve().parents[2]
SETTLEMENT = """const parcels = [
  {route: 'coast', boxes: 7, cents: 245, cancelled: false},
  {route: 'ridge', boxes: 3, cents: 130, cancelled: true},
  {route: 'city', boxes: 12, cents: 165, cancelled: false}
];
const active = parcels.filter(parcel => !parcel.cancelled);
const total = active.reduce((sum, parcel) => sum + parcel.boxes * parcel.cents, 0);
console.log(active.map(parcel => parcel.route).join(',') + ':' + total);
"""


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


class ReleaseCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        release = ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "release/frankenctl"
        cls.binary = Path(os.environ.get("FRANKENCTL_BIN") or release).resolve(strict=True)
        cls.work = Path(tempfile.mkdtemp(prefix="frankenctl-release-"))
        print(f"Release CLI reports in {cls.work}", flush=True)

    def setUp(self):
        self.cwd = self.work / self._testMethodName
        self.cwd.mkdir()

    def write(self, name, data):
        with (self.cwd / name).open("x", encoding="utf-8") as out:
            out.write(data if isinstance(data, str) else json.dumps(data))

    def read(self, name):
        return json.loads((self.cwd / name).read_bytes())

    def invoke(self, *args, status=0, error=None, cwd=None):
        proc = subprocess.run(
            [self.binary, *args], cwd=cwd or self.cwd, capture_output=True, text=True,
            env={"PATH": os.environ["PATH"], "HOME": str(self.cwd), "TMPDIR": str(self.cwd)},
            timeout=45,
        )
        self.assertEqual(proc.returncode, status, f"{args} in {cwd or self.cwd}\n{proc.stderr}\n{proc.stdout[-800:]}")
        if error is not None:
            self.assertIn(error, proc.stderr)
        return proc.stdout

    def execute(self, name="settlement.js", source=SETTLEMENT, *args, goal="script", **expected):
        self.write(name, source)
        report = name + ".json"
        stdout = self.invoke("run", "--goal", goal, "--extension-id", "warehouse-closing",
                             "--input", name, "--out", report, *args, **expected)
        result = self.read(report)
        self.assertEqual(result, json.loads(stdout))
        return result

    def check_output(self, report, message):
        self.assertEqual(report["containment_action"], "allow")
        self.assertEqual(report["dropped_console_entries"], 0)
        self.assertEqual([(e["level"], e["message"]) for e in report["console_output"]], [("Log", message)])

    def test_javascript_batch(self):
        report = self.execute()
        self.check_output(report, "coast,city:3695")
        self.assertEqual(report["replay_input"]["source"], SETTLEMENT)
        self.assertEqual(report["source_ingestion"]["original_source_hash"], digest(SETTLEMENT))
        self.write("unfinished.js", SETTLEMENT + "const returns = [;")
        self.invoke("run", "--input", "unfinished.js", "--out", "invalid.json",
                    "--extension-id", "warehouse-closing", status=2, error="parse:")
        # The report of a program that never ran is its signed refusal.
        refusal = self.read("invalid.json")
        self.assertEqual(refusal["outcome"], "rejected_before_run")
        self.assertEqual(refusal["exit_code"], 2)
        self.assertIn("parse:", refusal["error"])
        self.assertEqual(len(refusal["committed_evidence_chain"]["entries"]), 1)
        self.assertNotIn("replay_input", refusal)
        self.invoke("replay", "run", "--trace", "invalid.json", status=2,
                    error="refused before it ran")

    def test_compile_binding(self):
        self.write("settlement.js", SETTLEMENT)
        self.invoke("compile", "--input", "settlement.js", "--goal", "script", "--out", "compiled.json")
        artifact = self.read("compiled.json")
        self.assertEqual(artifact["source_ingestion"]["original_source_hash"], digest(SETTLEMENT))
        verify = ("verify", "compile-artifact", "--input")
        receipt = json.loads(self.invoke(*verify, "compiled.json"))
        self.assertTrue(receipt["passed"])
        self.assertEqual(receipt["errors"], [])
        artifact["hashes"]["parse_event_ir"] = artifact["hashes"]["ir3"]
        self.write("misbound.json", artifact)
        denial = json.loads(self.invoke(*verify, "misbound.json", status=25))
        self.assertFalse(denial["passed"])
        self.assertIn("parse_event_ir hash mismatch", " ".join(denial["errors"]))

    def test_compile_parser_limits(self):
        source = "/*" + "x" * (1 << 20) + "*/" + ";" * 131072 + "console.log(7);"
        size = len(source.encode())
        self.write("bundle.js", source)
        compile_js = ("compile", "--input", "bundle.js", "--goal", "script",
                      "--generated-unix-ns", "1")
        denied = (*compile_js, "--out", "refused.json")
        byte_limit = ("--max-source-bytes", str(size))
        token_limit = ("--parser-max-tokens", "131084")
        self.invoke(*denied, status=2, error="max_source_bytes=1048576")
        self.invoke(*denied, *byte_limit, status=2, error="max_token_count=131072")
        self.invoke(*denied, *byte_limit, "--parser-max-tokens", "131083",
                    status=2, error="token_count=131084 max_token_count=131083")
        self.invoke(*denied, *token_limit, "--max-source-bytes", str(size - 1),
                    status=2, error=f"source_bytes={size} max_source_bytes={size - 1}")
        for flag, cap in [("--max-source-bytes", 1 << 28), ("--parser-max-tokens", 1 << 24)]:
            self.invoke(*denied, flag, "0", status=2, error=f"{flag} must be at least 1")
            self.invoke(*denied, flag, str(cap + 1), status=2,
                        error=f"{flag} must be at most {cap}")
        self.assertFalse((self.cwd / "refused.json").exists())
        flags = (*compile_js, *byte_limit, *token_limit)
        plain = json.loads(self.invoke(*flags, "--out", "bundle.json"))
        self.assertNotIn("flow_profile", plain)
        profiled = json.loads(self.invoke(*flags, "--profile-flow", "--out", "profiled.json"))
        self.assertEqual(profiled["hashes"], plain["hashes"])
        self.assertEqual((self.cwd / "profiled.json").read_bytes(),
                         (self.cwd / "bundle.json").read_bytes())
        self.assertGreater(profiled["flow_profile"]["lowering_ns"], 0)
        self.assertEqual(profiled["flow_profile"]["sparse_flow"]["relaxations"], 0)
        artifact = self.read("bundle.json")
        self.assertEqual(artifact["source_ingestion"]["original_source_hash"], digest(source))
        receipt = json.loads(self.invoke("verify", "compile-artifact", "--input", "bundle.json"))
        self.assertTrue(receipt["passed"], receipt["errors"])
        self.check_output(self.execute("run.js", source, *token_limit, *byte_limit), "7")

    def test_buffer_validation_completes_at_default_budget_and_replays(self):
        source = """const {Buffer,isAscii,isUtf8}=require('node:buffer');
const bytes=Buffer.alloc(1048576,65);
const results=[isAscii(bytes),isUtf8(bytes)];
bytes[bytes.length-1]=255;
results.push(isAscii(bytes),isUtf8(bytes));
bytes[bytes.length-2]=195;bytes[bytes.length-1]=169;
results.push(isAscii(bytes),isUtf8(bytes));
console.log(results.join(','));
"""
        self.check_default_budget_replay(source, "true,true,false,false,false,true")

    def test_mime_batch_at_default_budget_and_replay(self):
        source = """const {MIMEType}=require('node:util');
const headers=[];
for (let i=0;i<32;i++) {
  const mime=new MIMEType('Application/Problem+JSON; Charset=UTF-8; profile="urn:api;v=' + i + '"; charset=ignored');
  mime.params.set('title','item "'+i+'"');
  headers.push(mime.toString());
}
console.log(headers.length,headers[0],headers[31]);
"""
        first = r'application/problem+json;charset=UTF-8;profile="urn:api;v=0";title="item \"0\""'
        last = r'application/problem+json;charset=UTF-8;profile="urn:api;v=31";title="item \"31\""'
        self.check_default_budget_replay(source, f"32 {first} {last}")

    def test_mime_large_parameter_at_default_budget_and_replay(self):
        source = r"""const {MIMEType}=require('node:util');
const value='x'.repeat(8192)+'; beta';
const m=new MIMEType('text/plain;description="'+value+'";charset=UTF-8');
const params=m.params;
const cursor=params.entries();
const first=cursor.next().value;
params.set('title','a"b\\c');
params.delete('charset');
const text=String(m);
const expected='text/plain;description="'+value+'";title="a\\"b\\\\c"';
console.log(first[0],first[1]===value,cursor.next().value[0],cursor.next().done,
  text===expected,new MIMEType(text).params.get('title')==='a"b\\c');
"""
        self.check_default_budget_replay(source, "description true title true true true")

    def test_mime_recovery_and_live_keys_by_target(self):
        source = r"""const {MIMEType}=require('node:util');
const mime=new MIMEType('X/Y;A="one" junk=old;z="a;b";a=ignored');
const p=mime.params;
const iter=p.keys();
const start=iter.next().value;
p.set('A','two');
p.delete('z');
p.set('q','a"b\\c');
try { p.set('q','bad\nline'); } catch (e) { if(e.code!=='ERR_INVALID_MIME_SYNTAX')throw e; }
console.log(start,[...iter].join(','),p.get('a'),p.get('A'),String(mime));
"""
        self.check_default_budget_replay(source, {
            "node22": r'a junk,A,q one two x/y;a=one;junk=old;A=two;q="a\"b\\c"',
            "node24": r'a junk,q two two x/y;a=two;junk=old;q="a\"b\\c"',
            "node26": r'a q two two x/y;a=two;q="a\"b\\c"',
        })

    def test_short_buffer_records_at_default_budget_and_replay(self):
        # A continuation byte in the delimiter would complete the truncated
        # record if a validator looked past the end of the supplied view.
        source = """const {Buffer,isAscii,isUtf8}=require('node:buffer');
const width=255,stride=width+2;
const records=Buffer.alloc(96*stride,65);
let ascii=0,utf8=0;
for(let i=0;i<96;i++){
  const start=i*stride+1;
  records[start-1]=255;
  records[start+width]=169;
  const row=records.subarray(start,start+width);
  if(i%3===1){row[width-2]=195;row[width-1]=169;}
  if(i%3===2)row[width-1]=195;
  if(isAscii(row))ascii++;
  if(isUtf8(row))utf8++;
}
console.log(ascii,utf8);
"""
        self.check_default_budget_replay(source, "32 64")

    def test_event_iterator_handoffs_at_default_budget_and_replay(self):
        source = """const E = require('events');
const e = new E(), marker = {kept: true};
const it = E.on(e, 'data', {close: ['end']});
(async () => {
  let sum = 0;
  for (let i = 0; i < 512; i++) {
    const wait = it.next();
    e.emit('data', i, marker, undefined);
    const item = await wait;
    if (item.done || item.value[0] !== i || item.value[1] !== marker ||
        item.value[2] !== undefined) throw Error('handoff');
    sum += item.value[0];
  }
  e.emit('end');
  console.log(sum, (await it.next()).done, e.listenerCount('data'), e.listenerCount('error'));
})().catch(error => console.log('FAIL', error.message));
"""
        self.check_default_budget_replay(source, "130816 true 0 0")

    def test_web_stream_pull_write_at_default_budget_and_replay(self):
        source = """const { ReadableStream, WritableStream } = require('node:stream/web');
(async function () {
  const count = 64;
  let pulls = 0, writes = 0, sum = 0, closed = 0, adopted = 0;
  const source = new ReadableStream({
    pull(c) {
      if (++pulls > count) { c.close(); return; }
      c.enqueue(pulls);
      if (pulls % 11 === 0) return { then(resolve) { adopted++; resolve(); } };
      return pulls;
    }
  });
  const sink = new WritableStream({
    write(value) {
      if (value !== ++writes) throw Error('write order');
      sum += value;
      if (writes % 13 === 0) return Promise.resolve(writes);
      return false;
    },
    close() { closed++; }
  });
  const reader = source.getReader();
  const writer = sink.getWriter();
  while (true) {
    const item = await reader.read();
    if (item.done) break;
    await writer.write(item.value);
  }
  await writer.close();
  await writer.closed;
  await reader.closed;
  reader.releaseLock();
  writer.releaseLock();
  console.log(pulls, writes, sum, closed, adopted, source.locked, sink.locked);
})();
"""
        self.check_default_budget_replay(source, "65 64 2080 1 5 false false")

    def test_preaborted_delivery_and_disposal_replay_on_recorded_target(self):
        source = """'use strict';
const {addAbortListener} = require('node:events');
const controller = new AbortController();
const signal = controller.signal;
controller.abort(71);
const trace = [];
let saved;
signal.addEventListener('abort', () => trace.push('redispatched'));
const removed = addAbortListener(signal, () => trace.push('removed'));
removed[Symbol.dispose]();
removed[Symbol.dispose]();
queueMicrotask(() => trace.push('before'));
addAbortListener(signal, function (e) {
  trace.push(arguments.length, this === undefined, signal.reason);
  if (e) {
    saved = e;
    trace.push(e.type, e.isTrusted, e.target === signal, e.currentTarget === signal, e.eventPhase);
  }
});
queueMicrotask(() => {
  trace.push('after');
  if (saved) trace.push(saved.currentTarget === null, saved.eventPhase, saved.composedPath().length);
  console.log(trace.join('/'));
});
trace.push('sync');
"""
        legacy = "sync/removed/before/0/true/71/after"
        self.check_default_budget_replay(source, {
            "node22": legacy,
            "node24": legacy,
            "node26": "sync/before/1/true/71/abort/true/true/true/2/after/true/0/0",
        })

    def check_default_budget_replay(self, source, expected):
        for target in ("node22", "node24", "node26"):
            with self.subTest(target=target):
                name = target + ".cjs"
                report = self.execute(name, source, "--node-builtins", target, goal="commonjs")
                self.check_output(report, expected[target] if isinstance(expected, dict) else expected)
                self.assertLessEqual(report["instructions_executed"], 100000)
                self.invoke("replay", "run", "--mode", "strict", "--trace", name + ".json",
                            "--out", target + "-replay.json")
                replay = self.read(target + "-replay.json")
                self.assertEqual(replay["divergence_count"], 0)
                self.assertIs(replay["complete"], True)
                self.assertIs(replay["unsigned_execution_content_match"], True)

    def test_querystring_array_under_memory_pressure(self):
        source = """const qs = require('node:querystring');
const a = [];
for (let i=0; i<2048; ++i) a.push(i%10);
console.log(qs.stringify({x:a}));
"""
        options = ("--node-builtins", "node26", "--instruction-budget", "1200000")
        report = self.execute("pairs.cjs", source, *options, "--max-heap-bytes", "160000",
                              goal="commonjs")
        pairs = [f"x={i % 10}" for i in range(2048)]
        self.check_output(report, "&".join(pairs))
        self.invoke("replay", "run", "--mode", "strict", "--trace", "pairs.cjs.json",
                    "--out", "pairs-replay.json")
        replay = self.read("pairs-replay.json")
        self.assertEqual(replay["divergence_count"], 0)
        self.assertIs(replay["complete"], True)
        self.assertIs(replay["unsigned_execution_content_match"], True)
        self.invoke("run", "--goal", "commonjs", "--extension-id", "warehouse-closing",
                    "--input", "pairs.cjs", *options, "--max-heap-bytes", "119000",
                    status=2, error="memory budget exceeded")

    def test_querystring_observes_keys_and_array_getters_in_order(self):
        source = """const qs = require('node:querystring');
const a = [3,,7];
const seen = [];
const o = {get key(){seen.push('key');return a;},later:'before',empty:[],w:[42,'a b+c% 乡','😀']};
Object.defineProperty(o,'ignored',{value:'never',enumerable:false});
Object.defineProperty(a,'1',{get(){seen.push('index');o.later='after';a.length=2;return 9;}});
console.log(qs.stringify(o),seen.join('/'));
"""
        report = self.execute("getters.cjs", source, "--node-builtins", "node26", goal="commonjs")
        self.check_output(report, "key=3&key=9&key=&later=after&w=42&"
                          "w=a%20b%2Bc%25%20%E4%B9%A1&w=%F0%9F%98%80 key/index")

    def test_relative_module_entry_replays_from_another_directory(self):
        # The guest and the signed replay must see the same entry directory.
        # The alternate working directory has a different sibling module.
        here = self.cwd.resolve()
        elsewhere = here / "elsewhere"
        elsewhere.mkdir()
        self.write("sibling.cjs", "module.exports = 'local';")
        self.write("elsewhere/sibling.cjs", "module.exports = 'other';")
        self.write("sibling.mjs", "export const label = 'local';")
        self.write("elsewhere/sibling.mjs", "export const label = 'other';")
        cjs = "console.log(__filename, __dirname, require('./sibling.cjs'));"
        esm = "import { label } from './sibling.mjs'; console.log(label);"
        for entry, source, flags in (
            ("app.cjs", cjs, ()),
            ("app.js", cjs, ("--goal", "commonjs", "--module-root", ".")),
            ("app.mjs", esm, ("--goal", "module", "--module-root", ".")),
        ):
            with self.subTest(entry=entry):
                self.write(entry, source)
                trace = entry + ".json"
                relative = str(Path("elsewhere") / ".." / entry) if flags else entry
                self.invoke("run", "--extension-id", "relative-entry", "--input", relative,
                            "--out", trace, *flags)
                result = self.read(trace)
                self.check_output(result, "local" if source == esm else f"{here / entry} {here} local")
                replay_input = result["replay_input"]
                self.assertEqual(replay_input["source_label"], str(here / entry))
                if flags:
                    self.assertEqual(replay_input["module_root"], str(here))
                replay = json.loads(self.invoke("replay", "run", "--mode", "strict",
                                                "--trace", str(here / trace), cwd=elsewhere))
                self.assertIs(replay["complete"], True)
                self.assertIs(replay["unsigned_execution_content_match"], True)
                self.assertIs(replay["randomness_transcript_match"], True)
                self.assertEqual(replay["divergence_count"], 0)

    def test_next_tick_burst_authenticates_the_last_window_and_replays_in_order(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        # Cross the 512-row verification window. The guard signs the first 64
        # grants of each capability, so eight other kinds of host calls fill
        # that window. The last callback is queued during drain and has to run
        # before the promise reaction.
        source = """
for (let i = 0; i < 64; i++) {
    clearTimeout(setTimeout(step, 1));
    clearInterval(setInterval(step, 1));
    clearImmediate(setImmediate(step));
    console.info(i);
    console.warn(i);
}
let count = 0, sum = 0;
function step(i, label) {
    if (i !== count || label !== 'job') throw Error('order');
    count++;
    sum += i;
    if (i === 0) process.nextTick(step, 513, 'job');
}
for (let i = 0; i < 513; i++) process.nextTick(step, i, 'job');
Promise.resolve().then(() => console.log(count, sum));
"""
        self.write("burst.js", source)
        stdout = self.invoke("run", "--goal", "script", "--extension-id", "burst",
                             "--input", "burst.js", "--out", "burst.json",
                             "--emit-evidence-trust", "public.json")
        raw = (self.cwd / "burst.json").read_bytes()
        self.assertEqual(stdout.encode(), raw + b"\n")
        original = json.loads(raw)
        self.assertEqual(raw, json.dumps(original, ensure_ascii=False, indent=2).encode())
        self.assertEqual(original["containment_action"], "allow")
        self.assertEqual(original["dropped_console_entries"], 0)
        self.assertEqual([(line["level"], line["message"]) for line in original["console_output"]],
                         [(level, str(i)) for i in range(64) for level in ("Info", "Warn")]
                         + [("Log", f"514 {sum(range(514))}")])
        artifact = original["evidence_chain_artifact"]
        rows = artifact["entries"]
        links = artifact["receipt"]["links"]
        self.assertEqual(original["evidence_entries"], len(rows))
        self.assertEqual([link["sequence"] for link in links], list(range(len(rows))))
        self.assertEqual([link["entry_id"] for link in links], [row["entry_id"] for row in rows])
        ticks = [row for row in rows
                 if row["metadata"].get("guardplane_hostcall_capability") == "builtin:ProcessNextTick"]
        self.assertEqual(len(ticks), 64)
        self.assertEqual(len({row["entry_id"] for row in rows}), len(rows))
        self.assertGreater(rows.index(ticks[-1]), 512)
        first = next(row for row in rows
                     if row["metadata"].get("guardplane_hostcall_capability") == "builtin:SetTimeout")
        self.assertLess(rows.index(first), 512)
        # The signed run record counts the other grants, and the witness that
        # it names by hash lists every one of them.
        terminal = rows[0]["metadata"]
        self.assertEqual(terminal["guardplane_unrecorded_hostcalls"], str(514 - 64))
        self.assertEqual(terminal["ir4_witness_hash"], original["ir4_witness_hash"])
        granted = [call for call in original["ir4_witness"]["hostcall_decisions"]
                   if call["capability"] == "builtin:ProcessNextTick"]
        self.assertEqual([call["allowed"] for call in granted], [True] * 514)
        self.assertEqual(len({call["seq"] for call in granted}), 514)
        # Independently reproduce the detached receipt bytes, including how
        # the compact receipt JSON itself becomes an array of decimal bytes.
        # Signing and replaying with the same broken encoder could agree.
        snapshot = self.read("public.json")
        pin = snapshot_pin(snapshot)
        self.assertEqual(original["evidence_trust_snapshot_digest"], pin)
        identity, = snapshot["identities"]
        key = Ed25519PublicKey.from_public_bytes(bytes(identity["verification_key"]["inner"]))

        def compact(value):
            return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()

        def unsigned(envelope):
            for name in ("producer_id", "verification_key", "key_provenance"):
                self.assertEqual(envelope[name], identity[name])
            signature = envelope["signature"]
            return (bytes(signature["lower"] + signature["upper"]),
                    dict(envelope, signature={"lower": [0] * 32, "upper": [0] * 32}))

        for row in rows:
            signature, envelope = unsigned(row["signed_envelope"])
            key.verify(signature, compact(dict(row, signed_envelope=envelope)))
        receipt = artifact["receipt"]
        payload = compact(["franken-engine.evidence-chain-receipt-signature.v1",
                           receipt["schema_version"], receipt["ledger_id"], receipt["run_id"],
                           links, receipt["head_chain_hash"]])
        signature, envelope = unsigned(receipt["signed_envelope"])
        key.verify(signature, compact(["franken-engine.detached-evidence-signature.v1",
                                       list(payload), envelope]))

        replay = ("replay", "run", "--mode", "strict", "--trust-snapshot", "public.json",
                  "--expected-trust-digest", pin, "--trace")
        result = json.loads(self.invoke(*replay, "burst.json"))
        for field in ("complete", "evidence_authenticated", "unsigned_execution_content_match",
                      "randomness_transcript_match"):
            self.assertIs(result[field], True, field)
        self.assertEqual(result["divergence_count"], 0)
        # A real signature on the wrong row must be rejected even when the
        # contents, chain order, signed links and pinned signer are intact.
        # The two rows are verified in different windows.
        ticks[-1]["signed_envelope"]["signature"] = first["signed_envelope"]["signature"]
        self.write("wrong-signature.json", original)
        self.invoke(*replay, "wrong-signature.json", "--out", "rejected.json",
                    status=2, error="run evidence authentication failed before re-execution")
        self.assertFalse((self.cwd / "rejected.json").exists())

    def test_strict_reexecution(self):
        original = self.execute()
        revised = self.execute("revised.js", SETTLEMENT.replace("245", "250"))
        self.check_output(original, "coast,city:3695")
        self.check_output(revised, "coast,city:3730")
        replay = ("replay", "run", "--mode", "strict", "--trace")
        self.invoke(*replay, "settlement.js.json", "--out", "strict.json")
        report = self.read("strict.json")
        self.assertEqual(report["replay_kind"], "reexecution")
        self.assertEqual(report["session_id"], original["trace_id"])
        self.assertEqual(report["divergence_count"], 0)
        for key in ("complete", "ir3_hash_match", "unsigned_execution_content_match",
                    "randomness_transcript_match", "decisions_match"):
            self.assertIs(report[key], True, key)
        original["replay_input"]["source"] = revised["replay_input"]["source"]
        self.write("spliced.json", original)
        self.invoke(*replay, "spliced.json", status=2, error="strict re-execution divergence")

    def test_composable_replay_binds_mode_and_every_property_event(self):
        source = """const prices = { apple: 7, pear: 5 };
const bins = [3, 5, 7];
let total = 0;
for (let i=0; i<4097; ++i) total += prices.apple + prices.pear;
for (let i=0; i<2051; ++i) total += bins[i % 3];
console.log(total);
"""
        legacy = self.execute("prices.js", source)
        self.check_output(legacy, "59417")
        self.assertNotIn("witness_mode", legacy["replay_input"])
        original = legacy["replay_input"]["randomness_transcript"]["deterministic_witness"]
        # Two own properties per invoice, one indexed read per bin and console.log.
        self.assertEqual(original["event_count"], 2 * 4097 + 2051 + 1)

        def verify_mode(flag, mode, path):
            calls = ("run", "--goal", "script", "--extension-id", "warehouse-closing",
                     "--input", "prices.js", "--witness-mode", flag)
            fast = json.loads(self.invoke(*calls, "--out", path))
            self.assertEqual(fast, self.read(path))
            safe = json.loads(self.invoke(*calls, "--safe-mode"))
            for result in (fast, safe):
                self.check_output(result, "59417")
                self.assertEqual(result["instructions_executed"], legacy["instructions_executed"])
                self.assertEqual(result["replay_input"]["witness_mode"], mode)
            witness = fast["replay_input"]["randomness_transcript"]["deterministic_witness"]
            self.assertEqual(witness, safe["replay_input"]["randomness_transcript"]["deterministic_witness"], mode)
            self.assertEqual(witness["event_count"], original["event_count"])
            self.assertNotEqual(witness["digest"], original["digest"])
            return fast, witness

        # A numeric key must be encoded identically by the packed-array and
        # ordinary [[Get]] paths even when both printed totals are correct.
        _, diagnostic = verify_mode("diagnostic-tuple", "compact-diagnostic-tuple", "tuple.json")
        fast, witness = verify_mode("composable-v1", "composable-v1", "composed.json")
        self.assertNotEqual(witness["digest"], diagnostic["digest"])

        replay = ("replay", "run", "--mode", "strict", "--trace")
        for name in ("prices.js.json", "tuple.json", "composed.json"):
            result = json.loads(self.invoke(*replay, name))
            self.assertEqual(result["replay_kind"], "reexecution")
            self.assertIs(result["complete"], True)
            self.assertIs(result["randomness_transcript_match"], True)
            self.assertEqual(result["divergence_count"], 0)
        changed_mode = self.read("composed.json")
        del changed_mode["replay_input"]["witness_mode"]
        self.write("wrong-mode.json", changed_mode)
        witness["digest"] ^= 1
        self.write("wrong-digest.json", fast)
        for name in ("wrong-mode.json", "wrong-digest.json"):
            self.invoke(*replay, name, status=2, error="re-executed randomness transcript differs")

    def test_budget_exhaustion(self):
        complete = self.execute("full.js", SETTLEMENT, "--instruction-budget", "10000")
        self.check_output(complete, "coast,city:3695")
        self.assertGreater(complete["instructions_executed"], 10)
        limited = self.execute("limited.js", SETTLEMENT, "--instruction-budget", "10",
                               status=2, error="instruction budget exhausted")
        self.assertEqual(limited["classification"], "execution_failed")
        self.assertIn("instruction budget exhausted: 10/10", limited["error"])
        self.assertNotIn("execution_value", limited)

    def test_dispatch_authority(self):
        self.write("dispatch.csv", "coast,7,245\ncity,12,165\n")
        self.write("dispatch.js", "const fs=require('fs');console.log(fs.readFileSync('dispatch.csv','utf8'));")
        self.write("grants.json", dict(
            schema_version="franken-engine.agent-sandbox-manifest.v1", agent_id="courier",
            host_io_root=str(self.cwd), trust_level="trusted",
            tool_grants=[dict(tool_name="runtime", capability_tag="builtin"),
                         dict(tool_name="reader", capability_tag="fs_read")],
        ))
        self.write("contract.json", dict(
            schema_version="franken-engine.data-contract.v1", contract_id="warehouse-closing",
            extension_id="courier", allowed_purposes=["runtime_execution"],
            input_bindings=[dict(binding_id="dispatch-script", object_ref="object://dispatch",
                                 path="dispatch.js", label="Public", owner="shipping", role="run_input",
                                 allowed_purposes=["runtime_execution"])],
            allowed_capabilities=["VmDispatch", "HeapAllocate", "FsRead", "Console", "Builtin"],
            allowed_sinks=[dict(sink_id="dispatch-log", clearance="AuditedSink",
                                location="ledger://dispatch", allowed_labels=["Public"])],
            requested_output_claims=[dict(claim_type="capability_not_used",
                                          claim_id="no-writes", capability="FsWrite")],
        ))
        sandbox = ("agent-sandbox", "--manifest", "grants.json", "--input")
        read = (*sandbox, "dispatch.js", "--data-contract", "contract.json", "--purpose")
        self.invoke(*read, "runtime_execution", "--out", "allowed.json")
        allowed = self.read("allowed.json")
        self.check_output(allowed["replay"], "coast,7,245\ncity,12,165\n")
        self.assertEqual(allowed["report"]["host_effects"], 1)
        self.assertEqual(allowed["data_contract"]["purpose"], "runtime_execution")
        self.assertEqual(allowed["data_contract"]["run_input_path"], "dispatch.js")
        self.invoke(*read, "marketing", status=2, error="does not allow purpose `marketing`")
        self.write("update.js", "require('fs').writeFileSync('receipts.csv','delivered');")
        self.invoke(*sandbox, "update.js", "--out", "denied.json", status=2, error="capability denied: fs:write")
        self.assertEqual(self.read("denied.json")["classification"], "capability_denied")
        self.assertFalse((self.cwd / "receipts.csv").exists())

    def test_typed_records(self):
        source = ("interface Parcel { route: string; boxes: number; cents: number; cancelled: boolean; }\n"
                  + SETTLEMENT.replace("parcels =", "parcels: Parcel[] =").replace("total =", "total: number ="))
        report = self.execute("settlement.ts", source)
        self.check_output(report, "coast,city:3695")
        ingestion = report["source_ingestion"]
        self.assertEqual(ingestion["source_language"], "typescript")
        self.assertTrue(ingestion["normalization_applied"])
        self.assertEqual(ingestion["original_source_hash"], digest(source))
        self.assertNotEqual(ingestion["normalized_source_hash"], digest(source))
        self.write("invalid.ts", source + "const overdue: number = ;")
        self.invoke("run", "--input", "invalid.ts", "--extension-id", "warehouse-closing",
                    status=2, error="parse:")

    def test_stream_pipeline(self):
        source = """const {Readable, Transform, Writable, pipeline} = require('node:stream');
const parcels = [];
const normalize = new Transform({
  objectMode: true,
  transform(row, encoding, done) {
    if (!row.boxes) return done(new Error('missing quantity: ' + row.route));
    done(null, row.route + '=' + row.boxes);
  }
});
const sink = new Writable({
  objectMode: true, highWaterMark: 1,
  write(chunk, encoding, done) {
    process.nextTick(() => { parcels.push(chunk); done(); });
  }
});
pipeline(Readable.from([{route:'coast', boxes:7},{route:'city', boxes:12}]), normalize, sink,
  error => console.log(error ? error.message : parcels.join(';')));
"""
        self.check_output(self.execute("routes.cjs", source, goal="commonjs"), "coast=7;city=12")
        broken = source.replace("boxes:12", "boxes:0")
        self.check_output(self.execute("incomplete.cjs", broken, goal="commonjs"), "missing quantity: city")

    def test_readable_after_eof_uses_recorded_node_target(self):
        source = """const stream = require("node:stream");
const input = new stream.Readable({ read() {} });
const events = [];
input.push("ab");
input.push("cd");
input.push(null);
process.nextTick(() => events.push("queued"));
input.on("readable", () => {
  events.push("ready");
  let value;
  while ((value = input.read()) !== null) events.push(String(value));
});
input.on("end", () => events.push("end"));
input.on("close", () => console.log(events.join(",")));
"""
        for target, expected in (
            ("node22", "ready,abcd,queued,ready,end"),
            ("node24", "queued,ready,abcd,end"),
            ("node26", "queued,ready,ab,cd,end"),
        ):
            with self.subTest(target=target):
                name = target + ".cjs"
                report = self.execute(name, source, "--node-builtins", target, goal="commonjs")
                self.check_output(report, expected)
                self.assertEqual(report["replay_input"]["node_builtins"], target)
                replay = json.loads(self.invoke("replay", "run", "--mode", "strict", "--trace", name + ".json"))
                self.assertEqual(replay["replay_kind"], "reexecution")
                self.assertIs(replay["randomness_transcript_match"], True)
                self.assertIs(replay["complete"], True)
                self.assertEqual(replay["divergence_count"], 0)

    def test_explanation_links(self):
        run = self.execute("settlement.js", SETTLEMENT, "--explain", "--explain-out", "index.json")
        self.invoke("explain", "index.json", "--emit-bundle", "views")
        index = self.read("index.json")
        self.assertEqual(self.read("views/explain.json"), index)
        decision = index["artifacts"]["action-decision"]
        self.assertEqual(decision["stable_ref"]["key"], run["decision_id"])
        self.assertEqual(decision["metadata"]["chosen_action"], run["containment_action"])
        lock = self.read("views/repro.lock")
        self.assertEqual(lock["run_id"], run["trace_id"])
        hashes = {item["artifact_id"]: item["content_hash"] for item in lock["artifacts"]}
        self.assertEqual(hashes, {name: "content:" + bytes(item["content_hash"]).hex()
                                  for name, item in index["artifacts"].items()})
        narrative = (self.cwd / "views/explain.md").read_text()
        self.assertIn(lock["bundle_content_hash"], narrative)
        self.assertIn("chose **allow**", narrative)
        del decision["content_hash"]
        self.write("damaged.json", index)
        self.invoke("explain", "damaged.json", "--emit-bundle", "damaged",
                    status=2, error="missing field `content_hash`")
        self.assertFalse((self.cwd / "damaged/repro.lock").exists())

    def test_jsx_module(self):
        source = ('export function Shipment({route, boxes}) { return <article data-route={route}>'
                  '<b>{route}</b><span>{boxes + " boxes"}</span></article>; }\n')
        self.write("Shipment.jsx", source)
        compile_jsx = ("react", "compile", "--source-form", "jsx", "--runtime", "automatic",
                       "--mode", "production", "--sourcemap", "--input")
        self.invoke(*compile_jsx, "Shipment.jsx", "--out", "module.json")
        report = self.read("module.json")
        self.assertFalse(report["blocked"])
        code = report["compilation"]["generated_code"]
        self.assertIn("react/jsx-runtime", code)
        self.assertIn("export function Shipment", code)
        self.assertIn('boxes + " boxes"', code)
        self.assertNotIn("<article", code)
        mapping = json.loads(report["compilation"]["source_map"])
        self.assertEqual(mapping["version"], 3)
        self.assertEqual(mapping["sources"], ["Shipment.jsx"])
        self.assertEqual(mapping["sourcesContent"], [source])
        self.write("unclosed.jsx", source.replace("</article>", "</section>"))
        self.invoke(*compile_jsx, "unclosed.jsx", status=2, error="UnmatchedClosingTag")

    def test_live_performance_comparison(self):
        self.write("settlement.js", SETTLEMENT)
        self.write("runtime.js", 'console.log(typeof Bun === "undefined" ? "standard" : "alternate");')
        self.write("cases.json", {"cases": [
            dict(benchmark_id="closing", program_path="settlement.js"),
            dict(benchmark_id="runtime", program_path="runtime.js"),
        ]})
        # Check the measured outputs and the exclusion, never a noisy speed threshold.
        summary = json.loads(self.invoke("differential-oracle", "perf", "--manifest", "cases.json",
                                         "--out", "perf.json", "--warmup", "1", "--samples", "5",
                                         "--case-timeout-ms", "7000"))
        cases = {case["case_id"]: case for case in self.read("perf.json")["cases"]}
        self.assertEqual(set(cases), {"closing", "runtime"})
        for case in cases.values():
            for name in ("engine", "node", "bun"):
                lane = case[name]
                self.assertEqual(lane["status"], "measured", lane)
                self.assertTrue(lane["observations_complete"])
                self.assertEqual(len(lane["measured_ns"]), 5)
                for index, ns in enumerate(lane["measured_ns"]):
                    self.assertGreater(ns, 0, (case["case_id"], name, index))
                self.assertEqual(len(lane["measured_observation_sha256"]), 5)
        matched = cases["closing"]
        self.assertTrue(matched["behavior_equivalent"])
        self.assertTrue(matched["measured_lifecycle_equivalent"])
        for name in ("node", "bun"):
            self.assertEqual(matched["engine"]["measured_observation_sha256"],
                             matched[name]["measured_observation_sha256"])
        mismatch = cases["runtime"]
        self.assertNotEqual(mismatch["node"]["measured_observation_sha256"],
                            mismatch["bun"]["measured_observation_sha256"])
        self.assertFalse(mismatch["behavior_equivalent"])
        self.assertFalse(mismatch["admitted"])
        self.assertNotIn("runtime", summary["admitted_case_ids"])

    def test_comparison_compares_guest_streams_and_retains_receipt_hashes(self):
        manifest = json.loads((ROOT / "benchmarks/runtime_comparison/manifest.json").read_bytes())
        manifest["runtime_commands"] = {"frankenctl": str(self.binary)}
        for peer, pin in (("node", "node_lts"), ("bun", "bun_stable")):
            path = shutil.which(peer)
            self.assertIsNotNone(path, f"release comparison requires {peer}")
            manifest["runtime_commands"][peer] = path
            manifest["runtime_pins"][pin] = subprocess.check_output(
                [path, "--version"], text=True, timeout=10).strip().removeprefix("v")
        manifest["fairness_policy"].update(warmup_runs=1, sample_count=3)
        sources = {
            "streams": 'console.log("one  "); console.warn("two"); console.info("three"); console.error("four");',
            "silent": "42;",
            "different": 'console.log(typeof Bun === "undefined" ? 1234 : 987);',
        }
        manifest["cases"] = []
        for name, source in sources.items():
            self.write(name + ".js", source + "\n")
            manifest["cases"].append({"benchmark_id": name, "category": "micro",
                                      "program_path": name + ".js", "args": []})
        self.write("compare.json", manifest)
        command = ("benchmark", "compare", "--run-date", "2026-12-16", "--run-id", "guest-streams")
        result = json.loads(self.invoke(*command, "--manifest", "compare.json", "--out-dir", "reports"))
        self.assertEqual((result["case_count"], result["runtime_result_count"]), (3, 9))
        bundle = self.read("reports/comparison_evidence_bundle.json")
        self.assertEqual({(v["workload_id"], v["target"]):
                          (v["output_equivalent"], v["behavioral_differences"])
                          for v in bundle["parity_verdicts"]},
                         {(name, target): (False, 3) if (name, target) == ("different", "bun")
                          else (True, 0) for name in sources for target in ("node_js", "bun")})
        archive = self.read("reports/raw_results_archive.json")
        self.assertEqual(len(archive["results"]), 9)
        for row in archive["results"]:
            stdout, stderr = {
                "streams": (b"one  \nthree\n", b"two\nfour\n"),
                "silent": (b"", b""),
                "different": (b"987\n" if row["runtime"] == "bun_stable" else b"1234\n", b""),
            }[row["benchmark_id"]]
            framed = (len(stdout).to_bytes(8, "little") + stdout
                      + len(stderr).to_bytes(8, "little") + stderr)
            expected = hashlib.sha256(framed).digest()
            self.assertEqual(len(row["raw_samples"]), 3)
            for sample in row["raw_samples"]:
                self.assertEqual(bytes(sample["observable_digest"]), expected)
                if row["runtime"] == "franken_engine":
                    self.assertNotEqual(bytes(sample["output_digest"]), expected)
                elif stdout or stderr:
                    self.assertEqual(bytes(sample["output_digest"]), expected)
        summary = self.read("reports/benchmark_summary.json")["comparison"]
        self.assertEqual(summary["total_samples"], 27)
        self.assertEqual(summary["parity_failures"], 1)
        self.assertEqual(summary["comparable_cases"], 0)  # Below the five-run minimum.
        self.assertIsNone(summary["geometric_mean_vs_node"])
        self.assertIsNone(summary["geometric_mean_vs_bun"])

        # A zero exit status from a command with empty stdout is not a run receipt.
        manifest["runtime_commands"]["frankenctl"] = str(Path("/bin/true").resolve(strict=True))
        self.write("missing.json", manifest)
        self.invoke(*command, "--manifest", "missing.json", "--out-dir", "missing", status=2,
                    error="invalid frankenctl run report")
        self.assertFalse((self.cwd / "missing/benchmark_summary.json").exists())

    def test_prepared_full_witness_matches_all_engine_arms(self):
        source = ("const item = { n: 7 }; let sum = 0;\n"
                  "for (let i = 0; i < 8195; i++) sum += item.n;\nconsole.log(sum);\n")
        self.write("invoice.js", source)
        self.write("corpus.json", {"cases": [
            {"benchmark_id": "invoice", "program_path": "invoice.js"}
        ]})
        command = ("differential-oracle", "perf", "--manifest", "corpus.json",
                   "--warmup", "1", "--samples", "3", "--out", "summary.json")
        witnesses = []
        artifacts = []
        for mode in ("canonical", "composable-v1"):
            flags = () if mode == "canonical" else ("--witness-mode", mode)
            summary = json.loads(self.invoke(*command, *flags))
            self.assertEqual(summary["witness_mode"], mode)
            measured = self.read("summary.json")
            self.assertEqual(measured["environment"]["witness_mode"], mode)
            case, = measured["cases"]
            self.assertTrue(case["behavior_equivalent"], case["equivalence_detail"])
            self.assertTrue(case["measured_lifecycle_equivalent"], case["measured_lifecycle_detail"])
            for lane in ("engine", "node", "bun"):
                self.assertEqual(len(case[lane]["measured_ns"]), 3)
            witness = case["engine_witness"]
            self.assertGreaterEqual(witness["event_count"], 8195)
            witnesses.append(witness)
            control = json.loads(self.invoke(*command, *flags, "--tier-control", "--events", "pairs.jsonl"))
            self.assertEqual(control, self.read("summary.json"))
            self.assertEqual(control["environment"]["witness_mode"], mode)
            self.assertFalse(control["environment"]["decision_scope_complete"])
            self.assertTrue(control["cases"][0]["equivalent"], control["cases"][0]["equivalence_detail"])
            events = [json.loads(row) for row in (self.cwd / "pairs.jsonl").read_text().splitlines()]
            self.assertEqual(len(events), 8)
            for a, b in zip(events[::2], events[1::2]):
                self.assertNotEqual(a["arm"], b["arm"])
                self.assertEqual(a["deterministic_witness"], witness)
                self.assertEqual(b["deterministic_witness"], witness)
                self.assertEqual(a["execution_artifact_sha256"], b["execution_artifact_sha256"])
            artifacts.append(events[0]["execution_artifact_sha256"])
        self.assertEqual(witnesses[0]["event_count"], witnesses[1]["event_count"])
        self.assertNotEqual(witnesses[0]["digest"], witnesses[1]["digest"])
        self.assertNotEqual(*artifacts)
        for reduced in ("boundary-only", "diagnostic-tuple", "unknown"):
            self.invoke(*command, "--witness-mode", reduced, status=2,
                        error="expected canonical or composable-v1")
        self.invoke(*command, "--witness-mode", "canonical", "--witness-mode", "composable-v1",
                    status=2, error="duplicate --witness-mode")

    def test_manifest_limits_bind_correctness_measurement_and_tier_control(self):
        source = ("var rows=[]; for (var i=0;i<100;i++){rows.push({v:i});}\n"
                  "console.log(rows.length);\n")
        self.write("rows.js", source)
        envelopes = {
            "fuel": {"instruction_budget": 5},
            "objects": {"max_heap_objects": 30},
            "bytes": {"max_heap_bytes": 1},
            "within": {"instruction_budget": 300000, "max_heap_objects": 10000,
                       "max_heap_bytes": 67108864},
        }
        self.write("limits.json", {"cases": [
            {"benchmark_id": name, "program_path": "rows.js", "resource_envelope": envelope}
            for name, envelope in envelopes.items()
        ]})
        command = ("differential-oracle", "perf", "--manifest", "limits.json",
                   "--warmup", "1", "--samples", "5")
        for tier in (False, True):
            extra = ("--tier-control",) if tier else ()
            for budget in (500000, 5):
                out = f"limits-{tier}-{budget}.json"
                selected = ("--case", "within") if budget == 5 else ()
                self.invoke(*command, *extra, *selected, "--engine-budget", str(budget), "--out", out)
                cases = self.read(out)["cases"]
                self.assertEqual([c["case_id"] for c in cases],
                                 ["within"] if selected else list(envelopes))
                for case in cases:
                    name = case["case_id"]
                    allowed = name == "within" and budget == 500000
                    if tier:
                        lanes = [case["production"], case["control"]]
                        self.assertEqual(case["equivalent"], allowed, case["equivalence_detail"])
                    else:
                        lanes = [case["engine"]]
                        self.assertEqual(case["behavior_equivalent"], allowed, case["equivalence_detail"])
                        self.assertEqual(case["measured_lifecycle_equivalent"], allowed)
                    for lane in lanes:
                        self.assertEqual(lane["status"], "measured" if allowed else "failed", lane)
                        self.assertEqual(len(lane["measured_ns"]), 5 if allowed else 0)
                    self.assertEqual(case["resource_envelope"], envelopes[name])
                    self.assertEqual(case["effective_engine_limits"]["instruction_budget"],
                                     min(envelopes[name].get("instruction_budget", budget), budget))
                    if not allowed:
                        self.assertFalse(case["admitted"])

    def test_memory_pressure_manifest_reaches_correctness_and_measured_runs(self):
        manifest = ROOT / "benchmarks/runtime_comparison/manifest.json"
        case_id = "memory-allocation-pressure"
        matches = [c for c in json.loads(manifest.read_bytes())["cases"] if c["benchmark_id"] == case_id]
        self.assertEqual(len(matches), 1, (manifest, case_id))
        case = matches[0]
        source = (manifest.parent / case["program_path"]).read_bytes()
        self.invoke("differential-oracle", "perf", "--manifest", str(manifest), "--case", case_id,
                    "--out", "pressure.json", "--warmup", "1", "--samples", "5",
                    "--case-timeout-ms", "20000")
        measured, = self.read("pressure.json")["cases"]
        self.assertEqual(measured["case_id"], case_id)
        self.assertEqual(measured["source_sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(measured["resource_envelope"], case["resource_envelope"])
        self.assertEqual(measured["effective_engine_limits"], {
            **case["resource_envelope"], "max_heap_bytes": 64 * 1024 * 1024,
        })
        # 2,000 retained blocks of 200 objects. Compare the console and
        # completion of every invocation, independent of timing admission.
        observation = json.dumps(["400000\n", "", "undefined", "undefined"], separators=(",", ":"))
        expected = hashlib.sha256(observation.encode()).hexdigest()
        for runtime in ("engine", "node", "bun"):
            lane = measured[runtime]
            self.assertEqual(lane["status"], "measured", lane)
            self.assertEqual(lane["warmup_observation_sha256"], [expected])
            self.assertEqual(lane["measured_observation_sha256"], [expected] * 5)
        self.assertTrue(measured["behavior_equivalent"], measured["equivalence_detail"])
        self.assertTrue(measured["measured_lifecycle_equivalent"], measured["measured_lifecycle_detail"])

    def test_missing_scan_source_explains_both_recovery_paths(self):
        proc = subprocess.run(
            [self.binary, "gates", "zero-placeholder", "--out-dir", "result"],
            cwd=self.cwd, capture_output=True, text=True, timeout=15,
            env={"PATH": os.environ["PATH"], "HOME": str(self.cwd)},
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("--workspace-root", proc.stderr)
        self.assertIn("--scan-src", proc.stderr)
        self.assertNotIn("panicked", proc.stderr)
        self.assertFalse((self.cwd / "result").exists())

    def test_same_build_cannot_substitute_a_different_operator(self):
        # A packaging error can ship a valid binary from the same build
        # under another operator's name. Only its role differs on the wire.
        cli = self.cwd / "frankenctl"
        sibling = self.cwd / "franken_test262_runner"
        for src, dst in [(self.binary, cli), (self.binary.with_name("franken_lockstep_runner"), sibling)]:
            try:
                os.link(src, dst)
            except OSError:
                shutil.copy2(src, dst)

        def identity(exe):
            return json.loads(subprocess.check_output([exe, "--build-fingerprint"], timeout=10))

        self.assertEqual(identity(sibling), dict(identity(cli), binary="franken_lockstep_runner"))
        proc = subprocess.run(
            [cli, "test", "test262", "--out-dir", "result"], cwd=self.cwd,
            env={"PATH": os.environ["PATH"], "HOME": str(self.cwd)},
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("SiblingBinarySkewError", proc.stderr)
        self.assertIn("franken_lockstep_runner", proc.stderr)
        self.assertIn("franken_test262_runner", proc.stderr)
        self.assertNotIn("unknown argument", proc.stderr)
        self.assertFalse((self.cwd / "result").exists())

    def test_lockstep_parser(self):
        # Run the release helper in a private workspace with the shipped runtime
        # specs and adapters. Supply both goals in the catalog the CLI reads.
        fixtures = Path("crates/franken-engine/tests/fixtures")
        (self.cwd / fixtures).mkdir(parents=True)
        (self.cwd / "scripts").mkdir()
        for path in (fixtures / "lockstep_runtimes.toml", fixtures / "lockstep_canon_rules.toml",
                     "scripts/lockstep_runtime_adapter_node.mjs", "scripts/lockstep_runtime_adapter_bun.mjs"):
            shutil.copyfile(ROOT / path, self.cwd / path)
        sources = {"script": SETTLEMENT, "module": SETTLEMENT + "export { active, total };\n"}
        self.write(fixtures / "parser_phase0_semantic_fixtures.json", dict(
            schema_version="franken-engine.parser-phase0.semantic-fixtures.v1", parser_mode="scalar_reference",
            fixtures=[dict(id=goal, family_id="statement.expression", goal=goal,
                           source=source, expected_hash=digest(source)) for goal, source in sources.items()],
        ))
        self.invoke("test", "lockstep", "--out", "comparison.json")
        comparison = self.read("comparison.json")
        self.assertEqual(comparison["summary"]["equivalent_fixtures"], len(sources))
        self.assertCountEqual([row["fixture_id"] for row in comparison["fixture_results"]], sources)
        for row in comparison["fixture_results"]:
            source_hash = digest(sources[row["fixture_id"]])
            self.assertEqual(row["source_hash"], source_hash)
            self.assertTrue(row["equivalent_across_engines"])
            self.assertCountEqual([r["engine_id"] for r in row["engine_results"]],
                                  ["franken_canonical", "node", "bun"])
            for engine in row["engine_results"]:
                for run in ("first_run", "second_run"):
                    observation = engine[run]
                    self.assertEqual(observation["parse_verdict"], "ok", (row["goal"], engine["engine_id"]))
                    if engine["engine_id"] in ("node", "bun"):
                        self.assertEqual(observation["value"], source_hash, (row["goal"], engine["engine_id"]))
