"""Execute the semantic donor requirements on reviewed inputs, including strict replay."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass

import yaml

from scripts.benchmarks import compare_external_runtimes as external
from scripts.e2e.agent_sandbox_observations import (
    ReplayChecks, console_frames, decode, exact, require, require_public_streams, sha256,
)


ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "crates/franken-engine/tests"
PINS = TESTS / "test262_conformance_pins.toml"
RUNTIMES = TESTS / "fixtures/lockstep_runtimes.toml"
WAIVERS = TESTS / "test262_conformance_waivers.toml"
# Updating the shared pin requires reviewing these executable inputs again.
COMMIT = "d0c1b4555b03dd404873fd6422a4b5da00136500"
NATIVE = {"SEM-SEC-001", "SEM-SEC-002"}
# Matching the donors here cannot decide whether to retain the old prohibition.
POLICY = {"SEM-JSN-004"}


@dataclass(frozen=True)
class Case:
    suffix: str
    upstream: str
    probe: str
    expected: str
    flags: tuple[str, ...] = ()
    includes: tuple[str, ...] = ()
    dependency: tuple[str, str] | None = None

    @property
    def name(self):
        return "SEM-" + self.suffix


# Each entry runs the actual pinned test and a distinct observable program.
# The programs intentionally do not import the runner or read expected output.
CASES = (
    Case("LEX-001", "language/statements/let/block-local-use-before-initialization-in-prior-statement.js",
         "let x=9;try{console.log(x);let x=1}catch(e){console.log(e.name)}", "ReferenceError"),
    Case("LEX-002", "language/block-scope/shadowing/let-declarations-shadowing-parameter-name-let-const-and-var.js",
         "let x=1,f;{let x=2;f=()=>x;{let x=3;console.log(x)}}console.log(f(),x)", "3\n2 1"),
    Case("FUN-001", "language/function-code/10.4.3-1-71-s.js",
         "function a(){'use strict';return this}function b(){return this}"
         "console.log(a()===undefined,b()===globalThis)", "true true"),
    Case("FUN-002", "language/expressions/arrow-function/lexical-arguments.js",
         "function f(x){return ()=>this.v+arguments[0]}const g=f.call({v:3},7);"
         "console.log(g.call({v:0},1))", "10"),
    Case("OBJ-001", "built-ins/Object/defineProperty/15.2.3.6-4-7.js",
         "let o=Object.create(null);Object.defineProperty(o,'v',{value:7});"
         "try{Object.defineProperty(o,'v',{get(){return 9}})}catch(e){console.log(e.name,o.v)}",
         "TypeError 7"),
    Case("OBJ-002", "built-ins/Object/prototype/hasOwnProperty/8.12.1-1_12.js",
         "let p={v:2,get bad(){throw new RangeError()},set bad(x){throw new TypeError()}},o=Object.create(p);"
         "console.log(o.v,o.hasOwnProperty('v'));o.v=3;console.log(o.v,o.hasOwnProperty('v'));"
         "try{o.bad}catch(e){console.log(e.name)}try{o.bad=4}catch(e){console.log(e.name,o.hasOwnProperty('bad'))}",
         "2 false\n3 true\nRangeError\nTypeError false"),
    Case("OBJ-003", "built-ins/Object/defineProperty/15.2.3.6-4-8.js",
         "const o={};Object.defineProperty(o,'v',{value:1,writable:true});"
         "Object.defineProperty(o,'v',{value:2,writable:false});"
         "console.log(Reflect.defineProperty(o,'v',{writable:true}),o.v)", "false 2"),
    Case("OBJ-004", "built-ins/Reflect/ownKeys/return-on-corresponding-order.js",
         "let o={z:1,4:2,[Symbol('s')]:3,a:4,1:5,[Symbol('b')]:6,'4294967295':7,'4294967294':8};"
         "console.log(Reflect.ownKeys(o).map(String).join(','));delete o.z;o.z=9;"
         "console.log(Object.keys(o).join(','))",
         "1,4,4294967294,z,a,4294967295,Symbol(s),Symbol(b)\n1,4,4294967294,a,4294967295,z"),
    Case("EQL-001", "built-ins/Object/is/same-value-x-y-number.js",
         "console.log(NaN===NaN,Object.is(NaN,NaN),Object.is(-0,0),1/-0)", "false true false -Infinity"),
    Case("EQL-002", "language/expressions/equals/S11.9.1_A3.2.js",
         "console.log(null==undefined,false=='0',''==0,null==0,'01'==1)", "true true true false true"),
    Case("NUM-001", "built-ins/BigInt/non-integer-rangeerror.js",
         "try{BigInt(1.5)}catch(e){console.log(e.name)}"
         "try{console.log(+9007199254740993n)}catch(e){console.log(e.name)}"
         "console.log(Number(9007199254740993n),1e400===Infinity,Object.is(-1e-500,-0))",
         "RangeError\nTypeError\n9007199254740992 true true"),
    Case("ARR-001", "built-ins/Array/prototype/map/15.4.4.19-8-4.js",
         "let n=0,a=[,2,,4],b=a.map(x=>{n++;return x*2});"
         "console.log(n,0 in b,2 in b,b.length,b[3],Array.from(a).length)", "2 false false 4 8 4"),
    Case("ITR-001", "language/statements/for-of/iterator-close-via-break.js",
         """let s='',errors=[];
function make(k){return {[Symbol.iterator](){let i=0;return {
  next(){if(k==='step')throw 1;return {done:i++>0,get value(){if(k==='value')throw 1;return null}}},
  return(){s+=k;return {}}
}}}}
function run(k){try{
  if(k==='h'){for(const {x} of make(k)){}}
  else {outer:for(let i=0;i<1;i++){for(let x of make(k)){
    if(k==='b')break;if(k==='t')throw 1;if(k==='r')return;
    if(k==='c')continue outer;if(k==='same')continue
  }}}
}catch(e){errors.push(k+'='+(typeof e==='number'?e:e.name))}}
for(const k of ['b','t','r','h','c','same','step','value','normal'])run(k);
console.log(s,errors.join(','))""", "btrhc t=1,h=TypeError,step=1,value=1"),
    Case("GEN-001", "built-ins/GeneratorPrototype/throw/try-catch-within-try.js",
         "function* f(){try{yield 1}catch(e){yield e}finally{console.log('closed')}}"
         "let g=f();console.log(g.next().value,g.throw(3).value);let r=g.return(5);console.log(r.done,r.value)",
         "1 3\nclosed\ntrue 5"),
    Case("PRM-001", "built-ins/Promise/prototype/then/S25.4.4_A1.1_T1.js",
         "let p=Promise.resolve();p.then(()=>console.log('a')).then(()=>console.log('c'));"
         "p.then(()=>console.log('b'));console.log('sync')", "sync\na\nb\nc", ("async",), ("promiseHelper.js",)),
    Case("PRM-002", "built-ins/Promise/prototype/then/S25.4.4_A2.1_T1.js",
         "Promise.resolve().then(()=>{throw 7}).catch(x=>console.log(x)).then(()=>console.log(2));"
         "Promise.resolve().then(()=>console.log(1))", "1\n7\n2", ("async",), ("promiseHelper.js",)),
    Case("PRM-003", "built-ins/Promise/prototype/then/S25.4.4_A2.1_T3.js",
         "queueMicrotask(()=>{console.log('a');queueMicrotask(()=>console.log('c'))});"
         "Promise.resolve().then(()=>console.log('b'));console.log('sync')",
         "sync\na\nb\nc", ("async",), ("promiseHelper.js",)),
    Case("ASY-001", "language/expressions/await/await-awaits-thenables.js",
         "async function f(){console.log(await {then(r){console.log('then');r(7)}})}"
         "f();queueMicrotask(()=>console.log('tick'));console.log('sync')",
         "sync\nthen\ntick\n7", ("async",), ("asyncHelpers.js",)),
    Case("ASY-002", "language/expressions/async-function/try-return-finally-throw.js",
         "async function f(){throw new TypeError()}f().catch(e=>console.log(e.name));console.log('sync')",
         "sync\nTypeError", ("async",)),
    Case("MOD-001", "language/module-code/instn-named-err-not-found.js",
         "console.log('entry executed');import {absent} from './peer.js';", "SyntaxError", ("module",),
         dependency=("instn-named-err-not-found-empty_FIXTURE.js",
                     "console.log('dependency executed');export const present=1;")),
    Case("MOD-002", "language/module-code/instn-named-bndng-let.js",
         "import {value} from './peer.js';export const x=7;console.log('entry',value())", "ReferenceError\nentry 7",
         ("module",), dependency=("", "import {x} from './probe.js';"
                                  "try{console.log(x)}catch(e){console.log(e.name)}export function value(){return x}")),
    Case("ERR-001", "language/statements/try/completion-values-fn-finally-abrupt.js",
         "try{try{throw 1}catch(e){console.log('caught');throw e+1}finally{console.log('finally')}}"
         "catch(e){console.log(e)}", "caught\nfinally\n2"),
    Case("ERR-002", "built-ins/Array/length/15.4.5.1-3.d-1.js",
         "try{null.a}catch(e){console.log(e.name)}try{new Array(-1)}catch(e){console.log(e.name)}",
         "TypeError\nRangeError"),
    Case("JSN-001", "built-ins/JSON/stringify/value-symbol.js",
         "const a=[undefined,()=>1,Symbol()];console.log(JSON.stringify({x:a[0],y:a[1],z:a[2],a}),"
         "typeof JSON.stringify(undefined))", '{"a":[null,null,null]} undefined'),
    Case("JSN-002", "built-ins/JSON/parse/duplicate-proto.js",
         """let a=JSON.parse('{"a":[{"v":1}],"x":2,"x":4}');a.a[0].v++;console.log(a.x,a.a[0].v,Array.isArray(a.a))""",
         "4 2 true"),
    Case("JSN-003", "built-ins/JSON/stringify/property-order.js",
         "let o={z:[,1],a:2,3:0};Object.defineProperty(o,'hide',{value:3});console.log(JSON.stringify(o));"
         "o.self=o;try{JSON.stringify(o)}catch(e){console.log(e.name)}", '{"3":0,"z":[null,1],"a":2}\nTypeError'),
    Case("JSN-004", "built-ins/JSON/stringify/replacer-function-result.js",
         """let o=JSON.parse('{"v":3,"a":2}',(k,v)=>k==='v'?4:v);
console.log(JSON.stringify(JSON.stringify(o,(k,v)=>k==='a'?undefined:v,2)));
console.log(JSON.parse('1e-7')===1e-7,JSON.parse('0.0000001')===1e-7);
for(let s of ['NaN','Infinity','-Infinity']){try{console.log(JSON.parse(s))}catch(e){console.log(e.name)}}""",
         r'"{\n  \"v\": 4\n}"' + "\ntrue true\nSyntaxError\nSyntaxError\nSyntaxError"),
    Case("REG-001", "built-ins/RegExp/named-groups/unicode-match.js",
         r"let m=/(?<letters>\p{Letter}+)(\d+)/u.exec('πA42');console.log(m.groups.letters,m[2])",
         "πA 42", includes=("compareArray.js",)),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_inventory(declarations, cases, pin, waivers):
    require(pin == COMMIT, "Test262 pin changed, review the selected programs")
    require(waivers == {"schema_version": "franken-engine.test262-waiver.v1"},
            "this suite requires unwaived observations, including expired and unknown waivers")
    names = {c.name for c in cases}
    require(isinstance(declarations, list) and declarations and all(isinstance(d, str) for d in declarations)
            and len(declarations) == len(set(declarations))
            and set(declarations) == names | NATIVE and not names & NATIVE,
            "incomplete, duplicate or unbound semantic ID")
    require(len(names) == len(cases) == len({c.upstream for c in cases}) == len({c.probe for c in cases}),
            "duplicate semantic ID, upstream test or probe")
    for case in cases:
        require(case.probe.strip() and case.expected.strip() and re.fullmatch("SEM-[A-Z]{3}-[0-9]{3}", case.name)
                and case.upstream.endswith(".js") and len(set(case.includes)) == len(case.includes),
                "malformed fixture")
        require(case.flags in ((), ("async",), ("module",))
                and case.suffix.startswith("MOD-") == (case.flags == ("module",)) ==
                (case.dependency is not None), f"{case.name}: wrong parse goal")


def pinned(tree, relative):
    path = tree / relative
    require(relative.startswith(("test/", "harness/")) and ".." not in Path(relative).parts
            and path.resolve(strict=True) == path and path.is_file(), f"unsafe Test262 path {relative}")
    data = path.read_bytes()
    blob = subprocess.check_output(["git", "--no-replace-objects", "-C", tree, "show", f"{COMMIT}:{relative}"],
                                   timeout=10)
    require(data == blob, f"edited Test262 input {relative}")
    return data.decode("utf-8")


class Metadata(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        require(len(result) == len(node.value), "duplicate Test262 metadata key")
        return result


def metadata(case, source):
    blocks = re.findall(r"/\*---(.*?)---\*/", source, re.S)
    require(len(blocks) == 1, f"{case.name}: missing or repeated frontmatter")
    loader = Metadata(blocks[0])
    try:
        fields = loader.get_single_data()
    finally:
        loader.dispose()
    negative = {"phase": "resolution", "type": "SyntaxError"} if case.name == "SEM-MOD-001" else None
    require(isinstance(fields, dict) and isinstance(fields.get("description"), str)
            and fields["description"].strip() and fields.get("flags", []) == list(case.flags)
            and fields.get("includes", []) == list(case.includes)
            and fields.get("negative") == negative and ("negative" in fields) == bool(negative),
            f"{case.name}: wrong mode, includes or negative expectation")


@dataclass(frozen=True)
class Program:
    case: Case
    variant: str
    entry: str
    source: str
    expected: str
    peer: tuple[str, str] | None = None

    @property
    def goal(self):
        return "module" if self.case.dependency else "script"

    @property
    def name(self):
        return f"{self.case.name}-{self.variant}"

    @property
    def resolution_error(self):
        return self.case.name == "SEM-MOD-001"

    @property
    def missing_export(self):
        return "absent" if self.variant == "probe" else "x"

    def files(self):
        require(Path(self.entry).name == self.entry and self.entry.endswith(".js"), "unsafe entry name")
        files = {self.entry: self.source}
        if self.goal == "module":
            expected_peer = "peer.js" if self.variant == "probe" else self.case.dependency[0]
            require((self.peer[0] if self.peer else "") == expected_peer, "wrong or missing module peer")
            files["package.json"] = '{"type":"module"}' + "\n"
        if self.peer:
            key, text = self.peer
            require(self.goal == "module" and key == Path(key).name and key.endswith(".js") and key not in files
                    and f"'./{key}'" in self.source and text.strip(), "unbound module fixture")
            files[key] = text
        return {key: value.encode() for key, value in files.items()}


def programs(tree, declarations):
    pin = tomllib.loads(PINS.read_text())
    validate_inventory(declarations, CASES, pin["test262_commit"], tomllib.loads(WAIVERS.read_text()))
    require(subprocess.check_output(["git", "--no-replace-objects", "-C", tree, "rev-parse", "HEAD"],
                                    text=True, timeout=10).strip() == COMMIT, "stale Test262 checkout")
    helpers = {name: pinned(tree, "harness/" + name) for name in
               sorted({"assert.js", "sta.js", "doneprintHandle.js"} | {n for c in CASES for n in c.includes})}
    result = []
    for case in CASES:
        path = Path(case.upstream)
        source = pinned(tree, "test/" + case.upstream)
        metadata(case, source)
        parts = [helpers["assert.js"], helpers["sta.js"]]
        expected = "Test262:complete"
        peer = probe_peer = None
        variants = ("sloppy", "strict")
        if "async" in case.flags:
            parts.extend(["function print(message){console.log(message)}", helpers["doneprintHandle.js"]])
            expected = "Test262:AsyncTestComplete"
        parts.extend(helpers[n] for n in case.includes)
        parts.append(source)
        if case.dependency:
            variants = ("module",)
            name, probe = case.dependency
            probe_peer = ("peer.js", probe)
            if name:
                peer = (name, pinned(tree, "test/" + str(path.with_name(name))))
        if case.name == "SEM-MOD-001":
            expected = "SyntaxError"
        elif "async" not in case.flags:
            parts.append(';console.log("Test262:complete");')
        for variant in variants:
            prefix = '"use strict";\n' if variant == "strict" else ""
            result.append(Program(case, variant, path.name, prefix + "\n".join(parts), expected, peer))
        result.append(Program(case, "probe", "probe.js", case.probe, case.expected, probe_peer))
    require(len({p.source for p in result}) == len(result), "duplicate executable source")
    return result


# A CommonJS wrapper would change top-level this, arguments and var bindings.
# Evaluate scripts as scripts in the donor runtime. Modules use the native loader.
SCRIPT = """const vm=require('node:vm'), fs=require('node:fs');
const filename=process.argv[2];
new vm.Script(fs.readFileSync(filename,'utf8'),{filename}).runInThisContext();
"""
NEGATIVE = """import {pathToFileURL} from 'node:url';
try { await import(pathToFileURL(process.argv[2]).href); console.log('unexpected evaluation') }
catch(e) {
  const [name, peer] = process.argv.slice(3);
  const missing = e.message.includes("export named '" + name + "'") ||
                  e.message.includes("Export named '" + name + "'");
  if(!(e instanceof SyntaxError) || !missing || !e.message.includes('/' + peer + "'")) throw e;
  console.log(e.name);
}
"""


def reference_env():
    # Run only the reviewed inputs, without inherited preloads, module
    # search paths, credentials, or user-level runtime configuration.
    return {"LANG": "C.UTF-8", "TZ": "UTC"}


def runtimes():
    specs = tomllib.loads(RUNTIMES.read_text())["runtimes"]
    require([r["runtime_id"] for r in specs] == ["node", "bun"], "expected pinned Node and Bun")
    for spec in specs:
        name = spec["runtime_id"]
        tool = shutil.which(os.environ.get(name.upper() + "_BIN", name))
        require(tool, f"missing {name}")
        tool = Path(tool).resolve(strict=True)
        require(tool.is_file() and not tool.stat().st_mode & 0o002, f"unsafe executable for {name}")
        binary_hash = sha256(tool)
        identity = external.runtime(name, str(tool), binary_hash, env=reference_env())
        require(identity["status"] == "ready", f"{name} identity check failed: {identity['status']}")
        version = identity["versions"][name]
        require(f"{name}@{version}" == spec["version_pin"],
                f"expected {spec['version_pin']}, found {version}")
        yield name, (tool, version, binary_hash)


def check_files(directory, files):
    require(not directory.is_symlink() and set(p.name for p in directory.iterdir()) == set(files)
            and all(not (directory / name).is_symlink() and (directory / name).is_file()
                    and (directory / name).read_bytes() == data
                    for name, data in files.items()), "changed or unexpected fixture file")


def reference(program, runtime, directory):
    tool, version, binary_hash = runtime
    argv = [str(tool)]
    driver_hash = None
    if program.resolution_error or program.goal == "script":
        driver, source = ("negative.mjs", NEGATIVE) if program.resolution_error else ("script.cjs", SCRIPT)
        path = directory.parent / driver
        driver_hash = digest(source.encode())
        require(not path.is_symlink() and sha256(path) == driver_hash, "changed reference driver")
        argv.append("../" + driver)
    argv.append("./" + program.entry)
    if program.resolution_error:
        argv.extend([program.missing_export, program.peer[0]])
    proc = external.execute(argv, timeout=15, cwd=directory, env=reference_env())
    row = dict(argv=argv, cwd=str(directory), version=version, binary_sha256=binary_hash, driver_sha256=driver_hash,
               elapsed_ns=proc.get("elapsed_ns"), exit=proc.get("exit_code"), matches=False)
    if proc["status"] != "ok":
        return dict(row, failure=proc["status"], stdout=proc.get("stdout", "")[:2048],
                    stderr=proc.get("stderr", proc.get("detail", ""))[:600])
    row.update(stdout=proc["stdout"].decode()[:2048], stderr=proc["stderr"].decode(errors="replace")[:600],
               matches=not proc["stderr"] and proc["stdout"] == (program.expected + "\n").encode())
    return row


def check_report(program, directory, report, code, digest_pin):
    signed = report["replay_input"]
    signature = report["replay_input_signature"]
    require(exact([signature["producer_id"], signature["signed_epoch"]], ["semantic-donor", 7]),
            "unexpected signing identity or epoch")
    grants = ["vm_dispatch", "gc_invoke", "ir_lowering", "heap_allocate"]
    if program.goal == "module":
        grants.append("module_load")
    require(signed["policy_id"] == "default-policy"
            and signed["capabilities"] == grants + ["console", "timer", "builtin"], "unexpected authority")
    require(signed["source"] == program.source and signed["source_label"] == str(directory / program.entry)
            and signed["parse_goal"] == program.goal and signed["extension_id"] == program.case.name.lower()
            and exact(signed["policy_epoch"], 7) and report["evidence_trust_snapshot_digest"] == digest_pin
            and signed.get("module_root") == (str(directory) if program.goal == "module" else None),
            "different signed input")
    if code == 0:
        content = signed["unsigned_execution_content"]
        ledger = report["evidence_chain_artifact"]
        require(report["schema_version"] == "franken-engine.frankenctl.run.v2"
                and content["ir4_witness"]["outcome"] == "Completed"
                and exact(content["console_output"], report["console_output"])
                and exact(content["instructions_executed"], report["instructions_executed"])
                and exact(report["dropped_console_entries"], 0) and signed["module_hashes_exact"] is True
                and all(e["metadata"].get("hook_requested_action", "allow") == "allow"
                        for e in ledger["entries"]), "incomplete run or policy intervention")
        transcript = signed
    else:
        content = transcript = signed["execution"]
        ledger = report["committed_evidence_chain"]
        require(code == 2 and report["schema_version"] == "franken-engine.frankenctl.orchestration-failure.v1"
                and report["command"] == "run" and report["outcome"] == report["classification"]
                and exact(report["exit_code"], 2) and content["error"]
                and exact(content["dropped_console_entries"], 0) and exact(content["host_effect_transcript"], [])
                and "uncommitted_evidence_chain" not in report, "ambiguous terminal failure")
    require(ledger["entries"] and exact(content.get("dropped_console_entries", 0), 0)
            and content["instructions_executed"] > 0
            and exact(transcript.get("host_effect_transcript", []), [])
            and exact(transcript["randomness_transcript"]["events"], []), "unexpected effects")
    imports = transcript.get("imported_module_hashes", {})
    check_imports(program, imports)
    frames = console_frames(content)
    if program.resolution_error:
        name = program.missing_export
        peer = directory / program.peer[0]
        message = f"SyntaxError: The requested module '{peer}' does not provide an export named '{name}'"
        matches = (code == 2 and not frames and report["classification"] == "execution_failed"
                   and exact(content["error"], {"UncaughtException": {"value": message}}))
    else:
        matches = code == 0 and frames == [("Log", v) for v in program.expected.split("\n")]
    return dict(trace_id=report["trace_id"], decision_id=ledger["entries"][0]["decision_id"],
                policy_id=signed["policy_id"], ledger=report["evidence_ledger_id"],
                frames=frames, instructions=content["instructions_executed"], error=content.get("error"),
                imports=imports, matches=matches)


def check_imports(program, imports):
    # A peer's resolution consumes both the peer and the package type.
    expected = {k: digest(v) for k, v in program.files().items() if k != program.entry and program.peer}
    require(exact(imports, expected), "wrong or missing module input")


def execute(checks, program, directory, row):
    trace = checks.out / (program.name + ".json")
    args = ["run", "--goal", program.goal, "--extension-id", program.case.name.lower(),
            "--input", directory / program.entry, "--out", trace, *checks.signing(checks.pin)]
    if program.goal == "module":
        args += ["--module-root", directory]
    proc = checks.invoke(program.name, args, (0, 2, 3))
    row.update(exit=proc.returncode, trace=str(trace))
    require(trace.is_file(), f"missing report, exit {proc.returncode}: {proc.stderr.decode(errors='replace')[:350]}")
    original = trace.read_bytes()
    require_public_streams(checks.seeds, original)
    report = decode(original)
    require(exact(report, decode(proc.stdout)), "stdout and report differ")
    row["classification"] = report.get("classification")
    if "replay_input" not in report:
        row["refusal"] = report.get("classification", report.get("schema_version"))
        raise ValueError(f"unreplayable report: {row['refusal']}")
    _, trust, pin = checks.pin
    row["replay"] = ["replay", "run", "--trace", str(trace), "--mode", "strict",
                     "--trust-snapshot", str(trust), "--expected-trust-digest", pin]
    replay = checks.replay(program.name + "-replay", trace, trust, pin)
    field = "failed_execution_content_match" if proc.returncode else "unsigned_execution_content_match"
    require(replay[field] is True and trace.read_bytes() == original, "trace changed or incomplete replay")
    row["authenticated_replay"] = True
    row.update(check_report(program, directory, report, proc.returncode, pin))


def comparison_outcome(row):
    a, b = row["node"], row["bun"]
    if not (a["matches"] and b["matches"]):
        if (all(r.get("failure") in (None, "exit_error") for r in (a, b))
                and (a["exit"], a["stdout"]) != (b["exit"], b["stdout"])):
            return "reference_disagreement"
        return "reference_failure"
    if row.get("classification") in ("capability_denied", "capability_witness_rejected",
                                     "resource_certificate_rejected", "rejected_at_lowering"):
        return "policy_refusal"
    if row.get("classification") == "unsupported_runtime_module_resolution":
        return "unsupported"
    if "failure" in row or not row["authenticated_replay"]:
        return "unverified"
    return "matched" if row["matches"] else "engine_mismatch"


def compare(checks, tools, program):
    files = program.files()
    directory = checks.out / program.name
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    row = dict(component="semantic_donor_spec", event="comparison", case_id=program.name,
               semantic_id=program.case.name, test262_commit=COMMIT, test262_path="test/" + program.case.upstream,
               goal=program.goal, variant=program.variant, expected=program.expected,
               inputs={k: digest(v) for k, v in files.items()}, revision=checks.revision,
               engine_sha256=checks.binary_hash, authenticated_replay=False, error_code=None)
    start = time.monotonic_ns()
    for name, runtime in tools.items():
        check_files(directory, files)
        try:
            row[name] = reference(program, runtime, directory)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            row[name] = dict(matches=False, failure=str(error)[:350])
    check_files(directory, files)
    try:
        execute(checks, program, directory, row)
    except (ValueError, KeyError, IndexError, TypeError, OSError, subprocess.SubprocessError) as error:
        row["failure"] = str(error)[:600]
    check_files(directory, files)
    row["elapsed_ns"] = time.monotonic_ns() - start
    outcome = comparison_outcome(row)
    row["outcome"] = outcome
    if outcome != "matched":
        row["error_code"] = "FE-SEM-DONOR-" + outcome.upper()
        print(program.name, outcome, row.get("failure", row.get("error", row.get("frames"))))
    with (checks.out / "observations.jsonl").open("a") as log:
        log.write(json.dumps(row, allow_nan=False) + "\n")
    return row


def snapshot_digest(snapshot):
    # The CLI serializes typed fields in declaration order. Use only its
    # original single-producer exports and append successors in sequence order.
    encoded = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode()
    return digest(b"franken-engine.evidence-trust-snapshot.v1" + len(encoded).to_bytes(8, "big") + encoded)


def epoch_controls(checks):
    """Challenge real signed success and failure traces in fresh verifier processes."""
    _, trust, original_pin = checks.pin
    next_key, next_trust, _ = checks.provision("successor")
    require(snapshot_digest(decode(trust.read_bytes())) == original_pin, "wrong initial verifier pin")

    def registry(name, current, activation):
        snapshot = decode(trust.read_bytes())
        snapshot["current_epoch"] = current
        if activation is not None:
            identity, = decode(next_trust.read_bytes())["identities"]
            previous = snapshot["producer_lineage_tips"][checks.producer]
            provenance = identity["key_provenance"]
            require(provenance["key_id"] != previous, "rotation needs distinct keys")
            provenance.update(activation_epoch=activation, rotation_sequence=2, previous_key_id=previous)
            snapshot["identities"].append(identity)
            snapshot["producer_lineage_tips"][checks.producer] = provenance["key_id"]
        path = checks.out / (name + ".json")
        path.write_text(json.dumps(snapshot))
        return path, snapshot_digest(snapshot)

    current, pin = registry("active", 8, 8)
    challenges = (
        ("future", *registry("future", 6, None), "signature epoch 7 is after registry epoch 6"),
        ("retired", *registry("retired", 8, 7), "retired at successor activation epoch 7"),
        ("inverted", *registry("inverted", 8, 6), "activation epoch regressed"),
        ("stale", trust, pin, "independent pin"),
    )
    for name in ("SEM-LEX-001-probe", "SEM-MOD-001-probe"):
        trace = checks.out / (name + ".json")
        original = trace.read_bytes()
        # A local diagnostic reexecution must never masquerade as authentication.
        args = ["replay", "run", "--trace", trace, "--mode", "strict"]
        local = decode(checks.invoke(name + "-local", args, 0).stdout)
        require(local["evidence_authenticated"] is False and not local.get("evidence_trust_snapshot_digest"),
                "replay without a frontier claimed authentication")
        partial = checks.invoke(name + "-missing-pin", args + ["--trust-snapshot", trust], 2)
        require(not partial.stdout and b"--expected-trust-digest must be supplied together" in partial.stderr,
                "accepted a snapshot without an independent pin")
        altered = decode(original)
        altered["replay_input"]["source"] += "\n// edited"
        edited = checks.out / (name + "-altered.json")
        edited.write_text(json.dumps(altered))
        checks.replay(name + "-altered", edited, trust, original_pin, reject="signed replay input rejected")
        # A successor cannot invalidate history signed before its activation.
        checks.replay(name + "-historical", trace, current, pin)
        for scenario, path, expected, reason in challenges:
            checks.replay(name + "-" + scenario, trace, path, expected, reject=reason)
        require(trace.read_bytes() == original, "epoch checks modified the recording")

    # A new producer and verifier reopen the operator-selected registry.
    # This tests supplied-pin rollback protection. The caller still owns
    # persistence of its latest pin across a restart of the caller itself.
    entry = checks.out / "SEM-LEX-001-probe" / "probe.js"
    trace = checks.out / "rotated-run.json"
    cmd = ["run", "--goal", "script", "--extension-id", "rotated-donor", "--input", entry, "--out", trace]
    key, _, _ = checks.pin
    refused = checks.invoke("retired-signing-key", cmd + checks.signing((key, current, pin)), 2)
    require(b"retired at successor activation epoch 8" in refused.stderr
            and not refused.stdout and not trace.exists(), "retired key reached execution")
    proc = checks.invoke("rotated-run", cmd + checks.signing((next_key, current, pin)), 0)
    raw = trace.read_bytes()
    require_public_streams(checks.seeds, raw)
    report = decode(raw)
    signature = report["replay_input_signature"]
    require(exact(report, decode(proc.stdout)) and exact(signature["signed_epoch"], 8)
            and exact(signature["key_provenance"]["rotation_sequence"], 2)
            and report["evidence_trust_snapshot_digest"] == pin, "wrong rotation signer")
    replay = checks.replay("rotated-replay", trace, current, pin)
    require(replay["unsigned_execution_content_match"] is True, "rotated replay differs")
    checks.replay("missing-successor", trace, trust, original_pin, reject="unauthorized evidence producer/key")
    checks.replay("stale-after-restart", trace, trust, pin, reject="independent pin")


def run(tree, out, declarations):
    selected = programs(tree, declarations)
    tools = dict(runtimes())
    binary = Path(os.environ.get("FRANKENCTL_BIN", ROOT / "target/release/frankenctl"))
    checks = ReplayChecks(binary, out.resolve(), producer="semantic-donor")
    require(len({checks.binary_hash, *(t[2] for t in tools.values())}) == 3, "runtime binaries must differ")
    checks.pin = checks.provision("enrolled")
    (checks.out / "script.cjs").write_text(SCRIPT)
    (checks.out / "negative.mjs").write_text(NEGATIVE)
    results = [compare(checks, tools, p) for p in selected]
    failures = {r["semantic_id"] for r in results if r["outcome"] != "matched"}
    passed = sum(r["outcome"] == "matched" for r in results)
    print(f"{passed}/{len(results)} matched, {sum(r['authenticated_replay'] for r in results)} authenticated replays")
    print("Unresolved behavior:", sorted(failures))
    epoch_controls(checks)
    require(checks.binary_hash == sha256(checks.binary) and all(sha256(t) == h for t, _, h in tools.values()),
            "runtime binary changed")
    require(selected == programs(tree, declarations), "case selection changed")
    print("Native epoch controls passed with externally supplied pins for", sorted(NATIVE))
    print("Durable frontier recovery remains unverified. Policy review:", sorted(POLICY))
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--declarations", required=True)
    args = parser.parse_args()
    try:
        return run(args.suite.resolve(strict=True), args.out, decode(args.declarations))
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError, yaml.YAMLError) as error:
        print(f"semantic donor inputs or execution failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
