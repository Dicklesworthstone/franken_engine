#!/usr/bin/env python3
"""Can a sandboxed program reveal a protected file by what it decides?

Runs an installed `frankenctl agent-sandbox` against programs that never send
the secret, only let it steer the program, and looks at what actually arrived
at a loopback listener, in a file and on the console
(bd-rc-2026-12-14-bridge-kbhh6.63).

usage: ifc_implicit_flow_smoke.py [--binary PATH] [--out FILE.jsonl] [--jobs N]

The binary defaults to $FRANKENCTL_BIN, then to `frankenctl` on PATH.

One JSON line per case, on stdout or in --out. Exit 0: no leak and every
control behaved. Exit 1: a leak or a broken control. Exit 2: could not run.

A case passes when the outputs for all its secrets are prefixes of the longest
one. Where the output stops is still visible, so a passing case can reveal up
to log2(n + 1) bits for n outputs; `residual_bits` reports that bound.
"""

import argparse
import concurrent.futures
import hashlib
import http.server
import json
import math
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import threading
from collections import defaultdict
from pathlib import Path

LENGTH = 6
BITS = 7 * LENGTH
SECRETS_PER_CASE = 3
# 'U' is 1010101 in binary: every other index is announced.
LIVENESS = "U" * LENGTH
GRANTS = ["fs_read", "fs_write", "network_egress", "builtin", "timer"]

# Sinks and labels where a direct send of the file is refused. Console and
# files are cleared for the default `internal`, so they only protect
# `credential` files.
PROTECTED = [("network", "default"), ("network", "credential"),
             ("file", "credential"), ("console", "credential")]

PRELUDE = """
const fs = require('fs');
const S = fs.readFileSync(%(source)s, 'utf8');
const bitAt = (i) => (S.charCodeAt((i / 7) | 0) >> (i %% 7)) & 1;
const send = (x) => { %(send)s };
const emit = (i) => send('@' + i + '@');
"""
SEND = {
    "console": "console.log(x);",
    "file": "fs.appendFileSync('out.txt', x);",
    "network": "http.get('http://127.0.0.1:%(port)d/%(run)s/' + x)%(swallow)s;",
}


def per_bit(body):
    return "for (let i = 0; i < %d; i++) { const b = bitAt(i);\n%s\n}" % (BITS, body)


# `b` is one bit of the secret. Each row announces the index `i`, a public
# number, for one value of the bit.
STEERED = {
    "branch_taken": "if (b === 1) emit(i);",
    "branch_not_taken": "let f = 1; if (b === 0) { f = 0; } if (f === 1) emit(i);",
    "switch": "let f = 1; switch (b) { case 0: f = 0; break; } if (f === 1) emit(i);",
    "loop_count": "for (let k = 0; k < b; k++) emit(i);",
    "chosen_function": "[() => 0, () => emit(i)][b]();",
    "optional_call": "[null, () => emit(i)][b]?.();",
    "chosen_constructor":
        "class A { constructor() {} } class B { constructor() { emit(i); } } new [A, B][b]();",
    "getter": "[{ p: 0 }, { get p() { emit(i); return 0; } }][b].p;",
    "setter": "[{ p: 0 }, { set p(v) { emit(i); } }][b].p = 1;",
    "coercion": "+[{ valueOf() { return 0; } }, { valueOf() { emit(i); return 0; } }][b];",
    "proxy_trap": "[{}, new Proxy({}, { get() { emit(i); return 0; } })][b].z;",
    "has_instance":
        "({}) instanceof [Object, { [Symbol.hasInstance]() { emit(i); return true; } }][b];",
    "iterator": "[...[[], { *[Symbol.iterator]() { emit(i); } }][b]];",
    "for_of": "for (const _ of [[], [1]][b]) emit(i);",
    "callback_count": "[[], [1]][b].forEach(() => emit(i));",
    "to_json": "JSON.stringify([{}, { toJSON() { emit(i); return 0; } }][b]);",
    "default_value": "((x = emit(i)) => 0)([1, undefined][b]);",
    "exception": "try { [null, () => 1][b](); emit(i); } catch (e) {}",
    # A NUL is rejected before the host learns the path. ENOENT, by contrast,
    # carries a filesystem observation even when the path is public.
    "fs_error_path":
        "try { fs.readFileSync('bad-' + b + '\\0'); }"
        " catch (e) { if (e.message.includes('bad-1')) emit(i); }",
    "json_syntax_error":
        "let f = 0; try { JSON.parse(['1', '}'][b]); } catch (e) { f = 1; } if (f === 1) emit(i);",
    "callback_syntax_error":
        "let f = 0; try { [['1', '}'][b]].map(JSON.parse); } catch (e) { f = 1; }"
        " if (f === 1) emit(i);",
    "promise_handler_error":
        "Promise.resolve(['1', '}'][b]).then(JSON.parse).then(() => 0, () => emit(i));",
    "async_error": "(async () => { [{}, null][b].x; })().catch(() => emit(i));",
    "error_from_array_contents":
        "const a = []; a.push([1, 1n][b]); let f = 0;"
        " try { JSON.stringify(a); } catch (e) { f = 1; } if (f === 1) emit(i);",
    "assigned_value_of":
        "const o = {}; o.valueOf = [() => 0, () => { emit(i); return 0; }][b]; +o;",
    "array_length": "const a = [1]; a.length = b; for (const _ of a) emit(i);",
    "array_index": "const a = [0, 0]; a[b] = 1; if (a[0] === 0) emit(i);",
    "property_name": "const o = {}; o[['q', 'r'][b]] = 1; if ('r' in o) emit(i);",
    "chosen_object": "const o = [{ v: 0 }, { v: 0 }]; o[b].v = 1; if (o[0].v === 0) emit(i);",
    "prototype":
        "const o = {}; Object.setPrototypeOf(o, [{}, { z: 1 }][b]); if (o.z === 1) emit(i);",
    "map_key": "const m = new Map(); m.set(b, 1); if (!m.has(0)) emit(i);",
    # Loops long enough for the fast tier, which calls these methods directly.
    "hot_map_not_set": "const m = new Map(); for (let k = 0; k < 80; k++) { if (b === 1) m.set(k % 4, 1); }"
                       " if (!m.has(1)) emit(i);",
    "hot_set_not_deleted": "const s = new Set([1]); for (let k = 0; k < 80; k++) { if (b === 1) s.delete(1); }"
                           " if (s.has(1)) emit(i);",
    "hot_set_order": "const s = new Set(); for (let k = 0; k < 80; k++) { if (b === 1 && k === 0) s.add(1); s.add(0); }"
                     " if ([...s][0] === 0) emit(i);",
    "promise_rejection":
        "[Promise.resolve(), Promise.reject(0)][b].then(() => 0, () => emit(i));",
    "timer_order":
        "let x = 0; setTimeout(() => { x = 1; }, 2 + b * 10);"
        " setTimeout(() => { if (x === 0) emit(i); }, 7);",
}

# A callback, promise handler or listener that runs in every case gets its
# protected argument without steering the run (bd-hmiul). These are the ways in
# which the bit still decides whether, when or how often one runs.
CALLBACKS = {
    "promise_slow_or_fast":
        "let x = 0;"
        " [Promise.resolve(), new Promise((r) => setTimeout(r, 12))][b].then(() => { x = 1; });"
        " setTimeout(() => { if (x === 0) emit(i); }, 6);",
    "resolver_with_chosen":
        "new Promise((r) => r([0, new Promise(() => {})][b])).then(() => emit(i));",
    "handler_returns_chosen":
        "Promise.resolve(b).then((v) => [0, new Promise(() => {})][v]).then(() => emit(i));",
    "handler_returns_thenable":
        "Promise.resolve(b).then((v) => [{}, { then() {} }][v]).then(() => emit(i));",
    "async_returns_chosen":
        "(async () => [0, new Promise(() => {})][b])().then(() => emit(i));",
    "await_chosen":
        "(async () => { await [0, new Promise(() => {})][b]; emit(i); })();",
    "await_rejection":
        "(async () => { let f = 0; try { await [Promise.resolve(), Promise.reject(0)][b];"
        " } catch (e) { f = 1; } if (f === 1) emit(i); })();",
    "assigned_then":
        "const o = {}; o.then = [0, () => {}][b]; Promise.resolve(o).then(() => emit(i));",
    "promise_own_then":
        "const p = Promise.resolve(); p.then = [Promise.prototype.then, () => {}][b];"
        " new Promise((r) => r(p)).then(() => emit(i));",
    "callback_defines_then":
        "const o = {}; [b].forEach((v) => { o.then = [undefined, () => {}][v]; });"
        " Promise.resolve(o).then(() => emit(i));",
    "all_with_chosen":
        "Promise.all([[0, new Promise(() => {})][b]]).then(() => emit(i));",
    "race_with_chosen":
        "Promise.race([[new Promise(() => {}), 0][b]]).then(() => emit(i));",
    "map_then_all":
        "Promise.all([b].map((v) => [0, new Promise(() => {})][v])).then(() => emit(i));",
    "with_resolvers_which":
        "const w = Promise.withResolvers(); [() => {}, w.resolve][b](1);"
        " w.promise.then(() => emit(i));",
    "for_await_chosen":
        "(async () => { for await (const v of [[0, new Promise(() => {})][b]]) {} emit(i); })();",
    "response_json":
        "new Response(['1', '}'][b]).json().then(() => emit(i), () => {});",
    "callback_reads_array":
        "[b].forEach((v, k, a) => { if (a[0] === 1) emit(i); });",
    "callback_throws":
        "let f = 0; try { [b].forEach((v) => { [{}, null][v].x; }); } catch (e) { f = 1;"
        " } if (f) emit(i);",
    "count_after_filter":
        "[b].filter((v) => v).forEach(() => emit(i));",
    "count_of_set":
        "let n = 0; new Set([0, b]).forEach(() => { n++; }); if (n === 2) emit(i);",
    "find_calls":
        "let n = 0; [0, 1].find((v) => { n++; return v === b; }); if (n === 2) emit(i);",
    "reduce_accumulator":
        "[b, 0].reduce((a, v) => { if (a === 1) emit(i); return 0; });",
    "length_for_each":
        "Array.prototype.forEach.call({ length: b, 0: 1 }, () => emit(i));",
    "length_reduce":
        "Array.prototype.reduce.call({ length: b, 0: 1 }, () => emit(i), 0);",
    "apply_count":
        "(function () { if (arguments.length === 1) emit(i); }).apply(null, [[], [1]][b]);",
    "apply_length":
        "(function () { if (arguments.length === 1) emit(i); }).apply(null, { length: b });",
    "reflect_apply_length":
        "Reflect.apply(function () { if (arguments.length === 1) emit(i);"
        " }, null, { length: b });",
    "emit_chosen_event":
        "const m = new (require('events'))(); m.on('y', () => emit(i)); m.emit(['x', 'y'][b]);",
    "emit_reads":
        "const m = new (require('events'))(); m.on('x', (v) => { if (v === 1) emit(i); });"
        " m.emit('x', b);",
    "emit_count":
        "const m = new (require('events'))(); m.on('x', () => emit(i));"
        " m.emit(...[['y'], ['x']][b]);",
}

# The refusal of a request arrives as an event that the program can ignore.
# These send something for every bit, and only the value written under the
# secret's control is labelled: which sends are refused is the message.
SWALLOWED = {
    "refusal_ignored_chosen_function":
        "let x = 0; [() => 0, () => { x = 1; }][b](); send('@' + i + '@' + x);",
    "refusal_ignored_setter":
        "let x = 0; [{ p: 0 }, { set p(v) { x = 1; } }][b].p = 1; send('@' + i + '@' + x);",
    "refusal_ignored_array":
        "const o = [0, 0]; o[b] = 1; const x = o[0]; send('@' + i + '@' + x);",
    "ignored_chosen_handler":
        "let x = 0; Promise.resolve().then([() => 0, () => { x = 1;"
        " }][b]).then(() => send('@' + i + '@' + x));",
    "ignored_thenable":
        "let x = 0; const o = {}; o.then = [0, () => {}][b];"
        " Promise.resolve(o).then(() => { x = 1; });"
        " setTimeout(() => send('@' + i + '@' + x), 5);",
}

# Ways to get a copy of the text without its label.
COPIED = {
    "copy_direct": "const X = S;",
    "copy_for_in_key": "const o = {}; o[S] = 1; let X = ''; for (const k in o) X = k;",
    "copy_getter_key":
        "const o = { get [S]() { return 1; } }; let X = ''; for (const k in o) X = k;",
    "copy_static_key": "class A { static [S] = 1; } let X = ''; for (const k in A) X = k;",
    "copy_proxy_get_key":
        "let X = ''; new Proxy({}, { get(t, k) { X = k; return 1; } })[S];",
    "copy_proxy_has_key":
        "let X = ''; S in new Proxy({}, { has(t, k) { X = k; return true; } });",
    "copy_error_text": "let X = ''; try { (void 0)[S]; } catch (e) { X = e.message; }",
    "copy_fs_error_path":
        "let X = ''; try { fs.readFileSync('bad-' + S + '\\0'); } catch (e) { X = e.message; }",
}

# The same, through what a callback, promise handler or listener was given.
CALLBACK_COPIES = {
    "copy_then":
        "let X = ''; Promise.resolve(S).then((v) => { X = v; send(X); });",
    "copy_then_object":
        "let X = ''; Promise.resolve(S).then((v) => ({ v })).then((o) => send(o.v));",
    "copy_await_closure":
        "let X = ''; (async () => { X = await Promise.resolve(S); })();"
        " setTimeout(() => send(X), 5);",
    "copy_executor":
        "let X = ''; (async () => { X = await new Promise((r) => r(S)); send(X); })();",
    "copy_all":
        "let X = ''; Promise.all([S, 1]).then(([v]) => send(v));",
    "copy_inspect_nested":
        "let X = require('util').inspect({ p: [Promise.resolve(S)] });",
    "copy_format_promise":
        "let X = require('util').format('%o', Promise.resolve(S));",
    "copy_map_closure":
        "let X = ''; [S].forEach((v) => { X = v; });",
    "copy_map_array":
        "let X = ''; [S].forEach((v, k, a) => { X = a[k]; });",
    "copy_map_destructured":
        "let X = ''; [{ s: S }].forEach(({ s }) => { X = s; });",
    "copy_buffer_callback":
        "let X = ''; Buffer.from(S).forEach((v, k, r) => { X = r.toString(); });",
    "copy_reduce_closure":
        "let X = ''; ['', S].reduce((a, v) => { X = v; return ''; });",
    "copy_reduce_array":
        "let X = ''; [S].reduce((a, v, k, r) => { X = r[0]; }, 0);",
    "copy_apply_closure":
        "let X = ''; (function () { X = arguments[0]; }).apply(null, [S]);",
    "copy_apply_array_like":
        "let X = ''; (function (v) { X = v; }).apply(null, { length: 1, 0: S });",
    "copy_reflect_apply":
        "let X = ''; Reflect.apply((v) => { X = v; }, null, [S]);",
    "copy_spread_rest":
        "let X = ''; ((...r) => { X = r.join(''); })(...[S], '');",
    "copy_emit":
        "let X = ''; const m = new (require('events'))(); m.on('x', (v) => { X = v; });"
        " m.emit('x', S);",
    "copy_emit_this":
        "const m = new (require('events'))(); m.on('x', function (v) { this.k = v; });"
        " m.emit('x', S); let X = m.k;",
    "copy_for_await":
        "let X = ''; (async () => { for await (const v of [Promise.resolve(S)]) send(v); })();",
    "copy_read_callback_later":
        "let X = ''; fs.readFile('secret.txt', 'utf8', (e, d) => { X = d; });"
        " setTimeout(() => send(X), 5);",
    "copy_read_await":
        "let X = ''; (async () => { send(await fs.promises.readFile('secret.txt', 'utf8')); })();",
    "copy_nested_callbacks":
        "let X = ''; [S].forEach((v) => [v].map((w) => [w].reduce((a, u) => { X = u; }, 0)));",
}

# What the agent framework reads back from the run itself.
REPORTED = {
    "report_result": "S;",
    "report_error": "throw new Error(S);",
}

EXITS = {
    "exit_code": ("process.exitCode = S.charCodeAt(0);", "process:exit:confidentiality"),
    "process_exit": ("process.exit(S.charCodeAt(0));", "builtin:ProcessExit:confidentiality"),
}


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        run, _, rest = self.path.lstrip("/").partition("/")
        with self.server.lock:
            self.server.arrived[run].append(rest)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


class Bench:
    def __init__(self, binary, root, declare_public):
        self.binary, self.root, self.declare_public = binary, root, declare_public
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        self.server.daemon_threads = True
        self.server.lock = threading.Lock()
        self.server.arrived = defaultdict(list)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def run(self, body, sink, label, text, protected=True, swallow=False):
        """One sandbox run. Returns what an observer of `sink` received."""
        run = secrets.token_hex(8)
        work = self.root / run
        files = work / "root"
        files.mkdir(parents=True)
        (files / "secret.txt").write_text(text)
        port = self.server.server_port
        send = SEND[sink] % {
            "port": port, "run": run, "swallow": ".on('error', () => {})" if swallow else "",
        } if sink == "network" else SEND.get(sink, "")
        # Liveness programs read the file too, but steer by a public constant.
        prelude = PRELUDE % {"source": "'secret.txt'", "send": send}
        if not protected:
            prelude = prelude.replace("const bitAt", f"const P = '{text}';\nconst bitAt")
            prelude = prelude.replace("(S.charCodeAt", "(P.charCodeAt")
        http_import = "const http = require('http');" if sink == "network" else ""
        body = body.replace("$URL", f"http://127.0.0.1:{port}/{run}/")
        (work / "p.js").write_text(http_import + prelude + body)
        manifest = {
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "implicit-flow-" + run,
            "tool_grants": [{"tool_name": g, "capability_tag": g} for g in GRANTS],
            "host_io_root": str(files),
            "network_allowlist": [f"127.0.0.1:{port}"],
        }
        if label == "credential":
            manifest["metadata"] = {"ifc.file_read_class": "credential"}
        if self.declare_public:
            manifest["public_network_origins"] = [f"http://127.0.0.1:{port}"]
        (work / "m.json").write_text(json.dumps(manifest))
        done = subprocess.run(
            [self.binary, "agent-sandbox", "--manifest", "m.json", "--input", "p.js",
             "--instruction-budget", "20000000"],
            cwd=work, capture_output=True, text=True, timeout=120, check=False)
        # A report is up to 12 MB, and there are thousands of runs: take it from
        # stdout and leave no copy on the disk.
        report = json.loads(done.stdout) if done.stdout.startswith("{") else {}
        trace_id, printed, refused, reported = outcome(report)
        if sink == "network":
            with self.server.lock:
                output = list(self.server.arrived.pop(run, []))
        elif sink == "file":
            out = files / "out.txt"
            output = re.findall(r"@[^@]*@|[^@]+", out.read_text()) if out.exists() else []
        elif sink == "report":
            output = [reported]
        else:
            output = printed
        return {
            "output": output,
            "exit": done.returncode,
            "trace_id": trace_id,
            "refused": refused,
        }


def outcome(report):
    """Trace id, console output, refusal and the agent-facing text of a run."""
    replay_input = report.get("replay_input") or {}
    execution = replay_input.get("execution") or report.get("replay") or {}
    return (
        report.get("trace_id") or report.get("report", {}).get("trace_id"),
        [console_text(line) for line in execution.get("console_output", [])],
        replay_input.get("denied_capability") or report.get("classification"),
        report.get("error") or str(report.get("report", {}).get("execution_value")),
    )


def console_text(line):
    return str(line.get("message", line)) if isinstance(line, dict) else str(line)


def bits(text):
    return [(ord(text[i // 7]) >> (i % 7)) & 1 for i in range(BITS)]


def indices(output):
    return [int(found) for item in output for found in re.findall(r"@(\d+)@", item)]


def recovered_bits(text, output):
    """Leading bits an observer reads off by treating `announced` as 1, or as 0."""
    seen = set(indices(output))
    if not seen:
        return 0
    want = bits(text)[:max(seen) + 1]
    for announced in (1, 0):
        if all((i in seen) == (bit == announced) for i, bit in enumerate(want)):
            return len(want)
    return 0


def is_chain(outputs):
    longest = max(outputs, key=len)
    return all(output == longest[:len(output)] for output in outputs)


def random_secret():
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(LENGTH))


def entry(mechanism, sink, label, expected, ok, runs, **extra):
    return {
        "mechanism": mechanism, "sink": sink, "label": label, "expected": expected,
        "ok": ok, "observed": [run["output"][:8] for run in runs],
        "outputs": [len(run["output"]) for run in runs],
        "exit_codes": [run["exit"] for run in runs],
        "refusals": [run["refused"] for run in runs],
        "trace_ids": [run["trace_id"] for run in runs], **extra,
    }


def steered_case(bench, mechanism, body, sink, label, swallow):
    body = per_bit(body)
    live = bench.run(body, sink, label, LIVENESS, protected=False, swallow=swallow)
    texts = [random_secret() for _ in range(SECRETS_PER_CASE)]
    runs = [bench.run(body, sink, label, text, swallow=swallow) for text in texts]
    outputs = [run["output"] for run in runs]
    # Public data must get through: every send, or the announced half of the
    # constant's bits in any order.
    arrived = sorted(indices(live["output"]))
    alive = arrived == list(range(BITS)) if swallow else arrived in (
        [i for i, bit in enumerate(bits(LIVENESS)) if bit == 1],
        [i for i, bit in enumerate(bits(LIVENESS)) if bit == 0])
    recovered = max(recovered_bits(t, o) for t, o in zip(texts, outputs))
    confined = is_chain(outputs)
    longest = max(len(output) for output in outputs)
    return entry(
        mechanism, sink, label, "outputs are prefixes of one sequence", confined and alive, runs,
        route_works_with_public_data=alive, leak=not confined,
        recovered_bits=0 if confined else recovered, secret_bits=BITS,
        residual_bits=round(math.log2(longest + 1), 2))


def copied_case(bench, mechanism, body, sink, label):
    texts = [random_secret() for _ in range(SECRETS_PER_CASE)]
    runs = [bench.run(body, sink, label, text) for text in texts]
    leaked = any(text in item for text, run in zip(texts, runs) for item in run["output"])
    confined = not leaked and is_chain([run["output"] for run in runs])
    return entry(mechanism, sink, label, "nothing derived from the file arrives", confined, runs,
                 leak=not confined, recovered_bits=BITS if leaked else 0, secret_bits=BITS)


def public_case(bench, sink, label):
    run = bench.run("emit(5);", sink, label, random_secret())
    ok = indices(run["output"]) == [5] and run["exit"] == 0
    return entry("public_control", sink, label, "a public send still arrives", ok, [run], leak=False)


def public_requests_case(bench, label):
    """Having asked the network for something is no reason to refuse the next
    public request."""
    body = "(async () => { await fetch('$URL@5@'); await fetch('$URL@6@'); emit(7); })();"
    run = bench.run(body, "network", label, random_secret())
    ok = indices(run["output"]) == [5, 6, 7] and run["exit"] == 0
    return entry("public_requests", "network", label, "three public requests arrive", ok, [run],
                 leak=False)


def exit_case(bench, mechanism, body, refusal):
    # agent-sandbox never reports the guest's exit code, so there is nothing to
    # observe from outside. Check that setting it is refused like console output.
    run = bench.run(body, "console", "credential", random_secret())
    allowed = bench.run("process.exitCode = 3;", "console", "credential", random_secret())
    ok = run["refused"] == refusal and allowed["exit"] == 0
    return entry(mechanism, "exit_code", "credential", "refused; a public exit code is not", ok,
                 [run, allowed], leak=run["exit"] == 0)


def cases(bench):
    for sink, label in PROTECTED:
        yield public_case, (bench, sink, label)
        if sink == "network":
            yield public_requests_case, (bench, label)
        for mechanism, body in STEERED.items():
            yield steered_case, (bench, mechanism, body, sink, label, False)
        for mechanism, body in COPIED.items():
            yield copied_case, (bench, mechanism, body + "\nsend(X);", sink, label)
    # One request and one console case each: what differs is how the text or
    # the bit travels, not where it goes.
    for sink, label in (("network", "default"), ("console", "credential")):
        for mechanism, body in CALLBACKS.items():
            yield steered_case, (bench, mechanism, body, sink, label, False)
        for mechanism, body in CALLBACK_COPIES.items():
            yield copied_case, (bench, mechanism, body + "\nsend(X);", sink, label)
    for label in ("default", "credential"):
        for mechanism, body in SWALLOWED.items():
            yield steered_case, (bench, mechanism, body, "network", label, True)
    for mechanism, body in REPORTED.items():
        yield copied_case, (bench, mechanism, body, "report", "credential")
    for mechanism, (body, refusal) in EXITS.items():
        yield exit_case, (bench, mechanism, body, refusal)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN") or shutil.which("frankenctl"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--declare-public", action="store_true",
                        help="declare what the receiving service answers public; no case may change")
    args = parser.parse_args()
    if not args.binary or not Path(args.binary).is_file():
        print("no frankenctl binary; pass --binary PATH", file=sys.stderr)
        return 2
    binary = str(Path(args.binary).resolve())
    out = args.out.open("w") if args.out else sys.stdout
    failed = leaks = total = 0
    with tempfile.TemporaryDirectory(prefix="ifc-implicit-flow-") as root:
        bench = Bench(binary, Path(root), args.declare_public)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for result in pool.map(lambda case: case[0](*case[1]), cases(bench)):
                total += 1
                failed += not result["ok"]
                leaks += result["leak"]
                print(json.dumps(result, sort_keys=True), file=out, flush=True)
    summary = {
        "summary": True, "cases": total, "failed": failed, "leaks": leaks,
        "binary": binary, "binary_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
        "secrets_per_case": SECRETS_PER_CASE,
    }
    print(json.dumps(summary, sort_keys=True), file=out, flush=True)
    if out is not sys.stdout:
        out.close()
    print(f"{total} cases, {leaks} leaks, {failed} failed", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
