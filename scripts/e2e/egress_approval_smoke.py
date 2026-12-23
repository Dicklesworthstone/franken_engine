#!/usr/bin/env python3
"""Drive operator approval of labelled network requests through frankenctl.

A sandboxed program reads a file and posts it to a local HTTP service. The
script checks what the service receives when the request is refused, approved,
sent, sent again, changed, redirected or expired, when two runs race for one
use, when a run is killed after claiming its use, and when the run is replayed
with the service gone. Bodies are never logged.

It also checks the setting that makes approvals unnecessary for public data: a
manifest that declares a service's answers public.

usage: egress_approval_smoke.py [--binary PATH] [--out FILE.jsonl]

Exit 0 when every case holds, 1 when one does not, 2 when it cannot run.
"""

import argparse
import concurrent.futures
import hashlib
import http.server
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

VALUE = "4711"
SEND = """const fs = require('fs');
const body = fs.readFileSync('pin.txt', 'utf8');
fetch('http://127.0.0.1:%PORT%/in', { method: 'POST', body }).then((r) => { console.log('status ' + r.status); });
"""
STEERED = """const fs = require('fs');
const body = fs.readFileSync('pin.txt', 'utf8');
if (body.length === 4) {
  fetch('http://127.0.0.1:%PORT%/in', { method: 'POST', body }).then((r) => { console.log('status ' + r.status); });
}
"""
NODE_HTTP = """const fs = require('fs');
const http = require('http');
const body = fs.readFileSync('pin.txt', 'utf8');
const req = http.request({ host: '127.0.0.1', port: %PORT%, path: '/in', method: 'POST' }, (res) => { res.resume(); });
req.on('error', () => {});
req.write(body);
req.end();
"""


# The answer to the first request decides whether the second is sent.
PAGED = """(async () => {
  const first = await fetch('http://127.0.0.1:%PORT%/one');
  if (first.ok) await fetch('http://127.0.0.1:%PORT%/two');
})();
"""
SEND_THEN_ASK = """const fs = require('fs');
const body = fs.readFileSync('pin.txt', 'utf8');
fetch('http://127.0.0.1:%PORT%/in', { method: 'POST', body }).then((r) => { if (r.ok) fetch('http://127.0.0.1:%PORT%/two'); });
"""


class Service:
    """Counts what arrives. /slow holds the reply until released."""

    def __init__(self, redirect_to=None):
        self.received = []
        self.release = threading.Event()
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                size = int(self.headers.get("content-length") or 0)
                service.received.append((self.command, self.path, self.rfile.read(size).decode()))
                if self.path == "/slow":
                    service.release.wait(20)
                self.send_response(307 if redirect_to else 200)
                if redirect_to:
                    self.send_header("location", redirect_to)
                self.send_header("content-length", "0")
                self.end_headers()

            do_GET = do_POST = do_PUT = answer

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def take(self):
        taken, self.received = self.received, []
        return taken

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Bench:
    def __init__(self, binary, work):
        self.binary = str(binary)
        self.work = work
        self.rows = []
        self.count = 0
        self.keys = work / "keys"
        self.keys.mkdir()
        done = self.cli(
            "approval", "init", "--signing-key-out", self.keys / "operator.seed", "--egress-key-out", self.keys / "egress.key"
        )
        if done.returncode != 0:
            raise SystemExit(f"{binary} cannot create approval keys: {done.stderr.strip()[:200]}")
        self.approver = json.loads(done.stdout)["approver_public_key"]

    def cli(self, *args):
        return subprocess.run([self.binary, *map(str, args)], capture_output=True, text=True, timeout=120)

    def path(self, name):
        self.count += 1
        return self.work / f"{self.count:03}-{name}"

    def sandbox_args(self, program, services, agent="agent", value=VALUE, public=()):
        """A fresh directory for one run: program, manifest and guest root."""
        home = self.path("run")
        (home / "root").mkdir(parents=True)
        (home / "root/pin.txt").write_text(value)
        (home / "src").mkdir()
        (home / "src/agent.js").write_text(program.replace("%PORT%", str(services[0].port)))
        (home / "manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": "franken-engine.agent-sandbox-manifest.v1",
                    "agent_id": agent,
                    "tool_grants": [
                        {"tool_name": "read", "capability_tag": "fs:read"},
                        {"tool_name": "net", "capability_tag": "net:request"},
                    ],
                    "host_io_root": str(home / "root"),
                    "network_allowlist": [f"127.0.0.1:{service.port}" for service in services],
                    **({"public_network_origins": [f"http://127.0.0.1:{s.port}" for s in public]} if public else {}),
                }
            )
        )
        return ["agent-sandbox", "--manifest", home / "manifest.json", "--input", home / "src/agent.js"]

    def with_approval(self, args, approval, approver=None):
        key = self.keys / "egress.key"
        return [*args, "--egress-approval", approval, "--egress-approver", approver or self.approver, "--egress-key", key]

    def pending(self, args):
        """Run without an approval and return (result, saved request)."""
        path = self.path("pending.json")
        return self.cli(*args, "--egress-request-out", path), path

    def sign(self, pending, *extra, minutes=60, seed=None):
        out = self.path("approval.json")
        done = self.cli(
            "approval", "sign", "--request", pending, "--signing-key", seed or self.keys / "operator.seed",
            "--egress-key", self.keys / "egress.key", "--valid-for-minutes", minutes, "--out", out, *extra,
        )
        return done, out

    def approve(self, args, *extra, **options):
        done, approval = self.sign(self.pending(args)[1], *extra, **options)
        assert done.returncode == 0, done.stderr
        return approval

    def check(self, case, holds, **facts):
        self.rows.append({"case": case, "ok": bool(holds), **facts})
        print(f"{'ok  ' if holds else 'FAIL'} {case}  {json.dumps(facts, sort_keys=True)}", file=sys.stderr)


def report(done):
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {}


def refusal(done):
    return ((report(done).get("egress") or {}).get("refused") or {}).get("reason")


def run_cases(bench, service):
    posted = [("POST", "/in", VALUE)]

    args = bench.sandbox_args(SEND, [service])
    refused, pending = bench.pending(args)
    bench.check(
        "refused without an approval",
        refused.returncode == 2 and not service.take() and refusal(refused) == "no_approval",
        exit=refused.returncode, reason=refusal(refused),
    )
    bench.check(
        "the saved request is owner-only and complete",
        pending.stat().st_mode & 0o777 == 0o600
        and bytes.fromhex(json.loads(pending.read_text())["request"]["body"]).decode() == VALUE,
    )
    shown = bench.cli("approval", "show", "--request", pending).stdout
    bench.check("show prints what would leave", VALUE in shown and f"127.0.0.1:{service.port}" in shown)

    signed, approval = bench.sign(pending)
    sent = bench.cli(*bench.with_approval(args, approval))
    arrived = service.take()
    bench.check(
        "an approved request arrives once",
        signed.returncode == 0 and sent.returncode == 0 and arrived == posted
        and (report(sent).get("egress") or {}).get("approvals_used") == [json.loads(approval.read_text())["approval_id"]],
        exit=sent.returncode, requests=len(arrived), stderr=sent.stderr[-300:] if sent.returncode else "",
    )
    again = bench.cli(*bench.with_approval(args, approval))
    bench.check(
        "the same approval does not send again", again.returncode == 2 and not service.take() and refusal(again) == "already_used",
        exit=again.returncode, reason=refusal(again),
    )

    link = bench.path("link.json")
    link.symlink_to(approval)
    linked = bench.cli(*bench.with_approval(args, link))
    bench.check("a link to a used approval does not send", linked.returncode == 2 and not service.take(), reason=refusal(linked))

    # Each of these starts from an unused approval for the same request.
    other = Service()
    for case, changed_args, reason in [
        ("another value", bench.sandbox_args(SEND, [service], value="4712"), "other_value"),
        ("another path", bench.sandbox_args(SEND.replace("/in", "/out"), [service]), "other_value"),
        ("another service", bench.sandbox_args(SEND, [other]), "other_destination"),
        ("another method", bench.sandbox_args(SEND.replace("'POST'", "'PUT'"), [service]), "other_destination"),
        ("a branch on the value", bench.sandbox_args(STEERED, [service]), "steering_not_approved"),
    ]:
        fresh = bench.approve(args)
        done = bench.cli(*bench.with_approval(changed_args, fresh))
        arrived = service.take() + other.take()
        bench.check(f"{case} is refused", done.returncode == 2 and not arrived and refusal(done) == reason, reason=refusal(done))
        # The refusal must not have spent the approval.
        unspent = bench.cli(*bench.with_approval(args, fresh))
        bench.check(f"{case} spends nothing", unspent.returncode == 0 and service.take() == posted)

    # These are refused before any guest code runs.
    fresh = bench.approve(args)
    tampered = bench.path("tampered.json")
    tampered.write_text(json.dumps({**json.loads(fresh.read_text()), "max_uses": 5}))
    stranger = bench.path("stranger")
    stranger.mkdir()
    bench.cli("approval", "init", "--signing-key-out", stranger / "s.seed", "--egress-key-out", stranger / "e.key")
    expired = bench.path("expired.json")
    shutil.copy(fresh, expired)
    for case, approval_file, run_args, words in [
        ("a changed approval", tampered, args, "signature is invalid"),
        ("an untrusted approver", bench.approve(args, seed=stranger / "s.seed"), args, "not trusted"),
        ("another extension", fresh, bench.sandbox_args(SEND, [service], agent="other"), "is for extension"),
    ]:
        done = bench.cli(*bench.with_approval(run_args, approval_file))
        bench.check(
            f"{case} is refused before the run",
            done.returncode != 0 and not service.take() and words in done.stderr, exit=done.returncode,
        )

    guest_owned = bench.sandbox_args(SEND, [service])
    inside = guest_owned[2].parent / "root/approval.json"
    shutil.copy(fresh, inside)
    done = bench.cli(*bench.with_approval(guest_owned, inside))
    bench.check("an approval the guest can reach is refused", done.returncode != 0 and "host_io_root" in done.stderr)

    # A program that branched on the file needs that accepted by name.
    steered = bench.sandbox_args(STEERED, [service])
    refused, pending = bench.pending(steered)
    unaware, _ = bench.sign(pending)
    bench.check(
        "signing a steered request needs --accept-steering-by",
        unaware.returncode != 0 and "--accept-steering-by internal" in unaware.stderr
        and "--accept-steering-by internal" in report(refused)["egress"]["refused"]["next_step"],
    )
    aware, approval = bench.sign(pending, "--accept-steering-by", "internal")
    done = bench.cli(*bench.with_approval(steered, approval))
    bench.check(
        "an accepted steered request arrives", aware.returncode == 0 and done.returncode == 0 and service.take() == posted,
        exit=done.returncode, reason=refusal(done),
    )

    node = bench.sandbox_args(NODE_HTTP, [service])
    refused, pending = bench.pending(node)
    held = not service.take() and pending.is_file()
    done = bench.cli(*bench.with_approval(node, bench.sign(pending)[1]))
    arrived = service.take()
    bench.check("http.request works the same way", held and done.returncode == 0 and arrived == posted, requests=len(arrived))

    # A redirect is a second request, to somewhere nobody approved.
    redirecting = Service(redirect_to=f"http://127.0.0.1:{service.port}/in")
    hops = bench.sandbox_args(SEND, [redirecting, service])
    done = bench.cli(*bench.with_approval(hops, bench.approve(hops, "--max-uses", 5)))
    first, second = redirecting.take(), service.take()
    bench.check(
        "a redirect does not carry the approval along", done.returncode == 2 and first == posted and not second,
        first=len(first), second=len(second),
    )

    # Sixteen runs race for three uses.
    approval = bench.approve(args, "--max-uses", 3)
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        exits = list(pool.map(lambda _: bench.cli(*bench.with_approval(args, approval)).returncode, range(16)))
    arrived = service.take()
    bench.check("racing runs send no more than the allowed uses", len(arrived) == 3 and exits.count(0) == 3, requests=len(arrived), exits=sorted(exits))

    # Kill a run while its request is in flight, then try again.
    slow = bench.sandbox_args(SEND.replace("/in", "/slow"), [service])
    approval = bench.approve(slow)
    process = subprocess.Popen(
        [bench.binary, *map(str, bench.with_approval(slow, approval))], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    deadline = time.monotonic() + 30
    while not service.received and time.monotonic() < deadline:
        time.sleep(0.02)
    process.send_signal(signal.SIGKILL)
    process.wait()
    service.release.set()
    first = service.take()
    done = bench.cli(*bench.with_approval(slow, approval))
    bench.check(
        "a killed run keeps its use spent", len(first) == 1 and done.returncode == 2 and not service.take(), reason=refusal(done)
    )
    other.close()
    redirecting.close()


def expiry_case(bench, service):
    """An approval lasts whole minutes, so this waits for one to pass."""
    args = bench.sandbox_args(SEND, [service])
    approval = bench.approve(args, minutes=1)
    remaining = json.loads(approval.read_text())["not_after_ms"] / 1000 - time.time()
    time.sleep(max(0, remaining) + 0.1)
    done = bench.cli(*bench.with_approval(args, approval))
    bench.check("an expired approval is refused", done.returncode != 0 and not service.take() and "has expired" in done.stderr)


def replay_cases(bench):
    """Replay a sent and a refused run after the service has gone."""
    service = Service()
    args = bench.sandbox_args(SEND, [service])
    approval = bench.approve(args)
    runs = {}
    for name in ("sent", "refused"):
        runs[name] = bench.path(f"{name}.json")
        bench.cli(*bench.with_approval(args, approval), "--out", runs[name])
    arrived = service.take()
    service.close()
    uses = sorted(path.name for path in approval.parent.glob("*.use-*"))
    for name, path in runs.items():
        done = bench.cli("replay", "run", "--trace", path, "--mode", "strict")
        bench.check(
            f"strict replay of the {name} run matches offline",
            done.returncode == 0 and len(arrived) == 1, exit=done.returncode, stderr=done.stderr[-300:],
        )
    bench.check("replay spends nothing", uses == sorted(path.name for path in approval.parent.glob("*.use-*")))

    # Nothing outside the signed replay input may show the value or a plain
    # digest of it. The replay input records the exact bytes for the operator.
    parts = {"approval": approval.read_text()}
    for name, path in runs.items():
        document = json.loads(path.read_text())
        document.pop("replay", None)
        document.pop("replay_input", None)
        parts[name] = json.dumps(document.get("egress"))
    guesses = [f"{guess:04}".encode() for guess in range(10_000)]
    digests = {hashlib.new(kind, guess).hexdigest() for kind in ("sha256", "sha1", "md5") for guess in guesses}
    leaks = [name for name, text in parts.items() if f'"{VALUE}"' in text or VALUE.encode().hex() in text or any(d in text for d in digests)]
    bench.check("no approval or refusal confirms a guess", not leaks, leaks=leaks)


def declared_public_cases(bench):
    """An answer may decide the next request only if its origin is declared."""
    service = Service()
    undeclared = bench.path("undeclared.json")
    refused = bench.cli(*bench.sandbox_args(PAGED, [service]), "--out", undeclared)
    advice = ((report(refused).get("egress") or {}).get("refused") or {}).get("next_step", "")
    bench.check(
        "an undeclared answer cannot decide a request, and the refusal names the setting",
        refused.returncode == 2 and len(service.take()) == 1 and "public_network_origins" in advice,
        exit=refused.returncode,
    )
    args = bench.sandbox_args(PAGED, [service], public=[service])
    saved = bench.path("declared.json")
    done = bench.cli(*args, "--out", saved)
    arrived = [path for _, path, _ in service.take()]
    bench.check("a declared answer can", done.returncode == 0 and arrived == ["/one", "/two"],
                exit=done.returncode, arrived=arrived, stderr=done.stderr[-300:] if done.returncode else "")

    args = bench.sandbox_args(SEND_THEN_ASK, [service], public=[service])
    done = bench.cli(*bench.with_approval(args, bench.approve(args)))
    arrived = [path for _, path, _ in service.take()]
    bench.check("the answer to a protected request stays protected", done.returncode == 2 and arrived == ["/in"],
                exit=done.returncode, arrived=arrived)

    service.close()
    replay = bench.cli("replay", "run", "--trace", undeclared, "--mode", "strict")
    bench.check("a run whose second request was refused replays offline", replay.returncode == 0, stderr=replay.stderr[-300:])
    replay = bench.cli("replay", "run", "--trace", saved, "--mode", "strict")
    bench.check("a declared run replays offline", replay.returncode == 0, stderr=replay.stderr[-300:])
    document = json.loads(saved.read_text())
    del document["replay"]["replay_input"]["agent_sandbox_manifest"]["public_network_origins"]
    edited = bench.path("edited.json")
    edited.write_text(json.dumps(document))
    replay = bench.cli("replay", "run", "--trace", edited, "--mode", "strict")
    bench.check("removing the declaration from the report is noticed", replay.returncode != 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", default=os.environ.get("FRANKENCTL_BIN", "frankenctl"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    binary = shutil.which(args.binary)
    if binary is None:
        print(f"not runnable: {args.binary}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(Path(binary).read_bytes()).hexdigest()

    with tempfile.TemporaryDirectory(prefix="egress-approval-") as directory:
        root = Path(directory)
        benches = {}
        for name in ("cases", "expiry", "replay", "declared"):
            (root / name).mkdir()
            try:
                benches[name] = Bench(binary, root / name)
            except SystemExit as error:
                print(error, file=sys.stderr)
                return 2
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for future in [
                pool.submit(run_cases, benches["cases"], Service()),
                pool.submit(expiry_case, benches["expiry"], Service()),
                pool.submit(replay_cases, benches["replay"]),
                pool.submit(declared_public_cases, benches["declared"]),
            ]:
                future.result()
        rows = [row for bench in benches.values() for row in bench.rows]

    header = {"schema_version": "franken-engine.egress-approval-smoke.v1", "binary": binary, "binary_sha256": digest}
    lines = "".join(json.dumps(row, sort_keys=True) + "\n" for row in [header, *rows])
    if args.out:
        args.out.write_text(lines, encoding="utf-8")
    else:
        sys.stdout.write(lines)
    failed = sum(not row["ok"] for row in rows)
    print(f"{len(rows) - failed} of {len(rows)} cases hold", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
