#!/usr/bin/env python3
"""Compare trusted standalone JS workloads using fresh, checksum-pinned processes.

This is an end-to-end CLI diagnostic, not a steady-state VM throughput claim.
FrankenEngine includes parse/lower, execution, policy and report serialization;
Node, QuickJS and Bun include their own startup, execution and shutdown. No runtime
is linked into or used to execute a FrankenEngine guest. See bd-9vouw.16.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import platform
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if sys.platform == "linux":
    import resource

NAMES = ("frankenengine", "node", "quickjs")
OPTIONAL_NAMES = ("bun",)
ALL_NAMES = NAMES + OPTIONAL_NAMES
COLD_NAMES = ("frankenengine", "node", "bun")
FULL_WITNESS_MODES = ("canonical", "composable-v1")
COLD_CV_LIMIT = 0.15
MAX_OUTPUT = 16 * 1024 * 1024
LIMIT_MAX = {"instruction_budget": 2**64 - 1, "max_heap_objects": 2**32 - 1,
             "max_heap_bytes": 2**64 - 1}


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def output_digest(stdout: bytes, stderr: bytes) -> str:
    return hashlib.sha256(len(stdout).to_bytes(8, "big") + stdout + stderr).hexdigest()


def failure_streams(stdout: bytes, stderr: bytes) -> dict[str, Any]:
    # A CLI orchestration failure includes a structured diagnostic on
    # stdout. A 4 KiB prefix can silently turn it into invalid JSON.
    truncated = len(stdout) + len(stderr) > MAX_OUTPUT
    limit = 4096 if truncated else MAX_OUTPUT
    return {"stdout": stdout[:limit].decode("utf-8", "replace"),
            "stderr": stderr[:limit].decode("utf-8", "replace"),
            "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
            "output_truncated": truncated, "output_sha256": output_digest(stdout, stderr)}


class _MeasuredProcess(subprocess.Popen):
    """Keep communicate's pipe, timeout and process-group handling intact."""

    wait4_peak_kib: int | None = None

    # CPython's POSIX wait loop calls this under its waitpid lock. Substitute
    # wait4 at the single reap point. Other implementations may bypass this
    # hook, in which case report missing data rather than a cumulative peak.
    def _try_wait(self, wait_flags):
        if sys.platform != "linux" or not hasattr(os, "wait4"):
            return super()._try_wait(wait_flags)
        try:
            pid, status, usage = os.wait4(self.pid, wait_flags)
        except ChildProcessError:
            return super()._try_wait(wait_flags)
        if pid == self.pid:
            self.wait4_peak_kib = usage.ru_maxrss
        return pid, status

    def memory(self) -> dict[str, int | None]:
        # Linux can include the pre-exec copy of the launcher in ru_maxrss.
        # Its own high-water mark is a conservative upper bound on that copy.
        peak = self.wait4_peak_kib
        if peak is None:
            return {"peak_rss_kib": None}
        launcher = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return {"wait4_peak_kib": peak, "launcher_peak_kib": launcher,
                "peak_rss_kib": peak if peak > launcher else None}


def execute(command: list[str], timeout: float, accepted_exit_codes: tuple[int, ...] = (0,), *,
            env: dict[str, str] | None = None, cwd: Path | None = None) -> dict[str, Any]:
    start = time.perf_counter_ns()
    try:
        process = _MeasuredProcess(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=(os.name == "posix"), env=env, cwd=cwd)
    except OSError as error:
        return {"status": "launch_error", "detail": str(error), "command": command}
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            process.kill()
        stdout, stderr = process.communicate()
        return {"status": "timeout", "pid": process.pid, "exit_code": process.returncode,
                "elapsed_ns": time.perf_counter_ns() - start,
                "timeout_seconds": timeout, "command": command,
                **process.memory(), **failure_streams(stdout, stderr)}
    elapsed = time.perf_counter_ns() - start
    result: dict[str, Any] = {"status": "ok" if process.returncode in accepted_exit_codes else "exit_error",
                             "elapsed_ns": elapsed, "exit_code": process.returncode, "pid": process.pid,
                             "command": command, "stdout_bytes": len(stdout),
                             "stderr_bytes": len(stderr), **process.memory()}
    if len(stdout) + len(stderr) > MAX_OUTPUT:
        result.update(status="output_limit", detail="captured output exceeds diagnostic limit")
    if result["status"] != "ok":
        result.update(failure_streams(stdout, stderr))
        return result
    result.update(stdout=stdout, stderr=stderr)
    return result


def replay_evidence(report: dict[str, Any]) -> dict[str, Any]:
    replay = report["replay_input"]
    # Canonical transcripts omit the default mode on the wire.
    if not isinstance(replay, dict):
        raise ValueError("invalid replay input")
    mode = replay.get("witness_mode", "canonical")
    if mode not in FULL_WITNESS_MODES:
        raise ValueError("expected a full deterministic witness")
    witness = replay["randomness_transcript"]["deterministic_witness"]
    if not isinstance(witness, dict):
        raise ValueError("invalid deterministic witness")
    instructions = report["instructions_executed"]
    for value in (instructions, witness["event_count"], witness["digest"]):
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError("invalid instruction count or witness field")
    return {"witness_mode": mode, "deterministic_witness": witness, "instructions_executed": instructions}


def decode_observable(name: str, raw: dict[str, Any]) -> dict[str, Any]:
    result = dict(raw)
    if result["status"] != "ok":
        return result
    stdout, stderr = result.pop("stdout"), result.pop("stderr")
    if name == "frankenengine":
        try:
            report = json.loads(stdout)
            if not isinstance(report, dict):
                raise ValueError("frankenctl run report is not an object")
            if report.get("schema_version") != "franken-engine.frankenctl.run.v2":
                raise ValueError("unsupported frankenctl run report schema")
            # Default `frankenctl run` (without `--witness`) grants the 7-capability
            # `engine_core` profile (>= ELEVATED_CAPABILITY_BREADTH_FLOOR=6), so
            # benign completions report non-containing `challenge` alongside `allow`
            # (pinned in perf_h2/perf_h6 run_output.golden.json). Restrictive or
            # terminating actions (`sandbox`, `suspend`, `terminate`, `quarantine`)
            # remain fail-closed.
            containment_action = report.get("containment_action")
            if containment_action not in ("allow", "challenge"):
                raise ValueError("execution was not allowed to complete normally")
            entries = report["console_output"]
            if report.get("dropped_console_entries", 0):
                raise ValueError("execution dropped console output")
            if not isinstance(entries, list):
                raise ValueError("console_output is not an array")
            out, err = [], []
            for entry in entries:
                level, message = entry["level"], entry["message"]
                if not isinstance(message, str):
                    raise ValueError("console message is not a string")
                if level in ("Log", "Info", "Debug", "Trace"):
                    out.append(message + "\n")
                elif level in ("Error", "Warn"):
                    err.append(message + "\n")
                else:
                    raise ValueError("unknown console level")
            stdout = "".join(out).encode("utf-8")
            stderr = "".join(err).encode("utf-8") + stderr
            result["containment_action"] = containment_action
            result["lane"] = report.get("lane")
            result.update(replay_evidence(report))
        except (ValueError, TypeError, KeyError, UnicodeError) as error:
            result.update(status="invalid_report", detail=str(error))
            return result
    result["observable_sha256"] = output_digest(stdout, stderr)
    result["observable_stdout"] = stdout[:4096].decode("utf-8", "replace")
    result["observable_stderr"] = stderr[:4096].decode("utf-8", "replace")
    return result


def runtime(name: str, binary: str, expected_sha256: str, *,
            env: dict[str, str] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"name": name, "requested_binary": binary,
                             "expected_sha256": expected_sha256}
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
        return dict(result, status="invalid_checksum")
    resolved = shutil.which(binary)
    if resolved is None:
        return dict(result, status="unavailable")
    path = Path(resolved).resolve()
    result["binary"] = str(path)
    try:
        actual = digest_file(path)
    except OSError as error:
        return dict(result, status="unavailable", detail=str(error))
    result["sha256"] = actual
    if actual != expected_sha256.lower():
        return dict(result, status="checksum_mismatch")
    version_args = {
        "frankenengine": ["version"],
        # Bun 1.1.43 interprets Node's -p as --port. Probe with syntax
        # both accept so a swapped executable is identified explicitly.
        "node": ["-e", "console.log(JSON.stringify({release:process.release.name,versions:process.versions}))"],
        "quickjs": ["--help"],
        "bun": [
            "-e",
            "console.log(JSON.stringify({isBun:typeof Bun!=='undefined',version:typeof Bun!=='undefined'?Bun.version:null,versions:process.versions}))",
        ],
    }[name]
    # QuickJS's help intentionally exits 1. This exception applies ONLY to
    # the version probe; every measured guest must still exit successfully.
    version_codes = (0, 1) if name == "quickjs" else (0,)
    probe = execute([str(path), *version_args], 10, accepted_exit_codes=version_codes, env=env)
    if probe["status"] != "ok":
        return dict(result, status="version_unavailable", version_probe=probe)
    text = (probe["stdout"] + probe["stderr"]).decode("utf-8", "replace")
    result["version_output"] = text[:8192]
    result["version_exit_code"] = probe["exit_code"]
    if name == "node":
        try:
            info = json.loads(text)
            if info["release"] != "node" or not info["versions"].get("v8") or info["versions"].get("bun"):
                raise ValueError("not a genuine Node/V8 runtime")
            result["versions"] = info["versions"]
        except (ValueError, TypeError, KeyError):
            return dict(result, status="wrong_runtime")
    elif name == "bun":
        try:
            info = json.loads(text)
            versions = info.get("versions") if isinstance(info, dict) else None
            if (
                not isinstance(info, dict)
                or info.get("isBun") is not True
                or not isinstance(info.get("version"), str)
                or not info["version"]
                or not isinstance(versions, dict)
                or not versions.get("bun")
            ):
                raise ValueError("not a genuine Bun runtime")
            result["bun_version"] = info["version"]
            result["versions"] = versions
        except (ValueError, TypeError, KeyError):
            return dict(result, status="wrong_runtime")
    elif name == "quickjs" and not text.startswith("QuickJS version "):
        return dict(result, status="wrong_runtime")
    elif name == "frankenengine" and not text.startswith("frankenctl "):
        return dict(result, status="wrong_runtime")
    return dict(result, status="ready")


def load_cases(manifest: Path, requested: list[str], categories: list[str]) -> list[dict[str, Any]]:
    document = json.loads(manifest.read_text())
    if not isinstance(document, dict):
        raise ValueError("manifest must be an object")
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("manifest must contain a nonempty cases array")
    ids: set[str] = set()
    admitted = []
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each benchmark case must be an object")
        name = case.get("benchmark_id")
        if not isinstance(name, str) or name in ids:
            raise ValueError("invalid or duplicate benchmark ID")
        ids.add(name)
        if requested and name not in requested:
            continue
        if categories and case.get("category") not in categories:
            continue
        if case.get("args", []) != []:
            raise ValueError(f"{name}: guest arguments are not supported equally by all three CLIs")
        envelope = case.get("resource_envelope", {})
        if not isinstance(envelope, dict):
            raise ValueError(f"{name}: resource_envelope must be an object")
        for key, value in envelope.items():
            if key not in LIMIT_MAX or type(value) is not int or not 1 <= value <= LIMIT_MAX[key]:
                raise ValueError(f"{name}: invalid resource_envelope entry {key!r}={value!r}")
        source = (manifest.parent / case["program_path"]).resolve()
        if not source.is_relative_to(manifest.parent.resolve()) or not source.is_file():
            raise ValueError(f"{name}: source must be a file within the manifest directory")
        admitted.append(dict(case, source=str(source), source_sha256=digest_file(source)))
    unknown = set(requested) - ids
    if unknown:
        raise ValueError(f"unknown cases: {sorted(unknown)}")
    if not admitted:
        raise ValueError("selection contains no cases")
    return admitted


def engine_limits(case: dict[str, Any], options: argparse.Namespace) -> dict[str, int]:
    """A manifest entry cannot relax a limit set for the whole run."""
    declared = case.get("resource_envelope", {})
    limits = {}
    for key in LIMIT_MAX:
        cap = getattr(options, key)
        if key in declared:
            cap = declared[key] if cap is None else min(cap, declared[key])
        if cap is not None:
            limits[key] = cap
    return limits


def command_for(name: str, spec: dict[str, Any], source: str, limits: dict[str, int],
                witness_mode: str = "canonical") -> list[str]:
    if name != "frankenengine":
        return [spec["binary"], source]
    # Node and Bun run a .js program as CommonJS. Builds before bd-9vouw.541 ran it as a script.
    command = [spec["binary"], "run", "--input", source, "--extension-id", "runtime-comparison",
               "--goal", "commonjs"]
    if witness_mode != "canonical":
        command.extend(["--witness-mode", witness_mode])
    for key, value in limits.items():
        command.extend(["--" + key.replace("_", "-"), str(value)])
    return command


def gc_metrics(run: dict[str, Any], profile: dict[str, Any], row: dict[str, Any]) -> dict[str, int | None]:
    """Only a completed, memory-enabled Tier R run can supply a pause sample."""
    data = profile["profile"]
    replay = run["replay_input"]
    if (profile["schema_version"] != "franken-engine.runtime-profile.v1"
            or profile["execution_status"] != "completed"
            or profile["execution_tier"] != "canonical_tier_r"
            or data["config"]["enable_memory_profiling"] is not True
            or replay["profile_execution"] is not True
            or not isinstance(run["lane"], str) or not run["lane"]
            or replay["source_label"] != row["source"] or data["benchmark_name"] != row["source"]
            or run["extension_id"] != "runtime-comparison" or profile["extension_id"] != run["extension_id"]
            or not isinstance(run["trace_id"], str) or not run["trace_id"]
            or profile["trace_id"] != run["trace_id"]):
        raise ValueError("profile does not describe this completed Tier R execution")
    if (not isinstance(replay["source"], str)
            or hashlib.sha256(replay["source"].encode()).hexdigest() != row["source_sha256"]
            or any(type(replay[k]) is not int or replay[k] != limit
                   for k, limit in row["frankenengine_limits"].items())):
        raise ValueError("profiled replay used different source or limits")
    memory = data["memory_stats"]
    cycles, total = memory["gc_cycles"], memory["gc_time_ns"]
    longest = memory.get("max_gc_pause_ns")
    if any(type(n) is not int or not 0 <= n < 2**64 for n in (cycles, total)):
        raise ValueError("invalid collection count or elapsed time")
    if cycles == 0:
        if total or longest is not None:
            raise ValueError("pause reported without a completed collection")
    elif type(longest) is not int or not 0 <= longest <= total <= cycles * longest:
        raise ValueError("missing or inconsistent maximum collection pause")
    return {"gc_cycles": cycles, "gc_time_ns": total, "max_gc_pause_ns": longest}


def collect_gc_probes(row: dict[str, Any], directory: Path, count: int, timeout: float) -> dict[str, Any]:
    # Reuse the exact input path, witness mode and effective limits. Profiling
    # forces Tier R, so never insert these processes into the paired rounds.
    engine = [s for s in row["samples"] if s["runtime"] == "frankenengine"]
    source = Path(row["source"])
    probes: list[dict[str, Any]] = []
    fields = ("observable_sha256", "instructions_executed", "witness_mode",
              "deterministic_witness", "lane", "containment_action")
    for index in range(count):
        path = directory / f"{index}.json"
        try:
            if digest_file(source) != row["source_sha256"]:
                probes.append({"status": "source_changed"})
                break
        except OSError as error:
            probes.append({"status": "source_changed", "detail": str(error)})
            break
        command = [*engine[0]["command"], "--emit-profile", str(path)]
        raw = execute(command, timeout)
        probe = decode_observable("frankenengine", raw)
        probes.append(probe)
        if probe["status"] != "ok":
            break
        differing = [key for key in fields if any(s[key] != probe[key] for s in engine)]
        if differing:
            probe.update(status="profile_mismatch", differing_fields=differing)
            break
        try:
            profile = path.read_bytes()
            probe.update(gc_metrics(json.loads(raw["stdout"]), json.loads(profile), row))
            probe["profile_sha256"] = hashlib.sha256(profile).hexdigest()
        except (OSError, ValueError, TypeError, KeyError) as error:
            probe.update(status="invalid_profile", detail=str(error))
            break
    if not probes or probes[-1]["status"] != "ok":
        return {"status": "failed", "runs": probes}
    pauses = [p["max_gc_pause_ns"] for p in probes if p["gc_cycles"]]
    return {"status": "complete", "runs": probes, "runs_with_gc": len(pauses),
            "gc_cycles": sum(p["gc_cycles"] for p in probes),
            "gc_time_ns": sum(p["gc_time_ns"] for p in probes),
            "max_gc_pause_ns": max(pauses, default=None)}


class _PackedSamples:
    """Keep earlier cases from raising the inherited RSS floor for later launches."""

    def __init__(self, samples: list[dict[str, Any]]):
        self.data = zlib.compress(json.dumps(samples, separators=(",", ":")).encode("ascii"), level=1)

    def unpack(self) -> list[dict[str, Any]]:
        return json.loads(zlib.decompress(self.data))


def _checkpoint_value(value: object) -> list[dict[str, Any]]:
    if isinstance(value, _PackedSamples):
        return value.unpack()
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def profile_cases(cases: list[dict[str, Any]], directory: Path, count: int, timeout: float) -> None:
    # Profiled children inherit the same launcher RSS floor as timed ones.
    # Decode just the current case for replay checks, and keep earlier probe
    # results compact even when a later probe in that set failed.
    for index, row in enumerate(cases):
        if row["status"] != "running":
            row["gc_probes"] = {"status": "skipped", "runs": []}
            continue
        path = directory / str(index)
        path.mkdir(parents=True)
        probes = collect_gc_probes(dict(row, samples=row["samples"].unpack()), path, count, timeout)
        probes["runs"] = _PackedSamples(probes["runs"])
        row["gc_probes"] = probes
        if probes["status"] != "complete":
            row.update(status="not_comparable", reason="GC probe failed")


def summarize(samples: list[dict[str, Any]], names: tuple[str, ...] = NAMES) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name in names:
        measured = [row for row in samples
                    if row["runtime"] == name and row["phase"] == "measured" and row["status"] == "ok"]
        values = [row["elapsed_ns"] / 1e6 for row in measured]
        if not values:
            continue
        peaks = [row["peak_rss_kib"] for row in measured if row.get("peak_rss_kib") is not None]
        mean = statistics.mean(values)
        result[name] = {"count": len(values), "median_ms": statistics.median(values),
                        "peak_rss_count": len(peaks),
                        "peak_rss_kib": max(peaks) if len(peaks) == len(values) else None,
                        "min_ms": min(values), "max_ms": max(values), "mean_ms": mean,
                        "cv": statistics.stdev(values) / mean if len(values) > 1 and mean else None}
    return result


def environment() -> dict[str, Any]:
    result: dict[str, Any] = {"platform": platform.platform(), "python": sys.version,
                             "cpu_count": os.cpu_count(), "cpu_affinity": None}
    if hasattr(os, "sched_getaffinity"):
        result["cpu_affinity"] = sorted(os.sched_getaffinity(0))
    for key, path in [("cpuinfo", "/proc/cpuinfo"), ("meminfo", "/proc/meminfo"),
                      ("cpu_governor", "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")]:
        try:
            text = Path(path).read_text()
            result[key] = text.split("\n\n")[0] if key == "cpuinfo" else text
        except OSError:
            result[key] = "unavailable"
    if hasattr(os, "getloadavg"):
        result["load_average"] = os.getloadavg()
    return result


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--paired-cold", action="store_true",
                        help="matched fresh processes for FrankenEngine, Node and Bun (requires NumPy and SciPy)")
    parser.add_argument("--gc-probes", type=int, default=0, metavar="N",
                        help="after paired cold timing, run N separate Tier R collection profiles per case")
    parser.add_argument("--order-seed", type=int, default=42)
    parser.add_argument("--witness-mode", choices=FULL_WITNESS_MODES, default="canonical",
                        help="full FrankenEngine replay witness required on every launch")
    for name in ALL_NAMES:
        parser.add_argument("--" + name)
        parser.add_argument("--" + name + "-sha256")
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--category", action="append", default=[])
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--samples", type=int)
    parser.add_argument("--timeout", type=float, default=30)
    limits = parser.add_argument_group(
        "FrankenEngine limits", "The stricter of each run limit and the case resource_envelope applies.")
    limits.add_argument("--instruction-budget", type=int, default=2_000_000_000)
    limits.add_argument("--max-heap-objects", type=int)
    limits.add_argument("--max-heap-bytes", type=int)
    parser.add_argument("--cpu", type=int)
    args = parser.parse_args(argv)
    if args.samples is None:
        args.samples = 30 if args.paired_cold else 10
    for name in COLD_NAMES if args.paired_cold else NAMES:
        if not getattr(args, name) or not getattr(args, name + "_sha256"):
            parser.error(f"--{name} and --{name}-sha256 are required")
    if args.paired_cold and (args.quickjs or args.quickjs_sha256):
        parser.error("--paired-cold uses exactly FrankenEngine, Node and Bun")
    if args.gc_probes < 0 or (args.gc_probes and not args.paired_cold):
        parser.error("--gc-probes requires --paired-cold and a nonnegative count")
    for name in ALL_NAMES:
        if bool(getattr(args, name)) != bool(getattr(args, name + "_sha256")):
            parser.error(f"--{name} and --{name}-sha256 must be provided together")
    if args.warmups < 0 or args.samples < 2 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("warmups must be nonnegative, samples >= 2 and timeout finite and positive")
    for name, maximum in LIMIT_MAX.items():
        value = getattr(args, name)
        if value is not None and not 1 <= value <= maximum:
            parser.error(f"{name} must be between 1 and {maximum}")
    return args


def active_names(args: argparse.Namespace) -> tuple[str, ...]:
    if args.paired_cold:
        return COLD_NAMES
    extra = tuple(name for name in OPTIONAL_NAMES if getattr(args, name, None))
    return NAMES + extra


def summarize_geomeans(comparable: list[dict[str, Any]], names: tuple[str, ...]) -> dict[str, float]:
    geomeans: dict[str, float] = {}
    if not comparable:
        return geomeans
    for name in names:
        if name == "frankenengine":
            continue
        ratios = [
            row["frankenengine_elapsed_ratio"][name]
            for row in comparable
            if isinstance(row.get("frankenengine_elapsed_ratio"), dict)
            and name in row["frankenengine_elapsed_ratio"]
            and row["frankenengine_elapsed_ratio"][name] > 0.0
        ]
        if len(ratios) == len(comparable):
            geomeans[name] = math.exp(sum(math.log(ratio) for ratio in ratios) / len(ratios))
    return geomeans


def cold_blocks(samples, rounds, warmups):
    """Reconstruct matched process blocks by key, independent of JSONL order."""
    if rounds < 2 or warmups < 0:
        raise ValueError("invalid round count")
    for s in samples:
        if (s.get("status") != "ok" or type(s.get("exit_code")) is not int or s["exit_code"] != 0
                or not s.get("benchmark_id") or type(s.get("iteration")) is not int
                or type(s.get("pid")) is not int or s["pid"] <= 0
                or type(s.get("elapsed_ns")) is not int or s["elapsed_ns"] <= 0
                or any(not isinstance(s.get(key), str) or not re.fullmatch(r"[a-f0-9]{64}", s[key])
                       for key in ("observable_sha256", "source_sha256"))):
            raise ValueError("failed or invalid observation")
    expected = {(phase, i, name)
                for phase, count in (("preflight", 1), ("warmup", warmups), ("measured", rounds))
                for i in range(count) for name in COLD_NAMES}
    keyed = {(s.get("phase"), s["iteration"], s.get("runtime")): s for s in samples}
    if len(samples) != len(expected) or keyed.keys() != expected:
        raise ValueError("missing, extra or duplicate observation")
    if (len({s["benchmark_id"] for s in samples}) != 1 or len({s.get("source_sha256") for s in samples}) != 1
            or len({s.get("pid") for s in samples}) != len(expected)):
        raise ValueError("mixed cases or reused process")
    if len({s["observable_sha256"] for s in samples}) != 1:
        raise ValueError("different output streams")
    return {name: [keyed["measured", i, name]["elapsed_ns"] for i in range(rounds)] for name in COLD_NAMES}


def load_bootstrap():
    """Keep the original comparison usable without the scientific Python stack."""
    path = Path(__file__).resolve().parents[1] / "perf" / "bootstrap_ci.py"
    spec = importlib.util.spec_from_file_location("bootstrap_ci", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load paired bootstrap from {path}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except ImportError as error:
        raise ValueError("--paired-cold requires NumPy and SciPy") from error
    return module.bca_ci


def paired_estimates(blocks, bootstrap):
    """Resample whole paired rounds, never loop iterations within one guest."""
    import numpy as np
    result = {}
    # Each launch has one log duration, shared by all resampled pairs.
    engine = np.log(np.asarray(blocks["frankenengine"], dtype=float))
    for name in ("node", "bun"):
        peer = np.log(np.asarray(blocks[name], dtype=float))
        estimate, lower, upper = bootstrap(
            engine, peer, lambda a, b: np.mean(b - a, axis=-1), vectorized=True)
        result[name] = {"throughput_ratio": math.exp(estimate),
                        "bca_95": [math.exp(lower), math.exp(upper)],
                        "independent_pairs": len(engine)}
    return result


def cold_case(row, args, bootstrap):
    samples = row["samples"]
    if isinstance(samples, _PackedSamples):
        samples = samples.unpack()
    try:
        blocks = cold_blocks(samples, args.samples, args.warmups)
    except ValueError as error:
        row.update(status="not_comparable", reason=str(error))
        return
    row["paired_estimates"] = paired_estimates(blocks, bootstrap)
    noisy = []
    for name, times in blocks.items():
        stats = row["stats"][name]
        stats["p95_ms"] = sorted(times)[math.ceil(len(times) * .95) - 1] / 1e6
        stats["processes_per_second"] = 1e9 / statistics.mean(times)
        if stats["cv"] > COLD_CV_LIMIT:
            noisy.append(name)
    row["noisy_runtimes"] = noisy
    row["status"] = "noisy" if noisy else "comparable"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.out.exists():
        raise ValueError("output directory already exists; choose a new path to preserve prior runs")
    cases = load_cases(args.manifest.resolve(), args.case, args.category)
    if args.paired_cold:
        if any(importlib.util.find_spec(name) is None for name in ("numpy", "scipy")):
            raise ValueError("--paired-cold requires NumPy and SciPy")
        document = json.loads(args.manifest.read_bytes())
        pins = document["runtime_pins"]
        order = random.Random(args.order_seed)
    if args.cpu is not None:
        if not hasattr(os, "sched_setaffinity") or args.cpu not in os.sched_getaffinity(0):
            raise ValueError("requested CPU affinity is unavailable")
        os.sched_setaffinity(0, {args.cpu})
    args.out.mkdir(parents=True)
    names = active_names(args)
    specs = {name: runtime(name, getattr(args, name), getattr(args, name + "_sha256")) for name in names}
    if args.paired_cold:
        for name, pin in (("node", "node_lts"), ("bun", "bun_stable")):
            spec = specs[name]
            spec["manifest_version"] = pins[pin]
            if spec["status"] == "ready" and spec["versions"].get(name) != pins[pin]:
                spec["status"] = "version_mismatch"
    report: dict[str, Any] = {
        "schema_version": "franken-engine.external-cli-comparison.v1",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "measurement": "fresh_process_end_to_end_wall_time",
        "claim_scope": "diagnostic_only_not_steady_state_or_full_application_performance",
        "limitations": ["FrankenEngine includes security orchestration and JSON report serialization.",
                        "Fresh processes do not preserve JIT or realm state between samples.",
                        "Per-runtime memory limits and allocator accounting are not equivalent.",
                        "Host scheduling, virtualization and CPU frequency may affect timings.",
                        "Only behavior-equivalent completed samples qualify; failures stay visible."],
        "protocol": {"warmups": args.warmups, "samples": args.samples, "timeout_seconds": args.timeout,
                     "peak_rss_kib": "Linux wait4 ru_maxrss above launcher peak, null if unavailable or incomplete",
                     "frankenengine_witness_mode": args.witness_mode,
                     "instruction_budget": args.instruction_budget,
                     "frankenengine_max_heap_objects": args.max_heap_objects,
                     "frankenengine_max_heap_bytes": args.max_heap_bytes,
                     "runtimes": list(names),
                     "order": "runtime order rotates each round; one fresh process per sample"},
        "manifest_sha256": digest_file(args.manifest), "runtimes": specs,
        "environment_start": environment(), "selection": [case["benchmark_id"] for case in cases], "cases": []}
    if args.paired_cold:
        report["protocol"].update(order="seeded shuffle per matched round", seed=args.order_seed,
                                  cv_limit=COLD_CV_LIMIT, unit="one complete fresh process",
                                  intervals="paired log throughput ratio, BCa 95%, 10000 replicates, seed 42",
                                  manifest_policy=document["fairness_policy"])
        report["publication_allowed"] = False
        if args.gc_probes:
            report["protocol"]["gc_probes"] = {
                "per_case": args.gc_probes, "runtime": "frankenengine", "execution_tier": "canonical_tier_r",
                "phase": "after_all_timed_rounds", "included_in_timing": False}
            report["limitations"].append("GC pauses describe separate profiled Tier R executions only.")
    result_path = args.out / "report.json"

    def save() -> None:
        # Stream the checkpoint, expanding at most one completed case at a time.
        with result_path.open("w") as stream:
            json.dump(report, stream, indent=2, sort_keys=True, default=_checkpoint_value)
            stream.write("\n")

    def print_case(row: dict[str, Any]) -> None:
        summary = {"case": row["benchmark_id"], "status": row["status"],
                   "stats": row["stats"], "ratios": row.get("frankenengine_elapsed_ratio"),
                   "paired": row.get("paired_estimates")}
        if "gc_probes" in row:
            summary["gc_probes"] = {k: v for k, v in row["gc_probes"].items() if k != "runs"}
        print(json.dumps(summary), flush=True)

    save()
    with (args.out / "samples.jsonl").open("w") as events:
        for case in cases:
            limits = engine_limits(case, args)
            row: dict[str, Any] = dict(case, frankenengine_limits=limits, samples=[], status="running")
            report["cases"].append(row)
            if args.paired_cold:
                row["started_at"] = datetime.now(timezone.utc).isoformat()
                row["host_load"] = os.getloadavg() if hasattr(os, "getloadavg") else None
            source = Path(case["source"])
            if digest_file(source) != case["source_sha256"]:
                row.update(status="source_changed")
                save()
                continue
            copy = args.out / (case["source_sha256"] + ".js")
            if not copy.exists():
                copy.write_bytes(source.read_bytes())
            expected = None
            expected_evidence = None
            for phase, rounds in (("preflight", 1), ("warmup", args.warmups), ("measured", args.samples)):
                for iteration in range(rounds):
                    failed = False
                    sequence = [names[(offset + iteration) % len(names)] for offset in range(len(names))]
                    if args.paired_cold:
                        order.shuffle(sequence)
                    for position, name in enumerate(sequence):
                        spec = specs[name]
                        if spec["status"] != "ready":
                            sample = {"status": spec["status"]}
                        elif digest_file(source) != case["source_sha256"]:
                            sample = {"status": "source_changed"}
                        else:
                            command = command_for(name, spec, str(source), limits, args.witness_mode)
                            sample = decode_observable(name, execute(command, args.timeout))
                        sample.update(runtime=name, phase=phase, iteration=iteration, benchmark_id=case["benchmark_id"])
                        if args.paired_cold:
                            sample.update(position=position, source_sha256=case["source_sha256"])
                        if sample["status"] == "ok" and name == "frankenengine":
                            evidence = (sample["instructions_executed"], sample["deterministic_witness"])
                            if sample["witness_mode"] != args.witness_mode:
                                sample["status"] = "witness_mode_mismatch"
                            elif expected_evidence is None:
                                expected_evidence = evidence
                            elif expected_evidence != evidence:
                                sample["status"] = "replay_evidence_mismatch"
                        if sample["status"] == "ok":
                            actual = sample["observable_sha256"]
                            if expected is None:
                                expected = actual
                            elif actual != expected:
                                sample["status"] = "behavior_mismatch"
                        failed |= sample["status"] != "ok"
                        row["samples"].append(sample)
                        events.write(json.dumps(sample, sort_keys=True) + "\n")
                        events.flush()
                    if failed:
                        row["status"] = "not_comparable"
                        break
                if row["status"] == "not_comparable":
                    break
            row["stats"] = summarize(row["samples"], names)
            if not args.paired_cold and row["status"] == "running":
                row["status"] = "comparable"
                elapsed = row["stats"]["frankenengine"]["median_ms"]
                row["frankenengine_elapsed_ratio"] = {
                    name: elapsed / row["stats"][name]["median_ms"]
                    for name in names
                    if name != "frankenengine" and row["stats"][name]["median_ms"] > 0.0
                }
            row["samples"] = _PackedSamples(row["samples"])
            save()
            if not args.paired_cold:
                print_case(row)
    if args.gc_probes:
        profile_cases(report["cases"], args.out / "gc-profiles", args.gc_probes, args.timeout)
        save()
    if args.paired_cold:
        # Importing NumPy and SciPy before any remaining launch raises the
        # inherited RSS floor for that launch, even for an empty program.
        bca_ci = load_bootstrap()
        for row in report["cases"]:
            if row["status"] == "running":
                cold_case(row, args, bca_ci)
            if "stats" in row:
                print_case(row)
    for spec in specs.values():
        if spec["status"] == "ready":
            try:
                spec["final_sha256"] = digest_file(Path(spec["binary"]))
            except OSError:
                spec["final_sha256"] = None
            if spec["final_sha256"] != spec["sha256"]:
                spec["status"] = "binary_changed"
    report["environment_end"] = environment()
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    report["status"] = "complete" if all(spec["status"] == "ready" for spec in specs.values()) else "invalid_runtime"
    comparable = [row for row in report["cases"] if row["status"] == "comparable"]
    report["coverage"] = {"selected": len(cases), "comparable": len(comparable),
                          "not_comparable": len(cases) - len(comparable)}
    if report["status"] != "complete":
        for row in report["cases"]:
            row.pop("paired_estimates", None)
        for row in comparable:
            row["status"] = "invalid_runtime"
            row.pop("frankenengine_elapsed_ratio", None)
        report["coverage"] = {"selected": len(cases), "comparable": 0, "not_comparable": len(cases)}
    elif args.paired_cold:
        # Never construct a geomean from a survivor subset, or mix a CLI
        # lifecycle with an in-process throughput campaign.
        report["status"] = "complete" if len(comparable) == len(cases) else "degraded"
    elif comparable:
        report["summary"] = {
            "geomean_frankenengine_elapsed_ratio": summarize_geomeans(comparable, names),
        }
    save()
    return 0 if report["status"] == "complete" and len(comparable) == len(cases) else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as error:
        print(f"comparison refused: {error}", file=sys.stderr)
        raise SystemExit(2)
