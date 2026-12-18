"""Reconcile the four P1 smoke checks for one invocation. No evidence is refreshed."""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
REQUIRED = {f"FE-CLAIM-{n:03}" for n in (1, 2, 3, 4, 6, 7, 8, 9, 13, 15, 22, 24, 25)}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def read(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), f"duplicate JSON key in {path.name}")
        return obj

    try:
        return json.loads(path.read_bytes(), object_pairs_hook=unique)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path.name} has invalid JSON at line {exc.lineno}") from exc


def paired_report(directory, filename, stdout):
    report = read(directory / filename)
    printed = read(directory / stdout)
    require(json.dumps(report, sort_keys=True, allow_nan=False) == json.dumps(printed, sort_keys=True, allow_nan=False),
            f"{filename} disagrees with stdout")
    return report


def integer(n):
    return isinstance(n, int) and not isinstance(n, bool)


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64


def indexed(rows):
    require(isinstance(rows, list), "expected an array of claims")
    result = {row["claim_id"]: row for row in rows}
    require(len(result) == len(rows), "duplicate claim ID")
    return result


def observed_ids(matrix):
    require(matrix["schema_version"] == "franken-engine.claim-to-proof-matrix.v1", "matrix schema")
    ids = {cid for cid, row in indexed(matrix["claims"]).items() if row["allowed_state"] == "observed"}
    require(REQUIRED <= ids, f"missing required observed claims: {sorted(REQUIRED - ids)}")
    return ids


def registration(info, config):
    require(info["status"] == "success" and integer(info["exit_code"]) and info["exit_code"] == 0,
            "dsr repos info failed")
    repo, = info["details"]["repos"]
    require(repo["name"] == config["tool_name"] == "franken_engine" and config["workflow"] is None,
            "wrong repository or workflow")
    require(isinstance(repo["checks"], list) and repo["checks"] and repo["build_cmd"], "empty dsr checks or build")
    different = [key for key in ("repo", "binary_name", "local_path", "build_cmd", "checks")
                 if repo[key] != config[key]]
    require(not different, f"dsr registration differs in {different}, "
            f"registered checks={len(repo['checks'])}, tracked={len(config['checks'])}")
    return f"registered build and {len(repo['checks'])} checks match"


def retirement_packet():
    files = {f.relative_to(ROOT).as_posix() for f in (ROOT / ".github/workflows").glob("*.yml")
             if f.is_file()}
    packet = (ROOT / "docs/dsr/GITHUB_ACTIONS_RETIREMENT_APPROVAL.md").read_text()
    listed = re.findall(r"^\|\s*\d+\s*\|\s*`(\.github/workflows/[^`]+\.yml)`", packet, re.M)
    require(len(files) >= 30 and len(files) == len(listed) and files == set(listed),
            "retirement inventory differs from the preserved files")
    return f"workflows_preserved={len(files)}"


def verify_audit(report, ids, revision):
    require(report["schema_version"] == "franken-engine.dsr-claim-recert-report.v1"
            and report["mode"] == "--dry-run" and report["head_revision"] == revision, "wrong audit, mode or revision")
    rows = indexed(report["results"])
    require(rows.keys() == ids and integer(report["observed_claims"]) and report["observed_claims"] == len(ids),
            "recertification claim set differs from matrix")
    require(integer(report["recertified_count"]) and report["recertified_count"] == 0, "audit made changes")
    for cid, row in rows.items():
        require(row["action"] == "unchanged" and row["gate_exit_code"] is None
                and row["missing_files"] == [] and row["primary_mismatch_before"] is False
                and integer(row["covered_file_count"]) and row["covered_file_count"] > 0
                and digest(row["live_cone_root"]) and row["recorded_cone_root_before"] == row["live_cone_root"],
                f"{cid} missing or mismatched coverage, primary artifact or recorded root")
    return f"{len(rows)} observed claims with matching recorded roots"


def verify_evaluation(report, ids, audit):
    require(report["schema_version"] == "franken-engine.matrix-truth-oracle.v1" and report["mode"] == "ci",
            "wrong evaluation schema or mode")
    require(report["verdict"] == "PASS" and report["mmr_committed_ok"] is True,
            f"verdict={report['verdict']} or unverified ledger")
    for key, n in {"exit_code": 0, "observed_total": len(ids), "fresh_count": len(ids),
                   "stale_count": 0, "tamper_count": 0}.items():
        require(integer(report[key]) and report[key] == n, f"unexpected {key}")
    env = report["env_digest"]
    require(env == audit["env_digest"] and isinstance(env, str) and env.startswith("sha256:")
            and digest(env[7:]), "different or missing environment digest")
    rows, scans = indexed(report["claims"]), indexed(audit["results"])
    require(rows.keys() == scans.keys() == ids, "evaluated IDs differ from observed IDs")
    for cid, row in rows.items():
        require(row["allowed_state"] == "observed" and row["status"] == {"status": "FRESH_VERIFIED"}
                and integer(row["exit_code"]) and row["exit_code"] == 0
                and digest(row["repro_lock_sha256"]) and digest(row["primary_artifact_sha256"])
                and integer(row["covered_file_count"]) and row["covered_file_count"] == scans[cid]["covered_file_count"]
                and digest(row["live_cone_root"])
                and row["recorded_cone_root"] == row["live_cone_root"] == scans[cid]["live_cone_root"],
                f"{cid} failed freshness, binding or coverage check")
    return f"{len(rows)} fresh claims and matching ledger"


def finish(directory, revision, registration_rc, audit_rc, evaluation_rc):
    events = []

    def check(name, code, verify):
        try:
            detail = verify()
            require(code == 0, "report indicates success despite failed command")
            outcome = "pass"
        except (ValueError, KeyError, TypeError, OSError, yaml.YAMLError) as exc:
            outcome, detail = "fail", f"rc={code} {exc}"
            print(f"{name}: {detail}", file=sys.stderr)
        events.append(dict(ts_unix_ms=time.time_ns() // 1_000_000, check=name, outcome=outcome, detail=detail))

    def ids():
        return observed_ids(read(ROOT / "docs/claim_to_proof_matrix_v1.json"))

    def audit():
        require(revision == head, "HEAD changed during the smoke run")
        return paired_report(directory, "recert_dry_run.json", "recert.stdout")

    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=15, text=True).strip()
    check("dsr_constitutional_registration", registration_rc, lambda: registration(
        read(directory / "registration.json"), yaml.safe_load((ROOT / "scripts/dsr/franken_engine.yaml").read_text())))
    check("rule1_gh_actions_retirement_packet", 0, retirement_packet)
    check("m6_covered_cone_dry_run", audit_rc, lambda: verify_audit(audit(), ids(), head))
    check("frankenctl_claims_evaluate_matrix", evaluation_rc, lambda: verify_evaluation(
        paired_report(directory, "matrix_eval.json", "matrix.stdout"), ids(), audit()))
    failed = sum(event["outcome"] == "fail" for event in events)
    with (directory / "events.jsonl").open("a", encoding="utf-8") as stream:
        for event in events:
            print(json.dumps(event), file=stream)
    summary = dict(schema_version="franken-engine.p1-dsr-truth-e2e-summary.v1",
                   revision=revision, total_checks=len(events), passed_checks=len(events) - failed,
                   skipped_checks=0, failed_checks=failed, verdict="FAIL" if failed else "PASS")
    with (directory / "summary.json").open("x", encoding="utf-8") as stream:
        print(json.dumps(summary, indent=2), file=stream)
    print(json.dumps(summary, indent=2))
    return int(summary["verdict"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(finish(Path(sys.argv[1]), sys.argv[2], *map(int, sys.argv[3:])))
