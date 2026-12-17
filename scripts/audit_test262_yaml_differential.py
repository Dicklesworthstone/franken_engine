#!/usr/bin/env python3
"""Differential YAML 1.2 frontmatter audit: FrankenEngine Rust parser vs Python pyyaml
across 100% of pinned tc39/test262 `.js` files (`bd-rc-2026-12-14-bridge-kbhh6.8`).

Invokes `<franken_test262_runner> --extract-metadata-jsonl <suite_root>` and compares
every non-fixture test's source bytes, esid, flags, features, ordered includes
and negative expectations against a separate enumeration of the pinned tree.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import time
import yaml

FM_RE = re.compile(r"/\*---(.*?)---\*/", re.DOTALL)
SCRIPTS = pathlib.Path(__file__).resolve().parent
PINS = SCRIPTS.parent / "crates/franken-engine/tests/test262_conformance_pins.toml"


def pinned_inputs(suite: pathlib.Path, pins: pathlib.Path) -> tuple[str, dict[str, pathlib.Path]]:
    # Check the index and working files as well as HEAD. In particular a
    # sparse index can make both the runner and a directory walk miss tests.
    command = r'''
        source "$1"
        pin="$(test262_pinned_commit "$3")"
        test262_verify_tree "$2" "$pin"
        printf '%s\0' "$pin"
        test262_git "$2" ls-tree -r -z --name-only "$pin" -- test
    '''
    data = subprocess.check_output(
        ["bash", "-euc", command, "audit", SCRIPTS / "lib/test262_pinned_tree.sh", suite, pins]
    )
    pin, *paths = data.decode("utf-8").split("\0")
    files = {}
    for path in paths:
        if not path.endswith(".js") or "_FIXTURE" in path:
            continue
        file = suite / path
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"unavailable pinned file {path}")
        files[path.removeprefix("test/")] = file
    if not files:
        raise ValueError("no non-fixture tests in pinned suite")
    return pin, files


def unique_fields(pairs):
    row = {}
    for key, value in pairs:
        if key in row:
            raise ValueError(f"duplicate JSON field {key!r}")
        row[key] = value
    return row


def parse_with_pyyaml(path: pathlib.Path) -> dict:
    raw = path.read_bytes()
    m = FM_RE.search(raw.decode("utf-8"))
    if not m:
        return {"parse_error": "missing frontmatter"}
    doc = yaml.safe_load(m.group(1))
    if not isinstance(doc, dict):
        return {"parse_error": f"non-mapping frontmatter: {type(doc).__name__}"}
    neg = doc.get("negative", {})
    if not isinstance(neg, dict):
        return {"parse_error": "invalid negative mapping"}
    return {
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "esid": doc.get("esid"),
        "flags": doc.get("flags", []),
        "features": doc.get("features", []),
        "includes": doc.get("includes", []),
        "negative_phase": neg.get("phase"),
        "negative_type": neg.get("type"),
        "parse_error": None,
    }


def audit(files: dict[str, pathlib.Path], lines) -> dict:
    seen = set()
    rust_parse_errors = []
    pyyaml_parse_errors = []
    discrepancies = []
    invalid = []
    for index, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line, object_pairs_hook=unique_fields)
            if not isinstance(rec, dict) or not isinstance(rec.get("test_id"), str):
                raise ValueError("missing test ID")
        except ValueError as exc:
            invalid.append({"line": index, "error": str(exc)})
            continue
        test_id = rec["test_id"]
        if test_id not in files or test_id in seen:
            invalid.append({"line": index, "test_id": test_id,
                            "error": "duplicate" if test_id in seen else "unexpected"})
            continue
        seen.add(test_id)
        if rec.get("parse_error") is not None:
            rust_parse_errors.append({"test_id": test_id, "error": rec["parse_error"]})
            continue
        try:
            py = parse_with_pyyaml(files[test_id])
        except (UnicodeError, yaml.YAMLError) as exc:
            py = {"parse_error": str(exc)}
        if py.get("parse_error"):
            pyyaml_parse_errors.append({"test_id": test_id, "error": py["parse_error"]})
            continue
        # Missing fields are distinct from explicit null or an empty array.
        # Includes are separate Scripts, and their order affects execution.
        rust = {key: rec[key] for key in py if key in rec}
        if rust != py:
            discrepancies.append({
                "test_id": test_id,
                "rust": rust,
                "pyyaml": py,
            })

    missing = sorted(files.keys() - seen)
    failed = not files or missing or invalid or rust_parse_errors or pyyaml_parse_errors or discrepancies
    return {
        "expected_files": len(files),
        "total_files_audited": len(seen),
        "missing_count": len(missing),
        "invalid_row_count": len(invalid),
        "sample_missing": missing[:20],
        "sample_invalid_rows": invalid[:20],
        "rust_parse_error_count": len(rust_parse_errors),
        "pyyaml_parse_error_count": len(pyyaml_parse_errors),
        "discrepancy_count": len(discrepancies),
        "verdict": "FAIL" if failed else "PASS",
        "sample_rust_parse_errors": rust_parse_errors[:20],
        "sample_pyyaml_parse_errors": pyyaml_parse_errors[:20],
        "sample_discrepancies": discrepancies[:20],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Test262 YAML differential audit (Rust vs PyYAML)")
    parser.add_argument("--runner-bin", required=True, type=pathlib.Path)
    parser.add_argument("--suite-root", required=True, type=pathlib.Path)
    parser.add_argument("--pins", type=pathlib.Path, default=PINS)
    parser.add_argument("--out-report", type=pathlib.Path)
    args = parser.parse_args()
    t0 = time.monotonic()
    suite = args.suite_root.resolve(strict=True)
    if suite.name == "test" and (suite.parent / ".git").is_dir():
        suite = suite.parent
    runner = args.runner_bin.resolve(strict=True)
    try:
        pin, files = pinned_inputs(suite, args.pins)
        with subprocess.Popen(
            [runner, "--extract-metadata-jsonl", suite], stdout=subprocess.PIPE, encoding="utf-8"
        ) as proc:
            result = audit(files, proc.stdout)
        if proc.returncode:
            parser.error(f"metadata extraction failed with exit code {proc.returncode}")
        if pinned_inputs(suite, args.pins) != (pin, files):
            parser.error("test262 inputs changed during extraction")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    summary = {
        "schema_version": "franken-engine.test262-yaml-differential-audit.v1",
        "suite_root": str(suite),
        "test262_commit": pin,
        "runner_bin": str(runner),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        **result,
    }
    if args.out_report:
        args.out_report.parent.mkdir(parents=True, exist_ok=True)
        args.out_report.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if summary["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
