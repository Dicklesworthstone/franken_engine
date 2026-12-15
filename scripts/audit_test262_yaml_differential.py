#!/usr/bin/env python3
"""Differential YAML 1.2 frontmatter audit: FrankenEngine Rust parser vs Python pyyaml
across 100% of pinned tc39/test262 `.js` files (`bd-rc-2026-12-14-bridge-kbhh6.8`).

Invokes `<franken_test262_runner> --extract-metadata-jsonl <suite_root>` and compares
every non-fixture test's `flags`, `features`, `includes`, `negative_phase`, and
`negative_type` against `yaml.safe_load`. Exits non-zero on ANY discrepancy or parse error.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
import yaml

FM_RE = re.compile(r"/\*---(.*?)---\*/", re.DOTALL)


def norm_list(val) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        return sorted(str(x).strip() for x in val if str(x).strip())
    return [str(val).strip()]


def parse_with_pyyaml(path: pathlib.Path) -> dict:
    raw = path.read_text(encoding="utf-8", errors="replace")
    m = FM_RE.search(raw)
    if not m:
        return {"parse_error": "missing frontmatter"}
    doc = yaml.safe_load(m.group(1)) or {}
    if not isinstance(doc, dict):
        return {"parse_error": f"non-mapping frontmatter: {type(doc).__name__}"}
    neg = doc.get("negative")
    neg_phase = str(neg.get("phase")).strip() if isinstance(neg, dict) and neg.get("phase") is not None else None
    neg_type = str(neg.get("type")).strip() if isinstance(neg, dict) and neg.get("type") is not None else None
    return {
        "flags": norm_list(doc.get("flags")),
        "features": norm_list(doc.get("features")),
        "includes": norm_list(doc.get("includes")),
        "negative_phase": neg_phase,
        "negative_type": neg_type,
        "parse_error": None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="47k+ Test262 YAML differential audit (Rust vs pyyaml)")
    parser.add_argument("--runner-bin", required=True, type=pathlib.Path)
    parser.add_argument("--suite-root", required=True, type=pathlib.Path)
    parser.add_argument("--out-report", type=pathlib.Path)
    args = parser.parse_args()

    t0 = time.monotonic()
    test_root = args.suite_root / "test" if (args.suite_root / "test").is_dir() else args.suite_root

    proc = subprocess.run(
        [str(args.runner_bin), "--extract-metadata-jsonl", str(args.suite_root)],
        capture_output=True,
        text=True,
        check=True,
    )

    total = 0
    rust_parse_errors = []
    pyyaml_parse_errors = []
    discrepancies = []

    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        test_id = rec["test_id"]
        total += 1
        if rec.get("parse_error"):
            rust_parse_errors.append({"test_id": test_id, "error": rec["parse_error"]})
            continue
        py = parse_with_pyyaml(test_root / test_id)
        if py.get("parse_error"):
            pyyaml_parse_errors.append({"test_id": test_id, "error": py["parse_error"]})
            continue

        rust_norm = {
            "flags": sorted(rec.get("flags") or []),
            "features": sorted(rec.get("features") or []),
            "includes": sorted(rec.get("includes") or []),
            "negative_phase": rec.get("negative_phase"),
            "negative_type": rec.get("negative_type"),
        }
        py_norm = {k: py[k] for k in rust_norm}
        if rust_norm != py_norm:
            discrepancies.append({
                "test_id": test_id,
                "rust": rust_norm,
                "pyyaml": py_norm,
            })

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    summary = {
        "schema_version": "franken-engine.test262-yaml-differential-audit.v1",
        "suite_root": str(args.suite_root),
        "runner_bin": str(args.runner_bin),
        "total_files_audited": total,
        "rust_parse_error_count": len(rust_parse_errors),
        "pyyaml_parse_error_count": len(pyyaml_parse_errors),
        "discrepancy_count": len(discrepancies),
        "elapsed_ms": elapsed_ms,
        "verdict": "PASS" if (total > 0 and not rust_parse_errors and not pyyaml_parse_errors and not discrepancies) else "FAIL",
        "sample_rust_parse_errors": rust_parse_errors[:20],
        "sample_discrepancies": discrepancies[:20],
    }
    if args.out_report:
        args.out_report.parent.mkdir(parents=True, exist_ok=True)
        args.out_report.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if summary["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
