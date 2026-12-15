#!/usr/bin/env python3
"""Build an audited ES2020-only normative Test262 manifest & YAML corpus audit
from a pinned local tc39/test262 checkout (bd-rc-2026-12-14-bridge-kbhh6.7).

Uses PyYAML (`yaml.safe_load`) across 100% of test files to:
  1. Audit every frontmatter block across the entire suite (reporting parse errors).
  2. Filter out non-ES2020 directories (`annexB/`, `intl402/`, `staging/`, `proposals/`,
     `built-ins/Temporal/`, `built-ins/ShadowRealm/`, `built-ins/FinalizationRegistry/`,
     `built-ins/WeakRef/`, `built-ins/AggregateError/`, `built-ins/DisposableStack/`,
     `built-ins/AsyncDisposableStack/`, `built-ins/Iterator/`) AND post-ES2020 frontmatter
     `features:` tags.
  3. Emit a deterministic, content-addressed JSON manifest (`test262_es2020_normative_manifest_v1.json`)
     with exact inclusion/exclusion category counts and SHA-256 hash of the sorted test list.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

# Canonical post-ES2020 tc39/test262 feature tags (ES2021+ and stage-3 proposals).
POST_ES2020_FEATURES = frozenset({
    # ES2021
    "String.prototype.replaceAll",
    "Promise.any",
    "AggregateError",
    "WeakRef",
    "FinalizationRegistry",
    "logical-assignment-operators",
    "numeric-separator-literal",
    # ES2022
    "top-level-await",
    "class-fields-public",
    "class-fields-private",
    "class-fields-private-in",
    "class-methods-private",
    "class-static-fields-public",
    "class-static-fields-private",
    "class-static-methods-private",
    "class-static-block",
    "regexp-match-indices",
    "Array.prototype.at",
    "String.prototype.at",
    "TypedArray.prototype.at",
    "Object.hasOwn",
    "error-cause",
    "arbitrary-module-namespace-names",
    # ES2023
    "array-find-from-last",
    "hashbang",
    "symbols-as-weakmap-keys",
    "change-array-by-copy",
    # ES2024+
    "regexp-v-flag",
    "array-grouping",
    "Promise.withResolvers",
    "Atomics.waitAsync",
    "resizable-arraybuffer",
    "arraybuffer-transfer",
    "well-formed-unicode-strings",
    "String.prototype.isWellFormed",
    "String.prototype.toWellFormed",
    # ES2025+ / Stage 3 / Proposals
    "Temporal",
    "ShadowRealm",
    "decorators",
    "explicit-resource-management",
    "import-assertions",
    "import-attributes",
    "json-modules",
    "iterator-helpers",
    "set-methods",
    "Float16Array",
    "Math.f16round",
    "Array.fromAsync",
    "Promise.try",
    "RegExp.escape",
    "regexp-duplicate-named-groups",
    "regexp-modifiers",
    "uint8array-base64",
    "source-phase-imports",
    "defer-import-eval",
    "Atomics.pause",
    "Error.isError",
    "Math.sumPrecise",
    "Intl.DurationFormat",
    "Intl.Segmenter",
    "Intl.DisplayNames",
    "Intl.ListFormat",
    "Intl.Locale",
    "Intl.DateTimeFormat-dateStyle",
    "Intl.DateTimeFormat-dayPeriod",
    "Intl.DateTimeFormat-formatRange",
    "Intl.DateTimeFormat-fractionalSecondDigits",
    "Intl.NumberFormat-unified",
    "Intl.NumberFormat-v3",
    "Intl.RelativeTimeFormat",
    "Intl.Locale-info",
    "Intl.Era-monthcode",
    "Intl.LocaleMatcher",
    "json-parse-with-source",
    "tail-call-optimization",
    "legacy-regexp",
    "caller",
})

EXCLUDED_DIR_PREFIXES = (
    ("annexB/", "excluded_annexb"),
    ("language/annexB/", "excluded_annexb"),
    ("intl402/", "excluded_intl402"),
    ("built-ins/intl402/", "excluded_intl402"),
    ("staging/", "excluded_staging"),
    ("proposals/", "excluded_proposals"),
    ("harness/", "excluded_harness"),
    ("built-ins/Temporal/", "excluded_post_es2020_dir"),
    ("built-ins/ShadowRealm/", "excluded_post_es2020_dir"),
    ("built-ins/FinalizationRegistry/", "excluded_post_es2020_dir"),
    ("built-ins/WeakRef/", "excluded_post_es2020_dir"),
    ("built-ins/AggregateError/", "excluded_post_es2020_dir"),
    ("built-ins/DisposableStack/", "excluded_post_es2020_dir"),
    ("built-ins/AsyncDisposableStack/", "excluded_post_es2020_dir"),
    ("built-ins/SuppressedError/", "excluded_post_es2020_dir"),
    ("built-ins/Iterator/", "excluded_post_es2020_dir"),
)

FRONTMATTER_RE = re.compile(r"/\*---(.*?)---\*/", re.DOTALL)


def classify_file(rel: str, meta: dict) -> str:
    if "_FIXTURE" in rel:
        return "excluded_fixture"
    for prefix, bucket in EXCLUDED_DIR_PREFIXES:
        if rel.startswith(prefix):
            return bucket
    if not (rel.startswith("language/") or rel.startswith("built-ins/")):
        return "excluded_other_root"
    feats = meta.get("features") or []
    if isinstance(feats, str):
        feats = [feats]
    for feat in feats:
        if feat in POST_ES2020_FEATURES or str(feat).startswith("Intl.") or str(feat).startswith("Temporal"):
            return "excluded_post_es2020_feature"
    return "es2020_normative"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite-path", required=True, help="Path to local tc39/test262 checkout")
    ap.add_argument("--out", required=True, help="Output JSON manifest path")
    ap.add_argument("--max-files", type=int, default=0, help="Optional cap for testing (0=all)")
    args = ap.parse_args()

    suite = Path(args.suite_path).resolve()
    test_root = suite / "test"
    if not test_root.is_dir():
        print(f"ERROR: test262 test/ directory not found under {suite}", file=sys.stderr)
        return 2

    git_sha = "unknown"
    r = subprocess.run(["git", "-C", str(suite), "rev-parse", "HEAD"], text=True, capture_output=True)
    if r.returncode == 0:
        git_sha = r.stdout.strip()

    all_js = sorted(p for p in test_root.rglob("*.js") if p.is_file())
    if args.max_files > 0:
        all_js = all_js[: args.max_files]

    counts: collections.Counter[str] = collections.Counter()
    es2020_ids: list[str] = []
    eval_using_es2020 = 0
    yaml_errors: list[dict] = []

    for js_path in all_js:
        rel = js_path.relative_to(test_root).as_posix()
        raw = js_path.read_text(encoding="utf-8", errors="replace")
        m = FRONTMATTER_RE.search(raw)
        if m is None:
            meta = {}
            if "_FIXTURE" not in rel:
                counts["missing_frontmatter"] += 1
        else:
            try:
                loaded = yaml.safe_load(m.group(1))
                meta = loaded if isinstance(loaded, dict) else {}
            except Exception as exc:
                yaml_errors.append({"rel": rel, "error": str(exc)[:200]})
                meta = {}
        bucket = classify_file(rel, meta)
        counts[bucket] += 1
        if bucket == "es2020_normative":
            es2020_ids.append(rel)
            if "eval(" in raw or "eval (" in raw:
                eval_using_es2020 += 1

    h = hashlib.sha256()
    h.update(b"franken-engine.test262-es2020-normative-manifest.v1\n")
    for tid in es2020_ids:
        h.update(tid.encode("utf-8"))
        h.update(b"\n")

    manifest = {
        "schema_version": "franken-engine.test262-es2020-normative-manifest.v1",
        "source_repo": "tc39/test262",
        "test262_commit": git_sha,
        "total_suite_js_files": len(all_js),
        "es2020_normative_count": len(es2020_ids),
        "es2020_eval_using_count": eval_using_es2020,
        "pyyaml_parse_error_count": len(yaml_errors),
        "pyyaml_parse_errors_sample": yaml_errors[:10],
        "classification_counts": dict(sorted(counts.items())),
        "excluded_post_es2020_feature_tags": sorted(POST_ES2020_FEATURES),
        "test_ids_sha256": h.hexdigest(),
        "test_ids": es2020_ids,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    summary = {k: v for k, v in manifest.items() if k != "test_ids" and k != "excluded_post_es2020_feature_tags"}
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
