#![forbid(unsafe_code)]

//! `[RC-F3][TEST]` (`bd-rc-2026-11-11-epic-g2vrp.24`) AC1b:
//! Workspace-wide `#[ignore]` gate across `crates/`.
//!
//! Enforces two invariants without weakening or faking checks:
//! 1. Zero bare `#[ignore]` attributes anywhere in `crates/` (every entry must
//!    carry a non-empty rationale string `#[ignore = "..."]`).
//! 2. Zero ignored JS/TS/runtime/security regression tests anywhere in `crates/`:
//!    every remaining `#[ignore = "..."]` attribute in `crates/` must belong to
//!    the exact audited set of non-regression manual benchmarks, golden
//!    regenerators, retained-env harnesses, or multi-OS remote cluster probes.
//!    Adding any new `#[ignore]` anywhere in `crates/` — or leaving a stale
//!    allowlist entry behind after removing an old one — fails this gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundIgnore {
    rel_path: String,
    line: usize,
    raw_attr: String,
    has_rationale: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovedNonRegressionKind {
    ManualReleaseBenchmark,
    ManualGoldenOrFixtureHelper,
    RetainedEnvArtifactHarness,
    RemoteMultiOsClusterProbe,
}

/// Exact audited inventory of non-regression `#[ignore = "..."]` utilities in
/// `crates/`. Zero regression tests are permitted here.
const AUDITED_NON_REGRESSION_IGNORES: &[(&str, usize, ApprovedNonRegressionKind)] = &[
    // Manual release-mode microbenchmarks / scaling probes (7)
    (
        "crates/franken-core/src/js_string/search/tests.rs",
        1,
        ApprovedNonRegressionKind::ManualReleaseBenchmark,
    ),
    (
        "crates/franken-core/tests/js_string_hotpath_bench.rs",
        2,
        ApprovedNonRegressionKind::ManualReleaseBenchmark,
    ),
    (
        "crates/franken-core/tests/ordered_map_cursor_integrity.rs",
        1,
        ApprovedNonRegressionKind::ManualReleaseBenchmark,
    ),
    (
        "crates/franken-engine/src/baseline_interpreter/array_generic/mutation.rs",
        1,
        ApprovedNonRegressionKind::ManualReleaseBenchmark,
    ),
    (
        "crates/franken-engine/src/baseline_interpreter/bigint_ops.rs",
        1,
        ApprovedNonRegressionKind::ManualReleaseBenchmark,
    ),
    (
        "crates/franken-engine/src/ir_contract/canonical/tests.rs",
        1,
        ApprovedNonRegressionKind::ManualReleaseBenchmark,
    ),
    // Manual golden/fixture/snapshot bless helpers (5 across 3 files)
    (
        "crates/franken-engine/tests/corpus_promotion_integration.rs",
        1,
        ApprovedNonRegressionKind::ManualGoldenOrFixtureHelper,
    ),
    (
        "crates/franken-engine/tests/insta_spike_demo.rs",
        3,
        ApprovedNonRegressionKind::ManualGoldenOrFixtureHelper,
    ),
    (
        "crates/franken-engine/tests/parser_phase0_semantic_fixtures.rs",
        1,
        ApprovedNonRegressionKind::ManualGoldenOrFixtureHelper,
    ),
    // Explicit retained FLEET_TRUST_STATE_E2E_ROOT artifact harnesses (4)
    (
        "crates/franken-engine/src/fleet_immune_protocol.rs",
        4,
        ApprovedNonRegressionKind::RetainedEnvArtifactHarness,
    ),
    // Remote provisioned macOS/Windows/Linux multi-OS worker test (1)
    (
        "crates/franken-engine/tests/cross_platform_reproducibility_integration.rs",
        1,
        ApprovedNonRegressionKind::RemoteMultiOsClusterProbe,
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Lexically scan Rust source for outer/inner `#[ignore...]` attributes while
/// accurately skipping line comments (`//`), nested block comments (`/* ... */`),
/// string literals (`"..."`), raw string literals (`r#"..."#`), byte strings,
/// and char literals so comments/test-fixture strings never trigger false positives.
fn scan_rust_ignore_attributes(rel_path: &str, src: &str) -> Vec<FoundIgnore> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut found = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string / raw byte string / raw C string: r#"..."#, br#"..."#, cr#"..."#
        if let Some((next_i, added_lines)) = try_skip_raw_string(bytes, i) {
            i = next_i;
            line += added_lines;
            continue;
        }
        // Normal string / byte string / C string literal
        if b == b'"' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"') {
            if b != b'"' {
                i += 1;
            }
            i += 1;
            while i < len {
                match bytes[i] {
                    b'\\' => {
                        i += 1;
                        if i < len {
                            if bytes[i] == b'\n' {
                                line += 1;
                            }
                            i += 1;
                        }
                    }
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\n' => {
                        line += 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            continue;
        }
        // Char or byte literal (avoid confusing Rust lifetimes `'a` / `'static`)
        if b == b'\'' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'\'') {
            let start = if b == b'b' { i + 1 } else { i };
            if start + 2 < len && bytes[start + 1] == b'\\' {
                let mut k = start + 2;
                while k < len && bytes[k] != b'\'' && bytes[k] != b'\n' {
                    if bytes[k] == b'\\' {
                        k += 2;
                    } else {
                        k += 1;
                    }
                }
                if k < len && bytes[k] == b'\'' {
                    i = k + 1;
                    continue;
                }
            } else if start + 2 < len && bytes[start + 2] == b'\'' {
                i = start + 3;
                continue;
            }
            i += 1;
            continue;
        }
        // Attribute start `#` followed by optional whitespace/! and `[`
        if b == b'#' {
            let attr_line = line;
            let attr_start = i;
            let mut k = i + 1;
            while k < len && bytes[k].is_ascii_whitespace() {
                if bytes[k] == b'\n' {
                    line += 1;
                }
                k += 1;
            }
            if k < len && bytes[k] == b'!' {
                k += 1;
                while k < len && bytes[k].is_ascii_whitespace() {
                    if bytes[k] == b'\n' {
                        line += 1;
                    }
                    k += 1;
                }
            }
            if k < len && bytes[k] == b'[' {
                let bracket_start = k + 1;
                let mut depth = 1usize;
                k += 1;
                while k < len && depth > 0 {
                    if bytes[k] == b'\n' {
                        line += 1;
                        k += 1;
                    } else if bytes[k] == b'"' {
                        k += 1;
                        while k < len {
                            if bytes[k] == b'\\' {
                                k += 2;
                            } else if bytes[k] == b'"' {
                                k += 1;
                                break;
                            } else {
                                if bytes[k] == b'\n' {
                                    line += 1;
                                }
                                k += 1;
                            }
                        }
                    } else if bytes[k] == b'[' {
                        depth += 1;
                        k += 1;
                    } else if bytes[k] == b']' {
                        depth -= 1;
                        k += 1;
                    } else {
                        k += 1;
                    }
                }
                let inner = src[bracket_start..k.saturating_sub(1)].trim();
                if is_ignore_attr(inner) {
                    let has_rationale = inner.contains('=');
                    found.push(FoundIgnore {
                        rel_path: rel_path.to_string(),
                        line: attr_line,
                        raw_attr: src[attr_start..k].to_string(),
                        has_rationale,
                    });
                }
                i = k;
                continue;
            }
        }
        i += 1;
    }

    found
}

fn try_skip_raw_string(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let len = bytes.len();
    let r_pos = if bytes[i] == b'r' {
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            return None;
        }
        i
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            return None;
        }
        i + 1
    } else {
        return None;
    };

    let mut k = r_pos + 1;
    let mut hashes = 0usize;
    while k < len && bytes[k] == b'#' {
        hashes += 1;
        k += 1;
    }
    if k >= len || bytes[k] != b'"' {
        return None;
    }
    k += 1;
    let mut added_lines = 0usize;
    while k < len {
        if bytes[k] == b'\n' {
            added_lines += 1;
            k += 1;
        } else if bytes[k] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && k + 1 + matched < len && bytes[k + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some((k + 1 + hashes, added_lines));
            }
            k += 1;
        } else {
            k += 1;
        }
    }
    Some((len, added_lines))
}

fn is_ignore_attr(inner: &str) -> bool {
    let head = inner.split('=').next().unwrap_or("").trim();
    let head_no_ws: String = head.chars().filter(|c| !c.is_whitespace()).collect();
    head_no_ws == "ignore"
        || head_no_ws == "core::prelude::v1::ignore"
        || head_no_ws == "std::prelude::v1::ignore"
}

#[test]
fn zero_unapproved_or_regression_ignored_tests_in_crates_g2vrp_24() {
    let root = repo_root();
    let crates_dir = root.join("crates");
    let mut rs_files = Vec::new();
    collect_rs_files(&crates_dir, &mut rs_files);
    assert!(
        rs_files.len() > 100,
        "expected full workspace crates/ scan, found only {} files",
        rs_files.len()
    );

    let mut observed_by_file: BTreeMap<String, Vec<FoundIgnore>> = BTreeMap::new();
    let mut bare_ignores = Vec::new();
    for file in &rs_files {
        let rel = file
            .strip_prefix(&root)
            .expect("strip repo root")
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(file)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", file.display()));
        let hits = scan_rust_ignore_attributes(&rel, &content);
        if !hits.is_empty() {
            for hit in &hits {
                if !hit.has_rationale {
                    bare_ignores.push(format!("{}:{}: {}", hit.rel_path, hit.line, hit.raw_attr));
                }
            }
            observed_by_file.insert(rel, hits);
        }
    }

    assert!(
        bare_ignores.is_empty(),
        "bare #[ignore] attributes without rationale are forbidden:\n{}",
        bare_ignores.join("\n")
    );

    let expected_by_file: BTreeMap<String, (usize, ApprovedNonRegressionKind)> =
        AUDITED_NON_REGRESSION_IGNORES
            .iter()
            .map(|&(path, count, kind)| (path.to_string(), (count, kind)))
            .collect();

    let mut unapproved = Vec::new();
    for (path, hits) in &observed_by_file {
        match expected_by_file.get(path) {
            None => {
                for hit in hits {
                    unapproved.push(format!(
                        "UNAPPROVED #[ignore] in {}:{}: {}",
                        hit.rel_path, hit.line, hit.raw_attr
                    ));
                }
            }
            Some(&(expected_count, _kind)) => {
                if hits.len() != expected_count {
                    unapproved.push(format!(
                        "COUNT MISMATCH in {path}: expected {expected_count} audited non-regression ignore(s), found {}",
                        hits.len()
                    ));
                }
            }
        }
    }

    let observed_paths: BTreeSet<&String> = observed_by_file.keys().collect();
    let mut stale_entries = Vec::new();
    for path in expected_by_file.keys() {
        if !observed_paths.contains(path) {
            stale_entries.push(format!("STALE allowlist entry (remove it): {path}"));
        }
    }

    assert!(
        unapproved.is_empty() && stale_entries.is_empty(),
        "zero_ignored_tests_gate violation:\n{}\n{}",
        unapproved.join("\n"),
        stale_entries.join("\n")
    );
}

#[test]
fn zero_ignored_tests_gate_scanner_catches_synthetic_ignores_and_skips_comments_strings() {
    let synthetic = r###"
// #[ignore] in a line comment must not trigger
/* #[ignore = "in block comment"] /* nested #[ignore] */ */
const RAW: &str = r#"#[ignore] inside raw string"#;
const NORM: &str = "#[ignore = \"inside normal string\"]";

#[test]
#[ignore]
fn bare_ignored_test() {}

#[test]
# [ ignore = "broken regression" ]
fn rationale_ignored_test() {}

#[test]
#[core::prelude::v1::ignore = "qualified"]
fn qualified_ignored_test() {}
"###;

    let hits = scan_rust_ignore_attributes("synthetic.rs", synthetic);
    assert_eq!(
        hits.len(),
        3,
        "expected exactly 3 real ignores, got: {hits:?}"
    );
    assert!(!hits[0].has_rationale);
    assert!(hits[1].has_rationale);
    assert!(hits[2].has_rationale);
}
