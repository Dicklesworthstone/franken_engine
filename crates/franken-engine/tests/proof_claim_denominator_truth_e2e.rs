#![forbid(unsafe_code)]

//! End-to-end verification for `[RC-1210-3]` (`bd-rc-2026-12-10-epic-jjbob.5` / `.6`):
//! 1. Lean 4 theorem-count de-inflation: `scripts/run_lean_proof_check.sh` keeps full kernel
//!    axiom-closure auditing over all `.thmInfo` and `.defnInfo` entries while reporting only
//!    source-declared hand-written theorems (171 public + 1 private = 172), never inflating
//!    `theorem_count` with compiler-generated `.sizeOf_spec` / `.eq_N` / `.injEq` lemmas (581).
//! 2. Three-way benchmark denominator reconciliation: `WeightContract::embedded_v1()` validates,
//!    JSON mirrors are byte-identical, and `FE_CLAIM_010_PROMOTION_DECISION.md` distinguishes the
//!    synthetic fixture (`0.95x–1.09x`) from the historical live bundle (`0.000920x` Node /
//!    `0.000791x` Bun) and reconciles general-JS v1 weights against PLAN §14.1 extension-heavy
//!    cells.
//! 3. Zero drift across the 8 reconciled README / matrix / status / parser-gap-inventory surfaces.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use frankenengine_engine::benchmark_denominator::WeightContract;
use frankenengine_engine::parser_gap_inventory::{ParserGapRemediationStatus, ParserGapSiteId};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn strip_lean_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_string = false;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        if in_string {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if bytes[i] == b'"' {
                in_string = false;
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            out.push_str("\"\"");
            i += 1;
            continue;
        }
        let ch = src[i..].chars().next().expect("valid utf-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[test]
fn lean_proof_runner_deinflates_boilerplate_and_matches_source_theorems() {
    let root = repo_root();
    let lean_dir = root.join("proofs/lean4");
    let runner_src =
        fs::read_to_string(root.join("scripts/run_lean_proof_check.sh")).expect("read runner");

    for required_marker in [
        "private_hand_written_theorem_count",
        "kernel_thm_entries_audited",
        "compiler_generated_thm_entries_audited",
        "AUDITED_PUBLIC_THM:",
        "AUDITED_PRIVATE_THM:",
        "source_public & audited_public",
    ] {
        assert!(
            runner_src.contains(required_marker),
            "scripts/run_lean_proof_check.sh missing de-inflation marker `{required_marker}`"
        );
    }

    // 1. Always run `scripts/run_lean_proof_check.sh selftest` against a self-contained
    //    LEAN_PROOFS_DIR (works identically on remote RCH workers where `.rchignore` skips
    //    `proofs/` as well as local full checkouts).
    let tmp_lean = tempfile::tempdir().expect("create synthetic lean dir");
    fs::write(
        tmp_lean.path().join("lean-toolchain"),
        "leanprover/lean4:v4.32.2\n",
    )
    .expect("write lean-toolchain");
    fs::write(
        tmp_lean.path().join("lakefile.lean"),
        "import Lake\nopen Lake DSL\npackage «synthetic» where\n@[default_target]\nlean_lib «Alpha» where\n",
    )
    .expect("write lakefile.lean");
    fs::write(
        tmp_lean.path().join("Alpha.lean"),
        "namespace Alpha\n-- theorem commented_out : True := trivial\n/- theorem block_commented : True := trivial -/\nprivate theorem helper : True := trivial\ntheorem real_one : True := trivial\nend Alpha\n",
    )
    .expect("write Alpha.lean");
    let selftest = Command::new("bash")
        .arg(root.join("scripts/run_lean_proof_check.sh"))
        .arg("selftest")
        .env("LEAN_PROOFS_DIR", tmp_lean.path())
        .current_dir(&root)
        .output()
        .expect("run lean proof check selftest on synthetic dir");
    assert!(
        selftest.status.success(),
        "run_lean_proof_check.sh selftest failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&selftest.stdout),
        String::from_utf8_lossy(&selftest.stderr)
    );

    // Negative control: an unbuilt .lean module on disk must make target-closure fail closed.
    fs::write(
        tmp_lean.path().join("Unregistered.lean"),
        "theorem unbuilt : True := trivial\n",
    )
    .expect("write unregistered module");
    let selftest_unbuilt = Command::new("bash")
        .arg(root.join("scripts/run_lean_proof_check.sh"))
        .arg("selftest")
        .env("LEAN_PROOFS_DIR", tmp_lean.path())
        .current_dir(&root)
        .output()
        .expect("run lean proof check selftest negative control");
    assert!(
        !selftest_unbuilt.status.success(),
        "run_lean_proof_check.sh selftest must fail closed when a .lean file is not a @[default_target]"
    );

    // 2. On full checkouts (where `.rchignore` has not excluded `proofs/lean4/`), also audit
    //    the real 9-module Lean corpus directly and verify exact 171 public + 1 private count.
    if lean_dir.join("FleetConvergenceTheorem.lean").is_file() {
        let lakefile =
            fs::read_to_string(lean_dir.join("lakefile.lean")).expect("read lakefile.lean");
        let mut default_modules = Vec::new();
        let mut lines = lakefile.lines();
        while let Some(line) = lines.next() {
            if line.trim() == "@[default_target]"
                && let Some(next_line) = lines.next()
                && let Some(rest) = next_line.trim().strip_prefix("lean_lib ")
            {
                let name = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .trim_matches(['«', '»']);
                if !name.is_empty() {
                    default_modules.push(name.to_string());
                }
            }
        }
        assert_eq!(
            default_modules.len(),
            9,
            "expected all 9 @[default_target] Lean modules, found: {default_modules:?}"
        );

        let mut public_count = 0usize;
        let mut private_count = 0usize;
        for module in &default_modules {
            let source = fs::read_to_string(lean_dir.join(format!("{module}.lean")))
                .expect("read lean module source");
            let clean = strip_lean_comments_and_strings(&source);
            for line in clean.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("theorem ") || trimmed.starts_with("lemma ") {
                    public_count += 1;
                } else if trimmed.starts_with("private theorem ")
                    || trimmed.starts_with("private lemma ")
                {
                    private_count += 1;
                }
            }
        }
        assert_eq!(
            public_count, 171,
            "hand-written public Lean theorem count must stay exact (not inflated to 581)"
        );
        assert_eq!(
            private_count, 1,
            "expected 1 private hand-written Lean helper theorem (filter_length_add_not)"
        );
    }
}

#[test]
fn benchmark_denominator_three_way_reconciliation_and_mirror_parity() {
    let root = repo_root();

    // 1. Embedded contract validates cleanly (6 classes, 20 workloads, weights sum to 1.0).
    let contract =
        WeightContract::embedded_v1().expect("embedded v1 weight contract must validate");
    assert_eq!(contract.workload_classes.len(), 6);
    let total_members: usize = contract
        .workload_classes
        .iter()
        .map(|class| class.member_workload_ids.len())
        .sum();
    assert_eq!(total_members, 20);

    // 2. Both mirror JSON pairs are byte-identical.
    let root_weights = fs::read_to_string(root.join("docs/benchmark_denominator_weights_v1.json"))
        .expect("read root weights");
    let crate_weights = fs::read_to_string(
        root.join("crates/franken-engine/docs/benchmark_denominator_weights_v1.json"),
    )
    .expect("read crate weights");
    assert_eq!(
        root_weights, crate_weights,
        "root and crate copies of benchmark_denominator_weights_v1.json must remain byte-identical"
    );
    let weights_json: serde_json::Value =
        serde_json::from_str(&root_weights).expect("parse benchmark_denominator_weights_v1.json");
    assert!(
        weights_json["plan_section_14_scope"]["reconciliation_note"]
            .as_str()
            .is_some_and(|note| note.contains("Section 14.1")),
        "benchmark_denominator_weights_v1.json must explicitly state its PLAN Section 14.1 scope relation"
    );

    let root_matrix = fs::read_to_string(root.join("docs/claim_to_proof_matrix_v1.json"))
        .expect("read root matrix json");
    let crate_matrix =
        fs::read_to_string(root.join("crates/franken-engine/docs/claim_to_proof_matrix_v1.json"))
            .expect("read crate matrix json");
    assert_eq!(
        root_matrix, crate_matrix,
        "root and crate copies of claim_to_proof_matrix_v1.json must remain byte-identical"
    );

    // 3. FE_CLAIM_010_PROMOTION_DECISION.md must not mislabel the synthetic fixture as measured.
    let decision_doc =
        fs::read_to_string(root.join("docs/operator-gates/FE_CLAIM_010_PROMOTION_DECISION.md"))
            .expect("read FE_CLAIM_010_PROMOTION_DECISION.md");
    assert!(
        !decision_doc
            .contains("The only measured cross-runtime throughput evidence in tree is the"),
        "FE_CLAIM_010_PROMOTION_DECISION.md must not call the tests/fixtures JSON measured throughput evidence"
    );
    assert!(
        decision_doc.contains("0.000920x") && decision_doc.contains("0.000791x"),
        "FE_CLAIM_010_PROMOTION_DECISION.md must cite the historical June 2026 live bundle honestly"
    );
    assert!(
        decision_doc.contains("Extension-Heavy Benchmark Suite v1.0")
            && decision_doc.contains("boot-storm"),
        "FE_CLAIM_010_PROMOTION_DECISION.md must reconcile general-JS v1 weights against PLAN §14.1"
    );
}

#[test]
fn readme_matrix_and_parser_gap_inventory_have_zero_rc_1210_3_drifts() {
    let root = repo_root();

    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    for forbidden in [
        "rewriting one entry invalidates every downstream `prev_hash`",
        "finds zero of six qualifying proof bundles. The default Lean build omits capability-algebra targets",
        "`ssr` and `hydration` remain unsupported and return exit 25",
        "`aara_resource_consumer` budget decrement, and runtime `ifc.check_flow` remain separate",
        "The current distribution workflow publishes prebuilt binaries for **Linux x86_64** and **macOS Apple Silicon (arm64)**;",
    ] {
        assert!(
            !readme.contains(forbidden),
            "README.md still contains reverted drift phrase: {forbidden}"
        );
    }
    assert!(readme.contains("171 public + 1 private = 172 hand-written theorems"));
    assert!(readme.contains("**Windows x86_64**"));
    assert!(readme.contains("build_react_ssr"));
    assert!(readme.contains("build_react_hydration"));

    for doc_rel in [
        "docs/CLAIM_TO_PROOF_MATRIX_V1.md",
        "docs/claim_to_proof_matrix_v1.json",
        "docs/operator-gates/FE_CLAIM_016_021_PROMOTION_DECISION.md",
    ] {
        let body = fs::read_to_string(root.join(doc_rel)).expect("read proof doc");
        assert!(
            !body.contains("581 verified theorems")
                && !body.contains("581 kernel-verified theorems"),
            "{doc_rel} must not report 581 compiler-inflated entries as hand-written theorems"
        );
        assert!(
            body.contains("171") && body.contains("172") && body.contains("581"),
            "{doc_rel} must transparently state 171 public + 1 private = 172 hand-written theorems across 581 audited kernel entries"
        );
    }

    let claim_011_doc = fs::read_to_string(root.join("docs/FE_CLAIM_011_IMPLEMENTATION_STATUS.md"))
        .expect("read FE_CLAIM_011_IMPLEMENTATION_STATUS.md");
    assert!(
        claim_011_doc.contains("**Owning bead:** `bd-0lim8`"),
        "FE_CLAIM_011_IMPLEMENTATION_STATUS.md must list live owning bead bd-0lim8"
    );
    assert!(
        !claim_011_doc.contains(".github/workflows/"),
        "FE_CLAIM_011_IMPLEMENTATION_STATUS.md must reference /dsr or direct harness scripts, never GitHub Actions"
    );

    // Every resolved parser-gap site must use historical tense, never "still lowers".
    for site in ParserGapSiteId::ALL {
        if site.remediation_status() == ParserGapRemediationStatus::Resolved {
            assert!(
                !site.observed_fallback_behavior().contains("still lowers"),
                "resolved parser-gap site `{}` still claims present-tense placeholder lowering: {}",
                site.as_str(),
                site.observed_fallback_behavior()
            );
        }
    }
    let core_inventory =
        fs::read_to_string(root.join("crates/franken-core/src/parser_gap_inventory.rs"))
            .expect("read franken-core parser_gap_inventory.rs");
    assert!(
        !core_inventory.contains("still lowers comparisons"),
        "franken-core/src/parser_gap_inventory.rs still contains stale present-tense placeholder text"
    );
}
