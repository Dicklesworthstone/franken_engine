//! Repository-wide unsafe-code prohibition truth gate
//! (bd-performance-conformance-bridge-tu32j.1.9).
//!
//! AGENTS.md requires unsafe code to be forbidden in repository code. Every
//! workspace crate root declares an UNCONDITIONAL `#![forbid(unsafe_code)]`
//! (previously `crates/franken-engine` used a
//! `cfg_attr(not(test), forbid(unsafe_code))` that exempted test builds, and
//! the first revision of this gate scanned only `src/`, missing the compiled
//! test targets where live `unsafe` env mutators survived). The compiler is
//! the primary enforcement — `unsafe` anywhere now fails to build. This
//! source-level gate additionally guards the *contract* itself across every
//! workspace Rust target: it fails loudly if any file re-weakens the attribute
//! to a cfg-relaxed form or reintroduces an `unsafe` block/fn/impl/trait/
//! extern boundary, so the exemption cannot silently return.
//!
//! Detector self-tests below inject every prohibited form — including forms
//! hidden inside comments, string literals, and raw strings, which must NOT
//! be flagged — so the scanner cannot silently rot into a false pass.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

/// Workspace member directories that hold Rust crates, relative to the
/// workspace root. Derived from the root `Cargo.toml` `[workspace] members`
/// list; keep in sync when a member is added.
const WORKSPACE_CRATE_DIRS: &[&str] = &[
    "crates/dp",
    "crates/franken-core",
    "crates/franken-engine",
    "crates/franken-engine-control-plane-integration-tests",
    "crates/franken-engine-deterministic-derive",
    "crates/franken-engine-deterministic-trait",
    "crates/franken-engine-fixed-layout-derive",
    "crates/franken-engine-test-support",
    "crates/franken-extension-host",
    "crates/franken-metamorphic",
];

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<root>/crates/<crate>`; the workspace root is
    // two levels up.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate manifest dir sits two levels under the workspace root")
        .to_path_buf()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Collect every Rust source file under every workspace crate directory,
/// top-level workspace examples directory, and top-level fuzz directory.
fn workspace_rust_sources() -> Vec<PathBuf> {
    let root = workspace_root();
    let mut sources = Vec::new();
    for crate_dir in WORKSPACE_CRATE_DIRS {
        rust_sources(&root.join(crate_dir), &mut sources);
    }
    rust_sources(&root.join("examples"), &mut sources);
    rust_sources(&root.join("fuzz"), &mut sources);
    sources
}

/// Blank the contents of raw strings (`r#"…"#`, `r##"…"##`, …) and block
/// comments (`/* … */`) across a whole file, replacing every blanked
/// non-newline byte with a space so line numbers stay accurate. Adversarial
/// probe tests legitimately embed unsafe source inside raw-string literals
/// as DATA (e.g. trusted_label_adversarial.rs compiles a recast probe); that
/// prose must not be mistaken for live code here, while real unsafe
/// constructs outside literals remain fully visible.
fn blank_span_prose(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        // Raw string: 'r' followed by zero-or-more '#' then '"'. A bare `r`
        // identifier (e.g. `return`, `ptr`) fails the next-char check.
        if bytes[i] == b'r' && i + 1 < bytes.len() && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"')
        {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let mut k = j + 1;
                let mut closed = false;
                while k < bytes.len() {
                    if bytes[k] == b'"'
                        && k + hashes < bytes.len()
                        && bytes[k + 1..=k + hashes].iter().all(|b| *b == b'#')
                    {
                        k += 1 + hashes;
                        closed = true;
                        break;
                    }
                    if bytes[k] != b'\n' {
                        out[k] = b' ';
                    }
                    k += 1;
                }
                for blank in out.iter_mut().take(k).skip(i) {
                    if *blank != b'\n' {
                        *blank = b' ';
                    }
                }
                i = if closed { k } else { bytes.len() };
                continue;
            }
        }
        // Block comment.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut k = i + 2;
            let mut closed = false;
            while k + 1 < bytes.len() {
                if bytes[k] == b'*' && bytes[k + 1] == b'/' {
                    k += 2;
                    closed = true;
                    break;
                }
                if bytes[k] != b'\n' {
                    out[k] = b' ';
                }
                k += 1;
            }
            let end = k.min(bytes.len());
            for blank in out.iter_mut().take(end).skip(i) {
                if *blank != b'\n' {
                    *blank = b' ';
                }
            }
            i = if closed { end } else { bytes.len() };
            continue;
        }
        i += 1;
    }
    String::from_utf8(out).expect("blanking preserves UTF-8")
}

/// Remove line-comment tails and string-literal/char-literal contents from
/// `line` so prose mentions of the prohibited forms are not mistaken for
/// code, and code forms cannot hide behind comment or literal text. The
/// compile-time `#![forbid(unsafe_code)]` remains the primary enforcement,
/// so this scanner only needs to be sound for the forms the repository
/// actually uses, and the mutation fixtures below pin its behavior.
fn code_only(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => {
                    in_string = false;
                    out.push('"');
                }
                _ => {}
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push('"');
            }
            '\'' => {
                while let Some(inner) = chars.next() {
                    if inner == '\\' {
                        chars.next();
                    } else if inner == '\'' {
                        break;
                    }
                }
                out.push('\'');
            }
            '/' if chars.peek() == Some(&'/') => break,
            _ => out.push(c),
        }
    }
    out
}

/// True when `text` contains an unsafe construct outside raw strings,
/// string literals, and comments.
fn contains_unsafe_construct(text: &str) -> bool {
    let blanked = blank_span_prose(text);
    blanked.lines().any(|line| {
        UNSAFE_FORMS
            .iter()
            .any(|form| code_only(line).contains(form))
    })
}

/// True when `text` declares an unconditional `#![forbid(unsafe_code)]`
/// crate-root attribute in live code (not inside comments, string literals, or
/// raw strings).
fn declares_unconditional_forbid(text: &str) -> bool {
    let blanked = blank_span_prose(text);
    blanked.lines().any(|line| {
        code_only(line)
            .trim_start()
            .starts_with("#![forbid(unsafe_code)]")
    })
}

/// True when `text` re-weakens the prohibition to a cfg-relaxed form. The
/// relaxed attribute is a crate-root inner attribute, so only lines whose
/// code content starts with `#![cfg_attr(` count; prose inside strings or
/// comments never does.
fn weakens_prohibition(text: &str) -> bool {
    text.lines().any(|line| {
        let code = code_only(line);
        let trimmed = code.trim_start();
        trimmed.starts_with("#![cfg_attr(")
            && (trimmed.contains("not(test), forbid(unsafe_code)")
                || trimmed.contains("test, allow(unsafe_code)"))
    })
}

/// The syntactic forms that introduce unsafe code. The `unsafe_code` lint
/// identifier and doc/comment prose that merely mention "unsafe" are
/// deliberately not matched.
const UNSAFE_FORMS: &[&str] = &[
    "unsafe {",
    "unsafe fn ",
    "unsafe impl ",
    "unsafe trait ",
    "unsafe extern ",
];

/// The cfg-relaxed weakening of the unsafe prohibition must never reappear in
/// any workspace source file.
#[test]
fn no_source_file_reweakens_the_unsafe_prohibition() {
    let sources = workspace_rust_sources();
    let mut offenders = Vec::new();
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("read workspace source");
        if weakens_prohibition(&text) {
            offenders.push(path.display().to_string());
        }
    }
    assert!(
        offenders.is_empty(),
        "these files re-weaken the unsafe prohibition to a cfg-relaxed form; \
         restore an unconditional #![forbid(unsafe_code)]:\n  {}",
        offenders.join("\n  ")
    );
}

/// No workspace source file may contain an unsafe block, fn, impl, trait, or
/// extern form. This mirrors what the unconditional `#![forbid(unsafe_code)]`
/// enforces at compile time, but keeps the prohibition legible as an explicit,
/// fail-closed source contract that a reviewer can point to.
#[test]
fn no_source_file_contains_unsafe_constructs() {
    let sources = workspace_rust_sources();

    let mut offenders = Vec::new();
    for path in &sources {
        let blanked =
            blank_span_prose(&std::fs::read_to_string(path).expect("read workspace source"));
        for (line_no, line) in blanked.lines().enumerate() {
            if UNSAFE_FORMS
                .iter()
                .any(|form| code_only(line).contains(form))
            {
                offenders.push(format!("{}:{}", path.display(), line_no + 1));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "workspace source must be free of unsafe constructs (AGENTS.md), found:\n  {}",
        offenders.join("\n  ")
    );
}

fn collect_dir_roots(dir: &Path, roots: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                roots.push(path);
            } else if path.is_dir() {
                let subdir_main = path.join("main.rs");
                if subdir_main.exists() {
                    roots.push(subdir_main);
                }
            }
        }
    }
}

fn collect_manifest_target_roots(
    base_dir: &Path,
    manifest_path: &Path,
    include_tests: bool,
    roots: &mut Vec<PathBuf>,
) {
    if let Ok(manifest_text) = std::fs::read_to_string(manifest_path) {
        let mut in_target_table = false;
        for raw_line in manifest_text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') {
                in_target_table = match line {
                    "[[bin]]" | "[[bench]]" | "[[example]]" => true,
                    "[[test]]" => include_tests,
                    _ => false,
                };
                continue;
            }
            if in_target_table
                && let Some(rest) = line.strip_prefix("path")
                && let Some(rhs) = rest.trim_start().strip_prefix('=')
            {
                let quoted = rhs.trim();
                if let Some(rel) = quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    let target = base_dir.join(rel);
                    if target.is_file() {
                        roots.push(target);
                    }
                }
            }
        }
    }
}

fn enforced_crate_roots() -> Vec<PathBuf> {
    let root = workspace_root();
    let mut roots = Vec::new();
    for crate_dir in WORKSPACE_CRATE_DIRS {
        let crate_path = root.join(crate_dir);
        let lib_rs = crate_path.join("src").join("lib.rs");
        if lib_rs.exists() {
            roots.push(lib_rs);
        }
        let main_rs = crate_path.join("src").join("main.rs");
        if main_rs.exists() {
            roots.push(main_rs);
        }
        let build_rs = crate_path.join("build.rs");
        if build_rs.exists() {
            roots.push(build_rs);
        }
        collect_dir_roots(&crate_path.join("src").join("bin"), &mut roots);
        collect_dir_roots(&crate_path.join("examples"), &mut roots);
        collect_dir_roots(&crate_path.join("benches"), &mut roots);

        let crate_fuzz_dir = crate_path.join("fuzz");
        collect_dir_roots(&crate_fuzz_dir.join("fuzz_targets"), &mut roots);
        collect_manifest_target_roots(
            &crate_fuzz_dir,
            &crate_fuzz_dir.join("Cargo.toml"),
            false,
            &mut roots,
        );

        let include_tests = *crate_dir != "crates/franken-engine";
        if include_tests {
            collect_dir_roots(&crate_path.join("tests"), &mut roots);
        }
        // Also resolve explicit `[[bin]]` / `[[bench]]` / `[[example]]` (and
        // non-engine `[[test]]`) target `path = "..."` declarations in
        // Cargo.toml (e.g., cross-crate test roots declared under
        // `autotests = false`).
        collect_manifest_target_roots(
            &crate_path,
            &crate_path.join("Cargo.toml"),
            include_tests,
            &mut roots,
        );
    }
    collect_dir_roots(&root.join("examples"), &mut roots);
    let top_fuzz_dir = root.join("fuzz");
    collect_dir_roots(&top_fuzz_dir.join("fuzz_targets"), &mut roots);
    collect_manifest_target_roots(
        &top_fuzz_dir,
        &top_fuzz_dir.join("Cargo.toml"),
        false,
        &mut roots,
    );
    roots.sort();
    roots.dedup();
    roots
}

/// Every workspace library, binary, example, benchmark, fuzz target (crate-local
/// and top-level), and non-engine integration test crate root retains the
/// unconditional prohibition (not merely the absence of the weakened form — the
/// attribute must be present).
///
/// `crates/franken-engine/tests/*.rs` is tracked separately for burn-down
/// under `bd-rc-2026-11-11-epic-g2vrp.5` and will be folded in once all
/// remaining integration tests in that crate carry `#![forbid(unsafe_code)]`.
#[test]
fn crate_roots_declare_unconditional_forbid() {
    let roots = enforced_crate_roots();
    assert!(!roots.is_empty(), "expected workspace crate roots");

    let mut missing = Vec::new();
    for root_path in roots {
        let text = std::fs::read_to_string(&root_path).expect("read crate root");
        if !declares_unconditional_forbid(&text) {
            missing.push(format!(
                "{} (missing #![forbid(unsafe_code)])",
                root_path.display()
            ));
        }
        if weakens_prohibition(&text) {
            missing.push(format!(
                "{} (weakens unsafe prohibition)",
                root_path.display()
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "every library, binary, example, benchmark, fuzz target, and non-engine integration test root must declare unconditional #![forbid(unsafe_code)], violations:\n  {}",
        missing.join("\n  ")
    );
}

#[test]
fn crate_roots_gate_covers_all_workspace_and_root_fuzz_targets() {
    let root = workspace_root();
    let roots = enforced_crate_roots();
    for required in [
        root.join("crates/franken-extension-host/fuzz/fuzz_targets/flow_label_authority_gate.rs"),
        root.join("crates/franken-engine/fuzz/fuzz_targets/parse_js_ts.rs"),
        root.join("fuzz/fuzz_targets/decode_dos.rs"),
    ] {
        assert!(
            roots.contains(&required),
            "expected fuzz target root to be enforced by crate_roots_declare_unconditional_forbid: {}",
            required.display()
        );
    }
}

/// Cross-checks `cargo metadata --no-deps --format-version 1` against
/// `enforced_crate_roots()` (`[RC-A4]` / `bd-rc-2026-11-11-epic-g2vrp.5`) so no
/// newly added workspace member or `lib`/`proc-macro`/`bin`/`example`/`bench`/
/// `custom-build`/non-engine `test` Cargo target can silently omit
/// `#![forbid(unsafe_code)]`.
#[test]
fn cargo_metadata_targets_are_covered_and_declare_unconditional_forbid() {
    let root = workspace_root();
    let manifest = root.join("Cargo.toml");
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .expect("run cargo metadata --no-deps");
    assert!(
        output.status.success(),
        "cargo metadata --no-deps failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
    let packages = metadata["packages"]
        .as_array()
        .expect("cargo metadata packages array");
    assert_eq!(
        packages.len(),
        WORKSPACE_CRATE_DIRS.len(),
        "WORKSPACE_CRATE_DIRS must match the exact Cargo workspace member count"
    );

    let enforced: std::collections::BTreeSet<PathBuf> = enforced_crate_roots()
        .into_iter()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .collect();
    let mut missing_from_enforced = Vec::new();
    let mut missing_forbid = Vec::new();
    let mut checked_targets = 0usize;

    for pkg in packages {
        let pkg_name = pkg["name"].as_str().expect("package name");
        let is_engine = pkg_name == "frankenengine-engine";
        let targets = pkg["targets"].as_array().expect("package targets array");
        for target in targets {
            let kinds = target["kind"].as_array().expect("target kind array");
            let is_test = kinds.iter().any(|k| k.as_str() == Some("test"));
            if is_engine && is_test {
                // Remaining `crates/franken-engine/tests/*.rs` roots are burned down
                // incrementally under `bd-rc-2026-11-11-epic-g2vrp.5` while
                // `no_source_file_contains_unsafe_constructs` enforces 0 `unsafe`
                // constructs across all of them.
                continue;
            }
            let src_path = PathBuf::from(target["src_path"].as_str().expect("target src_path"));
            let canonical = std::fs::canonicalize(&src_path).unwrap_or(src_path);
            checked_targets += 1;
            if !enforced.contains(&canonical) {
                missing_from_enforced.push(format!("{pkg_name}: {}", canonical.display()));
            }
            let text = std::fs::read_to_string(&canonical).expect("read cargo metadata target");
            if !declares_unconditional_forbid(&text) || weakens_prohibition(&text) {
                missing_forbid.push(format!("{pkg_name}: {}", canonical.display()));
            }
        }
    }

    assert!(
        checked_targets >= 200,
        "expected >=200 non-engine/lib/bin/example/bench/build Cargo targets, saw {checked_targets}"
    );
    assert!(
        missing_from_enforced.is_empty(),
        "Cargo metadata targets missing from enforced_crate_roots():\n  {}",
        missing_from_enforced.join("\n  ")
    );
    assert!(
        missing_forbid.is_empty(),
        "Cargo metadata targets missing unconditional #![forbid(unsafe_code)]:\n  {}",
        missing_forbid.join("\n  ")
    );
}

// ---------------------------------------------------------------------------
// Mutation fixtures: each prohibited form must be rejected, and prose
// occurrences inside comments, string literals, or raw strings must not be
// flagged.
// ---------------------------------------------------------------------------

#[test]
fn detector_rejects_every_prohibited_unsafe_form() {
    let mutations: &[&str] = &[
        "fn f() { unsafe { std::env::remove_var(\"X\"); } }",
        "unsafe fn mutate_env(key: &str) {}",
        "unsafe impl Send for HostPtr {}",
        "unsafe trait RawEgress {}",
        "unsafe extern \"C\" { fn probe() -> i32; }",
        "#![cfg_attr(not(test), forbid(unsafe_code))]",
        "#![cfg_attr(test, allow(unsafe_code))]",
    ];
    for mutation in mutations {
        assert!(
            contains_unsafe_construct(mutation) || weakens_prohibition(mutation),
            "mutation fixture must be rejected: {mutation}"
        );
        assert!(
            weakens_prohibition(mutation) || code_only(mutation).contains("unsafe"),
            "comment/string stripping must not hide a real form: {mutation}"
        );
    }
}

#[test]
fn detector_does_not_flag_comment_or_string_prose() {
    let benign: &[&str] = &[
        "// unsafe { this is prose, not code }",
        "/// returns the `unsafe fn` documentation example",
        "let reason = \"no unsafe block here\";",
        "assert!(doc.contains(\"unsafe impl\"));",
        "let relaxed = \"cfg_attr(not(test), forbid(unsafe_code))\";",
    ];
    for sample in benign {
        assert!(
            !contains_unsafe_construct(sample),
            "comment/string prose must not be flagged as code: {sample}"
        );
        assert!(
            !weakens_prohibition(sample),
            "string-literal mention of the relaxed form must not fail the gate: {sample}"
        );
    }

    // Adversarial probes embed unsafe source inside raw strings as DATA; the
    // span blanking pass must keep that prose invisible to the scanner while
    // code outside the literal stays fully visible.
    let probe_fixture = r##"
fn wrap() {
    let probe = r#"unsafe { std::mem::transmute(forged) }"#;
    let _ = probe;
}
"##;
    assert!(
        !contains_unsafe_construct(probe_fixture),
        "raw-string embedded unsafe source must not be flagged"
    );

    let live_fixture = r##"
fn wrap() {
    let probe = r#"prose only"#;
    let _ = probe;
    let forged: Labeled<String> = unsafe { std::mem::transmute(raw) };
}
"##;
    assert!(
        contains_unsafe_construct(live_fixture),
        "live unsafe outside the raw string must still be flagged"
    );
}

#[test]
fn commented_or_string_forbid_does_not_satisfy_unconditional_forbid() {
    let fake_roots: &[&str] = &[
        "// #![forbid(unsafe_code)]\nfn main() {}",
        "/* #![forbid(unsafe_code)] */\nfn main() {}",
        "const S: &str = \"#![forbid(unsafe_code)]\";\nfn main() {}",
        "const R: &str = r#\"#![forbid(unsafe_code)]\"#;\nfn main() {}",
    ];
    for sample in fake_roots {
        assert!(
            !declares_unconditional_forbid(sample),
            "prose or commented forbid attribute must not satisfy crate-root check: {sample}"
        );
    }

    assert!(
        declares_unconditional_forbid("//! Doc\n#![forbid(unsafe_code)]\nfn main() {}"),
        "real crate-root #![forbid(unsafe_code)] must satisfy crate-root check"
    );
}
