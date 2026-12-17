#![forbid(unsafe_code)]

//! Test262 Real Conformance Harness
//!
//! Bead: bd-24pou - implements actual Test262 test suite integration.
//!
//! This module provides integration with the official tc39/test262 test suite,
//! replacing the fake fixture-only approach with real differential testing.
//!
//! Workflow:
//! 1. Download Test262 suite from tc39/test262 at pinned commit
//! 2. Parse .js test files and extract metadata
//! 3. Filter tests based on ES2020 profile (include/exclude patterns)
//! 4. Convert to case vectors for franken_test262_runner
//! 5. Execute via existing Test262 gate infrastructure

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ast::ParseGoal;
use crate::test262_release_gate::{ProfileDecision, Test262PinSet, Test262Profile};
use serde::{Deserialize, Serialize};

// Keep the v1 host prelude byte-for-byte for reading previously generated vectors.
const HOST_262_PRELUDE_V1: &str = r#"var $262 = {
  global: globalThis,
  createRealm: function() {
    throw new Test262Error("Host $262.createRealm requires isolated realm support");
  },
  detachArrayBuffer: function(buf) {
    if (buf && typeof ArrayBuffer !== "undefined" && typeof ArrayBuffer.prototype.transfer === "function") {
      ArrayBuffer.prototype.transfer.call(buf);
      return;
    }
    throw new TypeError("$262.detachArrayBuffer requires an ArrayBuffer");
  },
  gc: function() {},
  evalScript: function(code) { return (0, eval)(String(code)); }
};
"#;
const LEGACY_ASYNC_DONE_PRELUDE: &str = r#"var __franken_t262_done = { called: 0, error: undefined };
function $DONE(err) {
  __franken_t262_done.called += 1;
  if (err) {
    __franken_t262_done.error = err;
    if (err instanceof Error) {
      throw err;
    }
    throw new Test262Error("Async test failed: " + String(err));
  }
  if (__franken_t262_done.called > 1) {
    throw new Test262Error("$DONE called more than once");
  }
}
"#;

/// Recover the async flag omitted by older generators. Only their exact callback
/// immediately after the host prelude identifies an async vector. Preserve any
/// strict directive, includes and test source, including their line endings.
pub fn restore_legacy_async_source(source: &mut String) -> bool {
    let body = source.strip_prefix("\"use strict\";\n").unwrap_or(source);
    let Some(helpers_and_test) = body.strip_prefix(HOST_262_PRELUDE_V1) else {
        return false;
    };
    if !helpers_and_test.starts_with(LEGACY_ASYNC_DONE_PRELUDE) {
        return false;
    }
    let start = source.len() - helpers_and_test.len();
    source.replace_range(start..start + LEGACY_ASYNC_DONE_PRELUDE.len(), "");
    true
}

/// Test262 test metadata extracted from test file frontmatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Test262TestCase {
    /// Test file path relative to Test262 repo root (e.g., "language/expressions/arrow.js")
    pub file_path: String,

    /// ES2020 specification clause reference
    pub es_clause: String,

    /// Test description from frontmatter
    pub description: String,

    /// Complete original file, including comments, BOM and line endings.
    pub source: String,

    /// Expected test outcome
    pub expected_outcome: Test262ExpectedOutcome,

    /// Test features required (from frontmatter)
    pub features: Vec<String>,

    /// Test flags (from frontmatter)
    pub flags: Vec<String>,

    /// Test includes (harness files required)
    pub includes: Vec<String>,

    /// Negative test details if applicable
    pub negative: Option<Test262Negative>,
}

/// Expected outcome for a Test262 test case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Test262ExpectedOutcome {
    /// Test should execute successfully and produce some result
    Pass,
    /// Test should throw a specific error type
    ThrowError { error_type: String },
    /// Test contains early syntax error and should not parse
    ParseError,
}

/// Negative test configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Test262Negative {
    /// Expected error phase (parse, early, runtime, etc.)
    pub phase: String,
    /// Expected error type (SyntaxError, ReferenceError, etc.)
    pub error_type: String,
}

/// Test262 case vector for franken_test262_runner execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Test262CaseVector {
    pub test_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<Test262Variant>,
    pub es2020_clause: String,
    pub source: String,
    /// Boundaries between independently evaluated Scripts in the serialized source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_layout: Option<Test262HarnessLayout>,
    pub expected_value: String,
    /// Require the host to observe one successful $DONE call after draining jobs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub async_test: bool,
    /// Grammar selected by the suite. Historical vectors may omit the goal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_goal: Option<ParseGoal>,
    #[serde(default)]
    pub runtime_lane: String,
    #[serde(default)]
    pub deterministic_seed: u64,
}

/// Execution mode chosen from frontmatter. An unsuffixed ID alone cannot
/// distinguish onlyStrict, noStrict, raw and module inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Test262Variant {
    Strict,
    NonStrict,
    Raw,
    Module,
}

const STRICT_DIRECTIVE: &str = "\"use strict\";\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Test262HarnessScript {
    pub name: String,
    /// UTF-8 bytes of the original Script, excluding the generated newline separator.
    pub byte_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Test262HarnessLayout {
    pub strict_prefix: bool,
    pub scripts: Vec<Test262HarnessScript>,
}

pub struct Test262ExecutionSources<'a> {
    pub setup: Vec<(&'a str, &'a str)>,
    pub test: Cow<'a, str>,
}

impl Test262HarnessLayout {
    /// Recover exact Script sources without searching for delimiters in JavaScript.
    pub fn split<'a>(
        &'a self,
        source: &'a str,
    ) -> Result<Test262ExecutionSources<'a>, &'static str> {
        if self.scripts.is_empty() {
            return Err("empty harness script list");
        }
        let mut remaining = if self.strict_prefix {
            source
                .strip_prefix(STRICT_DIRECTIVE)
                .ok_or("missing strict test directive")?
        } else {
            source
        };
        let mut setup = Vec::with_capacity(self.scripts.len());
        for script in &self.scripts {
            let (body, tail) = remaining
                .split_at_checked(script.byte_len)
                .ok_or("harness script length exceeds source or splits a UTF-8 character")?;
            remaining = tail
                .strip_prefix('\n')
                .ok_or("missing harness script separator")?;
            setup.push((script.name.as_str(), body));
        }
        let test = if self.strict_prefix {
            Cow::Owned(format!("{STRICT_DIRECTIVE}{remaining}"))
        } else {
            Cow::Borrowed(remaining)
        };
        Ok(Test262ExecutionSources { setup, test })
    }
}

pub fn has_legacy_test262_prelude(source: &str) -> bool {
    source
        .strip_prefix(STRICT_DIRECTIVE)
        .unwrap_or(source)
        .starts_with(HOST_262_PRELUDE_V1)
}

#[derive(Default)]
struct HarnessPrelude {
    source: String,
    scripts: Vec<Test262HarnessScript>,
}

impl HarnessPrelude {
    fn push(&mut self, name: &str, source: &str) {
        self.scripts.push(Test262HarnessScript {
            name: name.to_owned(),
            byte_len: source.len(),
        });
        self.source.push_str(source);
        self.source.push('\n');
    }

    fn layout(&self, strict_prefix: bool) -> Option<Test262HarnessLayout> {
        (!self.scripts.is_empty()).then(|| Test262HarnessLayout {
            strict_prefix,
            scripts: self.scripts.clone(),
        })
    }
}

/// Test262 suite integration manager.
pub struct Test262Harness {
    /// Path to Test262 repository clone
    test262_path: PathBuf,
    /// Pinned commit configuration
    pins: Test262PinSet,
    /// Test selection profile
    profile: Test262Profile,
}

impl Test262Harness {
    /// Create new harness with Test262 repo path and configuration.
    pub fn new(test262_path: PathBuf, pins: Test262PinSet, profile: Test262Profile) -> Self {
        Self {
            test262_path,
            pins,
            profile,
        }
    }

    /// Download Test262 suite to specified path if not already present.
    pub fn ensure_test262_suite(&self) -> Result<(), Test262HarnessError> {
        self.ensure_suite_from("https://github.com/tc39/test262.git")
    }

    fn ensure_suite_from(&self, remote: &str) -> Result<(), Test262HarnessError> {
        if self.test262_path.exists() {
            return self.verify_commit(&self.test262_path);
        }
        // Fetch the pin itself: a shallow clone of the default branch normally
        // does not contain the historical commit that the harness needs.
        let pin = &self.pins.test262_commit;
        if pin.len() != 40 || !pin.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Test262HarnessError::GitError(
                "expected a full commit SHA".into(),
            ));
        }
        let parent = self
            .test262_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let io_error = |e: std::io::Error| Test262HarnessError::IoError(e.to_string());
        fs::create_dir_all(parent).map_err(io_error)?;
        let stage = tempfile::Builder::new()
            .prefix(".test262-")
            .tempdir_in(parent)
            .map_err(io_error)?;
        for args in [
            &["init", "--quiet"][..],
            &["remote", "add", "origin", remote],
            &["fetch", "--no-tags", "--depth=1", "origin", pin],
            &["checkout", "--quiet", "--detach", pin],
        ] {
            let result = Command::new("git")
                .env(
                    "GIT_HTTP_USER_AGENT",
                    "franken_engine-agent (+https://github.com/Dicklesworthstone/franken_engine)",
                )
                .args(args)
                .current_dir(stage.path())
                .output()
                .map_err(|error| Test262HarnessError::GitError(error.to_string()))?;
            if !result.status.success() {
                return Err(Test262HarnessError::GitError(format!(
                    "git {} failed: {}",
                    args[0],
                    String::from_utf8_lossy(&result.stderr)
                )));
            }
        }
        self.verify_commit(stage.path())?;
        // Publish only a complete checkout. Concurrent initializers can reuse
        // a winning checkout after verifying it against this caller's pin.
        match fs::rename(stage.path(), &self.test262_path) {
            Ok(()) => Ok(()),
            Err(_) if self.test262_path.exists() => self.verify_commit(&self.test262_path),
            Err(error) => Err(io_error(error)),
        }
    }

    /// Extract all Test262 test cases matching the profile.
    pub fn extract_test_cases(&self) -> Result<Vec<Test262TestCase>, Test262HarnessError> {
        self.extract_selected_cases(None, None)
    }

    /// Apply the path-sorted file cap before expanding variants. A one-case
    /// replay still verifies the pin, but only parses its selected input.
    pub fn extract_selected_cases(
        &self,
        limit: Option<usize>,
        test_id: Option<&str>,
    ) -> Result<Vec<Test262TestCase>, Test262HarnessError> {
        self.ensure_test262_suite()?;
        self.read_selected_cases(&self.test262_path.join("test"), limit, test_id)
    }

    fn read_selected_cases(
        &self,
        root: &Path,
        limit: Option<usize>,
        test_id: Option<&str>,
    ) -> Result<Vec<Test262TestCase>, Test262HarnessError> {
        let mut paths = Vec::new();
        self.walk_test_directory(root, root, &mut paths)?;
        paths.sort_unstable();
        if let Some(limit) = limit {
            paths.truncate(limit);
        }
        if let Some(id) = test_id {
            let file = id.strip_suffix("#strict").unwrap_or(id);
            paths.retain(|path| path == file);
        }
        paths
            .into_iter()
            .map(|name| self.parse_test_file(&root.join(&name), name))
            .collect()
    }

    /// Convert Test262 test cases to case vectors for franken_test262_runner.
    ///
    /// Per the official Test262 runner specification, non-`raw`, non-`module`
    /// tests without `onlyStrict` or `noStrict` execute in BOTH sloppy mode and
    /// `"use strict"` mode (`#strict` vector suffix).
    pub fn generate_case_vectors(
        &self,
        test_cases: &[Test262TestCase],
    ) -> Result<Vec<Test262CaseVector>, Test262HarnessError> {
        let mut vectors = Vec::with_capacity(test_cases.len() * 2);
        self.visit_case_vectors(test_cases, |_, vector| {
            vectors.push(vector);
            Ok(())
        })?;
        Ok(vectors)
    }

    /// Visit each expanded variant in runner order. Keep the helper snapshot
    /// shared across the selection without retaining prior expanded sources.
    pub fn visit_case_vectors(
        &self,
        test_cases: &[Test262TestCase],
        mut visit: impl FnMut(usize, Test262CaseVector) -> Result<(), Test262HarnessError>,
    ) -> Result<usize, Test262HarnessError> {
        let mut helpers = BTreeMap::new();
        let mut count = 0;
        for test in test_cases {
            let prelude = self.build_harness_prelude(test, &mut helpers)?;
            for vector in self.test_case_to_vectors(test, &prelude) {
                visit(count, vector)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Generate JSONL without retaining the expanded sources of earlier cases.
    pub fn generate_case_vectors_file(
        &self,
        test_cases: &[Test262TestCase],
        output_path: &Path,
    ) -> Result<usize, Test262HarnessError> {
        write_vector_file(output_path, |writer| {
            self.visit_case_vectors(test_cases, |index, vector| {
                write_vector(writer, index, &vector)
            })
        })
    }

    /// Write case vectors to JSONL file for franken_test262_runner.
    pub fn write_case_vectors(
        &self,
        case_vectors: &[Test262CaseVector],
        output_path: &Path,
    ) -> Result<(), Test262HarnessError> {
        write_vector_file(output_path, |writer| {
            for (index, vector) in case_vectors.iter().enumerate() {
                write_vector(writer, index, vector)?;
            }
            Ok(())
        })
    }

    /// HEAD alone does not establish a denominator. A sparse checkout can
    /// have a clean status and still be missing most of the selected tests.
    fn verify_commit(&self, checkout: &Path) -> Result<(), Test262HarnessError> {
        if !checkout.join(".git").is_dir() {
            return Err(Test262HarnessError::GitError(
                "expected a standalone Test262 checkout".into(),
            ));
        }
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .args([
                    "--no-optional-locks",
                    "--git-dir=.git",
                    "-c",
                    "core.fsmonitor=false",
                ])
                .env("GIT_NO_REPLACE_OBJECTS", "1")
                .args(args)
                .current_dir(checkout)
                .output()
                .map_err(|e| Test262HarnessError::GitError(e.to_string()))?;
            if !output.status.success() {
                return Err(Test262HarnessError::GitError(format!(
                    "git {} failed: {}",
                    args[0],
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            Ok(output.stdout)
        };
        let head = git(&["rev-parse", "--verify", "HEAD^{commit}"])?;
        let current_commit = String::from_utf8_lossy(&head).trim().to_string();
        if current_commit != self.pins.test262_commit {
            return Err(Test262HarnessError::CommitMismatch {
                expected: self.pins.test262_commit.clone(),
                actual: current_commit,
            });
        }

        let index = git(&["ls-files", "-v", "-z", "--", "test", "harness"])?;
        if index.is_empty()
            || index
                .split(|&byte| byte == 0)
                .any(|entry| !entry.is_empty() && !entry.starts_with(b"H "))
        {
            return Err(Test262HarnessError::GitError(
                "sparse or hidden Test262 inputs, use a full checkout".into(),
            ));
        }
        let changes = git(&[
            "status",
            "--porcelain",
            "--ignored",
            "--untracked-files=all",
            "--",
            "test",
            "harness",
        ])?;
        if !changes.is_empty() {
            return Err(Test262HarnessError::GitError(format!(
                "modified or extra Test262 inputs: {}",
                String::from_utf8_lossy(&changes)
                    .lines()
                    .next()
                    .unwrap_or_default()
            )));
        }
        Ok(())
    }

    /// Enumerate profile paths without interpreting unselected source.
    fn walk_test_directory(
        &self,
        test_root: &Path,
        dir: &Path,
        paths: &mut Vec<String>,
    ) -> Result<(), Test262HarnessError> {
        let entries = fs::read_dir(dir).map_err(|e| Test262HarnessError::IoError(e.to_string()))?;

        for entry in entries {
            let entry = entry.map_err(|e| Test262HarnessError::IoError(e.to_string()))?;
            let path = entry.path();

            if path.is_dir() {
                // Recurse into subdirectories
                self.walk_test_directory(test_root, &path, paths)?;
            } else if path.extension().and_then(|s| s.to_str()) == Some("js") {
                let relative_path = path
                    .strip_prefix(test_root)
                    .ok()
                    .and_then(Path::to_str)
                    .ok_or_else(|| Test262HarnessError::PathError(path.display().to_string()))?
                    .replace(std::path::MAIN_SEPARATOR, "/");
                if path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().contains("_FIXTURE"))
                    || self.profile.classify(&relative_path) != ProfileDecision::Included
                {
                    continue;
                }
                paths.push(relative_path);
            }
        }

        Ok(())
    }

    /// Parse a single Test262 `.js` file into metadata (`flags`, `features`,
    /// `includes`, `negative`, `es_clause`, `description`) without requiring a
    /// full harness checkout or profile filter (`bd-rc-2026-12-14-bridge-kbhh6.7`).
    pub fn parse_test_file_standalone(
        file_path: &Path,
        relative_path: String,
    ) -> Result<Test262TestCase, Test262HarnessError> {
        Self::parse_test_file_with_esid(file_path, relative_path).map(|(case, _)| case)
    }

    /// Include the declared `esid` in metadata exports. The execution clause
    /// falls back to older edition IDs, so it cannot identify a missing esid.
    pub fn parse_test_file_with_esid(
        file_path: &Path,
        relative_path: String,
    ) -> Result<(Test262TestCase, Option<String>), Test262HarnessError> {
        let harness = Self {
            test262_path: PathBuf::new(),
            pins: Test262PinSet {
                schema_version: String::new(),
                source_repo: String::new(),
                es_profile: String::new(),
                test262_commit: String::new(),
            },
            profile: Test262Profile {
                schema_version: String::new(),
                profile_name: String::new(),
                es_profile: String::new(),
                includes: Vec::new(),
                excludes: Vec::new(),
            },
        };
        harness.read_test_file(file_path, relative_path)
    }

    /// Parse a single Test262 .js test file.
    fn parse_test_file(
        &self,
        file_path: &Path,
        relative_path: String,
    ) -> Result<Test262TestCase, Test262HarnessError> {
        self.read_test_file(file_path, relative_path)
            .map(|(case, _)| case)
    }

    fn read_test_file(
        &self,
        file_path: &Path,
        relative_path: String,
    ) -> Result<(Test262TestCase, Option<String>), Test262HarnessError> {
        let content = fs::read_to_string(file_path)
            .map_err(|e| Test262HarnessError::IoError(format!("{relative_path}: {e}")))?;
        let (frontmatter, _) = self
            .split_frontmatter(&content)
            .map_err(|e| Test262HarnessError::ParseError(format!("{relative_path}: {e}")))?;
        let mut metadata = self
            .parse_frontmatter(&frontmatter)
            .map_err(|e| Test262HarnessError::ParseError(format!("{relative_path}: {e}")))?;

        let flags = self.parse_list_field(&metadata, "flags");
        let case = Test262TestCase {
            file_path: relative_path,
            es_clause: metadata
                .get("esid")
                .or_else(|| metadata.get("es6id"))
                .or_else(|| metadata.get("es5id"))
                .cloned()
                .unwrap_or_else(|| "unknown".to_string()),
            description: metadata.get("description").cloned().unwrap_or_default(),
            source: content,
            expected_outcome: self.determine_expected_outcome(&metadata),
            features: self.parse_list_field(&metadata, "features"),
            flags,
            includes: self.parse_list_field(&metadata, "includes"),
            negative: self.parse_negative_field(&metadata),
        };
        Ok((case, metadata.remove("esid")))
    }

    /// Split Test262 file into frontmatter and source code.
    ///
    /// Strips any leading UTF-8 BOM, bounds the original header size and
    /// normalizes CRLF and bare CR only inside the YAML frontmatter.
    fn split_frontmatter(&self, content: &str) -> Result<(String, String), Test262HarnessError> {
        const OPEN: &str = "/*---";
        const CLOSE: &str = "---*/";
        const MAX_FRONTMATTER_BYTES: usize = 64 * 1024;

        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let open_offset = content.find(OPEN).ok_or_else(|| {
            Test262HarnessError::ParseError("Missing Test262 frontmatter".to_string())
        })?;

        let after_open = &content[open_offset + OPEN.len()..];
        let close_offset = after_open
            .find(CLOSE)
            .ok_or_else(|| Test262HarnessError::ParseError("Malformed frontmatter".to_string()))?;

        let raw_frontmatter = &after_open[..close_offset];
        if raw_frontmatter.len() > MAX_FRONTMATTER_BYTES {
            return Err(Test262HarnessError::ParseError(format!(
                "Test262 frontmatter exceeds {MAX_FRONTMATTER_BYTES}-byte bound ({} bytes)",
                raw_frontmatter.len()
            )));
        }

        // A CR-only header otherwise collapses to one field and silently
        // loses includes, flags and negative expectations. Never normalize
        // the program itself: Function.prototype.toString observes its bytes.
        let frontmatter = if raw_frontmatter.contains('\r') {
            raw_frontmatter.replace("\r\n", "\n").replace('\r', "\n")
        } else {
            raw_frontmatter.to_owned()
        };
        // Preserve raw test source verbatim (do not mutate `\r\n` inside `raw` tests).
        let source = after_open[close_offset + CLOSE.len()..].to_string();

        Ok((frontmatter, source))
    }

    /// Bounded, lossless Test262 YAML frontmatter parser (`tu32j.13.1`).
    ///
    /// Rejects duplicate keys (top-level and nested), YAML anchors/aliases
    /// (`&` / `*`), explicit tags (`!`), merge keys (`<<:`), excessive line
    /// count/indentation depth, malformed quoted strings/flow collections,
    /// malformed `negative:` descriptors, and unknown or conflicting
    /// execution-affecting `flags`.
    fn parse_frontmatter(
        &self,
        frontmatter: &str,
    ) -> Result<BTreeMap<String, String>, Test262HarnessError> {
        const MAX_LINES: usize = 1024;
        const MAX_INDENT_SPACES: usize = 32;

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum BlockScalarMode {
            Folded,
            Literal,
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum BlockChomp {
            Clip,
            Strip,
            Keep,
        }

        #[derive(Clone, Copy)]
        struct BlockScalarState {
            mode: BlockScalarMode,
            chomp: BlockChomp,
            min_indent: Option<usize>,
        }

        fn strip_unquoted_comment(
            input: &str,
            flow_continuation: bool,
            plain_continuation: bool,
        ) -> Result<&str, Test262HarnessError> {
            let mut in_single = false;
            let mut in_double = false;
            let mut escaped = false;
            let mut scalar_start = !plain_continuation;
            let mut flow_depth = usize::from(flow_continuation);
            let mut saw_block_key = plain_continuation;
            let bytes = input.as_bytes();
            let mut idx = 0usize;
            while idx < bytes.len() {
                let b = bytes[idx];
                if in_double {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_double = false;
                    }
                    idx += 1;
                    continue;
                }
                if in_single {
                    if b == b'\'' {
                        if bytes.get(idx + 1) == Some(&b'\'') {
                            idx += 2;
                            continue;
                        }
                        in_single = false;
                    }
                    idx += 1;
                    continue;
                }
                match b {
                    b'"' | b'\'' if scalar_start => {
                        in_double = b == b'"';
                        in_single = b == b'\'';
                        scalar_start = false;
                    }
                    b'[' | b'{' if scalar_start => flow_depth += 1,
                    b']' | b'}' if flow_depth > 0 => {
                        flow_depth -= 1;
                        scalar_start = false;
                    }
                    b',' if flow_depth > 0 => scalar_start = true,
                    b':' if (flow_depth > 0 || !saw_block_key)
                        && bytes.get(idx + 1).is_none_or(u8::is_ascii_whitespace) =>
                    {
                        scalar_start = true;
                        saw_block_key = true;
                    }
                    b'-' if idx == 0 && bytes.get(1).is_some_and(u8::is_ascii_whitespace) => {}
                    b'#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => {
                        return Ok(input[..idx].trim_end());
                    }
                    b if b.is_ascii_whitespace() => {}
                    _ => scalar_start = false,
                }
                idx += 1;
            }
            if in_single || in_double {
                return Err(Test262HarnessError::ParseError(
                    "unterminated quoted string in Test262 YAML frontmatter".to_string(),
                ));
            }
            Ok(input.trim_end())
        }

        fn reject_yaml_hazards(value: &str) -> Result<(), Test262HarnessError> {
            let trimmed = value.trim();
            if trimmed.starts_with('&') || trimmed.starts_with('*') {
                return Err(Test262HarnessError::ParseError(format!(
                    "YAML anchors and aliases are forbidden in Test262 frontmatter: `{trimmed}`"
                )));
            }
            if trimmed.starts_with('!') {
                return Err(Test262HarnessError::ParseError(format!(
                    "YAML explicit tags are forbidden in Test262 frontmatter: `{trimmed}`"
                )));
            }
            Ok(())
        }

        fn unquote_yaml_scalar(raw: &str) -> Result<String, Test262HarnessError> {
            let trimmed = raw.trim();
            reject_yaml_hazards(trimmed)?;
            if trimmed.starts_with('"') {
                if trimmed.len() < 2 || !trimmed.ends_with('"') {
                    return Err(Test262HarnessError::ParseError(
                        "unterminated double-quoted scalar in frontmatter".to_string(),
                    ));
                }
                let inner = &trimmed[1..trimmed.len() - 1];
                let mut out = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        match chars.next() {
                            Some('0') => out.push('\0'),
                            Some('a') => out.push('\x07'),
                            Some('b') => out.push('\x08'),
                            Some('t') | Some('\t') => out.push('\t'),
                            Some('n') => out.push('\n'),
                            Some('v') => out.push('\x0B'),
                            Some('f') => out.push('\x0C'),
                            Some('r') => out.push('\r'),
                            Some('e') => out.push('\x1B'),
                            Some(' ') => out.push(' '),
                            Some('"') => out.push('"'),
                            Some('/') => out.push('/'),
                            Some('\\') => out.push('\\'),
                            Some('N') => out.push('\u{0085}'),
                            Some('_') => out.push('\u{00A0}'),
                            Some('L') => out.push('\u{2028}'),
                            Some('P') => out.push('\u{2029}'),
                            Some('x') => {
                                let hex: String = chars.by_ref().take(2).collect();
                                if hex.len() != 2 {
                                    return Err(Test262HarnessError::ParseError(
                                        "truncated \\x escape in frontmatter scalar".to_string(),
                                    ));
                                }
                                let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                    Test262HarnessError::ParseError(format!(
                                        "invalid \\x{hex} escape in frontmatter scalar"
                                    ))
                                })?;
                                let decoded = char::from_u32(code).ok_or_else(|| {
                                    Test262HarnessError::ParseError(format!(
                                        "invalid Unicode scalar \\x{hex} in frontmatter"
                                    ))
                                })?;
                                out.push(decoded);
                            }
                            Some('u') => {
                                let hex: String = chars.by_ref().take(4).collect();
                                if hex.len() != 4 {
                                    return Err(Test262HarnessError::ParseError(
                                        "truncated \\u escape in frontmatter scalar".to_string(),
                                    ));
                                }
                                let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                    Test262HarnessError::ParseError(format!(
                                        "invalid \\u{hex} escape in frontmatter scalar"
                                    ))
                                })?;
                                let decoded = char::from_u32(code).ok_or_else(|| {
                                    Test262HarnessError::ParseError(format!(
                                        "invalid Unicode scalar \\u{hex} in frontmatter"
                                    ))
                                })?;
                                out.push(decoded);
                            }
                            Some('U') => {
                                let hex: String = chars.by_ref().take(8).collect();
                                if hex.len() != 8 {
                                    return Err(Test262HarnessError::ParseError(
                                        "truncated \\U escape in frontmatter scalar".to_string(),
                                    ));
                                }
                                let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                    Test262HarnessError::ParseError(format!(
                                        "invalid \\U{hex} escape in frontmatter scalar"
                                    ))
                                })?;
                                let decoded = char::from_u32(code).ok_or_else(|| {
                                    Test262HarnessError::ParseError(format!(
                                        "invalid Unicode scalar \\U{hex} in frontmatter"
                                    ))
                                })?;
                                out.push(decoded);
                            }
                            Some(other) => {
                                out.push('\\');
                                out.push(other);
                            }
                            None => {
                                return Err(Test262HarnessError::ParseError(
                                    "trailing backslash escape in frontmatter scalar".to_string(),
                                ));
                            }
                        }
                    } else {
                        out.push(ch);
                    }
                }
                Ok(out)
            } else if trimmed.starts_with('\'') {
                if trimmed.len() < 2 || !trimmed.ends_with('\'') {
                    return Err(Test262HarnessError::ParseError(
                        "unterminated single-quoted scalar in frontmatter".to_string(),
                    ));
                }
                Ok(trimmed[1..trimmed.len() - 1].replace("''", "'"))
            } else {
                Ok(trimmed.to_string())
            }
        }

        fn split_key_value(line: &str) -> Result<Option<(&str, &str)>, Test262HarnessError> {
            let mut in_single = false;
            let mut in_double = false;
            let mut escaped = false;
            let bytes = line.as_bytes();
            let mut idx = 0usize;
            while idx < bytes.len() {
                let b = bytes[idx];
                if in_double {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_double = false;
                    }
                    idx += 1;
                    continue;
                }
                if in_single {
                    if b == b'\'' {
                        if bytes.get(idx + 1) == Some(&b'\'') {
                            idx += 2;
                            continue;
                        }
                        in_single = false;
                    }
                    idx += 1;
                    continue;
                }
                match b {
                    b'"' if idx == 0 => in_double = true,
                    b'\'' if idx == 0 => in_single = true,
                    b':' if idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace() => {
                        return Ok(Some((line[..idx].trim(), line[idx + 1..].trim())));
                    }
                    _ => {}
                }
                idx += 1;
            }
            if in_single || in_double {
                return Err(Test262HarnessError::ParseError(
                    "unterminated quoted key in Test262 frontmatter".to_string(),
                ));
            }
            Ok(None)
        }

        fn split_flow_items(inner: &str) -> Result<Vec<String>, Test262HarnessError> {
            let mut items = Vec::new();
            let mut current = String::new();
            let mut in_single = false;
            let mut in_double = false;
            let mut escaped = false;
            let mut depth = 0usize;
            let mut scalar_start = true;
            let mut chars = inner.chars().peekable();
            while let Some(ch) = chars.next() {
                if in_double {
                    current.push(ch);
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        in_double = false;
                    }
                    continue;
                }
                if in_single {
                    current.push(ch);
                    if ch == '\'' {
                        if chars.peek() == Some(&'\'') {
                            if let Some(next_q) = chars.next() {
                                current.push(next_q);
                            }
                            continue;
                        }
                        in_single = false;
                    }
                    continue;
                }
                match ch {
                    '"' if scalar_start => {
                        in_double = true;
                        scalar_start = false;
                        current.push(ch);
                    }
                    '\'' if scalar_start => {
                        in_single = true;
                        scalar_start = false;
                        current.push(ch);
                    }
                    '[' | '{' => {
                        depth += 1;
                        scalar_start = true;
                        if depth > 8 {
                            return Err(Test262HarnessError::ParseError(
                                "excessive YAML flow nesting in Test262 frontmatter".to_string(),
                            ));
                        }
                        current.push(ch);
                    }
                    ']' | '}' => {
                        if depth == 0 {
                            return Err(Test262HarnessError::ParseError(
                                "unbalanced closing delimiter in Test262 frontmatter".to_string(),
                            ));
                        }
                        depth -= 1;
                        scalar_start = false;
                        current.push(ch);
                    }
                    ',' if depth == 0 => {
                        let trimmed = current.trim();
                        if !trimmed.is_empty() {
                            items.push(trimmed.to_string());
                        }
                        current.clear();
                        scalar_start = true;
                    }
                    ',' | ':' if ch == ',' || chars.peek().is_some_and(|c| c.is_whitespace()) => {
                        current.push(ch);
                        scalar_start = true;
                    }
                    _ => {
                        if !ch.is_whitespace() {
                            scalar_start = false;
                        }
                        current.push(ch);
                    }
                }
            }
            if in_single || in_double || depth != 0 {
                return Err(Test262HarnessError::ParseError(
                    "unclosed YAML flow collection in Test262 frontmatter".to_string(),
                ));
            }
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                items.push(trimmed.to_string());
            }
            Ok(items)
        }

        let mut metadata: BTreeMap<String, String> = BTreeMap::new();
        let mut seen_top_keys: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut seen_negative_keys: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut current_section: Option<String> = None;
        let mut open_flow_seq: Option<(String, String)> = None;
        let mut block_scalar: Option<BlockScalarState> = None;
        let mut block_lines: Vec<String> = Vec::new();
        let mut line_count = 0usize;
        let mut root_indent = None;

        let flush_block_scalar =
            |section: &Option<String>,
             state: &mut Option<BlockScalarState>,
             lines: &mut Vec<String>,
             meta: &mut BTreeMap<String, String>| {
                if let (Some(sec), Some(bs)) = (section.as_deref(), state.take()) {
                    let mut trailing_empties = 0usize;
                    while lines.last().is_some_and(|l| l.is_empty()) {
                        lines.pop();
                        trailing_empties += 1;
                    }
                    let mut rendered = match bs.mode {
                        BlockScalarMode::Literal => lines.join("\n"),
                        BlockScalarMode::Folded => {
                            let mut out = String::new();
                            for (idx, line) in lines.iter().enumerate() {
                                if idx > 0 {
                                    if line.is_empty() || lines[idx - 1].is_empty() {
                                        out.push('\n');
                                    } else {
                                        out.push(' ');
                                    }
                                }
                                out.push_str(line);
                            }
                            out
                        }
                    };
                    match bs.chomp {
                        BlockChomp::Strip => {}
                        BlockChomp::Clip => {}
                        BlockChomp::Keep => {
                            for _ in 0..trailing_empties {
                                rendered.push('\n');
                            }
                        }
                    }
                    meta.insert(sec.to_string(), rendered);
                    lines.clear();
                }
            };

        for raw_line in frontmatter.lines() {
            line_count += 1;
            if line_count > MAX_LINES {
                return Err(Test262HarnessError::ParseError(format!(
                    "Test262 frontmatter exceeds {MAX_LINES}-line bound"
                )));
            }
            if raw_line.starts_with('\t') {
                return Err(Test262HarnessError::ParseError(
                    "tabs are forbidden for YAML indentation in Test262 frontmatter".to_string(),
                ));
            }
            let leading_spaces = raw_line.len() - raw_line.trim_start_matches(' ').len();
            let trimmed = raw_line.trim();
            if root_indent.is_none() && !trimmed.is_empty() && !trimmed.starts_with('#') {
                root_indent = Some(leading_spaces);
            }
            let base = root_indent.unwrap_or(0);
            if leading_spaces < base && !trimmed.is_empty() && !trimmed.starts_with('#') {
                return Err(Test262HarnessError::ParseError(
                    "unexpected dedent outside Test262 frontmatter mapping".to_string(),
                ));
            }
            let indent = leading_spaces.saturating_sub(base);

            if let Some(ref mut bs) = block_scalar {
                if trimmed.is_empty() {
                    block_lines.push(String::new());
                    continue;
                }
                if indent > 0 {
                    let block_indent = *bs.min_indent.get_or_insert(leading_spaces);
                    let content = if leading_spaces >= block_indent {
                        &raw_line[block_indent..]
                    } else {
                        trimmed
                    };
                    block_lines.push(content.to_string());
                    continue;
                }
                flush_block_scalar(
                    &current_section,
                    &mut block_scalar,
                    &mut block_lines,
                    &mut metadata,
                );
                current_section = None;
            }

            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if leading_spaces > MAX_INDENT_SPACES {
                return Err(Test262HarnessError::ParseError(format!(
                    "Test262 frontmatter indentation depth {leading_spaces} exceeds bound {MAX_INDENT_SPACES}"
                )));
            }

            let plain_continuation =
                indent > 0 && matches!(current_section.as_deref(), Some("description" | "info"));
            let cleaned = strip_unquoted_comment(
                raw_line.trim_start(),
                open_flow_seq.is_some(),
                plain_continuation,
            )?;
            if cleaned.is_empty() {
                continue;
            }

            if let Some((flow_key, mut flow_buf)) = open_flow_seq.take() {
                flow_buf.push(' ');
                flow_buf.push_str(cleaned);
                if let Some(inner) = flow_buf.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    let items = split_flow_items(inner)?;
                    let mut decoded = Vec::with_capacity(items.len());
                    for item in items {
                        decoded.push(unquote_yaml_scalar(&item)?);
                    }
                    metadata.insert(flow_key, decoded.join(", "));
                } else {
                    open_flow_seq = Some((flow_key, flow_buf));
                }
                continue;
            }

            if indent > 0
                && let Some(section) = current_section.as_deref()
            {
                if let Some(rest) = cleaned.strip_prefix('-')
                    && (rest.is_empty() || rest.starts_with(' '))
                {
                    let item = unquote_yaml_scalar(rest)?;
                    if !item.is_empty() {
                        let entry = metadata.entry(section.to_string()).or_default();
                        if !entry.is_empty() {
                            entry.push_str(", ");
                        }
                        entry.push_str(&item);
                    }
                    continue;
                }
                if section == "negative" {
                    let Some((sub_key, sub_val)) = split_key_value(cleaned)? else {
                        return Err(Test262HarnessError::ParseError(format!(
                            "malformed nested line under `negative:` in frontmatter: `{cleaned}`"
                        )));
                    };
                    if sub_key == "<<" {
                        return Err(Test262HarnessError::ParseError(
                            "YAML merge keys (`<<`) are forbidden in Test262 frontmatter"
                                .to_string(),
                        ));
                    }
                    if !seen_negative_keys.insert(sub_key.to_string()) {
                        return Err(Test262HarnessError::ParseError(format!(
                            "duplicate `negative.{sub_key}` key in Test262 frontmatter"
                        )));
                    }
                    let unquoted = unquote_yaml_scalar(sub_val)?;
                    metadata.insert(format!("negative.{sub_key}"), unquoted);
                    metadata
                        .entry("negative".to_string())
                        .or_insert_with(|| "present".to_string());
                    continue;
                }
                if matches!(section, "description" | "info") {
                    let entry = metadata.entry(section.to_string()).or_default();
                    if !entry.is_empty() {
                        entry.push(' ');
                    }
                    entry.push_str(cleaned);
                    continue;
                }
                return Err(Test262HarnessError::ParseError(format!(
                    "unexpected indented YAML content under `{section}`: `{cleaned}`"
                )));
            }

            if indent > 0 {
                return Err(Test262HarnessError::ParseError(format!(
                    "unexpected top-level indentation in Test262 frontmatter: `{cleaned}`"
                )));
            }

            let Some((key, value)) = split_key_value(cleaned)? else {
                return Err(Test262HarnessError::ParseError(format!(
                    "malformed YAML entry in Test262 frontmatter: `{cleaned}`"
                )));
            };
            if key == "<<" {
                return Err(Test262HarnessError::ParseError(
                    "YAML merge keys (`<<`) are forbidden in Test262 frontmatter".to_string(),
                ));
            }
            let key = unquote_yaml_scalar(key)?;
            if !seen_top_keys.insert(key.clone()) {
                return Err(Test262HarnessError::ParseError(format!(
                    "duplicate top-level YAML key `{key}` in Test262 frontmatter"
                )));
            }

            if matches!(value, ">" | ">-" | ">+" | "|" | "|-" | "|+") {
                current_section = Some(key.clone());
                metadata.entry(key).or_default();
                block_scalar = Some(BlockScalarState {
                    mode: if value.starts_with('|') {
                        BlockScalarMode::Literal
                    } else {
                        BlockScalarMode::Folded
                    },
                    chomp: if value.ends_with('-') {
                        BlockChomp::Strip
                    } else if value.ends_with('+') {
                        BlockChomp::Keep
                    } else {
                        BlockChomp::Clip
                    },
                    min_indent: None,
                });
                continue;
            }

            if value.is_empty() {
                current_section = Some(key.clone());
                metadata.entry(key).or_default();
                continue;
            }

            current_section = None;
            reject_yaml_hazards(value)?;

            if value.starts_with('[') {
                if !value.ends_with(']') {
                    open_flow_seq = Some((key, value.to_string()));
                    continue;
                }
                let items = split_flow_items(&value[1..value.len() - 1])?;
                let mut decoded = Vec::with_capacity(items.len());
                for item in items {
                    decoded.push(unquote_yaml_scalar(&item)?);
                }
                metadata.insert(key, decoded.join(", "));
            } else if value.starts_with('{') {
                if !value.ends_with('}') {
                    return Err(Test262HarnessError::ParseError(format!(
                        "unclosed YAML flow mapping for `{key}`"
                    )));
                }
                let pairs = split_flow_items(&value[1..value.len() - 1])?;
                if key == "negative" {
                    for pair in pairs {
                        let Some((k, v)) = split_key_value(&pair)? else {
                            return Err(Test262HarnessError::ParseError(format!(
                                "malformed pair in flow `negative` mapping: `{pair}`"
                            )));
                        };
                        if k == "<<" {
                            return Err(Test262HarnessError::ParseError(
                                "YAML merge keys (`<<`) are forbidden in Test262 frontmatter"
                                    .to_string(),
                            ));
                        }
                        let k = unquote_yaml_scalar(k)?;
                        if !seen_negative_keys.insert(k.clone()) {
                            return Err(Test262HarnessError::ParseError(format!(
                                "duplicate `negative.{k}` key in flow mapping"
                            )));
                        }
                        let v = unquote_yaml_scalar(v)?;
                        metadata.insert(format!("negative.{k}"), v);
                    }
                    metadata.insert(key, "present".to_string());
                } else {
                    metadata.insert(key, value.to_string());
                }
            } else {
                let unquoted = unquote_yaml_scalar(value)?;
                if matches!(key.as_str(), "description" | "info") {
                    current_section = Some(key.clone());
                }
                metadata.insert(key, unquoted);
            }
        }

        if let Some((flow_key, _)) = open_flow_seq {
            return Err(Test262HarnessError::ParseError(format!(
                "unclosed YAML flow sequence for `{flow_key}`"
            )));
        }

        flush_block_scalar(
            &current_section,
            &mut block_scalar,
            &mut block_lines,
            &mut metadata,
        );

        // Fail closed on malformed `negative:` metadata so a broken negative test
        // can never silently downgrade into an expected `Pass`.
        if metadata.contains_key("negative") {
            let phase = metadata
                .get("negative.phase")
                .map(String::as_str)
                .unwrap_or("");
            let err_type = metadata
                .get("negative.type")
                .map(String::as_str)
                .unwrap_or("");
            if !matches!(phase, "parse" | "early" | "resolution" | "runtime") {
                return Err(Test262HarnessError::ParseError(format!(
                    "invalid or missing `negative.phase` `{phase}` in Test262 frontmatter"
                )));
            }
            if err_type.is_empty() {
                return Err(Test262HarnessError::ParseError(
                    "missing `negative.type` in Test262 frontmatter".to_string(),
                ));
            }
        }

        // Reject unknown or mutually contradictory execution-affecting flags.
        const KNOWN_FLAGS: &[&str] = &[
            "onlyStrict",
            "noStrict",
            "module",
            "raw",
            "async",
            "generated",
            "CanBlockIsFalse",
            "CanBlockIsTrue",
            "non-deterministic",
            "early",
        ];
        let parsed_flags = self.parse_list_field(&metadata, "flags");
        for flag in &parsed_flags {
            if !KNOWN_FLAGS.contains(&flag.as_str()) {
                return Err(Test262HarnessError::ParseError(format!(
                    "unknown Test262 execution flag `{flag}`"
                )));
            }
        }
        let has_flag = |f: &str| parsed_flags.iter().any(|item| item == f);
        if has_flag("onlyStrict") && has_flag("noStrict") {
            return Err(Test262HarnessError::ParseError(
                "conflicting Test262 flags: `onlyStrict` and `noStrict`".to_string(),
            ));
        }
        if has_flag("module") && has_flag("noStrict") {
            return Err(Test262HarnessError::ParseError(
                "conflicting Test262 flags: `module` and `noStrict`".to_string(),
            ));
        }
        if has_flag("raw") && (has_flag("onlyStrict") || has_flag("noStrict") || has_flag("async"))
        {
            return Err(Test262HarnessError::ParseError(
                "conflicting Test262 flags: `raw` cannot combine with strict/async flags"
                    .to_string(),
            ));
        }

        Ok(metadata)
    }

    /// Parse list fields like features, flags, includes.
    fn parse_list_field(&self, metadata: &BTreeMap<String, String>, field: &str) -> Vec<String> {
        metadata
            .get(field)
            .map(|s| {
                s.trim_matches(|c| c == '[' || c == ']')
                    .split(',')
                    .map(|item| {
                        item.trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_string()
                    })
                    .filter(|item| !item.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Parse negative test configuration.
    fn parse_negative_field(&self, metadata: &BTreeMap<String, String>) -> Option<Test262Negative> {
        if let (Some(phase), Some(error_type)) = (
            metadata.get("negative.phase"),
            metadata.get("negative.type"),
        ) && !phase.is_empty()
            && !error_type.is_empty()
        {
            return Some(Test262Negative {
                phase: phase.clone(),
                error_type: error_type.clone(),
            });
        }
        None
    }

    /// Determine expected test outcome from metadata.
    fn determine_expected_outcome(
        &self,
        metadata: &BTreeMap<String, String>,
    ) -> Test262ExpectedOutcome {
        if let Some(neg) = self.parse_negative_field(metadata) {
            if matches!(neg.phase.as_str(), "parse" | "early") {
                Test262ExpectedOutcome::ParseError
            } else {
                Test262ExpectedOutcome::ThrowError {
                    error_type: neg.error_type,
                }
            }
        } else if metadata
            .get("flags")
            .is_some_and(|flags| flags.split(',').any(|f| f.trim() == "early"))
        {
            Test262ExpectedOutcome::ParseError
        } else {
            Test262ExpectedOutcome::Pass
        }
    }

    fn build_harness_prelude(
        &self,
        test: &Test262TestCase,
        helpers: &mut BTreeMap<String, String>,
    ) -> Result<HarnessPrelude, Test262HarnessError> {
        // A parse/early negative is checked as a single source text. Helpers
        // introduce declarations and can change whether that source parses.
        let frontend_negative = match &test.negative {
            Some(negative) => matches!(negative.phase.as_str(), "parse" | "early"),
            None => test.expected_outcome == Test262ExpectedOutcome::ParseError,
        };
        if frontend_negative || test.flags.iter().any(|f| f == "raw") {
            return Ok(HarnessPrelude::default());
        }
        let mut prelude = HarnessPrelude::default();
        prelude.push("$262", HOST_262_PRELUDE_V1.strip_suffix('\n').unwrap());
        let is_async = test.flags.iter().any(|flag| flag == "async");
        let harness_dir = self.test262_path.join("harness");
        let includes = test
            .includes
            .iter()
            .map(String::as_str)
            .filter(|name| !matches!(*name, "sta.js" | "assert.js"))
            // The engine provides $DONE and observes it after the last job.
            .filter(|name| !(is_async && *name == "doneprintHandle.js"));
        // Order specified by the pinned INTERPRETING.md, Test262-Defined Bindings.
        for name in ["assert.js", "sta.js"].into_iter().chain(includes) {
            if !helpers.contains_key(name) {
                let path = Path::new(name);
                let fail = |detail: &str| {
                    Test262HarnessError::IoError(format!(
                        "{}: cannot load harness/{name}: {detail}",
                        test.file_path
                    ))
                };
                if path
                    .components()
                    .any(|part| !matches!(part, std::path::Component::Normal(_)))
                {
                    return Err(fail("expected a relative harness path"));
                }
                let resolved = harness_dir
                    .join(path)
                    .canonicalize()
                    .map_err(|error| fail(&error.to_string()))?;
                let root = harness_dir
                    .canonicalize()
                    .map_err(|error| fail(&error.to_string()))?;
                if !resolved.starts_with(root) {
                    return Err(fail("helper resolves outside the harness directory"));
                }
                let source =
                    fs::read_to_string(resolved).map_err(|error| fail(&error.to_string()))?;
                helpers.insert(name.to_owned(), source);
            }
            prelude.push(name, &helpers[name]);
        }
        Ok(prelude)
    }

    fn expected_value_for_case(&self, test: &Test262TestCase) -> String {
        if let Some(neg) = &test.negative {
            return format!("NEGATIVE:{}:{}", neg.phase, neg.error_type);
        }
        match &test.expected_outcome {
            Test262ExpectedOutcome::Pass => "TEST262_PASS".to_string(),
            Test262ExpectedOutcome::ThrowError { error_type } => format!("THROW:{error_type}"),
            Test262ExpectedOutcome::ParseError => "PARSE_ERROR".to_string(),
        }
    }

    fn deterministic_seed_for_id(test_id: &str) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in test_id.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash
    }

    /// Convert a `Test262TestCase` into its sloppy and/or strict `Test262CaseVector`s.
    fn test_case_to_vectors(
        &self,
        test: &Test262TestCase,
        prelude: &HarnessPrelude,
    ) -> Vec<Test262CaseVector> {
        let expected_value = self.expected_value_for_case(test);
        let has_flag = |flag: &str| test.flags.iter().any(|f| f == flag);
        let async_test = has_flag("async");
        let is_raw = has_flag("raw");
        let is_module = has_flag("module");
        let parse_goal = Some(if is_module {
            ParseGoal::Module
        } else {
            ParseGoal::Script
        });
        let only_strict = has_flag("onlyStrict");
        let no_strict = has_flag("noStrict");

        let compose_source = |strict_prefix: bool| -> String {
            let mut out = String::with_capacity(prelude.source.len() + test.source.len() + 20);
            if strict_prefix {
                out.push_str(STRICT_DIRECTIVE);
            }
            out.push_str(&prelude.source);
            out.push_str(&test.source);
            out
        };

        if is_raw || is_module || no_strict {
            let id = test.file_path.clone();
            vec![Test262CaseVector {
                variant: Some(if is_raw {
                    Test262Variant::Raw
                } else if is_module {
                    Test262Variant::Module
                } else {
                    Test262Variant::NonStrict
                }),
                deterministic_seed: Self::deterministic_seed_for_id(&id),
                test_id: id,
                es2020_clause: test.es_clause.clone(),
                source: compose_source(false),
                harness_layout: prelude.layout(false),
                expected_value,
                async_test,
                parse_goal,
                runtime_lane: "hybrid".to_string(),
            }]
        } else if only_strict {
            let id = test.file_path.clone();
            vec![Test262CaseVector {
                variant: Some(Test262Variant::Strict),
                deterministic_seed: Self::deterministic_seed_for_id(&id),
                test_id: id,
                es2020_clause: test.es_clause.clone(),
                source: compose_source(true),
                harness_layout: prelude.layout(true),
                expected_value,
                async_test,
                parse_goal,
                runtime_lane: "hybrid".to_string(),
            }]
        } else {
            let sloppy_id = test.file_path.clone();
            let strict_id = format!("{}#strict", test.file_path);
            vec![
                Test262CaseVector {
                    variant: Some(Test262Variant::NonStrict),
                    deterministic_seed: Self::deterministic_seed_for_id(&sloppy_id),
                    test_id: sloppy_id,
                    es2020_clause: test.es_clause.clone(),
                    source: compose_source(false),
                    harness_layout: prelude.layout(false),
                    expected_value: expected_value.clone(),
                    async_test,
                    parse_goal,
                    runtime_lane: "hybrid".to_string(),
                },
                Test262CaseVector {
                    variant: Some(Test262Variant::Strict),
                    deterministic_seed: Self::deterministic_seed_for_id(&strict_id),
                    test_id: strict_id,
                    es2020_clause: test.es_clause.clone(),
                    source: compose_source(true),
                    harness_layout: prelude.layout(true),
                    expected_value,
                    async_test,
                    parse_goal,
                    runtime_lane: "hybrid".to_string(),
                },
            ]
        }
    }
}

fn write_vector(
    writer: &mut impl Write,
    index: usize,
    vector: &Test262CaseVector,
) -> Result<(), Test262HarnessError> {
    if index > 0 {
        writer.write_all(b"\n")?;
    }
    serde_json::to_writer(writer, vector).map_err(|error| {
        if error.is_io() {
            Test262HarnessError::IoError(error.to_string())
        } else {
            Test262HarnessError::SerializationError(error.to_string())
        }
    })
}

/// Stage ordinary files beside the destination so a later case or flush
/// failure leaves the previous file intact. Pipes and devices receive the
/// stream directly, preserving their existing filesystem identity.
fn write_vector_file<T>(
    output_path: &Path,
    emit: impl FnOnce(&mut BufWriter<&mut fs::File>) -> Result<T, Test262HarnessError>,
) -> Result<T, Test262HarnessError> {
    let write_buffered = |file: &mut fs::File| {
        let mut writer = BufWriter::new(file);
        let result = emit(&mut writer)?;
        writer.flush()?;
        Ok::<_, Test262HarnessError>(result)
    };
    let mut target = output_path.to_owned();
    let permissions = loop {
        match fs::metadata(&target) {
            Ok(metadata) => {
                let mut file = fs::File::options().write(true).open(&target)?;
                if !metadata.is_file() {
                    return write_buffered(&mut file);
                }
                // Follow an output symlink as fs::write does. Publishing must
                // replace its referent, not the link the user supplied.
                target = target.canonicalize()?;
                break Some(metadata.permissions());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => match fs::read_link(&target) {
                Ok(link) => {
                    target.pop();
                    target.push(link);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => break None,
                Err(error) => return Err(error.into()),
            },
            Err(error) => return Err(error.into()),
        }
    };
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    if permissions.is_none() {
        use std::os::unix::fs::PermissionsExt;
        // Match File::create, including the process umask.
        builder.permissions(fs::Permissions::from_mode(0o666));
    }
    let mut stage = builder.prefix(".test262-vectors-").tempfile_in(parent)?;
    let result = write_buffered(stage.as_file_mut())?;
    if let Some(permissions) = permissions {
        stage.as_file().set_permissions(permissions)?;
    }
    stage.persist(target).map_err(|error| error.error)?;
    Ok(result)
}

impl From<io::Error> for Test262HarnessError {
    fn from(error: io::Error) -> Self {
        Self::IoError(error.to_string())
    }
}

/// Error types for Test262 harness operations.
#[derive(Debug, thiserror::Error)]
pub enum Test262HarnessError {
    #[error("I/O error: {0}")]
    IoError(String),

    #[error("Git operation failed: {0}")]
    GitError(String),

    #[error("Parse error: {0}")]
    ParseError(String),

    #[error("Path error: {0}")]
    PathError(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Commit mismatch: expected {expected}, got {actual}")]
    CommitMismatch { expected: String, actual: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn harness() -> Test262Harness {
        // Path/pins/profile are unused by split_frontmatter; placeholder values
        // are sufficient for these focused tests.
        let pins = Test262PinSet {
            schema_version: "test262.pinset.v1".to_string(),
            source_repo: "https://github.com/tc39/test262.git".to_string(),
            es_profile: "ES2020".to_string(),
            test262_commit: "0".repeat(40),
        };
        let profile = Test262Profile {
            schema_version: "test262.profile.v1".to_string(),
            profile_name: "placeholder".to_string(),
            es_profile: "ES2020".to_string(),
            includes: Vec::new(),
            excludes: Vec::new(),
        };
        Test262Harness::new(PathBuf::from("/tmp/test262-placeholder"), pins, profile)
    }

    fn harness_with_helpers(root: &Path) -> Test262Harness {
        let mut h = harness();
        h.test262_path = root.to_owned();
        let dir = root.join("harness");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("sta.js"), "// sta helper").unwrap();
        fs::write(dir.join("assert.js"), "// assert helper").unwrap();
        h
    }

    #[test]
    fn vector_layout_recovers_original_script_bytes_and_guest_strictness() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let helper = "let café = 'end of helper';\r\n// no final newline";
        fs::write(tmp.path().join("harness/extra.js"), helper).unwrap();
        let file = tmp.path().join("case.js");
        fs::write(
            &file,
            "/*---\nincludes: [extra.js]\n---*/\nthrow new TypeError(café);",
        )
        .unwrap();
        let test = h.parse_test_file(&file, "case.js".into()).unwrap();
        let body = fs::read_to_string(&file).unwrap();
        assert_eq!(test.source, body);
        let cases = h.generate_case_vectors(&[test]).unwrap();
        for (index, vector) in cases.iter().enumerate() {
            let wire = serde_json::to_string(vector).unwrap();
            let saved: Test262CaseVector = serde_json::from_str(&wire).unwrap();
            let layout = saved.harness_layout.as_ref().unwrap();
            let parts = layout.split(&saved.source).unwrap();
            assert_eq!(
                parts
                    .setup
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>(),
                ["$262", "assert.js", "sta.js", "extra.js"]
            );
            assert_eq!(parts.setup[3].1, helper);
            assert_eq!(
                parts.test,
                if index == 1 {
                    format!("{STRICT_DIRECTIVE}{body}")
                } else {
                    body.clone()
                }
            );
        }
        let layout = Test262HarnessLayout {
            strict_prefix: false,
            scripts: vec![Test262HarnessScript {
                name: "include".into(),
                byte_len: 1,
            }],
        };
        assert!(layout.split("é\n42").is_err());
        assert!(layout.split("orphan").is_err());
    }

    #[test]
    fn async_vectors_preserve_completion_metadata_and_use_the_host_callback() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let file = tmp.path().join("case.js");
        fs::write(tmp.path().join("harness/extra.js"), "// extra helper").unwrap();
        fs::write(
            &file,
            "/*---\nflags: [async]\nincludes: [doneprintHandle.js, extra.js]\n---*/\n$DONE();",
        )
        .unwrap();
        let test = h.parse_test_file(&file, "case.js".into()).unwrap();
        let vectors = h.generate_case_vectors(&[test]).unwrap();
        assert_eq!(vectors.len(), 2);
        for vector in vectors {
            assert!(vector.source.ends_with("$DONE();"));
            assert!(vector.source.contains("// extra helper"));
            assert!(!vector.source.contains("function $DONE"));
            assert!(!vector.source.contains("__franken_t262_done"));
            assert!(vector.async_test);
            let encoded = serde_json::to_value(&vector).unwrap();
            assert_eq!(encoded["async_test"], true);
            assert_eq!(
                serde_json::from_value::<Test262CaseVector>(encoded).unwrap(),
                vector
            );
        }

        fs::write(
            tmp.path().join("harness/doneprintHandle.js"),
            "// explicit helper",
        )
        .unwrap();
        fs::write(&file, "/*---\nincludes: [doneprintHandle.js]\n---*/\n42;").unwrap();
        let sync = h.parse_test_file(&file, "case.js".into()).unwrap();
        let vector = h.generate_case_vectors(&[sync]).unwrap().remove(0);
        assert!(vector.source.contains("// explicit helper"));
        assert!(!vector.async_test);
        let encoded = serde_json::to_value(&vector).unwrap();
        assert!(encoded.get("async_test").is_none());
        assert_eq!(
            serde_json::from_value::<Test262CaseVector>(encoded).unwrap(),
            vector
        );
    }

    #[test]
    fn frontend_negatives_keep_the_test_source_and_strict_variant_without_loading_helpers() {
        let tmp = tempfile::tempdir().unwrap();
        let mut h = harness();
        h.test262_path = tmp.path().to_owned();
        let file = tmp.path().join("case.js");
        for phase in ["parse", "early"] {
            fs::write(
                &file,
                format!("/*---\nnegative:\n  phase: {phase}\n  type: SyntaxError\nincludes: [absent.js]\n---*/\nlet x; let x;"),
            )
            .unwrap();
            let test = h.parse_test_file(&file, "case.js".into()).unwrap();
            let source = test.source.clone();
            let vectors = h.generate_case_vectors(&[test]).unwrap();
            assert_eq!(vectors.len(), 2);
            assert_eq!(vectors[0].source, source);
            assert_eq!(vectors[1].source, format!("\"use strict\";\n{source}"));
            assert_eq!(
                vectors[0].expected_value,
                format!("NEGATIVE:{phase}:SyntaxError")
            );
        }
    }

    #[test]
    fn fetches_a_historical_pin_and_preserves_existing_checkouts() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        fs::create_dir(&origin).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args([
                    "-c",
                    "user.name=Test262",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .current_dir(&origin)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "--quiet"]);
        fs::write(origin.join("marker"), "pinned").unwrap();
        fs::create_dir(origin.join("test")).unwrap();
        fs::create_dir(origin.join("harness")).unwrap();
        fs::write(origin.join("test/example.js"), "1;").unwrap();
        fs::write(origin.join("harness/assert.js"), "function assert() {}").unwrap();
        git(&["add", "marker", "test", "harness"]);
        git(&["commit", "-qm", "pinned suite"]);
        let pin = git(&["rev-parse", "HEAD"]);
        fs::write(origin.join("marker"), "latest").unwrap();
        git(&["commit", "-qam", "new suite"]);
        let latest = git(&["rev-parse", "HEAD"]);
        let mut h = harness();
        h.test262_path = tmp.path().join("nested").join("suite");
        // A failed fetch leaves the destination available for a retry.
        assert!(h.ensure_suite_from(origin.to_str().unwrap()).is_err());
        assert!(!h.test262_path.exists());
        h.pins.test262_commit = pin.clone();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    start.wait();
                    h.ensure_suite_from(origin.to_str().unwrap()).unwrap();
                });
            }
        });
        let marker = h.test262_path.join("marker");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "pinned");
        fs::write(&marker, "local edit").unwrap();
        h.ensure_suite_from("unused").unwrap();
        let pinned = |flag: &str| {
            assert!(
                Command::new("git")
                    .current_dir(&h.test262_path)
                    .args(["update-index", flag, "test/example.js"])
                    .status()
                    .unwrap()
                    .success()
            );
        };
        pinned("--skip-worktree");
        assert!(matches!(h.ensure_suite_from("unused"),
            Err(Test262HarnessError::GitError(msg)) if msg.contains("sparse")));
        pinned("--no-skip-worktree");
        h.ensure_suite_from("unused").unwrap();
        fs::write(h.test262_path.join("harness/assert.js"), "throw 1;").unwrap();
        assert!(matches!(h.ensure_suite_from("unused"),
            Err(Test262HarnessError::GitError(msg)) if msg.contains("assert.js")));
        assert_eq!(
            fs::read_to_string(h.test262_path.join("harness/assert.js")).unwrap(),
            "throw 1;"
        );
        h.pins.test262_commit = latest.clone();
        assert!(matches!(h.ensure_suite_from("unused"),
            Err(Test262HarnessError::CommitMismatch { expected, actual })
            if expected == latest && actual == pin));
        assert_eq!(fs::read_to_string(marker).unwrap(), "local edit");
    }

    #[test]
    fn streamed_jsonl_matches_all_in_memory_variants_and_preserves_prior_output_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let source = tmp.path().join("case.js");
        let output = tmp.path().join("vectors.jsonl");
        let mut cases = Vec::new();
        for (id, flags) in [
            ("ordinary.js", "[]"),
            ("strict.js", "[onlyStrict]"),
            ("module.js", "[module]"),
            ("sloppy.js", "[noStrict]"),
            ("raw.js", "[raw]"),
        ] {
            fs::write(&source, format!("/*---\nflags: {flags}\n---*/\n'é';\r\n")).unwrap();
            cases.push(h.parse_test_file(&source, id.into()).unwrap());
        }
        let vectors = h.generate_case_vectors(&cases).unwrap();
        for vector in &vectors {
            let goal = if vector.test_id == "module.js" {
                ParseGoal::Module
            } else {
                ParseGoal::Script
            };
            assert_eq!(vector.parse_goal, Some(goal), "{}", vector.test_id);
        }
        let expected = vectors
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(h.generate_case_vectors_file(&cases, &output).unwrap(), 6);
        assert_eq!(fs::read_to_string(&output).unwrap(), expected);
        h.write_case_vectors(&vectors, &output).unwrap();
        assert_eq!(fs::read_to_string(&output).unwrap(), expected);

        cases[3].includes.push("absent.js".into());
        let error = h.generate_case_vectors_file(&cases, &output).unwrap_err();
        assert!(error.to_string().contains("sloppy.js"));
        assert_eq!(fs::read_to_string(&output).unwrap(), expected);
        assert_eq!(h.generate_case_vectors_file(&[], &output).unwrap(), 0);
        assert!(fs::read(&output).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn streaming_replaces_the_output_referent_and_preserves_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("generated.jsonl");
        let link = tmp.path().join("latest.jsonl");
        symlink("generated.jsonl", &link).unwrap();
        harness().generate_case_vectors_file(&[], &link).unwrap();
        assert!(target.is_file());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&target, "previous").unwrap();
        harness().generate_case_vectors_file(&[], &link).unwrap();
        assert!(link.is_symlink());
        assert!(fs::read(&target).unwrap().is_empty());
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn streaming_reports_buffered_device_write_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let path = tmp.path().join("case.js");
        fs::write(&path, "/*---\nflags: [raw]\n---*/\n1;").unwrap();
        let case = h.parse_test_file(&path, "case.js".into()).unwrap();
        assert!(matches!(
            h.generate_case_vectors_file(&[case], Path::new("/dev/full")),
            Err(Test262HarnessError::IoError(_))
        ));
    }

    #[test]
    fn required_harness_files_are_loaded_in_order_or_reported_with_the_case() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let path = tmp.path().join("case.js");
        fs::write(
            &path,
            "/*---\nincludes: [first.js, second.js]\n---*/\nrunTest();",
        )
        .unwrap();
        let case = h.parse_test_file(&path, "case.js".into()).unwrap();
        let generate = || h.generate_case_vectors(std::slice::from_ref(&case));
        let helpers = tmp.path().join("harness");
        fs::write(helpers.join("first.js"), "// first helper").unwrap();
        let error = generate().unwrap_err().to_string();
        assert!(error.contains("case.js") && error.contains("harness/second.js"));
        fs::write(helpers.join("second.js"), "// second helper").unwrap();
        for vector in generate().unwrap() {
            assert!(
                vector.source.contains(
                    "// assert helper\n// sta helper\n// first helper\n// second helper\n"
                )
            );
        }
        fs::write(helpers.join("assert.js"), [0xff]).unwrap();
        let error = generate().unwrap_err().to_string();
        assert!(error.contains("case.js") && error.contains("harness/assert.js"));
    }

    #[test]
    fn harness_include_must_stay_inside_the_harness_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let path = tmp.path().join("case.js");
        fs::write(&path, "/*---\nincludes: [../case.js]\n---*/\nrunTest();").unwrap();
        let case = h.parse_test_file(&path, "case.js".into()).unwrap();
        let error = h.generate_case_vectors(&[case]).unwrap_err().to_string();
        assert!(error.contains("expected a relative harness path"));
    }

    #[test]
    fn discovery_accounts_for_every_selected_source() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("test");
        let language = root.join("language");
        fs::create_dir_all(&language).unwrap();
        let mut h = harness();
        h.profile.includes = vec![crate::test262_release_gate::Test262ProfileInclude {
            pattern: "language/*".to_string(),
            rationale: "discovery test".to_string(),
            normative_clause: "test".to_string(),
        }];
        fs::write(language.join("valid.js"), "/*---\nesid: example\n---*/\n1;").unwrap();
        fs::write(language.join("helper_FIXTURE.js"), [0xff]).unwrap();
        fs::write(language.join("helper_FIXTURE_2.js"), [0xff]).unwrap();
        fs::write(root.join("unselected.js"), [0xff]).unwrap();

        let discover = || h.read_selected_cases(&root, None, None);
        let cases = discover().unwrap();
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].file_path, "language/valid.js");

        let broken = language.join("broken.js");
        fs::write(&broken, [0xff]).unwrap();
        let id = Some("language/valid.js#strict");
        assert_eq!(h.read_selected_cases(&root, None, id).unwrap(), cases);
        assert!(
            h.read_selected_cases(&root, Some(1), id)
                .unwrap()
                .is_empty()
        );
        assert!(
            h.read_selected_cases(&root, None, Some("../valid.js"))
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            discover(), Err(Test262HarnessError::IoError(e)) if e.contains("language/broken.js")
        ));
        fs::write(&broken, "/*--- unterminated").unwrap();
        assert!(matches!(
            discover(), Err(Test262HarnessError::ParseError(e)) if e.contains("language/broken.js")
        ));
    }

    #[test]
    fn raw_files_execute_verbatim_and_empty_bodies_still_generate_variants() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("case.js");
        let h = harness_with_helpers(tmp.path());
        for source in [
            "#! /usr/bin/env js\r\n/*---\r\nflags: [raw]\r\n---*/\r\n",
            "\u{feff}/*---\nflags: [raw]\n---*/\n42;",
        ] {
            fs::write(&path, source).unwrap();
            let case = h.parse_test_file(&path, "case.js".into()).unwrap();
            let vectors = h.generate_case_vectors(&[case]).unwrap();
            assert_eq!(vectors.len(), 1);
            assert_eq!(vectors[0].source.as_bytes(), source.as_bytes());
        }

        fs::write(&path, "/*---\nesid: sec-scripts\n---*/\n").unwrap();
        let case = h.parse_test_file(&path, "empty.js".into()).unwrap();
        let vectors = h.generate_case_vectors(&[case]).unwrap();
        assert_eq!(vectors.len(), 2);
        assert_eq!(vectors[0].test_id, "empty.js");
        assert_eq!(vectors[1].test_id, "empty.js#strict");
        assert!(vectors[1].source.starts_with("\"use strict\";"));
    }

    #[test]
    fn split_frontmatter_extracts_metadata_and_source() {
        let h = harness();
        let content = "/*---\nesid: sec-test\ndescription: example\n---*/\nconst answer = 42;\n";
        let (front, source) = h
            .split_frontmatter(content)
            .expect("well-formed frontmatter splits cleanly");
        assert!(front.contains("esid: sec-test"));
        assert!(front.contains("description: example"));
        assert_eq!(source, "\nconst answer = 42;\n");
    }

    #[test]
    fn split_frontmatter_finds_marker_after_leading_license_comment() {
        // Regression for CEI D.2 (bd-sde5e.4.2): real tc39/test262 files begin with
        // a `// Copyright …` license block *before* the `/*--- … ---*/` frontmatter,
        // so a `starts_with` check rejected essentially the entire real corpus
        // (zero extracted vectors). The marker must be located wherever it sits.
        let h = harness();
        let content = "// Copyright 2009 the Sputnik authors. All rights reserved.\n\
                       // This code is governed by the BSD license.\n\n\
                       /*---\nesid: 11.6.1\ndescription: real-style header\n---*/\n\
                       if (true + true !== 2) { throw new Error(); }\n";
        let (front, source) = h
            .split_frontmatter(content)
            .expect("marker after a leading comment block must still split");
        assert!(front.contains("esid: 11.6.1"));
        assert!(source.contains("if (true + true !== 2)"));
        // The pre-frontmatter license comments are dropped (comments only).
        assert!(!source.contains("Copyright"));
    }

    #[test]
    fn split_frontmatter_rejects_missing_open_marker() {
        let h = harness();
        assert!(matches!(
            h.split_frontmatter("// no frontmatter here\nconst x = 1;"),
            Err(Test262HarnessError::ParseError(_))
        ));
    }

    #[test]
    fn split_frontmatter_rejects_unterminated_frontmatter() {
        let h = harness();
        assert!(matches!(
            h.split_frontmatter("/*--- esid: sec-test"),
            Err(Test262HarnessError::ParseError(_))
        ));
    }

    #[test]
    fn split_frontmatter_does_not_panic_on_overlapping_markers() {
        // Regression: "/*-----*/" starts with "/*---" AND contains "---*/"
        // beginning at byte offset 4 (overlapping the opener). The previous
        // implementation produced `content[5..4]` and panicked. The fix must
        // either return Ok with a valid split or Err — but never panic.
        // For this input there is no valid closing marker after the opener
        // (the remainder is just "--*/"), so a ParseError is the correct
        // outcome.
        let h = harness();
        let result = h.split_frontmatter("/*-----*/");
        assert!(
            matches!(result, Err(Test262HarnessError::ParseError(_))),
            "expected ParseError for malformed overlapping marker, got {result:?}",
        );
    }

    #[test]
    fn split_frontmatter_handles_minimal_well_formed_block() {
        let h = harness();
        let (front, source) = h
            .split_frontmatter("/*------*/")
            .expect("minimal block should split");
        // Body between the two markers is empty.
        assert_eq!(front, "");
        assert_eq!(source, "");
    }

    #[test]
    fn split_frontmatter_accepts_cr_lines_without_rewriting_source() {
        let h = harness();
        let body = "\rfunction\rf()\r{\r\n  return 'x';\u{2028}}\n";
        for separator in ["\r", "\r\n", "\n"] {
            let header = [
                "/*---",
                "esid: sec-function-definitions-runtime-semantics-instantiatefunctionobject",
                "description: |-",
                "  first line",
                "  second line",
                "includes: [nativeFunctionMatcher.js]",
                "flags: [onlyStrict]",
                "---*/",
            ]
            .join(separator);
            let (front, source) = h.split_frontmatter(&format!("{header}{body}")).unwrap();
            assert_eq!(source.as_bytes(), body.as_bytes());
            assert!(!front.contains('\r'));
            let meta = h.parse_frontmatter(&front).unwrap();
            assert_eq!(
                meta["esid"],
                "sec-function-definitions-runtime-semantics-instantiatefunctionobject"
            );
            assert_eq!(meta["description"], "first line\nsecond line");
            assert_eq!(
                h.parse_list_field(&meta, "includes"),
                ["nativeFunctionMatcher.js"]
            );
            assert_eq!(h.parse_list_field(&meta, "flags"), ["onlyStrict"]);
        }
        let (mixed, _) = h
            .split_frontmatter("/*---\rflags: [raw]\r\nflags: [async]\n---*/")
            .unwrap();
        assert!(h.parse_frontmatter(&mixed).is_err());
    }

    #[test]
    fn metadata_export_distinguishes_declared_esid_from_the_execution_clause() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("clause.js");
        for (fields, esid, clause) in [
            (
                "esid: sec-block\nes6id: 13.2",
                Some("sec-block"),
                "sec-block",
            ),
            ("es6id: 13.2", None, "13.2"),
            ("es5id: 12.1", None, "12.1"),
            ("description: no clause", None, "unknown"),
        ] {
            let source = format!("/*---\r\n{fields}\r\n---*/\r\n{{}}\r\n");
            fs::write(&path, &source).unwrap();
            let (case, declared) =
                Test262Harness::parse_test_file_with_esid(&path, "clause.js".into()).unwrap();
            assert_eq!(declared.as_deref(), esid);
            assert_eq!(case.es_clause, clause);
            assert_eq!(case.source, source);
            assert_eq!(
                case,
                Test262Harness::parse_test_file_standalone(&path, "clause.js".into()).unwrap()
            );
        }
    }

    #[test]
    fn parse_frontmatter_handles_multiline_negative_lists_and_dual_strict_vectors() {
        let tmp = tempfile::tempdir().unwrap();
        let h = harness_with_helpers(tmp.path());
        let front = "\
es6id: 13.3.1.1
description: >
  multiline
  description
includes:
  - propertyHelper.js
  - compareArray.js
flags:
  - noStrict
negative:
  phase: parse
  type: SyntaxError
";
        let meta = h.parse_frontmatter(front).expect("frontmatter parses");
        assert_eq!(meta.get("es6id").map(String::as_str), Some("13.3.1.1"));
        assert_eq!(
            h.parse_list_field(&meta, "includes"),
            vec![
                "propertyHelper.js".to_string(),
                "compareArray.js".to_string()
            ]
        );
        assert_eq!(
            h.parse_negative_field(&meta),
            Some(Test262Negative {
                phase: "parse".to_string(),
                error_type: "SyntaxError".to_string(),
            })
        );

        let pos_case = Test262TestCase {
            file_path: "language/expressions/addition/basic.js".to_string(),
            es_clause: "12.8.3".to_string(),
            description: "basic".to_string(),
            source: "assert.sameValue(1 + 2, 3);".to_string(),
            expected_outcome: Test262ExpectedOutcome::Pass,
            features: Vec::new(),
            flags: Vec::new(),
            includes: Vec::new(),
            negative: None,
        };
        let vectors = h.generate_case_vectors(&[pos_case]).unwrap();
        assert_eq!(vectors.len(), 2);
        assert_eq!(vectors[0].test_id, "language/expressions/addition/basic.js");
        assert_eq!(vectors[0].expected_value, "TEST262_PASS");
        assert!(!vectors[0].source.starts_with("\"use strict\";"));
        assert!(vectors[0].source.contains("assert.sameValue"));
        assert_eq!(
            vectors[1].test_id,
            "language/expressions/addition/basic.js#strict"
        );
        assert!(vectors[1].source.starts_with("\"use strict\";\n"));
    }

    #[test]
    fn quotes_in_plain_scalars_are_content_and_root_indent_is_relative() {
        let meta = harness()
            .parse_frontmatter(
                r#" description: Function argument that isn't provided # comment
   has the value "undefined".
 info: 'a # literal and a doubled '' quote' # comment
 features: [TC39's-feature, "hash # inside quotes"] # comment
 negative:
   phase: parse
   type: SyntaxError
"#,
            )
            .unwrap();
        assert_eq!(
            meta["description"],
            "Function argument that isn't provided has the value \"undefined\"."
        );
        assert_eq!(meta["info"], "a # literal and a doubled ' quote");
        assert_eq!(meta["features"], "TC39's-feature, hash # inside quotes");
        assert_eq!(meta["negative.type"], "SyntaxError");
        for malformed in [
            "description: 'unfinished",
            "includes: [first.js, \"unfinished]",
            "   description: text\n flags: [async]",
        ] {
            assert!(
                harness().parse_frontmatter(malformed).is_err(),
                "{malformed}"
            );
        }
    }

    #[test]
    fn parse_frontmatter_rejects_duplicate_keys_anchors_unknown_flags_and_malformed_negative() {
        let h = harness();

        // Duplicate top-level key
        let err = h
            .parse_frontmatter("esid: 1.0\nesid: 2.0\n")
            .expect_err("duplicate top-level key must fail closed");
        assert!(err.to_string().contains("duplicate"));

        // Duplicate nested negative key
        let err = h
            .parse_frontmatter("negative:\n  phase: parse\n  phase: runtime\n  type: SyntaxError\n")
            .expect_err("duplicate negative.phase must fail closed");
        assert!(err.to_string().contains("duplicate"));

        // YAML anchor / alias rejection
        let err = h
            .parse_frontmatter("description: &bomb foo\ninfo: *bomb\n")
            .expect_err("YAML anchors/aliases must be rejected");
        assert!(err.to_string().contains("anchors"));

        // Unknown execution flag
        let err = h
            .parse_frontmatter("flags: [onlyStrict, inventedFlag]\n")
            .expect_err("unknown Test262 flag must fail closed");
        assert!(err.to_string().contains("unknown Test262 execution flag"));

        // Conflicting flags
        let err = h
            .parse_frontmatter("flags: [onlyStrict, noStrict]\n")
            .expect_err("conflicting strict flags must fail closed");
        assert!(err.to_string().contains("conflicting"));

        // Malformed negative block (missing type)
        let err = h
            .parse_frontmatter("negative:\n  phase: parse\n")
            .expect_err("negative without type must fail closed");
        assert!(err.to_string().contains("negative.type"));

        // BOM + CRLF + quoted colon + inline comment + escaped single-quote `''`
        // + multiline plain description + multiline flow features + raw CRLF source.
        let (front, src) = h
            .split_frontmatter(
                "\u{feff}/*---\r\ndescription: 'don''t throw: ok'\r\n  continuation line\r\nflags: [async] # trailing comment\r\nfeatures: [\r\n  BigInt,\r\n  'Symbol'\r\n]\r\n---*/\r\n$DONE();\r\n",
            )
            .expect("BOM + CRLF frontmatter splits");
        let meta = h.parse_frontmatter(&front).expect("parses cleanly");
        assert_eq!(
            meta.get("description").map(String::as_str),
            Some("don't throw: ok continuation line")
        );
        assert_eq!(
            h.parse_list_field(&meta, "flags"),
            vec!["async".to_string()]
        );
        assert_eq!(
            h.parse_list_field(&meta, "features"),
            vec!["BigInt".to_string(), "Symbol".to_string()]
        );
        // Raw source CRLF must be preserved verbatim.
        assert!(src.contains("\r\n$DONE();\r\n"));

        // Reject merge key inside flow negative map as well.
        let err = h
            .parse_frontmatter("negative: { <<: base, phase: parse, type: SyntaxError }\n")
            .expect_err("merge key inside flow negative map must fail closed");
        assert!(err.to_string().contains("merge"));
    }
}
