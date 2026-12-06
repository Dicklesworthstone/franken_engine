//! Test262 conformance harness for strict mode semantics (ES2020 Section 10.2.1)
//!
//! This harness implements Pattern 4 (Spec-Derived Test Matrix) targeting
//! ECMAScript strict mode restrictions from Section 10.2.1 "Strict Mode Code"
//! and related sections.
//!
//! Strict mode fundamentally changes JavaScript semantics by:
//! - Rejecting `with` statements (Section 13.11.1)
//! - Rejecting octal numeric literals (Section 11.8.3)
//! - Rejecting duplicate formal parameters (Section 14.1.2)
//! - Changing `this` binding semantics (Section 10.2.1.1)
//! - Making undeclared assignments throw ReferenceError (Section 8.1.1.2.1)

#![forbid(unsafe_code)]
#![allow(clippy::needless_borrows_for_generic_args, clippy::too_many_arguments)]

use frankenengine_engine::HybridRouter;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser_api_stability::parse_script;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod _support;
use _support::test262_common::assert_report_json_round_trips;

// ---------------------------------------------------------------------------
// Test262 Strict Mode Conformance Schema
// ---------------------------------------------------------------------------

const SCHEMA_VERSION: &str = "franken-engine.strict-mode-test262-conformance.v1";
const BEAD_ID: &str = "PearlTower-strict-mode-conformance-audit";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictModeTestCategory {
    /// "use strict" directive recognition
    DirectiveRecognition,
    /// with statement rejection in strict mode
    WithStatementRejection,
    /// Octal literal syntax errors
    OctalLiteralRejection,
    /// Duplicate formal parameter errors
    DuplicateParameterRejection,
    /// this binding semantics (undefined vs global)
    ThisBindingSemantics,
    /// Assignment to undeclared identifiers
    UndeclaredAssignmentRejection,
    /// Delete of unqualified identifiers
    DeleteIdentifierRejection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictModeResult {
    /// Expected strict mode error was thrown
    CorrectRejection,
    /// Code executed when it should have been rejected
    FalseAcceptance,
    /// Wrong error type or parse succeeded unexpectedly
    IncorrectBehavior,
    /// Parser or execution failed for reasons unrelated to strict mode
    ExecutionError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedOutcome {
    /// Should parse and execute successfully
    Success,
    /// Should fail at parse time (SyntaxError)
    ParseError,
    /// Should fail at runtime (ReferenceError, TypeError)
    RuntimeError,
}

#[derive(Debug, Clone)]
pub struct StrictModeTestCase {
    pub id: String,
    pub description: String,
    pub es2020_section: String,
    pub category: StrictModeTestCategory,
    pub source: String,
    pub expected_outcome: ExpectedOutcome,
    pub expected_error_type: Option<String>,
}

// ---------------------------------------------------------------------------
// Test Suite Implementation
// ---------------------------------------------------------------------------

pub struct StrictModeConformanceHarness;

impl StrictModeConformanceHarness {
    pub fn test_cases() -> Vec<StrictModeTestCase> {
        vec![
            // ── Directive Recognition ──
            StrictModeTestCase {
                id: "ES2020-10.2.1-directive-string-literal".to_string(),
                description: "\"use strict\" directive as string literal enables strict mode".to_string(),
                es2020_section: "10.2.1".to_string(),
                category: StrictModeTestCategory::DirectiveRecognition,
                source: "\"use strict\"; var x = 1;".to_string(),
                expected_outcome: ExpectedOutcome::Success,
                expected_error_type: None,
            },

            StrictModeTestCase {
                id: "ES2020-10.2.1-directive-function-scope".to_string(),
                description: "\"use strict\" directive in function scope enables function strict mode".to_string(),
                es2020_section: "10.2.1".to_string(),
                category: StrictModeTestCategory::DirectiveRecognition,
                source: "function f() { \"use strict\"; return 42; } f();".to_string(),
                expected_outcome: ExpectedOutcome::Success,
                expected_error_type: None,
            },

            // ── With Statement Rejection ──
            StrictModeTestCase {
                id: "ES2020-13.11.1-with-statement-global-strict".to_string(),
                description: "with statement in global strict mode should be SyntaxError".to_string(),
                es2020_section: "13.11.1".to_string(),
                category: StrictModeTestCategory::WithStatementRejection,
                source: "\"use strict\"; with (obj) { x = 1; }".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            StrictModeTestCase {
                id: "ES2020-13.11.1-with-statement-function-strict".to_string(),
                description: "with statement in function strict mode should be SyntaxError".to_string(),
                es2020_section: "13.11.1".to_string(),
                category: StrictModeTestCategory::WithStatementRejection,
                source: "function f() { \"use strict\"; with (obj) { return x; } }".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            // ── Octal Literal Rejection ──
            StrictModeTestCase {
                id: "ES2020-11.8.3-octal-literal-global-strict".to_string(),
                description: "Octal literal 077 in global strict mode should be SyntaxError".to_string(),
                es2020_section: "11.8.3".to_string(),
                category: StrictModeTestCategory::OctalLiteralRejection,
                source: "\"use strict\"; var x = 077;".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            StrictModeTestCase {
                id: "ES2020-11.8.3-octal-literal-function-strict".to_string(),
                description: "Octal literal in function strict mode should be SyntaxError".to_string(),
                es2020_section: "11.8.3".to_string(),
                category: StrictModeTestCategory::OctalLiteralRejection,
                source: "function f() { \"use strict\"; return 077; }".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            // ── Duplicate Parameter Rejection ──
            StrictModeTestCase {
                id: "ES2020-14.1.2-duplicate-param-global-strict".to_string(),
                description: "Duplicate formal parameters in global strict mode should be SyntaxError".to_string(),
                es2020_section: "14.1.2".to_string(),
                category: StrictModeTestCategory::DuplicateParameterRejection,
                source: "\"use strict\"; function f(a, a) { return a; }".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            StrictModeTestCase {
                id: "ES2020-14.1.2-duplicate-param-function-strict".to_string(),
                description: "Duplicate formal parameters in function strict mode should be SyntaxError".to_string(),
                es2020_section: "14.1.2".to_string(),
                category: StrictModeTestCategory::DuplicateParameterRejection,
                source: "function f() { \"use strict\"; function g(x, x) { return x; } }".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            // ── This Binding Semantics ──
            StrictModeTestCase {
                id: "ES2020-10.2.1.1-this-undefined-function-call".to_string(),
                description: "this in strict mode function call should be undefined, not global object".to_string(),
                es2020_section: "10.2.1.1".to_string(),
                category: StrictModeTestCategory::ThisBindingSemantics,
                source: "\"use strict\"; function f() { return this; } var result = f(); result === undefined;".to_string(),
                expected_outcome: ExpectedOutcome::Success,
                expected_error_type: None,
            },

            StrictModeTestCase {
                id: "ES2020-10.2.1.1-this-undefined-function-strict-directive".to_string(),
                description: "this in function with strict directive should be undefined".to_string(),
                es2020_section: "10.2.1.1".to_string(),
                category: StrictModeTestCategory::ThisBindingSemantics,
                source: "function f() { \"use strict\"; return this === undefined; } f();".to_string(),
                expected_outcome: ExpectedOutcome::Success,
                expected_error_type: None,
            },

            // ── Undeclared Assignment Rejection ──
            StrictModeTestCase {
                id: "ES2020-8.1.1.2.1-undeclared-assignment-global-strict".to_string(),
                description: "Assignment to undeclared variable in global strict mode should throw ReferenceError".to_string(),
                es2020_section: "8.1.1.2.1".to_string(),
                category: StrictModeTestCategory::UndeclaredAssignmentRejection,
                source: "\"use strict\"; undeclaredVar = 42;".to_string(),
                expected_outcome: ExpectedOutcome::RuntimeError,
                expected_error_type: Some("ReferenceError".to_string()),
            },

            StrictModeTestCase {
                id: "ES2020-8.1.1.2.1-undeclared-assignment-function-strict".to_string(),
                description: "Assignment to undeclared variable in function strict mode should throw ReferenceError".to_string(),
                es2020_section: "8.1.1.2.1".to_string(),
                category: StrictModeTestCategory::UndeclaredAssignmentRejection,
                source: "function f() { \"use strict\"; undeclaredVar = 42; } f();".to_string(),
                expected_outcome: ExpectedOutcome::RuntimeError,
                expected_error_type: Some("ReferenceError".to_string()),
            },

            // ── Delete Identifier Rejection ──
            StrictModeTestCase {
                id: "ES2020-12.5.4.2-delete-identifier-global-strict".to_string(),
                description: "delete of unqualified identifier in global strict mode should be SyntaxError".to_string(),
                es2020_section: "12.5.4.2".to_string(),
                category: StrictModeTestCategory::DeleteIdentifierRejection,
                source: "\"use strict\"; var x = 1; delete x;".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },

            StrictModeTestCase {
                id: "ES2020-12.5.4.2-delete-identifier-function-strict".to_string(),
                description: "delete of unqualified identifier in function strict mode should be SyntaxError".to_string(),
                es2020_section: "12.5.4.2".to_string(),
                category: StrictModeTestCategory::DeleteIdentifierRejection,
                source: "function f() { \"use strict\"; var y = 2; delete y; }".to_string(),
                expected_outcome: ExpectedOutcome::ParseError,
                expected_error_type: Some("SyntaxError".to_string()),
            },
        ]
    }

    /// Execute a single strict mode test case and classify the result.
    fn execute_test_case(test: &StrictModeTestCase) -> StrictModeResult {
        // Try to parse the source
        let parse_result = parse_script(&test.source);

        match (&test.expected_outcome, parse_result) {
            // Case 1: Expected parse error, got parse error
            (ExpectedOutcome::ParseError, Err(_)) => StrictModeResult::CorrectRejection,

            // Case 2: Expected parse error, but parsing succeeded
            (ExpectedOutcome::ParseError, Ok(_)) => StrictModeResult::FalseAcceptance,

            // Case 3: Expected success or runtime error, but parse failed
            (ExpectedOutcome::Success | ExpectedOutcome::RuntimeError, Err(_)) => {
                StrictModeResult::IncorrectBehavior
            }

            // Case 4: Parse succeeded, now try execution
            (expected, Ok(tree)) => {
                let ir0 = Ir0Module::from_syntax_tree(tree, "strict_mode_test.js");
                let lower_result = lower_ir0_to_ir3(
                    &ir0,
                    &LoweringContext::new("strict-test", "strict-test", "strict-test"),
                );

                let ir3 = match lower_result {
                    Ok(result) => result.ir3,
                    Err(_) => return StrictModeResult::ExecutionError,
                };

                // Try to execute
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = BTreeSet::from([
                    RuntimeCapability::VmDispatch,
                    RuntimeCapability::HeapAllocate,
                ]);
                let mut interpreter = InterpreterCore::new(config, "strict-test");
                let exec_result = interpreter.execute(&ir3);

                match (expected, exec_result) {
                    // Expected success, got success
                    (ExpectedOutcome::Success, Ok(_)) => StrictModeResult::CorrectRejection,

                    // Expected runtime error, got error
                    (ExpectedOutcome::RuntimeError, Err(_)) => StrictModeResult::CorrectRejection,

                    // Expected runtime error, but succeeded
                    (ExpectedOutcome::RuntimeError, Ok(_)) => StrictModeResult::FalseAcceptance,

                    // Expected success, but got error
                    (ExpectedOutcome::Success, Err(_)) => StrictModeResult::IncorrectBehavior,

                    // This case shouldn't happen given our match structure
                    _ => StrictModeResult::ExecutionError,
                }
            }
        }
    }

    /// Run the complete strict mode conformance test suite.
    pub fn run_conformance_suite() -> StrictModeConformanceReport {
        let test_cases = Self::test_cases();
        let mut results = std::collections::BTreeMap::new();
        let mut stats = StrictModeConformanceStatistics::default();

        for test in &test_cases {
            let result = Self::execute_test_case(test);

            match result {
                StrictModeResult::CorrectRejection => stats.correct_rejections += 1,
                StrictModeResult::FalseAcceptance => stats.false_acceptances += 1,
                StrictModeResult::IncorrectBehavior => stats.incorrect_behaviors += 1,
                StrictModeResult::ExecutionError => stats.execution_errors += 1,
            }

            results.insert(test.id.clone(), result);
        }

        stats.total_tests = test_cases.len() as u32;

        StrictModeConformanceReport {
            schema_version: SCHEMA_VERSION.to_string(),
            bead_id: BEAD_ID.to_string(),
            test_results: results,
            statistics: stats,
        }
    }
}

// ---------------------------------------------------------------------------
// Conformance Report Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrictModeConformanceReport {
    pub schema_version: String,
    pub bead_id: String,
    pub test_results: std::collections::BTreeMap<String, StrictModeResult>,
    pub statistics: StrictModeConformanceStatistics,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StrictModeConformanceStatistics {
    pub total_tests: u32,
    pub correct_rejections: u32,
    pub false_acceptances: u32,
    pub incorrect_behaviors: u32,
    pub execution_errors: u32,
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_mode_conformance_execution_produces_report() {
        let report = StrictModeConformanceHarness::run_conformance_suite();

        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.bead_id, BEAD_ID);
        assert!(!report.test_results.is_empty());
        assert!(report.statistics.total_tests > 0);
    }

    /// strict-mode test262 case ids the engine currently mis-handles
    /// (bd-bg9l1.13). A pass is `CorrectRejection` (the harness classifies every
    /// correctly-accepted and correctly-rejected case as such); `FalseAcceptance`
    /// / `IncorrectBehavior` / `ExecutionError` are gaps. Before this gate the
    /// only assertions here were `!test_results.is_empty()` and `total_tests > 0`,
    /// so a regression turning every case into a false-acceptance stayed green.
    /// These are genuine strict-mode enforcement gaps (octal literals, `delete`
    /// of identifiers, duplicate params, undeclared assignment) surfaced by the
    /// audit; closing them is tracked under the bd-bg9l1 epic.
    // Every gap this list named is closed: strict `delete identifier` and
    // duplicate parameters were SyntaxErrors at main a31192a04 (gate58's
    // binary), legacy octal literals since landing 59 (gate59e's), as in
    // Node v22.2.0. A gap that reopens fails the matrix test below.
    const KNOWN_STRICT_MODE_GAPS: &[&str] = &[];

    fn eval_value_bd_0k19b(source: &str) -> String {
        let mut engine = HybridRouter::default();
        engine
            .eval(source)
            .unwrap_or_else(|error| panic!("bd-0k19b eval failed for {source:?}: {error}"))
            .value
            .to_string()
    }

    #[test]
    fn unresolved_assignment_observes_parser_authored_strictness_bd_0k19b() {
        let cases = [
            (
                "sloppy script creates a readable global",
                "missing_bd_0k19b = 41; missing_bd_0k19b + 1;",
                "42",
            ),
            (
                "sloppy assignment itself supplies the script completion value",
                "0; completion_global_bd_0k19b = 7;",
                "7",
            ),
            (
                "sloppy assignment remains readable after supplying completion",
                "0; readable_completion_bd_0k19b = 7; readable_completion_bd_0k19b;",
                "7",
            ),
            (
                "sloppy assignment updates its previously created realm global",
                "updated_global_bd_0k19b = 1; updated_global_bd_0k19b = 2; updated_global_bd_0k19b;",
                "2",
            ),
            (
                "sloppy function creates a realm global",
                "function write(){ function_global_bd_0k19b = 7; } write(); function_global_bd_0k19b;",
                "7",
            ),
            (
                "sloppy generator write survives resumption snapshots",
                "function* write(){ generator_global_bd_0k19b = 8; } write().next(); generator_global_bd_0k19b;",
                "8",
            ),
            (
                "suspended generator observes a later realm-global creation",
                "function* read(){ yield late_generator_global_bd_0k19b; } let iterator = read(); late_generator_global_bd_0k19b = 7; iterator.next().value;",
                "7",
            ),
            (
                "sloppy generated-function write persists in the canonical generated realm across module snapshots",
                r#"Function("generated_global_bd_0k19b = 9")(); Function("return generated_global_bd_0k19b;")();"#,
                "9",
            ),
            (
                "sloppy generated-function write stays isolated from the caller realm (bd-fw7zd.8.3)",
                r#"Function("isolated_generated_bd_0k19b = 9")(); typeof isolated_generated_bd_0k19b;"#,
                "undefined",
            ),
            (
                "strict function updates a preexisting sloppy global",
                "shared_bd_0k19b = 1; function write(){ 'use strict'; shared_bd_0k19b = 9; } write(); shared_bd_0k19b;",
                "9",
            ),
            (
                "captured outer lexical is materialized on its first write",
                "let captured_bd_0k19b = 0; function write(){ captured_bd_0k19b = 1; } write(); captured_bd_0k19b;",
                "1",
            ),
            (
                "suspended assignment retains its realm binding",
                "shared_resume_bd_0k19b = 1; function* write(){ shared_resume_bd_0k19b = (yield 0) || 2; } let iterator = write(); iterator.next(); iterator.next(); shared_resume_bd_0k19b;",
                "2",
            ),
            (
                "escaped faux directive remains sloppy",
                r#""use\x20strict"; escaped_bd_0k19b = 3; escaped_bd_0k19b;"#,
                "3",
            ),
            (
                "typeof a missing dynamic name remains non-throwing",
                "typeof never_created_bd_0k19b;",
                "undefined",
            ),
            (
                "an ordinary missing-name read throws",
                r#"let result = ""; try { never_read_bd_0k19b; } catch (error) { result = error.name; } result;"#,
                "ReferenceError",
            ),
            (
                "sloppy delete of a missing name does not read it",
                "delete never_deleted_bd_0k19b;",
                "true",
            ),
        ];

        for (label, source, expected) in cases {
            assert_eq!(eval_value_bd_0k19b(source), expected, "{label}");
        }
    }

    #[test]
    fn strict_missing_assignment_throws_reference_error_at_putvalue_bd_0k19b() {
        let cases = [
            (
                "script directive",
                r#""use strict"; let side = 0; let result = ""; try { missing_script_bd_0k19b = (side = 1); } catch (error) { result = error.name + ":" + side; } result;"#,
                "ReferenceError:1",
            ),
            (
                "function directive",
                r#"function run(){ "use strict"; try { missing_function_bd_0k19b = 1; } catch (error) { return error.name; } } run();"#,
                "ReferenceError",
            ),
            (
                "inherited script strictness",
                r#""use strict"; function run(){ try { missing_inherited_bd_0k19b = 1; } catch (error) { return error.name; } } run();"#,
                "ReferenceError",
            ),
            (
                "simple assignment keeps its pre-rhs unresolvable reference",
                r#"function make(){ frozen_reference_bd_0k19b = 1; return 2; } function run(){ "use strict"; let kind = ""; try { frozen_reference_bd_0k19b = make(); } catch (error) { kind = error.name; } return kind + ":" + frozen_reference_bd_0k19b; } run();"#,
                "ReferenceError:1",
            ),
            (
                "pre-rhs status survives generator suspension",
                r#"let result = ""; function* run(){ "use strict"; try { suspended_reference_bd_0k19b = yield 0; } catch (error) { result = error.name; } } let iterator = run(); iterator.next(); suspended_reference_bd_0k19b = 1; iterator.next(2); result + ":" + suspended_reference_bd_0k19b;"#,
                "ReferenceError:1",
            ),
        ];

        for (label, source, expected) in cases {
            assert_eq!(eval_value_bd_0k19b(source), expected, "{label}");
        }
    }

    fn eval_value_bd_1piai(source: &str) -> String {
        let mut engine = HybridRouter::default();
        engine
            .eval(source)
            .unwrap_or_else(|error| panic!("bd-1piai eval failed for {source:?}: {error}"))
            .value
            .to_string()
    }

    #[test]
    fn builtin_global_rebinding_uses_runtime_name_resolution_bd_1piai() {
        let cases = [
            (
                "strict Date assignment updates the existing realm binding",
                r#""use strict"; Date = 0; Date;"#,
                "0",
            ),
            (
                "typeof observes a strict Date replacement",
                r#""use strict"; Date = 0; typeof Date;"#,
                "number",
            ),
            (
                "strict Math assignment updates the existing realm binding",
                r#""use strict"; Math = 1; Math;"#,
                "1",
            ),
            (
                "strict Promise assignment updates the existing realm binding",
                r#""use strict"; Promise = 2; Promise;"#,
                "2",
            ),
            (
                "Date replacement controls a later static call",
                "Date = { now: () => 17 }; Date.now();",
                "17",
            ),
            (
                "Math replacement controls a later static call",
                "Math = { abs: value => value + 42 }; Math.abs(-1);",
                "41",
            ),
            (
                "Promise replacement controls a later static call",
                "Promise = { resolve: value => value + 1 }; Promise.resolve(4);",
                "5",
            ),
            (
                "lexical Promise shadowing bypasses the realm builtin",
                "let Promise = { resolve: value => value + 2 }; Promise.resolve(3);",
                "5",
            ),
            (
                "nested writes remain visible after the function returns",
                "function replace(){ Promise = { resolve: value => value + 1 }; } replace(); Promise.resolve(4);",
                "5",
            ),
            (
                "generator writes remain visible after resumption",
                "function* replace(){ Promise = { resolve: value => value + 1 }; } replace().next(); Promise.resolve(4);",
                "5",
            ),
        ];

        for (label, source, expected) in cases {
            assert_eq!(eval_value_bd_1piai(source), expected, "{label}");
        }
    }

    #[test]
    fn builtin_global_objects_keep_writable_properties_and_defaults_bd_1piai() {
        let cases = [
            (
                "Math method properties are writable",
                "Math.abs = value => 7; Math.abs(-1);",
                "7",
            ),
            (
                "Math aliases share object identity",
                "let mathAlias = Math; mathAlias.abs = value => 9; Math.abs(-1);",
                "9",
            ),
            (
                "Date static properties are writable",
                "Date.now = () => 7; Date.now();",
                "7",
            ),
            (
                "Date aliases share callable property identity",
                "let dateAlias = Date; dateAlias.now = () => 8; Date.now();",
                "8",
            ),
            (
                "Promise static properties are writable",
                "Promise.resolve = value => value + 1; Promise.resolve(4);",
                "5",
            ),
            (
                "Date static properties are configurable",
                "delete Date.now; typeof Date.now;",
                "undefined",
            ),
            (
                // `Promise` is a constructor: Node v22.2.0 prints
                // "function:object:function". "object" pinned the pre-
                // bd-9vouw.34 bug where the global was a plain namespace.
                "default global shapes remain available",
                "typeof Date + ':' + typeof Math + ':' + typeof Promise;",
                "function:object:function",
            ),
            (
                "default Math methods remain callable through aliases",
                "let abs = Math.abs; abs(-2);",
                "2",
            ),
            (
                "default Math constants remain readable",
                "Math.PI > 3;",
                "true",
            ),
            (
                "default Date construction remains available",
                "new Date(0).getTime();",
                "0",
            ),
            (
                "default Date construction accepts spread arguments",
                "new Date(...[0]).getTime();",
                "0",
            ),
            (
                "Reflect.construct accepts the Date builtin",
                "Reflect.construct(Date, [0]).getTime();",
                "0",
            ),
            (
                "default Date.now remains callable",
                "typeof Date.now();",
                "number",
            ),
            (
                "default Promise methods still create promises",
                "typeof Promise.resolve(1).then;",
                "function",
            ),
        ];

        for (label, source, expected) in cases {
            assert_eq!(eval_value_bd_1piai(source), expected, "{label}");
        }
    }

    #[test]
    fn strict_mode_full_matrix_matches_known_gap_set() {
        let report = StrictModeConformanceHarness::run_conformance_suite();
        let mut observed_detail: Vec<(String, String)> = Vec::new();
        for (id, result) in &report.test_results {
            match result {
                StrictModeResult::CorrectRejection => {}
                other => observed_detail.push((id.clone(), format!("{other:?}"))),
            }
        }
        let observed: std::collections::BTreeSet<&str> =
            observed_detail.iter().map(|(id, _)| id.as_str()).collect();
        let expected: std::collections::BTreeSet<&str> =
            KNOWN_STRICT_MODE_GAPS.iter().copied().collect();
        assert_eq!(
            observed, expected,
            "strict-mode gap set drifted from KNOWN_STRICT_MODE_GAPS \
             (bd-bg9l1.13). If a gap closed, remove it from the constant. If a \
             new gap opened, file or extend a follow-up bead before silencing \
             it. Observed gaps with detail:\n{observed_detail:#?}"
        );
    }

    #[test]
    fn test_cases_have_valid_categories() {
        let test_cases = StrictModeConformanceHarness::test_cases();

        for test in &test_cases {
            // Ensure all test cases have proper IDs and categories
            assert!(!test.id.is_empty(), "Test ID should not be empty");
            assert!(
                !test.description.is_empty(),
                "Description should not be empty"
            );
            assert!(!test.source.is_empty(), "Source should not be empty");
            // bd-s2ubw (FIND-15): every case must declare its ES2020 §
            // anchor; without this assertion an empty/missing tag can land
            // silently and the spec-section coverage report under-counts.
            assert!(
                !test.es2020_section.is_empty(),
                "case es2020_section must be non-empty (case id: {})",
                test.id
            );
        }
    }

    #[test]
    fn strict_directive_recognition_basic() {
        let test = StrictModeTestCase {
            id: "test-directive".to_string(),
            description: "Test directive recognition".to_string(),
            es2020_section: "10.2.1".to_string(),
            category: StrictModeTestCategory::DirectiveRecognition,
            source: "\"use strict\"; var x = 1;".to_string(),
            expected_outcome: ExpectedOutcome::Success,
            expected_error_type: None,
        };

        let result = StrictModeConformanceHarness::execute_test_case(&test);
        // This test should pass - basic strict directive with valid code
        assert_eq!(result, StrictModeResult::CorrectRejection);
    }

    /// bd-rqev5 (FIND-10): every conformance harness must prove its report
    /// survives a serde_json round-trip and carries the canonical schema pin.
    #[test]
    fn report_round_trips_through_serde_json() {
        let report = StrictModeConformanceHarness::run_conformance_suite();
        assert_report_json_round_trips(&report, SCHEMA_VERSION, &report.schema_version);
    }
}
