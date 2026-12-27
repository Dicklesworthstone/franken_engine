//! The members of `require('process')` that ordinary code reads (bd-zfara).
//!
//! `process_module.js` completes the native object of
//! `InterpreterCore::process_core_module`. It only runs as the engine's own
//! runtime module: a program's `require('process')` stays a runtime load, so
//! every file and import shares one object. Each operation below is the one
//! that the direct form of the member lowers to, or the console's, and keeps
//! its grant and its label checks.

pub(super) const BINDING: &str = "%process_module";
pub(super) const SOURCE: &str = include_str!("process_module.js");
pub(super) const GLOBALS: [&str; 12] = [
    "Array",
    "ArrayBuffer",
    "BigInt",
    "Buffer",
    "Error",
    "Math",
    "Object",
    "RangeError",
    "Reflect",
    "String",
    "Symbol",
    "TypeError",
];

/// The spelling in the source, the intrinsic, and its hostcall. The next-tick
/// operation is util's and is not repeated here.
const OPERATIONS: [(&str, &str, &str); 19] = [
    (
        "__franken_process_object",
        "%ProcessObject",
        "builtin:ProcessObject",
    ),
    (
        "__franken_process_environment",
        "%ProcessEnvironment",
        "builtin:ProcessEnvironment",
    ),
    (
        "__franken_process_environment_names",
        "%ProcessEnvironmentNames",
        "builtin:ProcessEnvironmentNames",
    ),
    (
        "__franken_process_builtin_module",
        "%ProcessBuiltinModule",
        "builtin:ProcessBuiltinModule",
    ),
    (
        "__franken_process_events",
        "%NativeEventsModule",
        "builtin:NativeEventsModule",
    ),
    (
        "__franken_process_string_decoder",
        "%NativeStringDecoderModule",
        "builtin:NativeStringDecoderModule",
    ),
    (
        "__franken_process_platform",
        "%ProcessPlatform",
        "builtin:OsPlatform",
    ),
    ("__franken_process_arch", "%ProcessArch", "builtin:OsArch"),
    (
        "__franken_process_version",
        "%ProcessVersion",
        "builtin:ProcessVersion",
    ),
    (
        "__franken_process_versions",
        "%ProcessVersions",
        "builtin:ProcessVersions",
    ),
    (
        "__franken_process_cwd",
        "%ProcessCwd",
        "builtin:PathResolve",
    ),
    (
        "__franken_process_now",
        "%ProcessNow",
        "builtin:PerformanceNow",
    ),
    (
        "__franken_process_exit",
        "%ProcessExit",
        "builtin:ProcessExit",
    ),
    (
        "__franken_process_write_output",
        "%ProcessWriteOutput",
        crate::capability::PROCESS_STDOUT_CAPABILITY,
    ),
    (
        "__franken_process_write_error",
        "%ProcessWriteError",
        crate::capability::PROCESS_STDERR_CAPABILITY,
    ),
    ("__franken_env_read", "%EnvRead", "env:read"),
    ("__franken_env_has", "%EnvHas", "env:has"),
    (
        "__franken_env_mode_read",
        "%EnvModeRead",
        crate::capability::ENV_MODE_READ_CAPABILITY,
    ),
    (
        "__franken_env_mode_has",
        "%EnvModeHas",
        crate::capability::ENV_MODE_HAS_CAPABILITY,
    ),
];

pub(super) fn placeholder_intrinsic(name: &str) -> Option<&'static str> {
    OPERATIONS
        .iter()
        .find_map(|(placeholder, intrinsic, _)| (*placeholder == name).then_some(*intrinsic))
}

pub(super) fn intrinsic_capability(name: &str) -> Option<&'static str> {
    OPERATIONS
        .iter()
        .find_map(|(_, intrinsic, capability)| (*intrinsic == name).then_some(*capability))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::super::{
        PureModule, module_source_with_runtime_sources, parse_module_source,
        rewrite_commonjs_util_requires, rewrite_util_requires, tests::free_names,
    };
    use super::{GLOBALS, OPERATIONS, SOURCE, intrinsic_capability};
    use crate::ast::ParseGoal;
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    #[test]
    fn the_source_reads_only_its_globals_and_operations() {
        let mut expected: BTreeSet<String> = GLOBALS.iter().map(|name| (*name).into()).collect();
        expected.extend(OPERATIONS.iter().map(|(name, ..)| (*name).to_string()));
        expected.insert("__franken_util_callbackify_next_tick".to_string());
        assert_eq!(
            free_names(&mut parse_module_source(PureModule::Process).expect("parses")),
            expected
        );
        let names: BTreeSet<String> = GLOBALS.iter().map(|name| (*name).into()).collect();
        let mut protected = BTreeSet::from([
            "globalThis".to_string(),
            "%NodeError".to_string(),
            "%UtilCallbackifyNextTick".to_string(),
        ]);
        protected.extend(OPERATIONS.iter().map(|(_, name, _)| (*name).to_string()));
        assert_eq!(
            free_names(
                &mut module_source_with_runtime_sources(&names, PureModule::Process, true)
                    .expect("builds")
            ),
            protected
        );
        for (placeholder, intrinsic, capability) in OPERATIONS {
            assert_eq!(intrinsic_capability(placeholder), None);
            assert_eq!(intrinsic_capability(intrinsic), Some(capability));
        }
    }

    /// The source asks for a name in this list without the env_read grant.
    #[test]
    fn the_source_knows_exactly_the_mode_names() {
        let list = SOURCE
            .split_once("for (const name of [")
            .and_then(|(_, rest)| rest.split_once(']'))
            .expect("the list of mode names")
            .0;
        let names: Vec<&str> = list
            .split(',')
            .map(|name| name.trim().trim_matches('\''))
            .collect();
        assert_eq!(names, crate::capability::ENVIRONMENT_MODE_NAMES);
    }

    #[test]
    fn a_program_does_not_get_its_own_copy_of_the_module() {
        for source in [
            "const p = require('process'); p.exit();",
            "const p = require('node:process'); p.exit();",
        ] {
            let tree = CanonicalEs2020Parser
                .parse_with_options(
                    ParserSource {
                        label: "program.js".into(),
                        text: source.into(),
                    },
                    ParseGoal::Script,
                    &ParserOptions::default(),
                )
                .expect("program parses");
            assert!(rewrite_util_requires(&tree).unwrap().is_none());
            assert!(rewrite_commonjs_util_requires(&tree).unwrap().is_none());
        }
    }
}
