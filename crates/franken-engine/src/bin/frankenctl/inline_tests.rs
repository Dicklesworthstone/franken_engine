use super::*;
use frankenengine_engine::authority_footprint::analyze_authority_footprint;
use frankenengine_engine::differential_oracle::{
    DifferentialComparisonMode, DifferentialDivergenceClass, DifferentialDivergenceFinding,
};
use frankenengine_engine::receipt_verifier_pipeline::VerifierLogEvent;
use frankenengine_engine::runtime_diagnostics_cli::EvidenceSeverity;

#[test]
fn report_encoder_matches_pretty_json_across_nested_and_empty_values() {
    fn check(value: &impl Serialize) {
        let expected = serde_json::to_vec_pretty(value).expect("serde reference");
        assert_eq!(
            encode_json_value(value, "report").expect("report"),
            expected
        );
    }

    #[derive(Serialize)]
    enum Item {
        Empty,
        Payload(Vec<u8>),
        Pair(Option<u64>, &'static str),
        Decision {
            inputs: Vec<Vec<u8>>,
            selected: bool,
        },
    }
    let rows = [
        Item::Empty,
        Item::Payload((0..=u8::MAX).collect()),
        Item::Pair(None, "λ🙂\u{0000}\t\r\n\"\\"),
        Item::Pair(Some(u64::MAX), ""),
        Item::Decision {
            inputs: vec![vec![], vec![7], vec![]],
            selected: true,
        },
    ];
    check(&rows);
    check(&BTreeMap::from([(1, &rows), (9, &rows)]));
    check(&(-0.0, std::f64::consts::PI, f64::INFINITY, i128::MIN));

    let mut value = serde_json::json!([[], {}, {"key": []}, [{}], {}, null]);
    for level in 0..=68 {
        check(&value);
        value = if level % 2 == 0 {
            serde_json::Value::Array(vec![value, serde_json::json!({})])
        } else {
            serde_json::Value::Object(serde_json::Map::from_iter([
                ("empty".into(), serde_json::json!([])),
                ("value".into(), value),
            ]))
        };
    }
}

#[test]
fn report_encoder_keeps_the_target_and_error_on_invalid_map_keys() {
    let invalid = BTreeMap::from([((3, 5), "invalid")]);
    let reference = serde_json::to_vec_pretty(&invalid).unwrap_err();
    assert_eq!(
        encode_json_value(&invalid, "run report").unwrap_err(),
        format!("failed to encode JSON for run report: {reference}")
    );
}

#[test]
fn runtime_evidence_producer_ids_bind_each_fresh_run() {
    let first =
        runtime_evidence_producer_id_from_nonce("frankenctl.run", "source-hash", &[0x11; 16])
            .expect("first producer id");
    let second =
        runtime_evidence_producer_id_from_nonce("frankenctl.run", "source-hash", &[0x22; 16])
            .expect("second producer id");

    assert_ne!(first, second);
    assert!(first.starts_with("frankenctl.run:source-hash:"));
    assert!(second.starts_with("frankenctl.run:source-hash:"));
}

#[test]
fn parse_version_command() {
    for (args, json) in [(vec!["version"], false), (vec!["version", "--json"], true)] {
        let args: Vec<String> = args.into_iter().map(str::to_string).collect();
        let parsed = parse_command(&args).expect("version command should parse");
        assert_eq!(parsed, CommandSpec::Version { json });
    }
}

#[test]
fn parse_compile_command() {
    let args = vec![
        "compile".to_string(),
        "--input".to_string(),
        "demo.js".to_string(),
        "--out".to_string(),
        "out.json".to_string(),
        "--goal".to_string(),
        "module".to_string(),
    ];
    let parsed = parse_command(&args).expect("compile command should parse");
    match parsed {
        CommandSpec::Compile(spec) => {
            assert_eq!(spec.input, PathBuf::from("demo.js"));
            assert_eq!(spec.out, PathBuf::from("out.json"));
            assert_eq!(spec.parse_goal, ParseGoal::Module);
        }
        other => panic!("expected compile command, got {other:?}"),
    }
}

#[test]
fn parse_run_help_command() {
    let args = vec!["run".to_string(), "--help".to_string()];
    let parsed = parse_command(&args).expect("run --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::Run));
}

/// bd-9vouw.415: without --goal, `.mjs` / `.mts` run as ES modules and
/// `.cjs` / `.cts` as CommonJS modules, as Node runs them. So does a `.js` or
/// `.ts` file with nothing that makes it an ES module (bd-9vouw.541). A file
/// with another name is a script, and an explicit --goal wins.
#[test]
fn run_goal_defaults_from_the_input_extension_bd_9vouw_415() {
    let parse = |input: &str, goal: Option<&str>| {
        let mut args = vec![
            "run".to_string(),
            "--input".to_string(),
            input.to_string(),
            "--extension-id".to_string(),
            "ext".to_string(),
        ];
        if let Some(goal) = goal {
            args.push("--goal".to_string());
            args.push(goal.to_string());
        }
        match parse_command(&args).expect("run command should parse") {
            CommandSpec::Run(spec) => (spec.parse_goal, spec.commonjs_entry),
            other => panic!("expected run command, got {other:?}"),
        }
    };
    assert_eq!(parse("app.mjs", None), (ParseGoal::Module, false));
    assert_eq!(parse("app.mts", None), (ParseGoal::Module, false));
    assert_eq!(parse("app.cjs", None), (ParseGoal::Script, true));
    assert_eq!(parse("app.cts", None), (ParseGoal::Script, true));
    assert_eq!(parse("app.js", None), (ParseGoal::Script, true));
    assert_eq!(parse("app.ts", None), (ParseGoal::Script, true));
    assert_eq!(parse("app", None), (ParseGoal::Script, false));
    assert_eq!(parse("app.js", Some("script")), (ParseGoal::Script, false));
    assert_eq!(parse("app.mjs", Some("script")), (ParseGoal::Script, false));
    assert_eq!(parse("app.js", Some("commonjs")), (ParseGoal::Script, true));
}

/// bd-9vouw.419: a `.js` or `.ts` file whose nearest package.json says
/// `"type": "module"` runs as an ES module without --goal. `"commonjs"`
/// makes it CommonJS even if it has an export, which Node refuses too. The
/// nearest package.json decides: without a type there, the file's own syntax
/// does (bd-9vouw.541). An explicit --goal wins.
#[test]
fn run_goal_follows_the_package_type_bd_9vouw_419() {
    let root = tempfile::tempdir().expect("temp dir");
    let esm = root.path().join("esm");
    let nested = esm.join("nested");
    let cjs = root.path().join("cjs");
    for directory in [&nested, &cjs] {
        std::fs::create_dir_all(directory).expect("create package directory");
    }
    std::fs::write(esm.join("package.json"), r#"{"type": "module"}"#).expect("write");
    std::fs::write(nested.join("package.json"), r#"{"name": "inner"}"#).expect("write");
    std::fs::write(cjs.join("package.json"), r#"{"type": "commonjs"}"#).expect("write");
    for file in [
        esm.join("app.js"),
        esm.join("app.ts"),
        nested.join("app.js"),
        cjs.join("app.js"),
    ] {
        std::fs::write(&file, "export {};").expect("write entry");
    }
    let parse = |input: &Path, goal: Option<&str>| {
        let mut args = vec![
            "run".to_string(),
            "--input".to_string(),
            input.display().to_string(),
            "--extension-id".to_string(),
            "ext".to_string(),
        ];
        if let Some(goal) = goal {
            args.push("--goal".to_string());
            args.push(goal.to_string());
        }
        match parse_command(&args).expect("run command should parse") {
            CommandSpec::Run(spec) => (spec.parse_goal, spec.commonjs_entry),
            other => panic!("expected run command, got {other:?}"),
        }
    };
    assert_eq!(parse(&esm.join("app.js"), None), (ParseGoal::Module, false));
    assert_eq!(parse(&esm.join("app.ts"), None), (ParseGoal::Module, false));
    assert_eq!(
        parse(&nested.join("app.js"), None),
        (ParseGoal::Module, false)
    );
    std::fs::write(nested.join("app.js"), "exports.a = 1;").expect("write entry");
    assert_eq!(
        parse(&nested.join("app.js"), None),
        (ParseGoal::Script, true)
    );
    assert_eq!(parse(&cjs.join("app.js"), None), (ParseGoal::Script, true));
    assert_eq!(
        parse(&esm.join("app.js"), Some("script")),
        (ParseGoal::Script, false)
    );
}

/// Which untyped `.js` files are ES modules (bd-9vouw.541). Node v26.15.1
/// decides each case the same way; the last two are not valid programs, and
/// the goal decides which error the user sees.
#[test]
fn syntax_makes_an_untyped_file_a_module_bd_9vouw_541() {
    let root = tempfile::tempdir().expect("temp dir");
    std::fs::write(root.path().join("package.json"), "{}").expect("write");
    for (source, module) in [
        ("import path from 'path';\nconsole.log(path.sep);", true),
        ("export const a = 1;", true),
        ("console.log(typeof import.meta);", true),
        ("await 0;", true),
        ("const a = await Promise.resolve(1);\nconsole.log(a);", true),
        ("for await (const a of [1]) console.log(a);", true),
        (
            "import('path').then((path) => console.log(path.sep));",
            false,
        ),
        ("async function f() { await 0; }\nf();", false),
        ("var await = 3;\nconsole.log(await);", false),
        ("console.log('import a from b; export default 1');", false),
        ("console.log(1);\nreturn; // no import", false),
        ("with ({ a: 1 }) console.log(a); // export", false),
        ("console.log(010); // await", false),
        ("import path from 'path';\nconst = 1;", true),
        ("const = 1; // import", false),
    ] {
        for name in ["app.js", "app.ts"] {
            // TypeScript has no `with` statement and no old octal numbers.
            if name == "app.ts" && (source.starts_with("with") || source.contains("010")) {
                continue;
            }
            let input = root.path().join(name);
            std::fs::write(&input, source).expect("write entry");
            let expected = if module {
                (ParseGoal::Module, false)
            } else {
                (ParseGoal::Script, true)
            };
            assert_eq!(
                goal_of_file(&input, &ParserOptions::for_programs()),
                expected,
                "{name}: {source}"
            );
        }
    }
}

#[test]
fn parse_run_command_requires_flags_and_preserves_goal() {
    let args = vec![
        "run".to_string(),
        "--input".to_string(),
        "demo.js".to_string(),
        "--extension-id".to_string(),
        "ext-demo".to_string(),
        "--goal".to_string(),
        "module".to_string(),
        "--out".to_string(),
        "run.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("run command should parse");
    match parsed {
        CommandSpec::Run(spec) => {
            assert_eq!(spec.input, PathBuf::from("demo.js"));
            assert_eq!(spec.extension_id, "ext-demo");
            assert_eq!(spec.parse_goal, ParseGoal::Module);
            assert_eq!(spec.out, Some(PathBuf::from("run.json")));
            assert!(!spec.explain);
            assert_eq!(spec.explain_out, None);
            assert_eq!(spec.data_contract, None);
            assert_eq!(spec.data_contract_purpose, DEFAULT_DATA_CONTRACT_PURPOSE);
        }
        other => panic!("expected run command, got {other:?}"),
    }

    let missing_extension_id = vec![
        "run".to_string(),
        "--input".to_string(),
        "demo.js".to_string(),
    ];
    let error = parse_command(&missing_extension_id)
        .expect_err("run without extension-id should fail closed");
    assert_eq!(error, "run requires --extension-id <id>");
}

#[test]
#[cfg(feature = "sibling-persistence")]
fn parse_run_command_accepts_state_db_and_persists_replay_index_record() {
    use frankenengine_engine::storage_adapter::{
        DurableFrankensqliteStorageAdapter, EventContext, StorageAdapter, StoreKind, StoreQuery,
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let src_path = dir.path().join("app.js");
    let db_path = dir.path().join("control_plane.db");
    let report_path = dir.path().join("report.json");
    fs::write(&src_path, "const x = 6 * 7; x;").expect("write source");

    let raw_args = vec![
        "run".to_string(),
        "--input".to_string(),
        src_path.display().to_string(),
        "--extension-id".to_string(),
        "ext-state-db".to_string(),
        "--state-db".to_string(),
        db_path.display().to_string(),
        "--out".to_string(),
        report_path.display().to_string(),
    ];
    let spec = match parse_command(&raw_args).expect("parse run --state-db") {
        CommandSpec::Run(spec) => *spec,
        other => panic!("expected Run, got {other:?}"),
    };
    assert_eq!(spec.state_db, Some(db_path.clone()));
    let code = execute_run(spec).expect("execute_run with --state-db");
    assert_eq!(code, 0);

    let mut adapter = DurableFrankensqliteStorageAdapter::open_durable_file(&db_path)
        .expect("reopen durable state-db");
    let ctx =
        EventContext::new("verify-trace", "verify-decision", "verify-policy").expect("event ctx");
    let rows = adapter
        .query(
            StoreKind::ReplayIndex,
            &StoreQuery {
                key_prefix: Some("runs/".to_string()),
                metadata_filters: BTreeMap::new(),
                limit: None,
            },
            &ctx,
        )
        .expect("query replay_index");
    assert_eq!(rows.len(), 1, "expected 1 durable replay_index run record");
    assert_eq!(
        rows[0].metadata.get("extension_id"),
        Some(&"ext-state-db".to_string())
    );
}

#[test]
fn parse_run_command_accepts_explain_bundle_path() {
    let args = vec![
        "run".to_string(),
        "--input".to_string(),
        "demo.js".to_string(),
        "--extension-id".to_string(),
        "ext-demo".to_string(),
        "--explain".to_string(),
        "explain.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("run --explain command should parse");
    match parsed {
        CommandSpec::Run(spec) => {
            assert!(spec.explain);
            assert_eq!(spec.explain_out, Some(PathBuf::from("explain.json")));
        }
        other => panic!("expected run command, got {other:?}"),
    }
}

#[test]
fn parse_run_command_accepts_data_contract() {
    let args = vec![
        "run".to_string(),
        "--input".to_string(),
        "agent.js".to_string(),
        "--extension-id".to_string(),
        "ext-e8".to_string(),
        "--data-contract".to_string(),
        "contract.json".to_string(),
        "--purpose".to_string(),
        "agent_sandbox".to_string(),
    ];
    let parsed = parse_command(&args).expect("run with data contract should parse");
    match parsed {
        CommandSpec::Run(spec) => {
            assert_eq!(spec.data_contract, Some(PathBuf::from("contract.json")));
            assert_eq!(spec.data_contract_purpose, "agent_sandbox");
            assert_eq!(spec.certificate_out, None);
        }
        other => panic!("expected run command, got {other:?}"),
    }
}

#[test]
fn parse_run_command_accepts_certificate_out_with_data_contract() {
    let args = vec![
        "run".to_string(),
        "--input".to_string(),
        "agent.js".to_string(),
        "--extension-id".to_string(),
        "ext-e8".to_string(),
        "--data-contract".to_string(),
        "contract.json".to_string(),
        "--certificate-out".to_string(),
        "cert-bundle".to_string(),
    ];
    let parsed = parse_command(&args).expect("run with certificate out should parse");
    match parsed {
        CommandSpec::Run(spec) => {
            assert_eq!(spec.certificate_out, Some(PathBuf::from("cert-bundle")));
        }
        other => panic!("expected run command, got {other:?}"),
    }
}

#[test]
fn parse_run_command_rejects_certificate_out_without_data_contract() {
    let args = vec![
        "run".to_string(),
        "--input".to_string(),
        "agent.js".to_string(),
        "--extension-id".to_string(),
        "ext-e8".to_string(),
        "--certificate-out".to_string(),
        "cert-bundle".to_string(),
    ];
    let error =
        parse_command(&args).expect_err("certificate out without data contract must fail closed");
    assert!(error.contains("--certificate-out requires --data-contract"));
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

#[test]
fn parse_run_command_accepts_execution_limit_flags() {
    let args = strings(&[
        "run",
        "--input",
        "big.js",
        "--extension-id",
        "ext",
        "--max-heap-objects",
        "2000000",
        "--max-heap-bytes",
        "1073741824",
        "--max-console-entries",
        "50000",
        "--max-source-bytes",
        "4194304",
        "--parser-max-tokens",
        "300000",
    ]);
    match parse_command(&args).expect("limit flags should parse") {
        CommandSpec::Run(spec) => {
            assert_eq!(
                spec.overrides,
                ExecutionOverrides {
                    max_heap_objects: Some(2_000_000),
                    max_heap_bytes: Some(1_073_741_824),
                    max_console_entries: Some(50_000),
                    max_source_bytes: Some(4_194_304),
                    names_checked_at_use: true,
                    ..ExecutionOverrides::default()
                }
            );
            assert_eq!(spec.parser_max_token_count, Some(300_000));
            let mut runtime_config = RuntimeConfig::default();
            spec.overrides.apply_to_runtime_config(&mut runtime_config);
            assert_eq!(runtime_config.execution.max_heap_objects, Some(2_000_000));
            assert_eq!(
                runtime_config.execution.max_total_memory_bytes,
                Some(1_073_741_824)
            );
            assert_eq!(runtime_config.execution.max_console_entries, Some(50_000));
            let options = spec.overrides.parser_options();
            assert_eq!(options.budget.max_source_bytes, 4_194_304);
            assert_eq!(
                options.budget.max_token_count,
                ParserOptions::for_programs().budget.max_token_count
            );
        }
        other => panic!("expected run command, got {other:?}"),
    }
}

#[test]
fn execution_limit_flags_reject_zero_and_out_of_range_values() {
    for (flag, value) in [
        ("--max-heap-objects", "0"),
        ("--max-heap-objects", "4294967296"),
        ("--max-heap-bytes", "0"),
        ("--max-heap-bytes", "68719476737"),
        ("--max-console-entries", "0"),
        ("--max-source-bytes", "0"),
    ] {
        let args = strings(&[
            "run",
            "--input",
            "a.js",
            "--extension-id",
            "ext",
            flag,
            value,
        ]);
        let error = parse_command(&args).expect_err("zero or out-of-range limit must be rejected");
        assert!(error.contains(flag), "{flag}={value}: {error}");
    }
}

#[test]
fn cli_parser_options_raise_only_the_byte_budget() {
    // --max-source-bytes raises the byte cap alone; the token budget keeps
    // the commands' default, which `run --parser-max-tokens` overrides.
    let defaults = ParserOptions::for_programs();
    let options = ExecutionOverrides::default().parser_options();
    assert_eq!(
        options.budget.max_source_bytes,
        defaults.budget.max_source_bytes
    );
    assert_eq!(
        options.budget.max_token_count,
        defaults.budget.max_token_count
    );
    let raised = ExecutionOverrides {
        max_source_bytes: Some(8 << 20),
        ..ExecutionOverrides::default()
    }
    .parser_options();
    assert_eq!(raised.budget.max_source_bytes, 8 << 20);
    assert_eq!(
        raised.budget.max_token_count,
        defaults.budget.max_token_count
    );
}

#[test]
fn execution_limit_overrides_stay_off_the_replay_wire_when_unset() {
    let json = serde_json::to_string(&ExecutionOverrides::default()).expect("serialize");
    assert_eq!(json, "{}");
    let decoded: ExecutionOverrides =
        serde_json::from_str(r#"{"max_heap_objects":7}"#).expect("deserialize");
    assert_eq!(decoded.max_heap_objects, Some(7));
    assert_eq!(decoded.max_source_bytes, None);
    assert_eq!(decoded.node_builtins, None);
    assert_eq!(
        run_runtime_config(None, &decoded).execution.node_builtins,
        NodeBuiltinTarget::Node22
    );
}

#[test]
fn node_builtins_share_one_target_across_execution_and_replay() {
    for (name, target) in [
        ("node22", NodeBuiltinTarget::Node22),
        ("node24", NodeBuiltinTarget::Node24),
        ("node26", NodeBuiltinTarget::Node26),
    ] {
        for prefix in [
            ["run", "--input", "a.js", "--extension-id", "x"],
            [
                "agent-sandbox",
                "--input",
                "a.js",
                "--manifest",
                "manifest.json",
            ],
        ] {
            let mut args = strings(&prefix);
            args.extend(strings(&[
                "--node-builtins",
                name,
                "--max-heap-objects",
                "1234",
            ]));
            let parsed = match parse_command(&args).unwrap() {
                CommandSpec::Run(run) => run.overrides,
                CommandSpec::AgentSandbox(sandbox) => sandbox.overrides,
                other => unreachable!("unexpected command {other:?}"),
            };
            let encoded = serde_json::to_value(&parsed).unwrap();
            assert_eq!(
                encoded,
                serde_json::json!({
                    "node_builtins": name,
                    "max_heap_objects": 1234,
                    "names_checked_at_use": true,
                })
            );
            let replayed = serde_json::from_value(encoded).unwrap();
            assert_eq!(parsed, replayed);
            let config = run_runtime_config(Some(12345), &replayed).execution;
            assert_eq!(config.node_builtins, target);
            assert_eq!(config.deterministic_budget, 12345);
            assert_eq!(config.throughput_budget, 12345);
            assert_eq!(config.max_heap_objects, Some(1234));
            for suffix in [
                vec!["--node-builtins"],
                vec!["--node-builtins", "node23"],
                vec!["--node-builtins", name, "--node-builtins", name],
            ] {
                let mut invalid = strings(&prefix);
                invalid.extend(strings(&suffix));
                let error = parse_command(&invalid).unwrap_err();
                assert!(error.contains("--node-builtins"), "{error}");
            }
        }
    }
}

#[test]
fn parse_agent_sandbox_command_accepts_budget_and_limit_flags() {
    let args = strings(&[
        "agent-sandbox",
        "--manifest",
        "manifest.json",
        "--input",
        "generated.js",
        "--instruction-budget",
        "5000000",
        "--max-heap-objects",
        "500000",
    ]);
    match parse_command(&args).expect("agent-sandbox limit flags should parse") {
        CommandSpec::AgentSandbox(spec) => {
            assert_eq!(spec.instruction_budget, Some(5_000_000));
            assert_eq!(spec.overrides.max_heap_objects, Some(500_000));
        }
        other => panic!("expected agent-sandbox command, got {other:?}"),
    }
}

#[test]
fn parse_agent_sandbox_command_accepts_full_flag_set() {
    let args = vec![
        "agent-sandbox".to_string(),
        "--manifest".to_string(),
        "manifest.json".to_string(),
        "--input".to_string(),
        "generated.js".to_string(),
        "--goal".to_string(),
        "module".to_string(),
        "--data-contract".to_string(),
        "contract.json".to_string(),
        "--purpose".to_string(),
        "agent_sandbox".to_string(),
        "--certificate-out".to_string(),
        "cert-bundle".to_string(),
        "--out".to_string(),
        "report.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("agent-sandbox should parse");
    match parsed {
        CommandSpec::AgentSandbox(spec) => {
            assert_eq!(spec.manifest, PathBuf::from("manifest.json"));
            assert_eq!(spec.input, PathBuf::from("generated.js"));
            assert_eq!(spec.parse_goal, ParseGoal::Module);
            assert!(!spec.commonjs_entry && spec.goal_given);
            assert_eq!(spec.data_contract, Some(PathBuf::from("contract.json")));
            assert_eq!(spec.purpose, Some("agent_sandbox".to_string()));
            assert_eq!(spec.certificate_out, Some(PathBuf::from("cert-bundle")));
            assert_eq!(spec.out, Some(PathBuf::from("report.json")));
        }
        other => panic!("expected agent-sandbox command, got {other:?}"),
    }
}

#[test]
fn agent_sandbox_exit_code_separates_contained_from_completed_runs() {
    assert_eq!(agent_sandbox_exit_code([]), 0, "no hook stop");
    assert_eq!(agent_sandbox_exit_code(["allow"]), 0);
    for contained in ["challenge", "sandbox", "suspend", "terminate", "quarantine"] {
        assert_eq!(
            agent_sandbox_exit_code([contained]),
            AGENT_SANDBOX_EXIT_CONTAINED,
            "{contained}"
        );
    }
    assert_ne!(
        AGENT_SANDBOX_EXIT_CONTAINED, 2,
        "2 means refused/failed closed"
    );
}

#[test]
fn parse_agent_sandbox_command_requires_manifest_and_input() {
    let missing_manifest = vec![
        "agent-sandbox".to_string(),
        "--input".to_string(),
        "generated.js".to_string(),
    ];
    assert!(
        parse_command(&missing_manifest)
            .expect_err("missing manifest must fail")
            .contains("--manifest")
    );

    let missing_input = vec![
        "agent-sandbox".to_string(),
        "--manifest".to_string(),
        "manifest.json".to_string(),
    ];
    assert!(
        parse_command(&missing_input)
            .expect_err("missing input must fail")
            .contains("--input")
    );
}

#[test]
fn parse_agent_sandbox_command_rejects_certificate_out_without_contract() {
    let args = vec![
        "agent-sandbox".to_string(),
        "--manifest".to_string(),
        "manifest.json".to_string(),
        "--input".to_string(),
        "generated.js".to_string(),
        "--certificate-out".to_string(),
        "cert-bundle".to_string(),
    ];
    let error =
        parse_command(&args).expect_err("certificate out without data contract must fail closed");
    assert!(error.contains("--certificate-out requires --data-contract"));
}

#[test]
fn agent_sandbox_help_topic_renders() {
    let args = vec!["help".to_string(), "agent-sandbox".to_string()];
    let parsed = parse_command(&args).expect("help topic parses");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::AgentSandbox));
    assert!(agent_sandbox_usage().contains("--manifest"));
    assert!(agent_sandbox_usage().contains("behavior"));
}

#[test]
fn parse_claims_explain_command_accepts_defaults_and_json_format() {
    let args = vec![
        "claims".to_string(),
        "explain".to_string(),
        "FE-CLAIM-001".to_string(),
        "--format".to_string(),
        "json".to_string(),
        "--out".to_string(),
        "claim.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("claims explain command should parse");
    match parsed {
        CommandSpec::Claims(ClaimsArgs {
            mode: ClaimsMode::Explain(spec),
        }) => {
            assert_eq!(spec.claim_id, "FE-CLAIM-001");
            assert_eq!(spec.matrix, PathBuf::from(DEFAULT_CLAIM_MATRIX_PATH));
            assert_eq!(
                spec.beads_jsonl,
                Some(PathBuf::from(DEFAULT_BEADS_JSONL_PATH))
            );
            assert_eq!(spec.format, CheckOutputFormat::Json);
            assert_eq!(spec.out, Some(PathBuf::from("claim.json")));
        }
        other => panic!("expected claims explain command, got {other:?}"),
    }
}

#[test]
fn claim_explainer_supports_observed_fixture() {
    let dir = frankenctl_test_temp_dir("claim-supported");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    write_repro_lock_next_to_file(&artifact_path);
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-TEST",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-test"
        )]),
    );
    let beads_path = dir.join("issues.jsonl");
    fs::write(
        &beads_path,
        serde_json::json!({"id":"bd-test","status":"closed","assignee":"EmeraldPine"}).to_string(),
    )
    .expect("write beads fixture");

    let output = build_claim_explanation("FE-CLAIM-TEST", &matrix_path, Some(&beads_path))
        .expect("claim should explain");
    assert_eq!(output.decision, "supported");
    assert_eq!(output.exit_code(), 0);
    assert!(output.reason_codes.is_empty());
    assert_eq!(output.mock_status, "absent");
    assert!(output.artifact.as_ref().expect("artifact").present);
    assert_eq!(output.bead.as_ref().expect("bead").status, "closed");
    assert!(output.receipt_id.starts_with("claim-explain-"));
}

#[test]
fn claim_explainer_missing_requested_bead_snapshot_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-missing-bead-snapshot");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-BEAD-MISSING",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-missing"
        )]),
    );
    let missing_beads_path = dir.join("missing-issues.jsonl");

    let output = build_claim_explanation(
        "FE-CLAIM-BEAD-MISSING",
        &matrix_path,
        Some(&missing_beads_path),
    )
    .expect("missing Beads snapshot should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"stale_tracker_state".to_string())
    );
    assert!(!output.bead.as_ref().expect("bead").found);
}

#[test]
fn claim_explainer_corrupt_requested_bead_snapshot_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-corrupt-bead-snapshot");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-BEAD-CORRUPT",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-corrupt"
        )]),
    );
    let beads_path = dir.join("issues.jsonl");
    fs::write(&beads_path, "{not-json-for bd-corrupt\n").expect("write corrupt beads fixture");

    let output = build_claim_explanation("FE-CLAIM-BEAD-CORRUPT", &matrix_path, Some(&beads_path))
        .expect("corrupt Beads snapshot should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"stale_tracker_state".to_string())
    );
    let bead = output.bead.as_ref().expect("bead");
    assert!(!bead.found);
    assert_eq!(bead.status, "unreadable");
}

#[test]
fn claim_explainer_keeps_target_claim_not_promotable() {
    let dir = frankenctl_test_temp_dir("claim-target");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-TARGET",
            "target",
            "target",
            "missing-target-artifact.json",
            "bd-target"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-TARGET", &matrix_path, None)
        .expect("target claim should explain");
    assert_eq!(output.decision, "not_promotable");
    assert_eq!(output.exit_code(), 1);
    assert!(
        output
            .reason_codes
            .contains(&"claim_not_observed".to_string())
    );
    assert!(
        !output
            .artifact
            .as_ref()
            .expect("artifact")
            .required_for_supported
    );
}

#[test]
fn claim_explainer_resolves_matrix_local_relative_artifact_path() {
    let dir = frankenctl_test_temp_dir("claim-matrix-local-artifact");
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(&bundle_dir).expect("create fixture dir");
    fs::write(bundle_dir.join("artifact.json"), b"{\"ok\":true}\n").expect("write artifact");
    fs::write(bundle_dir.join("repro.lock"), b"fixture repro lock\n").expect("write repro lock");
    let matrix_path = bundle_dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-RELATIVE",
            "observed",
            "observed",
            "artifact.json",
            "bd-relative"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-RELATIVE", &matrix_path, None)
        .expect("matrix-local relative artifact should explain");
    assert_eq!(output.decision, "supported");
    let artifact = output.artifact.as_ref().expect("artifact");
    assert!(artifact.present);
    assert_eq!(artifact.kind, "file");
    assert_eq!(
        artifact.path,
        bundle_dir.join("artifact.json").display().to_string()
    );
}

#[test]
fn claim_explainer_binds_offline_drift_to_selected_receipt_and_revision() {
    let dir = frankenctl_test_temp_dir("claim-pinned-drift");
    let bundle = dir.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    let id = "FE-CLAIM-DRIFT";
    let revision = "a".repeat(40);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schema_version": "frankenengine.reproducibility.manifest.v1",
        "source_revision": {"commit": revision},
        "generated_at_utc": Utc::now().to_rfc3339(),
        "claim": {"id": id},
        "outputs": {"verification_result": "passed"}
    }))
    .unwrap();
    let lock = br#"{"schema_version":"frankenengine.reproducibility.lock.v1"}"#;
    fs::write(bundle.join("manifest.json"), &manifest).unwrap();
    fs::write(bundle.join("repro.lock"), lock).unwrap();
    let matrix = dir.join("matrix.json");
    let row = claim_row_fixture(id, "observed", "observed", "bundle".to_string(), "bd-cli");
    write_claim_matrix_fixture(&matrix, serde_json::json!([row]));
    let missing = build_claim_explanation(id, &matrix, None).unwrap();
    assert_eq!(missing.decision, "fail_closed");
    assert_eq!(missing.artifact.unwrap().freshness_status, "unknown");
    let mut report = serde_json::json!({
        "schema_version": "franken-engine.evidence-drift-report.v1",
        "revision": revision, "matrix_sha256": sha256_prefixed(&fs::read(&matrix).unwrap()),
        "results": [{
            "claim_id": id, "manifest_sha256": sha256_prefixed(&manifest),
            "lock_sha256": sha256_prefixed(lock), "verdict": "clean",
            "source_drift": {"status": "clean", "recorded_revision": revision},
            "environment_drift": {"status": "clean"}
        }]
    });
    let check = |data: &serde_json::Value, pin: Option<&str>, expected: &str| {
        let bytes = serde_json::to_vec(data).unwrap();
        let input = ClaimDriftInput {
            report: dir.join("drift.json"),
            digest: pin
                .map(str::to_string)
                .unwrap_or_else(|| sha256_prefixed(&bytes)),
            revision: expected.to_string(),
        };
        fs::write(&input.report, bytes).unwrap();
        explain_claim_at_revision(id, &matrix, None, Some(&input)).unwrap()
    };
    let clean = check(&report, None, &revision);
    assert_eq!(clean.decision, "supported");
    assert_eq!(clean.exit_code(), 0);
    assert_eq!(check(&report, Some("wrong"), &revision).exit_code(), 2);
    assert_eq!(check(&report, None, &"b".repeat(40)).exit_code(), 2);
    for component in ["source_drift", "environment_drift"] {
        let mut changed = report.clone();
        changed["results"][0][component]["status"] = serde_json::json!("drifted");
        assert_eq!(check(&changed, None, &revision).exit_code(), 2);
        changed["results"][0]["verdict"] = serde_json::json!("drifted");
        let stale = check(&changed, None, &revision);
        assert_eq!(stale.decision, "fail_closed");
        assert_eq!(stale.artifact.unwrap().freshness_status, "stale");
    }
    let duplicate = report["results"][0].clone();
    report["results"].as_array_mut().unwrap().push(duplicate);
    assert_eq!(check(&report, None, &revision).exit_code(), 2);
    report["results"].as_array_mut().unwrap().pop();
    fs::write(bundle.join("repro.lock"), b"unrelated").unwrap();
    assert_eq!(check(&report, None, &revision).exit_code(), 2);
    fs::write(bundle.join("repro.lock"), lock).unwrap();
    report["matrix_sha256"] = serde_json::json!("stale");
    assert_eq!(check(&report, None, &revision).exit_code(), 2);
}

#[test]
fn claim_explainer_prefers_matrix_local_artifact_over_cwd_match() {
    let dir = frankenctl_test_temp_dir("claim-matrix-local-precedence");
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(&bundle_dir).expect("create fixture dir");
    fs::write(bundle_dir.join("Cargo.toml"), b"matrix-local artifact\n")
        .expect("write artifact matching repo-root file name");

    let resolved = resolve_claim_artifact_path(&bundle_dir.join("matrix.json"), "Cargo.toml");

    assert_eq!(resolved, bundle_dir.join("Cargo.toml"));
}

#[test]
fn claim_explainer_resolves_repo_relative_artifact_from_absolute_matrix_path() {
    let dir = frankenctl_test_temp_dir("claim-repo-relative-artifact");
    let docs_dir = dir.join("docs");
    let artifact_path = dir
        .join("artifacts")
        .join("claim-explainer-repo-relative")
        .join("artifact.json");
    fs::create_dir_all(&docs_dir).expect("create docs fixture dir");
    fs::create_dir_all(artifact_path.parent().expect("artifact parent"))
        .expect("create artifact fixture dir");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact fixture");

    let resolved = resolve_claim_artifact_path(
        &docs_dir.join("matrix.json"),
        "artifacts/claim-explainer-repo-relative/artifact.json",
    );

    assert_eq!(resolved, artifact_path);
}

#[test]
fn claim_explainer_invalid_wording_state_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-invalid-state");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-INVALID-STATE",
            "verified",
            "observed",
            artifact_path.display().to_string(),
            "bd-invalid-state"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-INVALID-STATE", &matrix_path, None)
        .expect("invalid state should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"invalid_wording_state".to_string())
    );
}

#[test]
fn claim_explainer_missing_claim_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-missing");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(&matrix_path, serde_json::json!([]));

    let output = build_claim_explanation("FE-CLAIM-MISSING", &matrix_path, None)
        .expect("missing claim should render fail-closed receipt");
    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert_eq!(output.reason_codes, vec!["missing_claim_row"]);
    assert!(output.claim.is_none());
}

#[test]
fn claim_explainer_duplicate_claim_rows_fail_closed() {
    let dir = frankenctl_test_temp_dir("claim-duplicate-row");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([
            claim_row_fixture(
                "FE-CLAIM-DUPLICATE",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-duplicate-a"
            ),
            claim_row_fixture(
                "FE-CLAIM-DUPLICATE",
                "target",
                "target",
                "missing-target-artifact.json",
                "bd-duplicate-b"
            )
        ]),
    );

    let output = build_claim_explanation("FE-CLAIM-DUPLICATE", &matrix_path, None)
        .expect("duplicate claim rows should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert_eq!(output.reason_codes, vec!["duplicate_claim_row"]);
    assert!(output.claim.is_none());
}

#[test]
fn claim_explainer_missing_matrix_fails_closed_with_receipt() {
    let dir = frankenctl_test_temp_dir("claim-missing-matrix");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let matrix_path = dir.join("missing-matrix.json");

    let output = build_claim_explanation("FE-CLAIM-MATRIX-MISSING", &matrix_path, None)
        .expect("missing matrix should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert_eq!(output.reason_codes, vec!["unreadable_matrix"]);
    assert_eq!(output.matrix_schema_version, "unavailable");
    assert!(output.claim.is_none());
}

#[test]
fn claim_explainer_invalid_matrix_schema_fails_closed_with_receipt() {
    let dir = frankenctl_test_temp_dir("claim-invalid-matrix-schema");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let matrix_path = dir.join("matrix.json");
    fs::write(
        &matrix_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "franken-engine.claim-to-proof-matrix.v0",
            "claims": []
        }))
        .expect("matrix JSON serializes"),
    )
    .expect("write matrix fixture");

    let output = build_claim_explanation("FE-CLAIM-SCHEMA", &matrix_path, None)
        .expect("invalid schema should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert_eq!(output.reason_codes, vec!["invalid_matrix_schema"]);
    assert_eq!(
        output.matrix_schema_version,
        "franken-engine.claim-to-proof-matrix.v0"
    );
}

#[test]
fn claim_explainer_source_span_mismatch_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-source-span-mismatch");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let source_path = dir.join("source.md");
    fs::write(&source_path, "Documented claim text changed.\n").expect("write source");
    let mut row = claim_row_fixture(
        "FE-CLAIM-SOURCE",
        "observed",
        "observed",
        artifact_path.display().to_string(),
        "bd-source",
    );
    row["source_path"] = serde_json::Value::String(source_path.display().to_string());
    row["source_span"]["must_contain"] =
        serde_json::Value::String("Original claim text".to_string());
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

    let output = build_claim_explanation("FE-CLAIM-SOURCE", &matrix_path, None)
        .expect("stale source span should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"source_span_mismatch".to_string())
    );
    assert_eq!(output.source_line_refs[0].status, "span_mismatch");
}

#[test]
fn claim_explainer_missing_observed_artifact_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-absent-artifact");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-ABSENT",
            "observed",
            "observed",
            dir.join("missing-artifact.json").display().to_string(),
            "bd-absent"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-ABSENT", &matrix_path, None)
        .expect("absent artifact should render fail-closed receipt");
    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(output.reason_codes.contains(&"absent_artifact".to_string()));
    assert!(!output.artifact.as_ref().expect("artifact").present);
}

#[test]
fn claim_explainer_missing_repro_lock_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-missing-repro-lock");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-NO-REPRO",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-no-repro"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-NO-REPRO", &matrix_path, None)
        .expect("missing repro lock should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"missing_reproducibility_bundle".to_string())
    );
}

#[test]
fn claim_explainer_stale_observed_artifact_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-stale-artifact");
    let artifact_dir = dir.join("artifact");
    fs::create_dir_all(&artifact_dir).expect("create fixture dir");
    fs::write(
        artifact_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "franken-engine.proof-artifact-manifest.v1",
            "freshness": {
                "generated_utc": "2026-01-01T00:00:00Z"
            }
        }))
        .expect("manifest JSON serializes"),
    )
    .expect("write stale manifest");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-STALE",
            "observed",
            "observed",
            artifact_dir.display().to_string(),
            "bd-stale"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-STALE", &matrix_path, None)
        .expect("stale artifact should render fail-closed receipt");
    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(output.reason_codes.contains(&"stale_artifact".to_string()));
    assert_eq!(
        output.artifact.as_ref().expect("artifact").freshness_status,
        "stale"
    );
}

#[test]
fn claim_explainer_prefers_canonical_manifest_over_stale_evidence_manifest() {
    let dir = frankenctl_test_temp_dir("claim-canonical-manifest-precedence");
    let artifact_dir = dir.join("artifact");
    fs::create_dir_all(&artifact_dir).expect("create fixture dir");
    fs::write(
        artifact_dir.join("evidence_manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "generated_at_utc": "2026-01-01T00:00:00Z"
        }))
        .expect("stale specific manifest JSON serializes"),
    )
    .expect("write stale evidence_manifest.json");
    let recent_utc = (Utc::now() - chrono::Duration::days(10)).to_rfc3339();
    fs::write(
        artifact_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "generated_at_utc": recent_utc
        }))
        .expect("canonical manifest JSON serializes"),
    )
    .expect("write canonical manifest.json");
    fs::write(artifact_dir.join("repro.lock"), b"fixture repro lock\n").expect("write repro lock");

    let mut row = claim_row_fixture(
        "FE-CLAIM-CANONICAL",
        "observed",
        "observed",
        artifact_dir.display().to_string(),
        "bd-canonical",
    );
    row["freshness_days"] = serde_json::json!(30);
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

    let output = build_claim_explanation("FE-CLAIM-CANONICAL", &matrix_path, None)
        .expect("canonical manifest should explain");
    assert_eq!(output.decision, "supported");
    let artifact = output.artifact.as_ref().expect("artifact");
    assert_eq!(artifact.freshness_status, "fresh");
    assert_eq!(artifact.actual_freshness_days, Some(10));
}

#[test]
fn claim_explainer_honors_per_claim_adr0012_freshness_tier_and_rejects_mismatch() {
    let dir = frankenctl_test_temp_dir("claim-adr0012-tier");
    let artifact_dir = dir.join("artifact");
    fs::create_dir_all(&artifact_dir).expect("create fixture dir");
    let age_60d_utc = (Utc::now() - chrono::Duration::days(60)).to_rfc3339();
    fs::write(
        artifact_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "generated_at_utc": age_60d_utc
        }))
        .expect("manifest JSON serializes"),
    )
    .expect("write 60d manifest");
    fs::write(artifact_dir.join("repro.lock"), b"fixture repro lock\n").expect("write repro lock");

    let mut standard_row = claim_row_fixture(
        "FE-CLAIM-STD",
        "observed",
        "observed",
        artifact_dir.display().to_string(),
        "bd-std",
    );
    standard_row["freshness_days"] = serde_json::json!(90);
    standard_row["freshness_tier"] = serde_json::json!("standard");

    let mut mismatched_row = claim_row_fixture(
        "FE-CLAIM-MISMATCH",
        "observed",
        "observed",
        artifact_dir.display().to_string(),
        "bd-mismatch",
    );
    mismatched_row["freshness_days"] = serde_json::json!(90);
    mismatched_row["freshness_tier"] = serde_json::json!("volatile");

    let mut over_cap_row = claim_row_fixture(
        "FE-CLAIM-OVER-CAP",
        "observed",
        "observed",
        artifact_dir.display().to_string(),
        "bd-overcap",
    );
    over_cap_row["freshness_days"] = serde_json::json!(365);

    let matrix_path = dir.join("matrix.json");
    let matrix = serde_json::json!({
        "schema_version": CLAIM_MATRIX_SCHEMA_VERSION,
        "max_observed_freshness_days": 30,
        "max_authored_freshness_days": 180,
        "freshness_tier_policy": {
            "tiers": {
                "volatile": { "days": 30 },
                "standard": { "days": 90 },
                "frozen": { "days": 180 }
            }
        },
        "claims": [standard_row, mismatched_row, over_cap_row],
    });
    fs::write(
        &matrix_path,
        serde_json::to_vec_pretty(&matrix).expect("matrix JSON serializes"),
    )
    .expect("write matrix");

    let std_out = build_claim_explanation("FE-CLAIM-STD", &matrix_path, None)
        .expect("standard-tier claim should explain");
    assert_eq!(std_out.decision, "supported");
    assert_eq!(std_out.exit_code(), 0);
    let std_art = std_out.artifact.as_ref().expect("artifact");
    assert_eq!(std_art.freshness_status, "fresh");
    assert_eq!(std_art.stale_threshold_days, 90);
    assert_eq!(std_art.actual_freshness_days, Some(60));

    let mismatch_out = build_claim_explanation("FE-CLAIM-MISMATCH", &matrix_path, None)
        .expect("tier mismatch should render fail-closed receipt");
    assert_eq!(mismatch_out.decision, "fail_closed");
    assert!(
        mismatch_out
            .reason_codes
            .contains(&"freshness_tier_mismatch".to_string())
    );

    let over_cap_out = build_claim_explanation("FE-CLAIM-OVER-CAP", &matrix_path, None)
        .expect("over-cap freshness should render fail-closed receipt");
    assert_eq!(over_cap_out.decision, "fail_closed");
    assert!(
        over_cap_out
            .reason_codes
            .contains(&"stale_artifact".to_string())
    );
}

#[test]
fn claim_explainer_malformed_canonical_timestamp_fails_closed_without_fallback() {
    let dir = frankenctl_test_temp_dir("claim-malformed-canonical-ts");
    let artifact_dir = dir.join("artifact");
    fs::create_dir_all(&artifact_dir).expect("create fixture dir");
    let fresh_utc = Utc::now().to_rfc3339();
    fs::write(
        artifact_dir.join("evidence_manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "generated_at_utc": fresh_utc
        }))
        .expect("specific manifest JSON serializes"),
    )
    .expect("write fresh evidence_manifest.json");
    fs::write(
        artifact_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "generated_at_utc": "not-a-timestamp"
        }))
        .expect("malformed manifest JSON serializes"),
    )
    .expect("write malformed manifest.json");
    fs::write(artifact_dir.join("repro.lock"), b"fixture repro lock\n").expect("write repro lock");

    let mut row = claim_row_fixture(
        "FE-CLAIM-MALFORMED-TS",
        "observed",
        "observed",
        artifact_dir.display().to_string(),
        "bd-malformed-ts",
    );
    row["freshness_days"] = serde_json::json!(30);
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

    let output = build_claim_explanation("FE-CLAIM-MALFORMED-TS", &matrix_path, None)
        .expect("malformed canonical timestamp should render fail-closed receipt");
    assert_eq!(output.decision, "fail_closed");
    assert!(output.reason_codes.contains(&"stale_artifact".to_string()));
    assert_eq!(
        output.artifact.as_ref().expect("artifact").freshness_status,
        "unknown"
    );
}

#[test]
fn claim_explainer_hash_mismatch_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-hash-mismatch");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let mut row = claim_row_fixture(
        "FE-CLAIM-HASH",
        "observed",
        "observed",
        artifact_path.display().to_string(),
        "bd-hash",
    );
    row["expected_hash"] = serde_json::Value::String(format!("sha256:{}", "0".repeat(64)));
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

    let output = build_claim_explanation("FE-CLAIM-HASH", &matrix_path, None)
        .expect("hash mismatch should render fail-closed receipt");
    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"artifact_hash_mismatch".to_string())
    );
    assert_eq!(
        output.artifact.as_ref().expect("artifact").hash_status,
        "mismatch"
    );
}

#[test]
fn claim_explainer_explicit_mock_marker_fails_closed_case_insensitive() {
    let dir = frankenctl_test_temp_dir("claim-mock-marker");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    let mut row = claim_row_fixture(
        "FE-CLAIM-MOCK",
        "observed",
        "observed",
        artifact_path.display().to_string(),
        "bd-mock",
    );
    row["claim_text"] =
        serde_json::Value::String("Fixture uses mock_certificate evidence.".to_string());
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

    let output = build_claim_explanation("FE-CLAIM-MOCK", &matrix_path, None)
        .expect("mock marker should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"mock_contaminated".to_string())
    );
    assert_eq!(output.mock_status, "present_fail_closed");
}

#[test]
fn claim_explainer_artifact_mock_marker_fails_closed_case_insensitive() {
    let dir = frankenctl_test_temp_dir("claim-artifact-mock-marker");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"producer\":\"MockCertificate\"}\n")
        .expect("write mock artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-ARTIFACT-MOCK",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-artifact-mock"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-ARTIFACT-MOCK", &matrix_path, None)
        .expect("artifact mock marker should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"mock_contaminated".to_string())
    );
    assert_eq!(output.mock_status, "present_fail_closed");
}

#[test]
fn claim_explainer_local_fallback_marker_fails_closed_case_insensitive() {
    let dir = frankenctl_test_temp_dir("claim-local-fallback-marker");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(
        &artifact_path,
        b"{\"transport\":\"local fallback was used\"}\n",
    )
    .expect("write local-fallback artifact");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-LOCAL-FALLBACK",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-local-fallback"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-LOCAL-FALLBACK", &matrix_path, None)
        .expect("local-fallback marker should render fail-closed receipt");

    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"local_fallback_contaminated".to_string())
    );
    assert_eq!(output.local_fallback_status, "present_fail_closed");
}

#[test]
fn claim_explainer_refused_local_fallback_marker_is_not_contamination() {
    let dir = frankenctl_test_temp_dir("claim-local-fallback-refused");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(
        &artifact_path,
        b"{\"transport\":\"Refusing local fallback\"}\n",
    )
    .expect("write local-fallback refusal artifact");
    write_repro_lock_next_to_file(&artifact_path);
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-LOCAL-FALLBACK-REFUSED",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-local-fallback-refused"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-LOCAL-FALLBACK-REFUSED", &matrix_path, None)
        .expect("local-fallback refusal marker should explain");

    assert_eq!(output.decision, "supported");
    assert_eq!(output.exit_code(), 0);
    assert!(
        !output
            .reason_codes
            .contains(&"local_fallback_contaminated".to_string())
    );
    assert_eq!(output.local_fallback_status, "absent");
}

#[test]
fn claim_explainer_directory_hash_uses_length_prefixed_fields() {
    let dir = frankenctl_test_temp_dir("claim-dir-hash");
    let nested = dir.join("nested");
    fs::create_dir_all(&nested).expect("create fixture dir");
    fs::write(dir.join("a.json"), b"{\"a\":true}\n").expect("write first artifact");
    fs::write(nested.join("b.json"), b"{\"b\":true}\n").expect("write second artifact");

    let mut files = Vec::new();
    collect_artifact_files(&dir, &mut files).expect("collect artifact files");
    files.sort();

    let mut expected_preimage = Vec::new();
    append_claim_hash_field(
        &mut expected_preimage,
        b"franken-engine.claim-artifact-directory-hash.v1",
    );
    let mut legacy_preimage = Vec::new();
    for file in files {
        let relative = file.strip_prefix(&dir).expect("relative path");
        let bytes = fs::read(&file).expect("read artifact file");
        let digest = ContentHash::compute(&bytes).to_hex();
        append_claim_hash_field(
            &mut expected_preimage,
            relative.to_string_lossy().as_bytes(),
        );
        append_claim_hash_field(&mut expected_preimage, digest.as_bytes());

        legacy_preimage.extend_from_slice(relative.to_string_lossy().as_bytes());
        legacy_preimage.push(0);
        legacy_preimage.extend_from_slice(digest.as_bytes());
        legacy_preimage.push(b'\n');
    }

    let actual = compute_artifact_content_hash(&dir).expect("directory hash");
    assert_eq!(actual, ContentHash::compute(&expected_preimage).to_hex());
    assert_ne!(actual, ContentHash::compute(&legacy_preimage).to_hex());
}

#[test]
fn claim_explainer_owning_bead_open_status_mismatch_fails_closed() {
    let dir = frankenctl_test_temp_dir("claim-owning-bead-mismatch");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let artifact_path = dir.join("artifact.json");
    fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
    write_repro_lock_next_to_file(&artifact_path);
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-BEAD-OPEN",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-still-open"
        )]),
    );
    let beads_path = dir.join("issues.jsonl");
    fs::write(
        &beads_path,
        serde_json::json!({"id":"bd-still-open","status":"open","assignee":"ubuntu"}).to_string(),
    )
    .expect("write beads fixture");

    let output = build_claim_explanation("FE-CLAIM-BEAD-OPEN", &matrix_path, Some(&beads_path))
        .expect("open owning bead should render fail-closed receipt");
    assert_eq!(output.decision, "fail_closed");
    assert_eq!(output.exit_code(), 2);
    assert!(
        output
            .reason_codes
            .contains(&"contradictory_bead_status".to_string()),
        "expected contradictory_bead_status in {:?}",
        output.reason_codes
    );
    assert_eq!(output.bead.as_ref().expect("bead").status, "open");
}

#[test]
fn claim_explainer_hypothesis_claim_stays_not_promotable() {
    let dir = frankenctl_test_temp_dir("claim-hypothesis");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let matrix_path = dir.join("matrix.json");
    write_claim_matrix_fixture(
        &matrix_path,
        serde_json::json!([claim_row_fixture(
            "FE-CLAIM-HYPOTHESIS",
            "hypothesis",
            "hypothesis",
            "missing-hypothesis-artifact.json",
            "bd-hypothesis"
        )]),
    );

    let output = build_claim_explanation("FE-CLAIM-HYPOTHESIS", &matrix_path, None)
        .expect("hypothesis claim should explain");
    assert_eq!(output.decision, "not_promotable");
    assert_eq!(output.exit_code(), 1);
    assert!(
        output
            .reason_codes
            .contains(&"claim_not_observed".to_string())
    );
}

#[test]
fn parse_differential_oracle_run_command() {
    let args = vec![
        "differential-oracle".to_string(),
        "run".to_string(),
        "--input".to_string(),
        "fixture.js".to_string(),
        "--case-id".to_string(),
        "case-001".to_string(),
        "--timeout-ms".to_string(),
        "750".to_string(),
        "--out".to_string(),
        "oracle.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("differential oracle command should parse");
    match parsed {
        CommandSpec::DifferentialOracle(DifferentialOracleArgs {
            mode: DifferentialOracleMode::Run(spec),
        }) => {
            assert_eq!(spec.input, PathBuf::from("fixture.js"));
            assert_eq!(spec.case_id.as_deref(), Some("case-001"));
            assert_eq!(spec.timeout_ms, 750);
            assert_eq!(spec.out, Some(PathBuf::from("oracle.json")));
        }
        other => panic!("expected differential-oracle command, got {other:?}"),
    }
}

fn frankenctl_test_temp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "frankenctl-{label}-{}-{}",
        std::process::id(),
        current_unix_ns()
    ))
}

fn write_claim_matrix_fixture(path: &Path, claims: serde_json::Value) {
    let matrix = serde_json::json!({
        "schema_version": CLAIM_MATRIX_SCHEMA_VERSION,
        "claims": claims,
    });
    fs::write(
        path,
        serde_json::to_vec_pretty(&matrix).expect("matrix JSON serializes"),
    )
    .expect("write matrix fixture");
}

fn write_repro_lock_next_to_file(path: &Path) {
    let parent = path.parent().expect("artifact parent");
    fs::write(parent.join("repro.lock"), b"fixture repro lock\n").expect("write repro lock");
}

fn claim_row_fixture(
    claim_id: &str,
    allowed_state: &str,
    actual_wording_state: &str,
    artifact_path: impl Into<String>,
    owning_bead: &str,
) -> serde_json::Value {
    serde_json::json!({
        "actual_wording_state": actual_wording_state,
        "allowed_state": allowed_state,
        "artifact_path": artifact_path.into(),
        "claim_id": claim_id,
        "claim_scope": "evidence",
        "claim_text": "Fixture claim text.",
        "decision": "fixture decision",
        "downgrade_text": "Fixture downgrade text.",
        "freshness_days": 0,
        "owning_bead": owning_bead,
        "reason": "Fixture reason.",
        "source_path": concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/frankenctl.rs"),
        "source_span": {
            "start_line": 1,
            "end_line": 1,
            "must_contain": "#![forbid(unsafe_code)]"
        },
        "verification_command": "rch exec -- env CARGO_TARGET_DIR=/tmp/rch_target_fixture cargo test -p frankenengine-engine fixture"
    })
}

#[test]
fn parse_explain_command_accepts_positional_input_and_json_format() {
    let args = vec![
        "explain".to_string(),
        "bundle.json".to_string(),
        "--format".to_string(),
        "json".to_string(),
        "--out".to_string(),
        "rendered.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("explain command should parse");
    match parsed {
        CommandSpec::Explain(spec) => {
            assert_eq!(spec.input, PathBuf::from("bundle.json"));
            assert_eq!(spec.format, ExplainOutputFormat::Json);
            assert_eq!(spec.out, Some(PathBuf::from("rendered.json")));
        }
        other => panic!("expected explain command, got {other:?}"),
    }
}

#[test]
fn parse_top_level_help_topics() {
    let compile = vec!["help".to_string(), "compile".to_string()];
    let parsed = parse_command(&compile).expect("help compile should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::Compile));

    let verify_receipt = vec![
        "help".to_string(),
        "verify".to_string(),
        "receipt".to_string(),
    ];
    let parsed = parse_command(&verify_receipt).expect("help verify receipt should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::VerifyReceipt));

    let benchmark_score = vec![
        "help".to_string(),
        "benchmark".to_string(),
        "score".to_string(),
    ];
    let parsed = parse_command(&benchmark_score).expect("help benchmark score should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::BenchmarkScore));

    for (command, topic) in [
        ("gates", HelpTopic::Gates),
        ("reports", HelpTopic::Reports),
        ("test", HelpTopic::Test),
        ("synth", HelpTopic::Synth),
        ("orchestrate", HelpTopic::Orchestrate),
        ("runtime", HelpTopic::Runtime),
    ] {
        let args = vec!["help".to_string(), command.to_string()];
        let parsed = parse_command(&args).expect("operator help topic should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(topic));
    }
}

#[test]
fn parse_top_level_help_rejects_unknown_subtopics() {
    let args = vec![
        "help".to_string(),
        "compile".to_string(),
        "unexpected".to_string(),
    ];
    let error = parse_command(&args).expect_err("help compile unexpected should fail");
    assert!(error.contains("does not accept subtopic `unexpected`"));
}

#[test]
fn parse_verify_help_commands() {
    let top_level = vec!["verify".to_string(), "--help".to_string()];
    let parsed = parse_command(&top_level).expect("verify --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::Verify));

    let receipt = vec![
        "verify".to_string(),
        "receipt".to_string(),
        "--help".to_string(),
    ];
    let parsed = parse_command(&receipt).expect("verify receipt --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::VerifyReceipt));
}

#[test]
fn parse_benchmark_and_replay_help_commands() {
    let benchmark = vec![
        "benchmark".to_string(),
        "run".to_string(),
        "--help".to_string(),
    ];
    let parsed = parse_command(&benchmark).expect("benchmark run --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::BenchmarkRun));

    for args in [
        vec![
            "help".to_string(),
            "benchmark".to_string(),
            "compare".to_string(),
        ],
        vec![
            "benchmark".to_string(),
            "compare".to_string(),
            "--help".to_string(),
        ],
    ] {
        let parsed = parse_command(&args).expect("benchmark compare help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::BenchmarkCompare));
    }

    for (args, expected) in [
        (
            vec!["help".to_string(), "evidence".to_string()],
            HelpTopic::Evidence,
        ),
        (
            vec![
                "help".to_string(),
                "evidence".to_string(),
                "init".to_string(),
            ],
            HelpTopic::Evidence,
        ),
        (
            vec!["help".to_string(), "claims".to_string()],
            HelpTopic::Claims,
        ),
        (
            vec![
                "help".to_string(),
                "claims".to_string(),
                "explain".to_string(),
            ],
            HelpTopic::ClaimsExplain,
        ),
        (
            vec![
                "help".to_string(),
                "replay".to_string(),
                "debug".to_string(),
            ],
            HelpTopic::ReplayDebug,
        ),
    ] {
        let parsed = parse_command(&args).expect("nested help topic should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(expected));
    }

    let replay = vec![
        "replay".to_string(),
        "run".to_string(),
        "--help".to_string(),
    ];
    let parsed = parse_command(&replay).expect("replay run --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReplayRun));

    let top_usage = usage();
    assert!(top_usage.contains("frankenctl help [command]"));
    assert!(top_usage.contains("frankenctl benchmark compare --manifest"));
    assert!(top_usage.contains("frankenctl replay debug --trace"));
    assert!(top_usage.contains("js_runtime_execution_included=false"));

    for phantom in [
        "adversarial-campaign",
        "parser-phase0",
        "multi-engine-parser",
        "shape-lattice",
        "react-cohort",
    ] {
        assert!(
            !gates_usage().contains(phantom)
                && !reports_usage().contains(phantom)
                && !test_usage().contains(phantom)
                && !synth_usage().contains(phantom)
                && !orchestrate_usage().contains(phantom),
            "operator usage must not advertise unimplemented subcommand `{phantom}`"
        );
    }
}

#[test]
fn parse_replay_run_command_accepts_compare_trace() {
    let args = vec![
        "replay".to_string(),
        "run".to_string(),
        "--trace".to_string(),
        "expected.json".to_string(),
        "--compare-trace".to_string(),
        "candidate.json".to_string(),
        "--mode".to_string(),
        "validate".to_string(),
    ];
    let parsed = parse_command(&args).expect("replay run should parse compare trace");
    assert_eq!(
        parsed,
        CommandSpec::Replay(ReplayArgs {
            trace: PathBuf::from("expected.json"),
            compare_trace: Some(PathBuf::from("candidate.json")),
            mode: ReplayMode::Validate,
            out: None,
            fleet_trace: None,
            evidence_trust: None,
            witness_trust: None,
            tui_snapshot: None,
        })
    );
}

#[test]
fn parse_replay_run_authentication_requires_paired_applicable_flags() {
    let base = vec!["--trace".to_string(), "run.json".to_string()];
    let digest = "ab".repeat(32);
    let mut valid = base.clone();
    valid.extend([
        "--trust-snapshot".to_string(),
        "trusted.json".to_string(),
        "--expected-trust-digest".to_string(),
        digest.to_ascii_uppercase(),
    ]);
    let CommandSpec::Replay(parsed) = parse_replay_run_command(&valid).expect("paired trust")
    else {
        panic!("expected replay");
    };
    assert_eq!(
        parsed.evidence_trust,
        Some(ReplayEvidenceTrustArgs {
            snapshot: PathBuf::from("trusted.json"),
            expected_digest: digest.clone(),
        })
    );

    for flags in [
        vec!["--trust-snapshot", "trusted.json"],
        vec!["--expected-trust-digest", digest.as_str()],
        vec![
            "--trust-snapshot",
            "trusted.json",
            "--expected-trust-digest",
            "not-a-digest",
        ],
    ] {
        let mut incomplete = base.clone();
        incomplete.extend(flags.into_iter().map(str::to_string));
        assert!(parse_replay_run_command(&incomplete).is_err());
    }
    for incompatible in ["--compare-trace", "--fleet-trace"] {
        let mut combined = valid.clone();
        combined.extend([incompatible.to_string(), "other.json".to_string()]);
        let error = parse_replay_run_command(&combined).expect_err("trust only applies to reports");
        assert!(error.contains("only to run-report re-execution"));
    }
}

#[test]
fn parse_run_command_accepts_separate_public_evidence_trust_export() {
    let args = [
        "--input",
        "program.js",
        "--extension-id",
        "trust-export",
        "--emit-evidence-trust",
        "public.json",
    ]
    .map(str::to_string);
    let CommandSpec::Run(parsed) = parse_run_command(&args).expect("public trust export") else {
        panic!("expected run");
    };
    assert_eq!(
        parsed.emit_evidence_trust,
        Some(PathBuf::from("public.json"))
    );
}

#[test]
fn parse_replay_debug_command_accepts_all_flags() {
    let args = vec![
        "replay".to_string(),
        "debug".to_string(),
        "--trace".to_string(),
        "trace.json".to_string(),
        "--script".to_string(),
        "commands.jsonl".to_string(),
        "--events".to_string(),
        "events.json".to_string(),
        "--state-snapshots".to_string(),
        "state.json".to_string(),
        "--input".to_string(),
        "program.js".to_string(),
        "--input-goal".to_string(),
        "module".to_string(),
        "--checkpoint-interval".to_string(),
        "8".to_string(),
        "--mode".to_string(),
        "best-effort".to_string(),
        "--out".to_string(),
        "transcript.jsonl".to_string(),
    ];
    let parsed = parse_command(&args).expect("replay debug should parse all flags");
    assert_eq!(
        parsed,
        CommandSpec::ReplayDebug(ReplayDebugArgs {
            trace: PathBuf::from("trace.json"),
            script: Some(PathBuf::from("commands.jsonl")),
            events: Some(PathBuf::from("events.json")),
            state_snapshots: Some(PathBuf::from("state.json")),
            input: Some(PathBuf::from("program.js")),
            input_goal: Some(ParseGoal::Module),
            checkpoint_interval: 8,
            mode: ReplayMode::BestEffort,
            out: Some(PathBuf::from("transcript.jsonl")),
        })
    );
}

#[test]
fn parse_replay_debug_command_applies_defaults() {
    let args = vec![
        "replay".to_string(),
        "debug".to_string(),
        "--trace".to_string(),
        "trace.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("replay debug should parse with defaults");
    assert_eq!(
        parsed,
        CommandSpec::ReplayDebug(ReplayDebugArgs {
            trace: PathBuf::from("trace.json"),
            script: None,
            events: None,
            state_snapshots: None,
            input: None,
            input_goal: None,
            checkpoint_interval: 64,
            mode: ReplayMode::Strict,
            out: None,
        })
    );
}

#[test]
fn parse_replay_debug_command_fails_closed_on_bad_input() {
    let missing_trace = vec!["replay".to_string(), "debug".to_string()];
    let error = parse_command(&missing_trace).expect_err("missing --trace should fail");
    assert!(error.contains("requires --trace"));

    let unknown_flag = vec![
        "replay".to_string(),
        "debug".to_string(),
        "--trace".to_string(),
        "trace.json".to_string(),
        "--bogus".to_string(),
    ];
    let error = parse_command(&unknown_flag).expect_err("unknown flag should fail");
    assert!(error.contains("unknown replay debug flag"));

    let bad_interval = vec![
        "replay".to_string(),
        "debug".to_string(),
        "--trace".to_string(),
        "trace.json".to_string(),
        "--checkpoint-interval".to_string(),
        "zero?".to_string(),
    ];
    let error = parse_command(&bad_interval).expect_err("bad interval should fail");
    assert!(error.contains("invalid --checkpoint-interval"));
}

#[test]
fn parse_replay_debug_help_topic() {
    let flag_form = vec![
        "replay".to_string(),
        "debug".to_string(),
        "--help".to_string(),
    ];
    let parsed = parse_command(&flag_form).expect("replay debug --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReplayDebug));

    let topic_form = vec![
        "help".to_string(),
        "replay".to_string(),
        "debug".to_string(),
    ];
    let parsed = parse_command(&topic_form).expect("help replay debug should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReplayDebug));

    assert!(replay_debug_usage().contains("run_until_break"));
}

#[test]
fn execute_replay_debug_script_round_trip_is_deterministic() {
    use frankenengine_engine::deterministic_replay::NondeterminismSource;

    let temp_dir =
        std::env::temp_dir().join(format!("frankenctl-replay-debug-{}", current_unix_ns()));
    fs::create_dir_all(&temp_dir).expect("temp dir should be created");

    let mut trace = NondeterminismTrace::new("replay-debug-cli-test");
    for index in 0..6u64 {
        trace.capture(
            NondeterminismSource::TimerRead,
            vec![index as u8],
            index + 1,
            "cli-test",
        );
    }
    trace.finalise(6);
    let trace_path = temp_dir.join("trace.json");
    fs::write(
        &trace_path,
        serde_json::to_string(&trace).expect("trace should serialize"),
    )
    .expect("trace file should write");

    let script_path = temp_dir.join("commands.jsonl");
    fs::write(
        &script_path,
        concat!(
            "# agent session\n",
            "{\"cmd\":\"state\"}\n",
            "{\"cmd\":\"goto\",\"tick\":4}\n",
            "{\"cmd\":\"inspect\"}\n",
            "{\"cmd\":\"back\"}\n",
            "\n",
            "{\"cmd\":\"goto\",\"tick\":99}\n",
            "not json\n",
        ),
    )
    .expect("script file should write");
    let state_snapshot_path = temp_dir.join("state.json");
    fs::write(
        &state_snapshot_path,
        concat!(
            "[",
            "{\"tick\":4,",
            "\"registers\":[{\"register\":0,\"value\":{\"Int\":42},\"label\":\"Secret\"}],",
            "\"heap\":[]}",
            "]",
        ),
    )
    .expect("state snapshot file should write");

    let run = |out_name: &str| -> String {
        let out_path = temp_dir.join(out_name);
        let exit = execute_replay_debug(ReplayDebugArgs {
            trace: trace_path.clone(),
            script: Some(script_path.clone()),
            events: None,
            state_snapshots: Some(state_snapshot_path.clone()),
            input: None,
            input_goal: None,
            checkpoint_interval: 2,
            mode: ReplayMode::Strict,
            out: Some(out_path.clone()),
        })
        .expect("replay debug should execute");
        assert_eq!(exit, 0);
        fs::read_to_string(&out_path).expect("transcript should be readable")
    };

    let first = run("transcript_a.jsonl");
    let second = run("transcript_b.jsonl");
    assert_eq!(first, second, "transcripts must be byte-identical");

    let lines: Vec<&str> = first.lines().collect();
    // 6 command lines (comment + blank skipped) -> 6 response lines.
    assert_eq!(lines.len(), 6);
    assert!(lines[0].contains("\"tick\":0"));
    assert!(lines[1].contains("\"tick\":4"));
    assert!(lines[2].contains("inspection"));
    assert!(lines[2].contains("\"register\":0"));
    assert!(lines[2].contains("Secret"));
    assert!(lines[3].contains("\"tick\":3"));
    assert!(lines[4].contains("\"ok\":false"));
    assert!(lines[4].contains("out of range"));
    assert!(lines[5].contains("\"ok\":false"));
    assert!(lines[5].contains("bad request"));
    for line in &lines {
        assert!(
            serde_json::from_str::<serde_json::Value>(line).is_ok(),
            "every transcript line must be one JSON object: {line}"
        );
    }
}

#[test]
fn parse_react_help_commands() {
    let top_level = vec!["react".to_string(), "--help".to_string()];
    let parsed = parse_command(&top_level).expect("react --help should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::React));

    let compile = vec![
        "react".to_string(),
        "help".to_string(),
        "compile".to_string(),
    ];
    let parsed = parse_command(&compile).expect("react help compile should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReactCompile));

    let doctor = vec![
        "react".to_string(),
        "help".to_string(),
        "doctor".to_string(),
    ];
    let parsed = parse_command(&doctor).expect("react help doctor should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReactDoctor));

    let top_level = vec![
        "help".to_string(),
        "react".to_string(),
        "contract".to_string(),
    ];
    let parsed = parse_command(&top_level).expect("help react contract should parse");
    assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReactContract));
}

#[test]
fn parse_react_compile_command() {
    let args = vec![
        "react".to_string(),
        "compile".to_string(),
        "--input".to_string(),
        "demo.tsx".to_string(),
        "--source-form".to_string(),
        "tsx".to_string(),
        "--runtime".to_string(),
        "automatic".to_string(),
        "--out".to_string(),
        "react-report.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("react compile should parse");
    match parsed {
        CommandSpec::React(ReactArgs::Compile(spec)) => {
            assert_eq!(spec.input, PathBuf::from("demo.tsx"));
            assert_eq!(spec.source_form, ReactSourceForm::Tsx);
            assert_eq!(spec.runtime_mode, Some(ReactRuntimeMode::Automatic));
            assert_eq!(spec.out, Some(PathBuf::from("react-report.json")));
        }
        other => panic!("expected react compile command, got {other:?}"),
    }
}

#[test]
fn parse_react_build_command() {
    let args = vec![
        "react".to_string(),
        "build".to_string(),
        "--entry".to_string(),
        "app.jsx".to_string(),
        "--target".to_string(),
        "ssr".to_string(),
        "--out".to_string(),
        "build-report.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("react build should parse");
    match parsed {
        CommandSpec::React(ReactArgs::Build(spec)) => {
            assert_eq!(spec.entry, PathBuf::from("app.jsx"));
            assert_eq!(spec.target, ReactBuildTarget::Ssr);
            assert_eq!(spec.out, Some(PathBuf::from("build-report.json")));
        }
        other => panic!("expected react build command, got {other:?}"),
    }
}

#[test]
fn react_build_mode_controls_jsx_and_provider_configuration() {
    for (runtime, mode, expected) in [
        ("automatic", None, ReactBuildMode::Production),
        ("jsx-dev", None, ReactBuildMode::Development),
        (
            "automatic",
            Some("development"),
            ReactBuildMode::Development,
        ),
        ("classic", Some("dev"), ReactBuildMode::Development),
        ("jsx-dev", Some("production"), ReactBuildMode::Production),
        ("automatic", Some("prod"), ReactBuildMode::Production),
    ] {
        let mut args: Vec<String> = [
            "--entry",
            "app.tsx",
            "--target",
            "client",
            "--runtime",
            runtime,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        if let Some(mode) = mode {
            args.extend(["--mode".to_string(), mode.to_string()]);
        }
        let CommandSpec::React(ReactArgs::Build(spec)) =
            super::parse_react_build_command(&args).expect("client build flags should parse")
        else {
            panic!("expected a React client build");
        };
        let config = react_compile_config(
            ReactSourceForm::Tsx,
            Some(spec.runtime_mode),
            spec.build_mode,
            true,
        );
        assert_eq!(config.lowering_config.build_mode, expected);
        assert_eq!(
            config.lowering_config.runtime_mode,
            if runtime == "classic" {
                JsxRuntimeMode::Classic
            } else {
                JsxRuntimeMode::Automatic
            }
        );
        assert_eq!(
            config.lowering_config.emit_source,
            expected == ReactBuildMode::Development
        );
        assert_eq!(
            config.lowering_config.emit_self,
            expected == ReactBuildMode::Development
        );
    }
}

#[test]
fn react_build_rejects_invalid_or_missing_mode() {
    let args: Vec<String> = ["--entry", "app.tsx", "--target", "client", "--mode"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert!(super::parse_react_build_command(&args).is_err());
    let mut invalid = args;
    invalid.push("staging".to_string());
    let error =
        super::parse_react_build_command(&invalid).expect_err("unknown build mode must be refused");
    assert!(error.contains("staging"));
    assert!(error.contains("development|production"));
}

#[test]
fn parse_react_doctor_command() {
    let args = vec![
        "react".to_string(),
        "doctor".to_string(),
        "--catalog".to_string(),
        "react_mismatch_catalog.json".to_string(),
        "--summary".to_string(),
        "--min-severity".to_string(),
        "warning".to_string(),
        "--include-resolved".to_string(),
        "--target".to_string(),
        "nodejs".to_string(),
        "--target".to_string(),
        "bun".to_string(),
        "--current-epoch".to_string(),
        "42".to_string(),
        "--out".to_string(),
        "react-doctor-report.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("react doctor should parse");
    match parsed {
        CommandSpec::React(ReactArgs::Doctor(spec)) => {
            assert_eq!(
                spec.catalog,
                Some(PathBuf::from("react_mismatch_catalog.json"))
            );
            assert_eq!(spec.input, None);
            assert!(spec.summary);
            assert_eq!(spec.current_epoch, Some(42));
            assert_eq!(spec.min_severity, ReactMismatchSeverity::Warning);
            assert!(spec.include_resolved);
            assert_eq!(spec.targets.len(), 2);
            assert_eq!(spec.out, Some(PathBuf::from("react-doctor-report.json")));
        }
        other => panic!("expected react doctor command, got {other:?}"),
    }
}

#[test]
fn parse_react_contract_command() {
    let args = vec![
        "react".to_string(),
        "contract".to_string(),
        "--out".to_string(),
        "react-cli-contract.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("react contract should parse");
    match parsed {
        CommandSpec::React(ReactArgs::Contract(spec)) => {
            assert_eq!(spec.out, Some(PathBuf::from("react-cli-contract.json")));
        }
        other => panic!("expected react contract command, got {other:?}"),
    }
}

#[test]
fn embedded_react_contract_policy_id_is_pinned() {
    let contract =
        parse_react_capability_contract().expect("embedded react capability contract should parse");
    assert_eq!(contract.policy_id, REACT_CAPABILITY_CONTRACT_POLICY_ID);
}

#[test]
fn execute_react_contract_emits_embedded_capability_contract_policy_id() {
    let out = std::env::temp_dir().join(format!(
        "frankenctl-react-contract-{}.json",
        current_unix_ns()
    ));
    let exit_code = execute_react_contract(ReactContractArgs {
        out: Some(out.clone()),
        trace_id: "trace-react-contract".to_string(),
        decision_id: "decision-react-contract".to_string(),
        policy_id: "policy-react-cli-invocation".to_string(),
    })
    .expect("react contract execution should succeed");

    assert_eq!(exit_code, 0);
    let output: serde_json::Value =
        load_json_file(&out).expect("react contract output should parse");
    assert_eq!(
        output["policy_id"].as_str(),
        Some("policy-react-cli-invocation")
    );
    assert_eq!(
        output["capability_contract_policy_id"].as_str(),
        Some(REACT_CAPABILITY_CONTRACT_POLICY_ID)
    );
    let command_names = output["commands"]
        .as_array()
        .expect("commands should be an array")
        .iter()
        .filter_map(|value| value["name"].as_str())
        .collect::<Vec<_>>();
    assert!(command_names.contains(&"react doctor"));
}

#[test]
fn execute_react_doctor_emits_machine_readable_support_report() {
    let temp_dir =
        std::env::temp_dir().join(format!("frankenctl-react-doctor-{}", current_unix_ns()));
    fs::create_dir_all(&temp_dir).expect("temp dir should be created");

    let catalog_path = temp_dir.join("react_mismatch_catalog.json");
    let out = temp_dir.join("react_doctor_report.json");

    let mut catalog = MismatchCatalog::new(SecurityEpoch::from_raw(7));
    catalog
        .add_entry(
            frankenengine_engine::react_mismatch_catalog::MismatchEntry {
                entry_id: "react-ssr-open".to_string(),
                domain:
                    frankenengine_engine::react_mismatch_catalog::MismatchDomain::ServerSideRender,
                severity: ReactMismatchSeverity::Error,
                target: ReactComparisonTarget::NodeJs,
                summary: "SSR entry mismatch".to_string(),
                expected_behavior: "render should match".to_string(),
                actual_behavior: "render diverged".to_string(),
                reproduction: "cargo test -- react_ssr_case".to_string(),
                remediation:
                    frankenengine_engine::react_mismatch_catalog::RemediationStatus::InProgress,
                advisory: "Switch to the documented SSR compatibility path.".to_string(),
                react_version_range: ">=18".to_string(),
                evidence_hash: ContentHash::compute(b"react-ssr-open"),
                detected_epoch: SecurityEpoch::from_raw(4),
                verified_epoch: SecurityEpoch::from_raw(7),
                tags: ["react", "ssr"].into_iter().map(str::to_string).collect(),
            },
        )
        .expect("catalog entry should be added");
    write_json_file(&catalog_path, &catalog).expect("operation should succeed for valid inputs");

    let exit_code = execute_react_doctor(ReactDoctorArgs {
        catalog: Some(catalog_path.clone()),
        input: None,
        out: Some(out.clone()),
        summary: false,
        current_epoch: None,
        min_severity: ReactMismatchSeverity::Info,
        include_resolved: false,
        targets: vec![ReactComparisonTarget::NodeJs],
        trace_id: "trace-react-doctor".to_string(),
        decision_id: "decision-react-doctor".to_string(),
        policy_id: "policy-react-doctor".to_string(),
    })
    .expect("react doctor should execute");
    assert_eq!(exit_code, 25);

    let output: serde_json::Value = load_json_file(&out).expect("react doctor output should parse");
    assert_eq!(
        output["schema_version"].as_str(),
        Some(REACT_DOCTOR_REPORT_SCHEMA_VERSION)
    );
    assert_eq!(output["blocked"].as_bool(), Some(true));
    assert_eq!(output["ready"].as_bool(), Some(false));
    assert_eq!(
        output["support_repro_index"]["entry_count"].as_u64(),
        Some(1)
    );
    assert_eq!(
        output["support_repro_index"]["entries"][0]["entry_id"].as_str(),
        Some("react-ssr-open")
    );
}

#[test]
fn execute_react_compile_emits_native_pipeline_output_for_shipped_capability() {
    let input = std::env::temp_dir().join(format!(
        "frankenctl-react-compile-{}.tsx",
        current_unix_ns()
    ));
    let out = std::env::temp_dir().join(format!(
        "frankenctl-react-compile-report-{}.json",
        current_unix_ns()
    ));
    fs::write(&input, "<div>Hello</div>\n").expect("react compile fixture should write");

    let exit_code = execute_react_compile(ReactCompileArgs {
        input: input.clone(),
        source_form: ReactSourceForm::Tsx,
        runtime_mode: Some(ReactRuntimeMode::Automatic),
        build_mode: None,
        sourcemap: false,
        out: Some(out.clone()),
        trace_id: "trace-react-compile".to_string(),
        decision_id: "decision-react-compile".to_string(),
        policy_id: "policy-react-compile".to_string(),
    })
    .expect("react compile execution should succeed");

    assert_eq!(exit_code, 0);
    let output: serde_json::Value =
        load_json_file(&out).expect("react compile output should parse");
    assert_eq!(output["support_status"].as_str(), Some("shipped"));
    assert_eq!(output["blocked"].as_bool(), Some(false));
    assert_eq!(output["diagnostic"]["error_code"].as_str(), Some("OK"));
    assert_eq!(output["compilation"]["language"].as_str(), Some("tsx"));
    assert!(
        output["compilation"]["generated_code"]
            .as_str()
            .expect("generated code should be present")
            .contains("div")
    );

    let _ = fs::remove_file(input);
    let _ = fs::remove_file(out);
}

#[test]
fn execute_react_compile_supports_jsx_fragment_source_form() {
    let input = std::env::temp_dir().join(format!(
        "frankenctl-react-fragment-{}.jsx",
        current_unix_ns()
    ));
    let out = std::env::temp_dir().join(format!(
        "frankenctl-react-fragment-report-{}.json",
        current_unix_ns()
    ));
    fs::write(&input, "<><span>Alpha</span><span>Beta</span></>\n")
        .expect("react fragment fixture should write");

    let exit_code = execute_react_compile(ReactCompileArgs {
        input: input.clone(),
        source_form: ReactSourceForm::JsxFragment,
        runtime_mode: None,
        build_mode: None,
        sourcemap: false,
        out: Some(out.clone()),
        trace_id: "trace-react-fragment".to_string(),
        decision_id: "decision-react-fragment".to_string(),
        policy_id: "policy-react-fragment".to_string(),
    })
    .expect("react fragment compile execution should succeed");

    assert_eq!(exit_code, 0);
    let output: serde_json::Value =
        load_json_file(&out).expect("react fragment compile output should parse");
    assert_eq!(output["support_status"].as_str(), Some("shipped"));
    assert_eq!(output["blocked"].as_bool(), Some(false));
    assert_eq!(output["diagnostic"]["error_code"].as_str(), Some("OK"));
    assert_eq!(output["compilation"]["language"].as_str(), Some("jsx"));
    assert!(
        output["compilation"]["generated_code"]
            .as_str()
            .expect("generated code should be present")
            .contains("Fragment")
    );

    let _ = fs::remove_file(input);
    let _ = fs::remove_file(out);
}

#[test]
fn execute_react_compile_supports_jsx_dev_runtime_and_sourcemaps_rc_b3() {
    let input = std::env::temp_dir().join(format!(
        "frankenctl-react-jsx-dev-{}.tsx",
        current_unix_ns()
    ));
    let out = std::env::temp_dir().join(format!(
        "frankenctl-react-jsx-dev-report-{}.json",
        current_unix_ns()
    ));
    fs::write(
        &input,
        "<section className=\"card\"><span>Dev</span></section>\n",
    )
    .expect("jsx-dev fixture should write");

    let exit_code = execute_react_compile(ReactCompileArgs {
        input: input.clone(),
        source_form: ReactSourceForm::Tsx,
        runtime_mode: Some(ReactRuntimeMode::JsxDev),
        build_mode: Some(ReactBuildMode::Development),
        sourcemap: true,
        out: Some(out.clone()),
        trace_id: "trace-react-jsx-dev".to_string(),
        decision_id: "decision-react-jsx-dev".to_string(),
        policy_id: "policy-react-jsx-dev".to_string(),
    })
    .expect("jsx-dev compile execution should succeed");

    assert_eq!(exit_code, 0);
    let output: serde_json::Value =
        load_json_file(&out).expect("jsx-dev compile output should parse");
    assert_eq!(output["support_status"].as_str(), Some("shipped"));
    assert_eq!(output["blocked"].as_bool(), Some(false));
    assert_eq!(
        output["compilation"]["runtime_mode"].as_str(),
        Some("jsx-dev")
    );
    assert!(
        output["compilation"]["generated_code"]
            .as_str()
            .expect("generated code should be present")
            .contains("jsxDEV")
    );
    assert!(
        output["compilation"]["source_map"]
            .as_str()
            .is_some_and(|map| map.contains("\"version\":3") || map.contains("\"version\": 3")),
        "expected V3 source map in compilation output"
    );
}

#[test]
fn execute_react_doctor_input_scans_jsx_ssr_and_hydration_hazards_rc_b3() {
    let temp_dir = std::env::temp_dir().join(format!(
        "frankenctl-react-doctor-input-{}",
        current_unix_ns()
    ));
    fs::create_dir_all(&temp_dir).expect("temp dir should be created");
    let clean_file = temp_dir.join("CleanCard.tsx");
    fs::write(
        &clean_file,
        "// Date.now() Math.random() window.location require('fs')\n<div><span>window.location Date.now() Math.random() module.exports</span></div>\n",
    )
    .expect("clean component should write");
    let clean_out = temp_dir.join("clean_doctor.json");

    let clean_exit = execute_react_doctor(ReactDoctorArgs {
        catalog: None,
        input: Some(clean_file),
        out: Some(clean_out.clone()),
        summary: false,
        current_epoch: Some(3),
        min_severity: ReactMismatchSeverity::Info,
        include_resolved: false,
        targets: vec![],
        trace_id: "trace-react-doctor-clean".to_string(),
        decision_id: "decision-react-doctor-clean".to_string(),
        policy_id: "policy-react-doctor-clean".to_string(),
    })
    .expect("clean react doctor input scan should succeed");
    assert_eq!(clean_exit, 0);

    let hazard_file = temp_dir.join("HydrationHazard.jsx");
    fs::write(
        &hazard_file,
        "import { useEffect } from 'react';\nexport function Card() { useEffect(() => {}, []); return <div>{window.location.href}<span>{Date.now()}</span></div>; }\n",
    )
    .expect("hazard component should write");
    let hazard_out = temp_dir.join("hazard_doctor.json");
    let hazard_exit = execute_react_doctor(ReactDoctorArgs {
        catalog: None,
        input: Some(hazard_file),
        out: Some(hazard_out.clone()),
        summary: false,
        current_epoch: Some(3),
        min_severity: ReactMismatchSeverity::Info,
        include_resolved: false,
        targets: vec![],
        trace_id: "trace-react-doctor-hazard".to_string(),
        decision_id: "decision-react-doctor-hazard".to_string(),
        policy_id: "policy-react-doctor-hazard".to_string(),
    })
    .expect("hazard react doctor input scan should succeed");
    assert_eq!(hazard_exit, 25);
    let hazard_json: serde_json::Value =
        load_json_file(&hazard_out).expect("hazard doctor output should parse");
    assert_eq!(hazard_json["blocked"].as_bool(), Some(true));
    assert!(
        hazard_json["entries_analyzed"]
            .as_u64()
            .is_some_and(|n| n >= 2),
        "expected SSR + hydration entries in doctor scan"
    );
}

#[test]
fn execute_react_doctor_directory_skips_dts_and_handles_uppercase_extensions() {
    let base_dir = std::env::temp_dir().join(format!(
        "frankenctl-react-doctor-dts-case-{}",
        current_unix_ns()
    ));
    let clean_dir = base_dir.join("clean_project");
    fs::create_dir_all(&clean_dir).expect("clean project dir should be created");
    // Ambient TypeScript declaration files must be skipped during directory walks
    // rather than fed to JSX/TSX runtime compilation.
    fs::write(
        clean_dir.join("vite-env.d.ts"),
        "declare module '*.svg' { const src: string; export default src; }\n",
    )
    .expect("d.ts fixture should write");
    fs::write(
        clean_dir.join("ambient.D.MTS"),
        "export declare const VERSION: string;\n",
    )
    .expect("d.mts fixture should write");
    fs::write(
        clean_dir.join("legacy.d.cts"),
        "declare namespace Legacy { const x: number; }\n",
    )
    .expect("d.cts fixture should write");
    // Uppercase .TSX must still be classified as Tsx so TypeScript annotations strip cleanly.
    fs::write(
        clean_dir.join("CleanWidget.TSX"),
        "interface Props { label: string }\nexport function CleanWidget(props: Props) { return <div>{props.label}</div>; }\n",
    )
    .expect("uppercase TSX fixture should write");

    let clean_out = base_dir.join("clean_dir_doctor.json");
    let clean_exit = execute_react_doctor(ReactDoctorArgs {
        catalog: None,
        input: Some(clean_dir),
        out: Some(clean_out.clone()),
        summary: false,
        current_epoch: Some(4),
        min_severity: ReactMismatchSeverity::Info,
        include_resolved: false,
        targets: vec![],
        trace_id: "trace-react-doctor-dts-clean".to_string(),
        decision_id: "decision-react-doctor-dts-clean".to_string(),
        policy_id: "policy-react-doctor-dts-clean".to_string(),
    })
    .expect("clean directory doctor scan should succeed");
    assert_eq!(clean_exit, 0);
    let clean_json: serde_json::Value =
        load_json_file(&clean_out).expect("clean directory doctor output should parse");
    assert_eq!(clean_json["blocked"].as_bool(), Some(false));
    assert_eq!(clean_json["entries_analyzed"].as_u64(), Some(0));

    let hazard_dir = base_dir.join("uppercase_hazards");
    fs::create_dir_all(&hazard_dir).expect("hazard project dir should be created");
    fs::write(
        hazard_dir.join("LegacyHelper.CJS"),
        "export const helper = () => 1;\n",
    )
    .expect("uppercase CJS fixture should write");
    fs::write(
        hazard_dir.join("BrowserHazard.JSX"),
        "export function Bad() { return <div>{window.location.href}</div>; }\n",
    )
    .expect("uppercase JSX fixture should write");

    let hazard_out = base_dir.join("hazard_dir_doctor.json");
    let hazard_exit = execute_react_doctor(ReactDoctorArgs {
        catalog: None,
        input: Some(hazard_dir),
        out: Some(hazard_out.clone()),
        summary: false,
        current_epoch: Some(4),
        min_severity: ReactMismatchSeverity::Info,
        include_resolved: false,
        targets: vec![],
        trace_id: "trace-react-doctor-dts-hazard".to_string(),
        decision_id: "decision-react-doctor-dts-hazard".to_string(),
        policy_id: "policy-react-doctor-dts-hazard".to_string(),
    })
    .expect("uppercase hazard directory doctor scan should succeed");
    assert_eq!(hazard_exit, 25);
    let hazard_json: serde_json::Value =
        load_json_file(&hazard_out).expect("hazard directory doctor output should parse");
    assert_eq!(hazard_json["blocked"].as_bool(), Some(true));
    let repro_entries = hazard_json["support_repro_index"]["entries"]
        .as_array()
        .expect("repro entries array");
    assert!(
        repro_entries
            .iter()
            .any(|entry| entry["domain"].as_str() == Some("module_graph")),
        "uppercase .CJS must emit a module_graph warning: {repro_entries:?}"
    );
    assert!(
        repro_entries
            .iter()
            .any(|entry| entry["domain"].as_str() == Some("server_side_render")),
        "uppercase .JSX must emit a server_side_render error: {repro_entries:?}"
    );
}

fn react_doctor_source_hazards(
    source: &str,
    language: ReactPipelineInputLanguage,
) -> ReactDoctorSourceHazards {
    let config = react_compile_config(
        ReactSourceForm::Tsx,
        Some(ReactRuntimeMode::JsxDev),
        Some(ReactBuildMode::Development),
        true,
    );
    let compiled = compile_react_module(source, language, &config)
        .expect("doctor fixture must compile through the production JSX/TS pipeline");
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            compiled.generated_code.as_str(),
            ParseGoal::Module,
            &ParserOptions::default(),
        )
        .expect("compiled doctor fixture must parse");
    let mut hazards = ReactDoctorSourceAnalysis::analyze(&tree);
    hazards.nondeterministic_render &= compiled.jsx_elements > 0;
    hazards
}

#[test]
fn react_doctor_ast_ignores_comments_literals_jsx_text_and_types() {
    let hazards = react_doctor_source_hazards(
        r#"
        type Props = { label: string };
        // window.location Date.now() Math.random() require('fs') module.exports
        const prose = "window.location Date.now() Math.random() require('fs') module.exports";
        const template = `document.title Date.now() Math.random()`;
        export function Card(props: Props) {
            return <div title={prose}>{props.label}{template}window.location Date.now() Math.random() require('fs') module.exports</div>;
        }
        "#,
        ReactPipelineInputLanguage::Tsx,
    );
    assert_eq!(hazards, ReactDoctorSourceHazards::default());
}

#[test]
fn react_doctor_ast_detects_computed_and_trivia_separated_operations() {
    let hazards = react_doctor_source_hazards(
        r#"
        const dependency = require /* load */ ('package');
        export function Card() {
            return <div>{window /* browser */ ['location']['href']}{Date['now'] /* clock */ ()}{Math /* rng */ . random ( )}{dependency}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert!(hazards.browser_global);
    assert!(hazards.nondeterministic_render);
    assert!(hazards.common_js);

    let qualified = react_doctor_source_hazards(
        r#"
        const dependency = globalThis['require']('package');
        export function Card() {
            return <div>{globalThis['window'].location.href}{globalThis.Date['now']()}{globalThis.Math.random()}{dependency}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert!(qualified.browser_global);
    assert!(qualified.nondeterministic_render);
    assert!(qualified.common_js);
}

#[test]
fn react_doctor_ast_unrelated_effect_and_typeof_do_not_hide_render_hazards() {
    let hazards = react_doctor_source_hazards(
        r#"
        import { useEffect } from 'react';
        function isBrowser() { return typeof window !== 'undefined'; }
        export function Card() {
            useEffect(() => {}, []);
            return <div>{window.location.href}{Date.now()}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert!(hazards.browser_global);
    assert!(hazards.nondeterministic_render);
    assert!(!hazards.common_js);
}

#[test]
fn react_doctor_ast_imported_effect_callbacks_are_deferred() {
    let hazards = react_doctor_source_hazards(
        r#"
        import React, { useEffect as afterPaint } from 'react';
        export function Card() {
            afterPaint(() => {
                window.document.title = String(Date.now() + Math.random());
            }, []);
            React['useLayoutEffect'](function () { document.title = 'mounted'; }, []);
            return <div>Stable</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert_eq!(hazards, ReactDoctorSourceHazards::default());
}

#[test]
fn react_doctor_ast_effect_dependencies_and_common_js_remain_checked() {
    let hazards = react_doctor_source_hazards(
        r#"
        import { useEffect } from 'react';
        export function Card() {
            useEffect(() => { require('browser-helper'); }, [window.location.href, Date.now()]);
            return <div>Stable</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert!(hazards.browser_global);
    assert!(hazards.nondeterministic_render);
    assert!(hazards.common_js);
}

#[test]
fn react_doctor_ast_guards_apply_only_to_the_protected_branch() {
    let clean = react_doctor_source_hazards(
        r#"
        export function Card() {
            const title = typeof window !== 'undefined' ? document.title : 'server';
            const available = typeof window === 'undefined' || window.location.href;
            if ('undefined' !== typeof localStorage) { localStorage.getItem('key'); }
            return <div>{title}{available}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert_eq!(clean, ReactDoctorSourceHazards::default());

    let early_return = react_doctor_source_hazards(
        r#"
        export function Card() {
            if (typeof window === 'undefined') return null;
            return <div>{document.title}{window.location.href}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert_eq!(early_return, ReactDoctorSourceHazards::default());

    for source in [
        "export function Card() { if (typeof window === 'undefined') { return <div>{window.location.href}</div>; } return null; }",
        "export function Card() { return <div>{typeof window !== 'undefined' || window.location.href}</div>; }",
        "export function Card() { typeof window; return <div>{window.location.href}</div>; }",
        "export function Card() { if (typeof window !== 'undefined') { window.location.href; } return <div>{window.location.href}</div>; }",
        "export function Card() { return render(); function render() { return <div>{window.location.href}</div>; } }",
        "export function Card() { const title = readTitle(); if (typeof window === 'undefined') return null; function readTitle() { return window.location.href; } return <div>{title}</div>; }",
    ] {
        assert!(
            react_doctor_source_hazards(source, ReactPipelineInputLanguage::Jsx).browser_global,
            "unguarded branch must be diagnosed: {source}"
        );
    }
}

#[test]
fn react_doctor_ast_handles_long_logical_guard_chains() {
    for (operator, literal, expected_hazard) in [("&&", "true", false), ("||", "false", true)] {
        let mut condition = "typeof window !== 'undefined'".to_string();
        for _ in 0..512 {
            condition.push_str(&format!(" {operator} {literal}"));
        }
        condition.push_str(&format!(" {operator} window.location.href"));
        let source = format!(
            "export function Card() {{ const title = {condition}; return <div>{{title}}</div>; }}"
        );
        assert_eq!(
            react_doctor_source_hazards(&source, ReactPipelineInputLanguage::Jsx).browser_global,
            expected_hazard,
            "long {operator} chains preserve guard polarity"
        );
    }
}

#[test]
fn react_doctor_ast_local_bindings_do_not_impersonate_globals_or_react_effects() {
    let clean = react_doctor_source_hazards(
        r#"
        export function Card(window, document, localStorage, Date, Math, require, module, globalThis) {
            return <div>{window.title}{document.title}{localStorage.value}{Date.now()}{Math.random()}{require('value')}{module.exports}{globalThis.window.title}{globalThis.Date.now()}{globalThis.require('value')}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert_eq!(clean, ReactDoctorSourceHazards::default());

    for source in [
        "export function Card(useEffect) { useEffect(() => window.location.href); return <div/>; }",
        "import { useEffect } from 'another-library'; export function Card() { useEffect(() => window.location.href); return <div/>; }",
        "import { useEffect } from 'react'; export function Card(useEffect) { useEffect(() => window.location.href); return <div/>; }",
        "import React from 'react'; export function Card(React) { React.useEffect(() => window.location.href); return <div/>; }",
    ] {
        assert!(
            react_doctor_source_hazards(source, ReactPipelineInputLanguage::Jsx).browser_global,
            "only the actual imported React effect can defer a callback: {source}"
        );
    }
}

#[test]
fn react_doctor_ast_template_interpolations_and_destructuring_defaults_are_code() {
    let hazards = react_doctor_source_hazards(
        r#"
        export function Card({ title = document.title } = {}) {
            const message = `rendered at ${Date.now()}`;
            return <div>{title}{message}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert!(hazards.browser_global);
    assert!(hazards.nondeterministic_render);
    assert!(!hazards.common_js);
}

#[test]
fn react_doctor_ast_parameter_defaults_cannot_see_body_var_bindings() {
    let hazards = react_doctor_source_hazards(
        r#"
        export function Card(title = window.location.href, stamp = Date.now(), data = require('data')) {
            var window = { location: { href: 'local' } };
            var Date = { now: () => 123 };
            var require = () => 'local';
            return <div>{title}{stamp}{data}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert!(hazards.browser_global);
    assert!(hazards.nondeterministic_render);
    assert!(hazards.common_js);

    let body = react_doctor_source_hazards(
        r#"
        export function Card() {
            var window = { location: { href: 'local' } };
            var Date = { now: () => 123 };
            var require = () => 'local';
            return <div>{window.location.href}{Date.now()}{require('data')}</div>;
        }
        "#,
        ReactPipelineInputLanguage::Jsx,
    );
    assert_eq!(body, ReactDoctorSourceHazards::default());
}

#[test]
fn witness_operator_commands_require_explicit_roles_and_trust() {
    let parse =
        |args: &[&str]| parse_command(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
    assert_eq!(
        parse(&["witness", "--help"]).unwrap(),
        CommandSpec::HelpTopic(HelpTopic::Witness)
    );
    assert_eq!(
        parse(&["help", "witness", "approve"]).unwrap(),
        CommandSpec::HelpTopic(HelpTopic::Witness)
    );
    assert!(parse(&["witness", "activate"]).is_err());
    assert!(
        parse(&[
            "witness",
            "trust-root",
            "--synthesizer-key",
            "aa",
            "--out",
            "root.json",
        ])
        .is_err()
    );
    assert!(
        parse(&[
            "witness",
            "evaluate",
            "--witness",
            "draft.json",
            "--out",
            "report.json",
        ])
        .is_err()
    );
    let digest = "ab".repeat(32);
    let base = [
        "witness",
        "approve",
        "--witness",
        "partial.json",
        "--theorem-report",
        "report.json",
        "--witness-trust-root",
        "root.json",
        "--expected-witness-trust-digest",
        digest.as_str(),
        "--witness-epoch",
        "3",
        "--out",
        "next.json",
    ];
    assert!(parse(&base).is_err(), "approval key must be explicit");
    let mut complete = base.to_vec();
    complete.extend(["--approval-key", "operator.seed"]);
    assert!(matches!(
        parse(&complete).unwrap(),
        CommandSpec::Witness(WitnessArgs::Approve { .. })
    ));
    complete.extend(["--theorem-input", "unreviewed.json"]);
    assert!(
        parse(&complete).is_err(),
        "approval consumes an authenticated report"
    );
}

#[test]
fn witness_observe_requires_a_real_corpus_and_explicit_authority() {
    let parse =
        |args: &[&str]| parse_command(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
    let digest = "ab".repeat(32);
    let mut args = vec![
        "witness",
        "observe",
        "--witness",
        "draft.json",
        "--input",
        "source.js",
        "--corpus",
        "cases.json",
        "--signing-key",
        "synth.seed",
        "--out",
        "observed.json",
        "--observations-out",
        "transcript.json",
    ];
    assert!(
        parse(&args).is_err(),
        "the source draft cannot establish its own trust"
    );
    args.extend([
        "--witness-trust-root",
        "root.json",
        "--expected-witness-trust-digest",
        digest.as_str(),
        "--witness-epoch",
        "3",
        "--candidate-capability",
        "vm_dispatch",
        "--instruction-budget",
        "10000",
        "--max-executions",
        "200",
    ]);
    let parsed = parse(&args).unwrap();
    let CommandSpec::Witness(WitnessArgs::Observe {
        candidate_capabilities,
        instruction_budget,
        max_executions,
        ..
    }) = parsed
    else {
        panic!("expected the native observation command");
    };
    assert_eq!(
        candidate_capabilities,
        Some(BTreeSet::from([PolicyCapability::new("vm_dispatch"),]))
    );
    assert_eq!(instruction_budget, Some(10000));
    assert_eq!(max_executions, Some(200));
    let mut counters = args.clone();
    counters.extend(["--successes", "100"]);
    assert!(
        parse(&counters).is_err(),
        "observations must come from native execution"
    );
    let mut unknown = args.clone();
    unknown.extend(["--candidate-capability", "unrestricted"]);
    assert!(parse(&unknown).is_err());
    args.extend(["--observations-out", "observed.json"]);
    assert!(parse(&args).unwrap_err().contains("distinct"));
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
struct WitnessApprovalFixture {
    directory: PathBuf,
    candidate: PathBuf,
    static_draft: PathBuf,
    theorem_input: PathBuf,
    theorem_report: PathBuf,
    synthesizer_key: PathBuf,
    first_key: PathBuf,
    second_key: PathBuf,
    trust: WitnessTrustArgs,
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_approval_fixture() -> WitnessApprovalFixture {
    witness_approval_fixture_with_theorem_authority(None)
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_approval_fixture_with_theorem_authority(
    theorem_authority: Option<VerificationKey>,
) -> WitnessApprovalFixture {
    use frankenengine_engine::capability_witness::SourceCapabilitySet;
    use std::os::unix::fs::OpenOptionsExt;

    let directory =
        std::env::temp_dir().join(format!("frankenctl-witness-approval-{}", current_unix_ns()));
    fs::create_dir_all(&directory).unwrap();
    let seeds = [[0x65; 32], [0x66; 32], [0x67; 32]];
    let paths = [
        directory.join("synth.seed"),
        directory.join("first.seed"),
        directory.join("second.seed"),
    ];
    for (path, seed) in paths.iter().zip(&seeds) {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, seed).unwrap();
    }
    let signer = SigningKey::from_bytes(seeds[0]).unwrap();
    let first = SigningKey::from_bytes(seeds[1]).unwrap();
    let second = SigningKey::from_bytes(seeds[2]).unwrap();
    let root = CapabilityWitnessTrustRoot::new(
        [signer.verification_key()],
        [first.verification_key(), second.verification_key()],
        2,
    )
    .unwrap();
    let root_path = directory.join("root.json");
    assert_eq!(
        execute_witness(WitnessArgs::TrustRoot {
            synthesizer_keys: vec![signer.verification_key().to_hex()],
            promotion_keys: vec![
                second.verification_key().to_hex(),
                first.verification_key().to_hex(),
            ],
            quorum: 2,
            out: root_path.clone(),
        })
        .unwrap(),
        0
    );
    assert_eq!(
        load_json_file::<CapabilityWitnessTrustRoot>(&root_path).unwrap(),
        root
    );
    let report = analyze_authority_footprint("1 + 2;", "approval-fixture.js", ParseGoal::Script);
    let draft = synthesize_check_capability_witness(
        &report,
        "script",
        run_cli_capability_set(ParseGoal::Script, false),
        signer.clone(),
        SecurityEpoch::from_raw(3),
    )
    .unwrap();
    let static_draft = directory.join("static-draft.json");
    write_json_file(&static_draft, &draft).unwrap();
    // A signed unit-test attestation exercises the pre-existing empirical
    // policy. These fixture counts are not a claim of live shadow execution.
    let mut builder = WitnessBuilder::new(
        draft.extension_id.clone(),
        draft.policy_id.clone(),
        draft.epoch,
        0,
        signer,
    )
    .confidence(ConfidenceInterval::from_trials(100, 100))
    .transcript_hash(ContentHash::compute(b"unit-test-observation-fixture"));
    for capability in &draft.required_capabilities {
        builder = builder.require(capability.clone());
    }
    for proof in &draft.proof_obligations {
        builder = builder.proof(proof.clone());
    }
    for (key, value) in &draft.metadata {
        builder = builder.meta(key.clone(), value.clone());
    }
    builder = builder.meta("witness_purpose", "unit_test_observation_fixture");
    if let Some(theorem_authority) = theorem_authority {
        builder = builder.meta(
            "trusted_synthesizer_verification_key",
            theorem_authority.to_hex(),
        );
    }
    let candidate = builder.build().unwrap();
    let candidate_path = directory.join("observed-candidate.json");
    write_json_file(&candidate_path, &candidate).unwrap();
    let theorem_input = directory.join("model.json");
    write_json_file(
        &theorem_input,
        &PromotionTheoremInput {
            source_capability_sets: vec![SourceCapabilitySet {
                source_id: "unit-test-model".to_string(),
                capabilities: candidate.required_capabilities.clone(),
            }],
            manifest_capabilities: candidate.required_capabilities.clone(),
            capability_lattice: BTreeMap::new(),
            non_interference_dependencies: BTreeMap::new(),
            custom_extensions: Vec::new(),
        },
    )
    .unwrap();
    WitnessApprovalFixture {
        candidate: candidate_path,
        static_draft,
        theorem_input,
        theorem_report: directory.join("theorem.json"),
        synthesizer_key: paths[0].clone(),
        first_key: paths[1].clone(),
        second_key: paths[2].clone(),
        trust: WitnessTrustArgs {
            root: root_path,
            expected_digest: root.canonical_digest().unwrap().to_hex(),
            epoch: 3,
        },
        directory,
    }
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn native_witness_observation_fixture() -> (WitnessApprovalFixture, WitnessArgs) {
    use frankenengine_engine::capability_witness::native_observation::NATIVE_OBSERVATION_CORPUS_SCHEMA;

    // Reuse only the fixture's explicitly configured operator authorities.
    // This path starts with a new zero-trial check draft; no hand-authored
    // confidence counts enter the native observation workflow.
    let f = witness_approval_fixture();
    let input = f.directory.join("native-observation.js");
    fs::write(&input, "console.log(Date.now());").unwrap();
    let draft = f.directory.join("native-static-draft.json");
    assert_eq!(
        execute_check(CheckArgs {
            input: input.clone(),
            parse_goal: ParseGoal::Script,
            commonjs_entry: false,
            parser_options: ParserOptions::for_programs(),
            format: CheckOutputFormat::Json,
            policy: CheckPolicySelection::Default,
            out: None,
            emit_witness: Some(draft.clone()),
            witness_signing_key: Some(f.synthesizer_key.clone()),
            witness_epoch: Some(f.trust.epoch),
        })
        .unwrap(),
        0
    );
    assert_eq!(
        load_json_file::<CapabilityWitness>(&draft)
            .unwrap()
            .confidence
            .n_trials,
        0
    );
    let corpus = f.directory.join("native-cases.json");
    let cases: Vec<_> = (0..40)
        .map(|index| {
            serde_json::json!({
                "case_id": format!("clock-{index}"),
                "clock_epoch_ms": 1_000 + index,
            })
        })
        .collect();
    write_json_file(
        &corpus,
        &serde_json::json!({
            "schema_version": NATIVE_OBSERVATION_CORPUS_SCHEMA,
            "cases": cases,
        }),
    )
    .unwrap();
    let args = WitnessArgs::Observe {
        witness: draft,
        input,
        corpus,
        signing_key: f.synthesizer_key.clone(),
        trust: f.trust.clone(),
        candidate_capabilities: Some(BTreeSet::from([
            PolicyCapability::new("vm_dispatch"),
            PolicyCapability::new("heap_allocate"),
            PolicyCapability::new("builtin"),
            PolicyCapability::new("console"),
        ])),
        allow_process_shape_reads: false,
        instruction_budget: Some(10_000),
        max_executions: Some(240),
        observations_out: f.directory.join("native-transcript.json"),
        out: f.directory.join("native-observed-draft.json"),
    };
    (f, args)
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_observes_native_executions_before_independent_approval() {
    use frankenengine_engine::capability_witness::SourceCapabilitySet;
    use frankenengine_engine::capability_witness::native_observation::SignedNativeObservationTranscript;

    let (f, args) = native_witness_observation_fixture();
    let WitnessArgs::Observe {
        witness,
        observations_out,
        out,
        ..
    } = &args
    else {
        unreachable!();
    };
    let original = fs::read(witness).unwrap();
    assert_eq!(execute_witness(args.clone()).unwrap(), 0);
    let observed: CapabilityWitness = load_json_file(out).unwrap();
    let transcript: SignedNativeObservationTranscript = load_json_file(observations_out).unwrap();
    let root: CapabilityWitnessTrustRoot = load_json_file(&f.trust.root).unwrap();
    transcript
        .verify_witness(&observed, &root, SecurityEpoch::from_raw(f.trust.epoch))
        .unwrap();
    assert!(transcript.body.candidate_matches_baseline);
    assert_eq!(transcript.body.baseline_executions, 40);
    assert_eq!(transcript.body.candidate_executions, 40);
    assert_eq!(transcript.body.ablation_executions, 160);
    assert_eq!(transcript.body.ablation_breakages, 160);
    assert_eq!(
        observed.confidence,
        ConfidenceInterval::from_trials(160, 160)
    );
    assert_eq!(observed.lifecycle_state, LifecycleState::Draft);
    assert!(observed.promotion_signatures.is_empty());
    // Writable `Date` global lowers via `LoadName("Date")` -> `"builtin"`
    // (bd-1piai) while `console.log` emits `"console"` and `"console:log"`.
    // Retaining all three tags matches `ir3.required_capabilities` for runtime
    // admission; runtime `Date.now()` still enforces `builtin:DateNow`.
    for tag in ["builtin", "console", "console:log"] {
        let capability = PolicyCapability::new(tag);
        assert!(
            observed.required_capabilities.contains(&capability),
            "the observed witness must retain exact operation tag {tag} for runtime admission"
        );
        assert!(!observed.denied_capabilities.contains(&capability));
    }
    assert_eq!(fs::read(witness).unwrap(), original);

    let model = f.directory.join("native-model.json");
    write_json_file(
        &model,
        &PromotionTheoremInput {
            source_capability_sets: vec![SourceCapabilitySet {
                source_id: "native-observation-corpus".to_string(),
                capabilities: observed.required_capabilities.clone(),
            }],
            manifest_capabilities: observed.required_capabilities.clone(),
            capability_lattice: BTreeMap::new(),
            non_interference_dependencies: BTreeMap::new(),
            custom_extensions: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        execute_witness(WitnessArgs::Evaluate {
            witness: out.clone(),
            theorem_input: model,
            signing_key: f.synthesizer_key,
            trust: f.trust.clone(),
            out: f.theorem_report.clone(),
        })
        .unwrap(),
        0
    );
    let approved = f.directory.join("native-promoted.json");
    assert_eq!(
        execute_witness(WitnessArgs::Approve {
            witness: out.clone(),
            theorem_report: f.theorem_report,
            approval_keys: vec![f.first_key, f.second_key],
            trust: f.trust,
            out: approved.clone(),
        })
        .unwrap(),
        0
    );
    let approved: CapabilityWitness = load_json_file(&approved).unwrap();
    assert_eq!(approved.lifecycle_state, LifecycleState::Promoted);
    assert_eq!(approved.confidence, observed.confidence);
    assert_eq!(approved.transcript_hash, observed.transcript_hash);
    assert!(
        WitnessValidator::with_trust_root(root)
            .validate_for_security_decision(&approved)
            .is_empty()
    );
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_retains_native_divergence_without_publishing_a_candidate() {
    use frankenengine_engine::capability_witness::native_observation::SignedNativeObservationTranscript;

    let (f, mut args) = native_witness_observation_fixture();
    if let WitnessArgs::Observe {
        candidate_capabilities,
        ..
    } = &mut args
    {
        *candidate_capabilities = Some(BTreeSet::from([
            PolicyCapability::new("vm_dispatch"),
            PolicyCapability::new("heap_allocate"),
            PolicyCapability::new("builtin"),
        ]));
    }
    assert_eq!(execute_witness(args.clone()).unwrap(), 3);
    let WitnessArgs::Observe {
        observations_out,
        out,
        ..
    } = args
    else {
        unreachable!();
    };
    assert!(
        !out.exists(),
        "a console denial cannot be signed as equivalent behavior"
    );
    let transcript: SignedNativeObservationTranscript = load_json_file(&observations_out).unwrap();
    let root: CapabilityWitnessTrustRoot = load_json_file(&f.trust.root).unwrap();
    transcript
        .verify(&root, SecurityEpoch::from_raw(f.trust.epoch))
        .unwrap();
    assert!(!transcript.body.candidate_matches_baseline);
    assert!(transcript.body.failure.is_some());
    assert_eq!(transcript.body.ablation_executions, 0);
    let original = fs::read(&observations_out).unwrap();
    assert!(write_new_witness_artifact(&observations_out, &transcript).is_err());
    assert_eq!(fs::read(observations_out).unwrap(), original);
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_authenticates_native_observation_inputs_before_writing_evidence() {
    let (f, args) = native_witness_observation_fixture();
    let WitnessArgs::Observe {
        input,
        observations_out,
        out,
        ..
    } = &args
    else {
        unreachable!();
    };
    let mut wrong_key = args.clone();
    if let WitnessArgs::Observe { signing_key, .. } = &mut wrong_key {
        *signing_key = f.first_key;
    }
    assert!(execute_witness(wrong_key).is_err());
    let mut wrong_pin = args.clone();
    if let WitnessArgs::Observe { trust, .. } = &mut wrong_pin {
        trust.expected_digest = "00".repeat(32);
    }
    assert!(
        execute_witness(wrong_pin)
            .unwrap_err()
            .contains("independent pin")
    );
    let mut impossible_budget = args.clone();
    if let WitnessArgs::Observe { max_executions, .. } = &mut impossible_budget {
        *max_executions = Some(1);
    }
    assert!(execute_witness(impossible_budget).is_err());
    fs::write(input, "console.log('substituted source');").unwrap();
    assert!(execute_witness(args.clone()).is_err());
    assert!(!observations_out.exists());
    assert!(!out.exists());
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_collects_independent_approvals_without_activating_or_changing_evidence() {
    let f = witness_approval_fixture();
    let original: CapabilityWitness = load_json_file(&f.candidate).unwrap();
    assert_eq!(
        execute_witness(WitnessArgs::Evaluate {
            witness: f.candidate.clone(),
            theorem_input: f.theorem_input.clone(),
            signing_key: f.synthesizer_key.clone(),
            trust: f.trust.clone(),
            out: f.theorem_report.clone(),
        })
        .unwrap(),
        0
    );
    let partial_path = f.directory.join("partial.json");
    let approve = |input: PathBuf, key: PathBuf, output: PathBuf| WitnessArgs::Approve {
        witness: input,
        theorem_report: f.theorem_report.clone(),
        approval_keys: vec![key],
        trust: f.trust.clone(),
        out: output,
    };
    assert_eq!(
        execute_witness(approve(
            f.candidate.clone(),
            f.first_key.clone(),
            partial_path.clone()
        ))
        .unwrap(),
        3
    );
    let partial: CapabilityWitness = load_json_file(&partial_path).unwrap();
    assert_eq!(partial.lifecycle_state, LifecycleState::Validated);
    assert_eq!(partial.promotion_signatures.len(), 1);
    let duplicate_path = f.directory.join("same-signer.json");
    assert_eq!(
        execute_witness(approve(
            partial_path.clone(),
            f.first_key.clone(),
            duplicate_path.clone()
        ))
        .unwrap(),
        3
    );
    assert_eq!(
        load_json_file::<CapabilityWitness>(&duplicate_path)
            .unwrap()
            .promotion_signatures
            .len(),
        1
    );
    let promoted_path = f.directory.join("promoted.json");
    assert_eq!(
        execute_witness(approve(
            partial_path.clone(),
            f.second_key.clone(),
            promoted_path.clone()
        ))
        .unwrap(),
        0
    );
    let promoted: CapabilityWitness = load_json_file(&promoted_path).unwrap();
    let root: CapabilityWitnessTrustRoot = load_json_file(&f.trust.root).unwrap();
    assert_eq!(promoted.lifecycle_state, LifecycleState::Promoted);
    assert!(!promoted.lifecycle_state.is_active());
    assert_eq!(promoted.verified_promotion_signers(&root).unwrap().len(), 2);
    assert!(
        WitnessValidator::with_trust_root(root)
            .validate_for_security_decision(&promoted)
            .is_empty()
    );
    assert_eq!(promoted.confidence, original.confidence);
    assert_eq!(promoted.content_hash, original.content_hash);
    assert_eq!(
        promoted.synthesizer_signature,
        original.synthesizer_signature
    );
    assert_eq!(
        load_json_file::<CapabilityWitness>(&f.candidate).unwrap(),
        original
    );
    let before = fs::read(&promoted_path).unwrap();
    assert!(
        execute_witness(approve(partial_path, f.second_key, promoted_path.clone()))
            .unwrap_err()
            .contains("cannot create new witness artifact")
    );
    assert_eq!(fs::read(promoted_path).unwrap(), before);
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_refuses_static_trials_role_confusion_and_tampered_approval_inputs() {
    let f = witness_approval_fixture();
    assert_eq!(
        execute_witness(WitnessArgs::Evaluate {
            witness: f.candidate.clone(),
            theorem_input: f.theorem_input.clone(),
            signing_key: f.synthesizer_key.clone(),
            trust: f.trust.clone(),
            out: f.theorem_report.clone(),
        })
        .unwrap(),
        0
    );
    let output = f.directory.join("must-not-publish.json");
    let base = WitnessArgs::Approve {
        witness: f.candidate.clone(),
        theorem_report: f.theorem_report.clone(),
        approval_keys: vec![f.first_key.clone()],
        trust: f.trust.clone(),
        out: output.clone(),
    };
    let mut static_args = base.clone();
    if let WitnessArgs::Approve { witness, .. } = &mut static_args {
        *witness = f.static_draft.clone();
    }
    assert!(
        execute_witness(static_args)
            .unwrap_err()
            .contains("observed evidence")
    );
    let mut wrong_role = base.clone();
    if let WitnessArgs::Approve { approval_keys, .. } = &mut wrong_role {
        *approval_keys = vec![f.synthesizer_key.clone()];
    }
    assert!(
        execute_witness(wrong_role)
            .unwrap_err()
            .contains("not an authorized promotion signer")
    );
    let mut wrong_pin = base.clone();
    if let WitnessArgs::Approve { trust, .. } = &mut wrong_pin {
        trust.expected_digest = "00".repeat(32);
    }
    assert!(
        execute_witness(wrong_pin)
            .unwrap_err()
            .contains("independent pin")
    );
    let mut wrong_epoch = base.clone();
    if let WitnessArgs::Approve { trust, .. } = &mut wrong_epoch {
        trust.epoch = 4;
    }
    assert!(
        execute_witness(wrong_epoch)
            .unwrap_err()
            .contains("differs from execution epoch")
    );
    let mut report: PromotionTheoremReport = load_json_file(&f.theorem_report).unwrap();
    report.signature[0] ^= 1;
    let tampered_report = f.directory.join("tampered-theorem.json");
    write_json_file(&tampered_report, &report).unwrap();
    let mut bad_report = base.clone();
    if let WitnessArgs::Approve { theorem_report, .. } = &mut bad_report {
        *theorem_report = tampered_report;
    }
    assert!(
        execute_witness(bad_report)
            .unwrap_err()
            .contains("report authentication failed")
    );
    for mutation in ["report-hash", "report-id", "description", "counterexample"] {
        let mut altered: PromotionTheoremReport = load_json_file(&f.theorem_report).unwrap();
        match mutation {
            "report-hash" => {
                altered.report_artifact_hash = ContentHash::compute(b"substituted-report");
            }
            "report-id" => {
                altered.report_artifact_id = altered.results[0].proof_artifact_id.clone();
            }
            "description" => altered.results[0].detail.push_str(" (altered)"),
            "counterexample" => {
                altered.results[0].counterexample = Some("invented evidence".to_string());
            }
            _ => unreachable!(),
        }
        let altered_path = f.directory.join(format!("altered-{mutation}.json"));
        write_json_file(&altered_path, &altered).unwrap();
        let mut altered_args = base.clone();
        if let WitnessArgs::Approve { theorem_report, .. } = &mut altered_args {
            *theorem_report = altered_path;
        }
        assert!(
            execute_witness(altered_args)
                .unwrap_err()
                .contains("report authentication failed"),
            "modified {mutation} must be refused before the first approval"
        );
        assert!(!output.exists());
    }
    assert!(
        !output.exists(),
        "no rejected operation publishes a candidate"
    );
    let partial_path = f.directory.join("partial.json");
    let mut partial_args = base;
    if let WitnessArgs::Approve { out, .. } = &mut partial_args {
        *out = partial_path.clone();
    }
    assert_eq!(execute_witness(partial_args).unwrap(), 3);
    let mut partial: CapabilityWitness = load_json_file(&partial_path).unwrap();
    partial.promotion_signatures[0][0] ^= 1;
    let corrupt_path = f.directory.join("corrupt-partial.json");
    write_json_file(&corrupt_path, &partial).unwrap();
    assert!(
        execute_witness(WitnessArgs::Approve {
            witness: corrupt_path,
            theorem_report: f.theorem_report,
            approval_keys: vec![f.second_key],
            trust: f.trust,
            out: output.clone(),
        })
        .unwrap_err()
        .contains("collected witness approvals are invalid")
    );
    assert!(!output.exists());
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_requires_theorem_authority_to_match_authenticated_synthesis() {
    let delegated = SigningKey::from_bytes([0x66; 32]).unwrap();
    let f = witness_approval_fixture_with_theorem_authority(Some(delegated.verification_key()));
    let candidate: CapabilityWitness = load_json_file(&f.candidate).unwrap();
    let synthesizer = SigningKey::from_bytes([0x65; 32]).unwrap();
    candidate
        .verify_synthesizer_signature(&synthesizer.verification_key())
        .unwrap();
    let input: PromotionTheoremInput = load_json_file(&f.theorem_input).unwrap();
    let report = candidate
        .evaluate_promotion_theorems_signed_by(&input, &delegated)
        .unwrap();
    assert!(report.all_passed);
    write_json_file(&f.theorem_report, &report).unwrap();

    let assessed = f.directory.join("must-not-assess.json");
    assert!(
        execute_witness(WitnessArgs::Evaluate {
            witness: f.candidate.clone(),
            theorem_input: f.theorem_input,
            signing_key: f.first_key.clone(),
            trust: f.trust.clone(),
            out: assessed.clone(),
        })
        .unwrap_err()
        .contains("theorem authority must be the root-authorized candidate synthesizer")
    );
    assert!(!assessed.exists());
    let approved = f.directory.join("must-not-approve.json");
    assert!(
        execute_witness(WitnessArgs::Approve {
            witness: f.candidate,
            theorem_report: f.theorem_report,
            approval_keys: vec![f.first_key, f.second_key],
            trust: f.trust,
            out: approved.clone(),
        })
        .unwrap_err()
        .contains("theorem authority must be the root-authorized candidate synthesizer")
    );
    assert!(!approved.exists());
}

#[test]
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn witness_cli_keeps_failed_model_checks_and_zero_trial_assessments_honest() {
    let f = witness_approval_fixture();
    let static_report = f.directory.join("static-theorem.json");
    assert_eq!(
        execute_witness(WitnessArgs::Evaluate {
            witness: f.static_draft.clone(),
            theorem_input: f.theorem_input.clone(),
            signing_key: f.synthesizer_key.clone(),
            trust: f.trust.clone(),
            out: static_report.clone(),
        })
        .unwrap(),
        0
    );
    assert_eq!(
        load_json_file::<CapabilityWitness>(&f.static_draft)
            .unwrap()
            .confidence
            .n_trials,
        0
    );
    let output = f.directory.join("must-not-promote.json");
    assert!(
        execute_witness(WitnessArgs::Approve {
            witness: f.static_draft,
            theorem_report: static_report,
            approval_keys: vec![f.first_key.clone(), f.second_key],
            trust: f.trust.clone(),
            out: output.clone(),
        })
        .unwrap_err()
        .contains("zero ablation trials")
    );
    let mut input: PromotionTheoremInput = load_json_file(&f.theorem_input).unwrap();
    input.manifest_capabilities.clear();
    let invalid_model = f.directory.join("excess-authority-model.json");
    write_json_file(&invalid_model, &input).unwrap();
    assert_eq!(
        execute_witness(WitnessArgs::Evaluate {
            witness: f.candidate.clone(),
            theorem_input: invalid_model,
            signing_key: f.synthesizer_key,
            trust: f.trust.clone(),
            out: f.theorem_report.clone(),
        })
        .unwrap(),
        3
    );
    let report: PromotionTheoremReport = load_json_file(&f.theorem_report).unwrap();
    assert!(!report.all_passed);
    assert_eq!(report.signature.len(), 64);
    assert!(
        execute_witness(WitnessArgs::Approve {
            witness: f.candidate,
            theorem_report: f.theorem_report,
            approval_keys: vec![f.first_key],
            trust: f.trust,
            out: output.clone(),
        })
        .unwrap_err()
        .contains("failed policy checks")
    );
    assert!(!output.exists());
}

#[test]
fn witness_cli_trust_configuration_rejects_duplicate_quorum_and_preserves_output() {
    let directory =
        std::env::temp_dir().join(format!("frankenctl-witness-root-{}", current_unix_ns()));
    fs::create_dir_all(&directory).unwrap();
    let key = SigningKey::from_bytes([0x68; 32])
        .unwrap()
        .verification_key()
        .to_hex();
    let output = directory.join("existing.json");
    fs::write(&output, b"preserve existing artifact").unwrap();
    let mut args = WitnessArgs::TrustRoot {
        synthesizer_keys: vec![key.clone()],
        promotion_keys: vec![key.clone(), key],
        quorum: 2,
        out: output.clone(),
    };
    assert!(
        execute_witness(args.clone())
            .unwrap_err()
            .contains("exceeds authorized key count")
    );
    if let WitnessArgs::TrustRoot { quorum, .. } = &mut args {
        *quorum = 1;
    }
    assert!(
        execute_witness(args)
            .unwrap_err()
            .contains("cannot create new witness artifact")
    );
    assert_eq!(fs::read(output).unwrap(), b"preserve existing artifact");
    assert!(parse_witness_public_key(&"00".repeat(32)).is_err());
}

#[test]
fn witness_cli_flags_require_explicit_signing_and_pinned_trust() {
    let strings = |values: &[&str]| {
        values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
    };
    for flags in [
        vec!["input.js", "--emit-witness", "draft.json"],
        vec!["input.js", "--witness-signing-key", "private.seed"],
        vec![
            "input.js",
            "--emit-witness",
            "draft.json",
            "--witness-signing-key",
            "private.seed",
        ],
    ] {
        assert!(parse_check_command(&strings(&flags)).is_err());
    }
    assert!(
        parse_check_command(&strings(&[
            "input.js",
            "--emit-witness",
            "draft.json",
            "--witness-signing-key",
            "private.seed",
            "--witness-epoch",
            "3",
        ]))
        .is_ok()
    );
    assert!(
        parse_run_command(&strings(&[
            "--input",
            "input.js",
            "--extension-id",
            "test",
            "--witness",
            "witness.json",
        ]))
        .is_err()
    );
    let digest = "ab".repeat(32);
    let trust_flags = [
        "--witness-trust-root",
        "root.json",
        "--expected-witness-trust-digest",
        digest.as_str(),
        "--witness-epoch",
        "3",
    ];
    let mut replay = strings(&["--trace", "report.json"]);
    for count in [2, 4] {
        let mut incomplete = replay.clone();
        incomplete.extend(strings(&trust_flags[..count]));
        assert!(parse_replay_run_command(&incomplete).is_err());
    }
    replay.extend(strings(&trust_flags));
    assert!(parse_replay_run_command(&replay).is_ok());
    replay.extend(strings(&["--compare-trace", "other.json"]));
    assert!(parse_replay_run_command(&replay).is_err());
}

#[test]
fn witness_synthesis_uses_private_key_and_reports_no_unperformed_trials() {
    use frankenengine_engine::capability_witness::LifecycleState;
    let report = analyze_authority_footprint("1 + 2;", "pure.js", ParseGoal::Script);
    assert_eq!(report.outcome(), CheckOutcome::Clean);
    let first_key = SigningKey::from_bytes([0x43; 32]).unwrap();
    let second_key = SigningKey::from_bytes([0x44; 32]).unwrap();
    let build = |key| {
        synthesize_check_capability_witness(
            &report,
            "script",
            run_cli_capability_set(ParseGoal::Script, false),
            key,
            SecurityEpoch::from_raw(3),
        )
        .expect("signed static draft")
    };
    let first = build(first_key.clone());
    let second = build(second_key.clone());
    assert_eq!(
        first,
        build(first_key.clone()),
        "same inputs remain deterministic"
    );
    first
        .verify_synthesizer_signature(&first_key.verification_key())
        .unwrap();
    second
        .verify_synthesizer_signature(&second_key.verification_key())
        .unwrap();
    assert!(
        first
            .verify_synthesizer_signature(&second_key.verification_key())
            .is_err()
    );
    let public_seed: [u8; 32] = Sha256::digest(
        format!("frankenctl.check.witness.seed.v1:{}", report.report_sha256).as_bytes(),
    )
    .into();
    let old_public_key = SigningKey::from_bytes(public_seed)
        .unwrap()
        .verification_key();
    assert!(first.verify_synthesizer_signature(&old_public_key).is_err());
    assert_eq!(first.lifecycle_state, LifecycleState::Draft);
    assert!(first.promotion_signatures.is_empty());
    assert_eq!(
        (first.confidence.n_trials, first.confidence.n_successes),
        (0, 0)
    );
    assert_eq!(first.epoch, SecurityEpoch::from_raw(3));
}

#[test]
fn witness_trust_loader_rejects_report_supplied_authority_and_wrong_pin() {
    let report = analyze_authority_footprint("1 + 2;", "pure.js", ParseGoal::Script);
    let key = SigningKey::from_bytes([0x45; 32]).unwrap();
    let witness = synthesize_check_capability_witness(
        &report,
        "script",
        run_cli_capability_set(ParseGoal::Script, false),
        key.clone(),
        SecurityEpoch::from_raw(3),
    )
    .unwrap();
    let root = CapabilityWitnessTrustRoot::single_authority(key.verification_key());
    let directory =
        std::env::temp_dir().join(format!("frankenctl-witness-pin-{}", current_unix_ns()));
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join("root.json");
    write_json_file(&path, &root).unwrap();
    let mut trust = WitnessTrustArgs {
        root: path,
        expected_digest: root.canonical_digest().unwrap().to_hex(),
        epoch: 3,
    };
    assert_eq!(
        load_pinned_capability_witness_trust(Some(&witness), Some(&trust), 3).unwrap(),
        Some(root)
    );
    assert!(load_pinned_capability_witness_trust(Some(&witness), None, 3).is_err());
    assert!(load_pinned_capability_witness_trust(None, Some(&trust), 3).is_err());
    assert!(load_pinned_capability_witness_trust(Some(&witness), Some(&trust), 4).is_err());
    trust.expected_digest = "00".repeat(32);
    let error = load_pinned_capability_witness_trust(Some(&witness), Some(&trust), 3).unwrap_err();
    assert!(error.contains("independent pin"), "{error}");
}

#[test]
#[cfg(all(
    feature = "sibling-persistence",
    unix,
    not(any(target_os = "redox", target_os = "espidf"))
))]
fn check_emit_witness_and_run_witness_enforce_plas_envelope_rc_d2() {
    use frankenengine_engine::capability_witness::{
        LifecycleState, PromotionTheoremInput, SourceCapabilitySet,
    };
    use frankenengine_engine::storage_adapter::{
        DurableFrankensqliteStorageAdapter, EventContext, StoreQuery,
    };
    use frankenengine_engine::typed_persistence_models::{
        PlasWitnessEntry, TypedStorageAdapterExt,
    };
    use std::os::unix::fs::OpenOptionsExt;

    let temp_dir =
        std::env::temp_dir().join(format!("frankenctl-plas-witness-{}", current_unix_ns()));
    fs::create_dir_all(&temp_dir).expect("temp dir should be created");
    let src_path = temp_dir.join("pure.js");
    let witness_path = temp_dir.join("pure.witness.json");
    let key_path = temp_dir.join("private.seed");
    let root_path = temp_dir.join("witness-root.json");
    let state_db = temp_dir.join("state.db");
    let report_out = temp_dir.join("run_report.json");
    fs::write(&src_path, "const answer = 20 + 22;\nanswer;\n").expect("source should write");
    let mut key_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
        .expect("private test key");
    std::io::Write::write_all(&mut key_file, &[0x42; 32]).expect("private test seed");
    let signer = SigningKey::from_bytes([0x42; 32]).expect("test signer");
    let trust_root = CapabilityWitnessTrustRoot::single_authority(signer.verification_key());
    write_json_file(&root_path, &trust_root).expect("public trust root");
    let root_digest = trust_root.canonical_digest().expect("root digest").to_hex();

    let check_spec = parse_command(&[
        "check".to_string(),
        src_path.display().to_string(),
        "--format".to_string(),
        "json".to_string(),
        "--emit-witness".to_string(),
        witness_path.display().to_string(),
        "--witness-signing-key".to_string(),
        key_path.display().to_string(),
        "--witness-epoch".to_string(),
        "1".to_string(),
    ])
    .expect("check --emit-witness should parse");
    let CommandSpec::Check(check_args) = check_spec else {
        panic!("expected Check command");
    };
    let check_exit = execute_check(check_args).expect("clean check --emit-witness succeeds");
    assert_eq!(check_exit, 0);
    let emitted: CapabilityWitness =
        load_json_file(&witness_path).expect("witness json must deserialize");
    emitted
        .verify_integrity()
        .expect("emitted witness integrity");
    emitted
        .verify_synthesizer_signature(&signer.verification_key())
        .expect("actual private key signed the draft");
    assert_eq!(emitted.lifecycle_state, LifecycleState::Draft);
    assert_eq!(emitted.confidence.n_trials, 0);
    assert_eq!(emitted.confidence.n_successes, 0);
    assert!(emitted.promotion_signatures.is_empty());

    let run_spec = parse_command(&[
        "run".to_string(),
        "--input".to_string(),
        src_path.display().to_string(),
        "--extension-id".to_string(),
        "ext-plas-cli".to_string(),
        "--witness".to_string(),
        witness_path.display().to_string(),
        "--witness-trust-root".to_string(),
        root_path.display().to_string(),
        "--expected-witness-trust-digest".to_string(),
        root_digest.clone(),
        "--witness-epoch".to_string(),
        "1".to_string(),
        "--state-db".to_string(),
        state_db.display().to_string(),
        "--out".to_string(),
        report_out.display().to_string(),
    ])
    .expect("run --witness --state-db should parse");
    let CommandSpec::Run(run_args) = run_spec else {
        panic!("expected Run command");
    };
    // A rejected witness ends the run before the program is parsed. The report
    // is a signed refusal with nothing to replay.
    let assert_refused = |args: RunArgs| {
        let report = args.out.clone().expect("this test sets --out");
        assert_eq!(execute_run(args).expect("a refusal is reported"), 2);
        let report: serde_json::Value = load_json_file(&report).expect("refusal report");
        assert_eq!(report["outcome"], "capability_witness_rejected");
        let entries = &report["committed_evidence_chain"]["entries"];
        assert_eq!(entries.as_array().map(Vec::len), Some(1), "{report}");
        assert!(report["replay_input"].is_null(), "{report}");
    };
    assert_refused((*run_args).clone());

    // Keep the emitted zero-trial Draft honest. Positive runtime/replay
    // coverage uses a separately synthesized and signed test artifact:
    // these counts are synthetic policy inputs, not observed shadow runs.
    let mut fixture_builder = WitnessBuilder::new(
        emitted.extension_id.clone(),
        emitted.policy_id.clone(),
        emitted.epoch,
        emitted.timestamp_ns,
        signer.clone(),
    )
    .require_all(emitted.required_capabilities.clone())
    .confidence(ConfidenceInterval::from_trials(200, 195))
    .replay_seed(emitted.replay_seed)
    .transcript_hash(ContentHash::compute(b"synthetic-cli-runtime-test-evidence"));
    for proof in &emitted.proof_obligations {
        fixture_builder = fixture_builder.proof(proof.clone());
    }
    for denial in &emitted.denial_records {
        fixture_builder = fixture_builder.deny(denial.capability.clone(), denial.reason.clone());
    }
    for (key, value) in &emitted.metadata {
        fixture_builder = fixture_builder.meta(key.clone(), value.clone());
    }
    let mut emitted = fixture_builder
        .meta("witness_purpose", "synthetic_runtime_validation_fixture")
        .meta("fixture_evidence_kind", "synthetic-test-inputs")
        .build()
        .expect("new signed synthetic runtime fixture");

    // An explicit test authority approves this small capability model.
    // The check command itself never performs promotion or activation.
    let theorem_input = PromotionTheoremInput {
        source_capability_sets: vec![SourceCapabilitySet {
            source_id: "pure-arithmetic-cli-fixture".to_string(),
            capabilities: emitted.required_capabilities.clone(),
        }],
        manifest_capabilities: emitted.required_capabilities.clone(),
        capability_lattice: BTreeMap::new(),
        non_interference_dependencies: BTreeMap::new(),
        custom_extensions: Vec::new(),
    };
    let theorem_report = emitted
        .evaluate_promotion_theorems_signed_by(&theorem_input, &signer)
        .expect("evaluate fixture policy");
    assert!(theorem_report.all_passed);
    emitted
        .apply_promotion_theorem_report(&theorem_report)
        .expect("signed theorem report");
    emitted
        .transition_to(LifecycleState::Validated)
        .expect("validated fixture");
    emitted
        .add_promotion_signature(&signer)
        .expect("explicit authority approval");
    emitted
        .transition_to_with_trust_root(LifecycleState::Promoted, &trust_root)
        .expect("trusted promotion");
    emitted
        .transition_to_with_trust_root(LifecycleState::Active, &trust_root)
        .expect("trusted activation");
    write_json_file(&witness_path, &emitted).expect("approved witness");
    let mut budget_args = (*run_args).clone();
    let mut changed_source_args = (*run_args).clone();
    let run_exit = execute_run(*run_args).expect("authorized run --witness succeeds");
    assert_eq!(run_exit, 0);

    let mut adapter = DurableFrankensqliteStorageAdapter::open_durable_file(&state_db)
        .expect("reopen durable state.db");
    let ctx = EventContext::new("trace-verify", "decision-verify", "policy-verify").unwrap();
    let query = StoreQuery {
        key_prefix: Some("typed/plas_witness/".to_string()),
        ..StoreQuery::default()
    };
    let rows = adapter
        .query_typed::<PlasWitnessEntry>(&query, &ctx)
        .expect("typed query succeeds");
    assert_eq!(
        rows.len(),
        1,
        "PlasWitnessEntry must be persisted to state.db"
    );
    assert_eq!(rows[0].content_hash, emitted.content_hash.to_hex());

    let failure_path = temp_dir.join("budget_failure.json");
    budget_args.out = Some(failure_path.clone());
    budget_args.state_db = None;
    budget_args.instruction_budget = Some(1);
    assert_eq!(
        execute_run(budget_args).expect("authenticated budget failure"),
        2
    );
    let failed: ReplayableFailedRunReport = load_json_file(&failure_path).unwrap();
    assert!(
        failed
            .replay_input
            .as_ref()
            .unwrap()
            .capability_witness
            .is_some()
    );
    assert!(failed.replay_input_signature.is_some());
    let mut failed_replay = ReplayArgs {
        trace: failure_path,
        compare_trace: None,
        mode: ReplayMode::Strict,
        out: None,
        fleet_trace: None,
        evidence_trust: None,
        witness_trust: None,
        tui_snapshot: None,
    };
    let missing_root =
        execute_replay(failed_replay.clone()).expect_err("failed report cannot self-authorize");
    assert!(
        missing_root.contains("independently pinned"),
        "{missing_root}"
    );
    failed_replay.witness_trust = Some(WitnessTrustArgs {
        root: root_path.clone(),
        expected_digest: root_digest.clone(),
        epoch: 1,
    });
    assert_eq!(
        execute_replay(failed_replay.clone()).expect("authenticated failure replay"),
        0
    );
    failed_replay
        .witness_trust
        .as_mut()
        .unwrap()
        .expected_digest = "00".repeat(32);
    let wrong_pin = execute_replay(failed_replay).expect_err("wrong pin before failed replay");
    assert!(wrong_pin.contains("independent pin"), "{wrong_pin}");

    let replay_args = ReplayArgs {
        trace: report_out.clone(),
        compare_trace: None,
        mode: ReplayMode::Strict,
        out: None,
        fleet_trace: None,
        evidence_trust: None,
        witness_trust: None,
        tui_snapshot: None,
    };
    let missing_root =
        execute_replay(replay_args.clone()).expect_err("report cannot self-authorize");
    assert!(
        missing_root.contains("independently pinned"),
        "{missing_root}"
    );
    let mut replay_args = replay_args;
    replay_args.witness_trust = Some(WitnessTrustArgs {
        root: root_path.clone(),
        expected_digest: root_digest.clone(),
        epoch: 1,
    });
    assert_eq!(
        execute_replay(replay_args.clone()).expect("authenticated witness replay"),
        0
    );
    replay_args.witness_trust.as_mut().unwrap().epoch = 2;
    let stale =
        execute_replay(replay_args).expect_err("recorded epoch cannot override current trust");
    assert!(stale.contains("differs from execution epoch"), "{stale}");

    let original_source = fs::read(&src_path).unwrap();
    fs::write(&src_path, "const answer = 1 + 2; answer;").unwrap();
    changed_source_args.out = Some(temp_dir.join("changed-source.json"));
    changed_source_args.state_db = None;
    assert_refused(changed_source_args);
    fs::write(&src_path, original_source).unwrap();

    // Tampered witness must fail closed with capability_witness_rejected.
    let tampered_path = temp_dir.join("tampered.witness.json");
    let mut tampered = emitted;
    tampered.replay_seed = 777;
    write_json_file(&tampered_path, &tampered).expect("write tampered witness");
    let tampered_report = temp_dir.join("tampered_report.json");
    let tampered_spec = parse_command(&[
        "run".to_string(),
        "--input".to_string(),
        src_path.display().to_string(),
        "--extension-id".to_string(),
        "ext-plas-tampered".to_string(),
        "--witness".to_string(),
        tampered_path.display().to_string(),
        "--witness-trust-root".to_string(),
        root_path.display().to_string(),
        "--expected-witness-trust-digest".to_string(),
        root_digest,
        "--witness-epoch".to_string(),
        "1".to_string(),
        "--out".to_string(),
        tampered_report.display().to_string(),
    ])
    .expect("tampered run command parses");
    let CommandSpec::Run(tampered_args) = tampered_spec else {
        panic!("expected Run command");
    };
    assert_refused(*tampered_args);
}

#[test]
fn publish_react_commonjs_factories_maps_and_reject_existing_tampering() {
    let project = tempfile::tempdir().expect("client publication fixture");
    for (name, source) in [
        ("app.mjs", "export { default } from './provider.cjs';"),
        (
            "provider.cjs",
            "'use strict'; module.exports = require('./data.json');",
        ),
        ("data.json", r#"{"answer":42}"#),
    ] {
        fs::write(project.path().join(name), source).expect("fixture source");
    }
    let mut config = ReactClientBuildConfig {
        project_root: project.path().to_path_buf(),
        entry: project.path().join("app.mjs"),
        ..ReactClientBuildConfig::default()
    };
    config.compile.generate_source_maps = true;
    let build = build_react_client(&config).expect("CommonJS graph with shared JSON");
    assert_eq!(build.supporting_assets.len(), 2);
    let output = project.path().join("dist");
    let published = publish_react_client_build(&build, &output).expect("complete publication");
    assert_eq!(
        publish_react_client_build(&build, &output).expect("identical build reuse"),
        published
    );
    for asset in &build.supporting_assets {
        assert_eq!(
            fs::read_to_string(published.join(&asset.asset_path)).unwrap(),
            asset.code
        );
        assert_eq!(
            fs::read_to_string(published.join(format!("{}.map", asset.asset_path))).unwrap(),
            *asset.source_map.as_ref().expect("factory source map")
        );
    }
    let asset = &build.supporting_assets[0];
    let factory = published.join(&asset.asset_path);
    fs::write(&factory, "corrupt factory").unwrap();
    assert!(publish_react_client_build(&build, &output).is_err());
    assert_eq!(fs::read_to_string(&factory).unwrap(), "corrupt factory");
    fs::write(&factory, &asset.code).unwrap();
    let map = published.join(format!("{}.map", asset.asset_path));
    fs::write(&map, "corrupt map").unwrap();
    assert!(publish_react_client_build(&build, &output).is_err());
    assert_eq!(fs::read_to_string(&map).unwrap(), "corrupt map");
}

#[test]
fn execute_react_build_returns_blocked_exit_code_for_unshipped_target() {
    let entry =
        std::env::temp_dir().join(format!("frankenctl-react-build-{}.jsx", current_unix_ns()));
    let out = std::env::temp_dir().join(format!(
        "frankenctl-react-build-report-{}.json",
        current_unix_ns()
    ));
    fs::write(
        &entry,
        "export default function App() { return <main />; }\n",
    )
    .expect("react build fixture should write");

    let mut contract =
        parse_react_capability_contract().expect("embedded react contract should parse");
    let ssr_row = contract
        .capability_rows
        .iter_mut()
        .find(|row| row.capability_id == "react-ssr-entrypoint")
        .expect("react-ssr-entrypoint row should exist");
    ssr_row.support_status = "unsupported".to_string();

    let exit_code = execute_react_build_with_contract(
        ReactBuildArgs {
            entry: entry.clone(),
            target: ReactBuildTarget::Ssr,
            root: None,
            out_dir: None,
            runtime_mode: ReactRuntimeMode::Automatic,
            build_mode: None,
            externals: BTreeMap::new(),
            out: Some(out.clone()),
            trace_id: "trace-react-build".to_string(),
            decision_id: "decision-react-build".to_string(),
            policy_id: "policy-react-build".to_string(),
        },
        &contract,
    )
    .expect("react build execution should succeed");

    assert_eq!(exit_code, 25);
    let output: serde_json::Value = load_json_file(&out).expect("react build output should parse");
    assert_eq!(output["support_status"].as_str(), Some("unsupported"));
    assert_eq!(output["shipped"].as_bool(), Some(false));
    assert_eq!(output["blocked"].as_bool(), Some(true));
    assert!(output["ssr_build"].is_null());

    let _ = fs::remove_file(entry);
    let _ = fs::remove_file(out);
}

#[test]
fn execute_react_build_runs_gated_preview_ssr_target() {
    let entry = std::env::temp_dir().join(format!(
        "frankenctl-react-build-ssr-preview-{}.jsx",
        current_unix_ns()
    ));
    let out = std::env::temp_dir().join(format!(
        "frankenctl-react-build-ssr-preview-report-{}.json",
        current_unix_ns()
    ));
    fs::write(
        &entry,
        "export default function App() { return <main />; }\n",
    )
    .expect("react build fixture should write");

    let exit_code = execute_react_build(ReactBuildArgs {
        entry: entry.clone(),
        target: ReactBuildTarget::Ssr,
        root: None,
        out_dir: None,
        runtime_mode: ReactRuntimeMode::Automatic,
        build_mode: None,
        externals: BTreeMap::new(),
        out: Some(out.clone()),
        trace_id: "trace-react-build-ssr".to_string(),
        decision_id: "decision-react-build-ssr".to_string(),
        policy_id: "policy-react-build-ssr".to_string(),
    })
    .expect("react ssr gated preview execution should succeed");

    assert_eq!(exit_code, 0);
    let output: serde_json::Value = load_json_file(&out).expect("react build output should parse");
    assert_eq!(output["support_status"].as_str(), Some("gated_preview"));
    assert_eq!(output["shipped"].as_bool(), Some(false));
    assert_eq!(output["blocked"].as_bool(), Some(false));
    assert_eq!(output["diagnostic"]["error_code"].as_str(), Some("OK"));
    assert_eq!(
        output["ssr_build"]["rendered_html"].as_str(),
        Some("<main></main>")
    );

    let _ = fs::remove_file(entry);
    let _ = fs::remove_file(out);
}

#[test]
fn parse_verify_compile_artifact_command_with_output() {
    let args = vec![
        "verify".to_string(),
        "compile-artifact".to_string(),
        "--input".to_string(),
        "artifact.json".to_string(),
        "--output".to_string(),
        "artifacts/verify_report.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("verify compile-artifact should parse");
    match parsed {
        CommandSpec::Verify(VerifyArgs::CompileArtifact { input, output }) => {
            assert_eq!(input, PathBuf::from("artifact.json"));
            assert_eq!(output, Some(PathBuf::from("artifacts/verify_report.json")));
        }
        other => panic!("expected verify compile-artifact command, got {other:?}"),
    }
}

#[test]
fn parse_verify_compile_artifact_command_rejects_unknown_flag() {
    let args = vec![
        "verify".to_string(),
        "compile-artifact".to_string(),
        "--input".to_string(),
        "artifact.json".to_string(),
        "--bogus".to_string(),
    ];
    let error = parse_command(&args).expect_err("unknown flag should fail");
    assert_eq!(error, "unknown verify compile-artifact flag `--bogus`");
}

#[test]
fn validate_compile_artifact_rejects_schema_and_context_drift() {
    let source = std::env::temp_dir().join(format!(
        "frankenctl-compile-artifact-drift-{}.js",
        current_unix_ns()
    ));
    let artifact_path = std::env::temp_dir().join(format!(
        "frankenctl-compile-artifact-drift-{}.json",
        current_unix_ns()
    ));
    fs::write(&source, "const answer = 40 + 2;\n").expect("source fixture should write");

    execute_compile(CompileArgs {
        input: source.clone(),
        out: artifact_path.clone(),
        parse_goal: ParseGoal::Script,
        commonjs_entry: false,
        parser_options: ParserOptions::default(),
        profile_flow: false,
        trace_id: "trace-compile-artifact-drift".to_string(),
        decision_id: "decision-compile-artifact-drift".to_string(),
        policy_id: "policy-compile-artifact-drift".to_string(),
        generated_unix_ns: None,
    })
    .expect("compile should succeed");

    let mut artifact =
        load_json_file::<CompileArtifact>(&artifact_path).expect("artifact should load");
    artifact.schema_version = "franken-engine.frankenctl.compile-artifact.v0".to_string();
    artifact.parse_goal = "bogus".to_string();
    artifact.trace_id.clear();
    artifact.source_path.clear();

    let errors = validate_compile_artifact(&artifact);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("schema_version mismatch")),
        "expected schema mismatch error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("parse_goal must be")),
        "expected parse_goal validation error, got {errors:?}"
    );
    assert!(
        errors.iter().any(|error| error.contains("trace_id")),
        "expected trace_id validation error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("source_path must not be empty")),
        "expected source_path validation error, got {errors:?}"
    );

    let _ = fs::remove_file(source);
    let _ = fs::remove_file(artifact_path);
}

#[test]
fn compile_artifact_verifier_links_stages_even_when_their_own_hashes_match() {
    let dir = tempfile::tempdir().expect("compile workspace");
    let compile = |name: &str, text: &str, parse_goal| {
        let input = dir.path().join(name);
        let out = input.with_extension("json");
        fs::write(&input, text).expect("write source");
        execute_compile(CompileArgs {
            input,
            out: out.clone(),
            parse_goal,
            commonjs_entry: false,
            parser_options: ParserOptions::default(),
            profile_flow: false,
            trace_id: "trace".into(),
            decision_id: "decision".into(),
            policy_id: "policy".into(),
            generated_unix_ns: Some(1),
        })
        .expect("compile source");
        let artifact = load_json_file::<CompileArtifact>(&out).expect("read artifact");
        assert_eq!(validate_compile_artifact(&artifact), Vec::<String>::new());
        artifact
    };
    compile("typed.ts", "const n: number = 42;", ParseGoal::Script);
    compile("export.js", "export const n = 42;", ParseGoal::Module);
    let first = compile("total.js", "const n = 6 * 7;", ParseGoal::Script);
    let other = compile("total.js", "const n = 6 * 8;", ParseGoal::Script);
    // Both programs have the same label and context. Verification is offline
    // and still accepts the first artifact after the source on disk changes.
    assert!(validate_compile_artifact(&first).is_empty());
    let rejects = |artifact: &CompileArtifact, reason: &str| {
        let errors = validate_compile_artifact(artifact);
        assert!(
            errors.iter().any(|e| e.contains(reason)),
            "{reason}: {errors:?}"
        );
    };
    let mut mixed = first.clone();
    mixed.parse_event_ir = other.parse_event_ir;
    mixed.hashes.parse_event_ir = other.hashes.parse_event_ir;
    rejects(&mixed, "parse_event_ir does not describe IR0");

    let mut mixed = first.clone();
    mixed.ir0 = other.ir0;
    mixed.hashes.ir0 = other.hashes.ir0;
    rejects(&mixed, "Ir1 predecessor hash mismatch");

    let mut mixed = first.clone();
    mixed.lowering.ir1 = other.lowering.ir1;
    mixed.hashes.ir1 = other.hashes.ir1;
    rejects(&mixed, "Ir2 predecessor hash mismatch");

    let mut mixed = first.clone();
    mixed.lowering.ir2 = other.lowering.ir2;
    mixed.hashes.ir2 = other.hashes.ir2;
    rejects(&mixed, "Ir3 predecessor hash mismatch");

    let mut mixed = first.clone();
    mixed.lowering.ir3 = other.lowering.ir3;
    mixed.hashes.ir3 = other.hashes.ir3;
    rejects(&mixed, "Ir3 predecessor hash mismatch");

    let mut damaged = first.clone();
    damaged.parse_goal = "module".into();
    rejects(&damaged, "parse_goal differs");
    let mut damaged = first.clone();
    damaged.lowering.events.clear();
    rejects(&damaged, "lowering event sequence");
    let mut damaged = first.clone();
    damaged.lowering.ir2_flow_proof_artifact.artifact_id.clear();
    rejects(&damaged, "IR2 flow proof");
    let mut damaged = first.clone();
    damaged.policy_id = "other".into();
    rejects(&damaged, "lowering event sequence");
    let mut damaged = first.clone();
    damaged.lowering.witnesses.clear();
    rejects(&damaged, "one witness");
    let mut damaged = first.clone();
    damaged.lowering.witnesses.swap(1, 2);
    rejects(&damaged, "ir1_to_ir2 witness");
    let mut damaged = first.clone();
    damaged.lowering.witnesses[1].invariant_checks[0].passed = false;
    rejects(&damaged, "failed invariant");
    let mut damaged = first.clone();
    damaged.lowering.witnesses[2].invariant_checks.pop();
    rejects(&damaged, "ir2_to_ir3 witness");
    let mut damaged = first;
    damaged.lowering.isomorphism_ledger[2].input_op_count += 1;
    rejects(&damaged, "ir2_to_ir3 ledger");
}

#[test]
fn parse_verify_certificate_command_needs_a_pinned_signer() {
    let digest = "ab".repeat(32);
    let full = [
        "verify",
        "certificate",
        "--bundle",
        "bundle",
        "--report",
        "run.json",
        "--trust-snapshot",
        "trust.json",
        "--expected-trust-digest",
        digest.as_str(),
    ];
    let parse =
        |args: &[&str]| parse_command(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
    assert!(matches!(
        parse(&full),
        Ok(CommandSpec::VerifyCertificate(_))
    ));
    for flag in [
        "--bundle",
        "--report",
        "--trust-snapshot",
        "--expected-trust-digest",
    ] {
        let at = full.iter().position(|arg| *arg == flag).expect("flag");
        let without = [&full[..at], &full[at + 2..]].concat();
        assert_eq!(
            parse(&without).expect_err(flag),
            format!("verify certificate requires {flag}")
        );
        let twice = [&full[..], &full[at..at + 2]].concat();
        assert_eq!(
            parse(&twice).expect_err(flag),
            format!("{flag} may be specified only once")
        );
    }
    assert_eq!(
        parse(&["verify", "certificate", "--signer", "x"]).expect_err("unknown"),
        "unknown verify certificate flag `--signer`"
    );
    for help in [
        ["verify", "certificate", "--help"],
        ["help", "verify", "certificate"],
    ] {
        assert_eq!(
            parse(&help).expect("help"),
            CommandSpec::HelpTopic(HelpTopic::VerifyCertificate)
        );
    }
}

#[test]
fn parse_verify_receipt_command() {
    let args = vec![
        "verify".to_string(),
        "receipt".to_string(),
        "--input".to_string(),
        "receipts.json".to_string(),
        "--receipt-id".to_string(),
        "rcpt-1".to_string(),
        "--summary".to_string(),
        "--output".to_string(),
        "artifacts/receipt_verdict.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("verify receipt should parse");
    match parsed {
        CommandSpec::Verify(VerifyArgs::Receipt {
            input,
            receipt_id,
            summary,
            output,
        }) => {
            assert_eq!(input, PathBuf::from("receipts.json"));
            assert_eq!(receipt_id, "rcpt-1");
            assert!(summary);
            assert_eq!(
                output,
                Some(PathBuf::from("artifacts/receipt_verdict.json"))
            );
        }
        other => panic!("expected verify receipt command, got {other:?}"),
    }
}

#[test]
fn parse_verify_receipt_command_requires_input() {
    let args = vec![
        "verify".to_string(),
        "receipt".to_string(),
        "--receipt-id".to_string(),
        "rcpt-1".to_string(),
    ];
    let error = parse_command(&args).expect_err("missing input should fail");
    assert_eq!(error, "verify receipt requires --input <path>");
}

#[test]
fn parse_verify_receipt_command_requires_receipt_id() {
    let args = vec![
        "verify".to_string(),
        "receipt".to_string(),
        "--input".to_string(),
        "receipts.json".to_string(),
    ];
    let error = parse_command(&args).expect_err("missing receipt id should fail");
    assert_eq!(error, "verify receipt requires --receipt-id <id>");
}

#[test]
fn parse_verify_receipt_command_rejects_unknown_flag() {
    let args = vec![
        "verify".to_string(),
        "receipt".to_string(),
        "--input".to_string(),
        "receipts.json".to_string(),
        "--receipt-id".to_string(),
        "rcpt-1".to_string(),
        "--bogus".to_string(),
    ];
    let error = parse_command(&args).expect_err("unknown flag should fail");
    assert_eq!(error, "unknown verify receipt flag `--bogus`");
}

#[test]
fn run_verify_receipt_parse_failure_includes_parse_remediation() {
    let error = run(vec![
        "verify".to_string(),
        "receipt".to_string(),
        "--input".to_string(),
        "receipts.json".to_string(),
    ])
    .expect_err("missing receipt id should surface parse remediation");
    assert!(
        error.contains("[frankenctl trace_id=frankenctl-"),
        "error should include trace id, got: {error}"
    );
    assert!(
        error.contains("command=parse"),
        "error should identify parse command, got: {error}"
    );
    assert!(
        error.contains("verify receipt requires --receipt-id <id>"),
        "error should preserve parse failure, got: {error}"
    );
    assert!(
        error.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "error should include parse remediation, got: {error}"
    );
}

#[test]
fn execute_verify_compile_artifact_writes_output_file() {
    let temp_dir =
        std::env::temp_dir().join(format!("frankenctl-verify-compile-{}", current_unix_ns()));
    fs::create_dir_all(&temp_dir).expect("temp dir should be created");

    let input_path = temp_dir.join("demo.js");
    fs::write(&input_path, "const answer = 40 + 2;\n").expect("source fixture should write");

    let artifact_path = temp_dir.join("demo.compile.json");
    let compile_exit = execute_compile(CompileArgs {
        input: input_path,
        out: artifact_path.clone(),
        parse_goal: ParseGoal::Script,
        commonjs_entry: false,
        parser_options: ParserOptions::default(),
        profile_flow: false,
        trace_id: "trace-verify-output".to_string(),
        decision_id: "decision-verify-output".to_string(),
        policy_id: "policy-verify-output".to_string(),
        generated_unix_ns: None,
    })
    .expect("compile should succeed");
    assert_eq!(compile_exit, 0);

    let report_path = temp_dir.join("reports/verify_report.json");
    let verify_exit = execute_verify(VerifyArgs::CompileArtifact {
        input: artifact_path.clone(),
        output: Some(report_path.clone()),
    })
    .expect("verify should succeed");

    assert_eq!(verify_exit, 0);
    let report: serde_json::Value =
        load_json_file(&report_path).expect("verify report should parse");
    let expected_artifact_path = artifact_path.display().to_string();
    let expected_report_path = report_path.display().to_string();
    assert_eq!(
        report["artifact_path"].as_str(),
        Some(expected_artifact_path.as_str())
    );
    assert_eq!(
        report["report_path"].as_str(),
        Some(expected_report_path.as_str())
    );
    assert_eq!(report["passed"].as_bool(), Some(true));
}

#[test]
fn receipt_verification_command_output_flattens_verdict_and_observability_mode() {
    let output = ReceiptVerificationCommandOutput {
        verdict: UnifiedReceiptVerificationVerdict {
            receipt_id: "rcpt-1".to_string(),
            trace_id: "trace-verify-01".to_string(),
            decision_id: "decision-verify-01".to_string(),
            policy_id: "policy-verify-01".to_string(),
            verification_timestamp_ns: 7,
            passed: true,
            failure_class: None,
            exit_code: 0,
            signature: frankenengine_engine::receipt_verifier_pipeline::LayerResult {
                passed: true,
                error_code: None,
                checks: Vec::new(),
            },
            transparency: frankenengine_engine::receipt_verifier_pipeline::LayerResult {
                passed: true,
                error_code: None,
                checks: Vec::new(),
            },
            attestation: frankenengine_engine::receipt_verifier_pipeline::LayerResult {
                passed: true,
                error_code: None,
                checks: Vec::new(),
            },
            warnings: Vec::new(),
            logs: vec![VerifierLogEvent {
                trace_id: "trace-verify-01".to_string(),
                decision_id: "decision-verify-01".to_string(),
                policy_id: "policy-verify-01".to_string(),
                component: "receipt_verifier_pipeline".to_string(),
                event: "verification_complete".to_string(),
                outcome: "pass".to_string(),
                error_code: None,
            }],
        },
        report_path: Some("artifacts/verify_report.json".to_string()),
        observability_mode: default_capture_observability_mode(),
    };

    let json = serde_json::to_value(&output).expect("serialization should succeed");
    assert_eq!(json["receipt_id"].as_str(), Some("rcpt-1"));
    assert_eq!(json["trace_id"].as_str(), Some("trace-verify-01"));
    assert_eq!(
        json["report_path"].as_str(),
        Some("artifacts/verify_report.json")
    );
    assert_eq!(
        json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        json["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        json["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );
}

#[test]
fn benchmark_verification_command_output_flattens_report_and_observability_mode() {
    let output = BenchmarkVerificationCommandOutput {
        report: ThirdPartyVerificationReport {
            claim_type: "benchmark".to_string(),
            trace_id: "trace-bench-verify-01".to_string(),
            decision_id: "decision-bench-verify-01".to_string(),
            policy_id: "policy-bench-verify-01".to_string(),
            component: THIRD_PARTY_VERIFIER_COMPONENT.to_string(),
            verdict: VerificationVerdict::Verified,
            confidence_statement: "bundle is reproducible".to_string(),
            scope_limitations: Vec::new(),
            checks: vec![VerificationCheckResult {
                name: "bundle_present".to_string(),
                passed: true,
                error_code: None,
                detail: "bundle exists".to_string(),
            }],
            events: vec![VerifierEvent {
                trace_id: "trace-bench-verify-01".to_string(),
                decision_id: "decision-bench-verify-01".to_string(),
                policy_id: "policy-bench-verify-01".to_string(),
                component: THIRD_PARTY_VERIFIER_COMPONENT.to_string(),
                event: "benchmark_verification_complete".to_string(),
                outcome: "pass".to_string(),
                error_code: None,
            }],
        },
        report_path: Some("artifacts/benchmark_verify_report.json".to_string()),
        observability_mode: default_capture_observability_mode(),
    };

    let json = serde_json::to_value(&output).expect("serialization should succeed");
    assert_eq!(json["claim_type"].as_str(), Some("benchmark"));
    assert_eq!(
        json["report_path"].as_str(),
        Some("artifacts/benchmark_verify_report.json")
    );
    assert_eq!(
        json["component"].as_str(),
        Some(THIRD_PARTY_VERIFIER_COMPONENT)
    );
    assert_eq!(
        json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        json["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        json["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );
}

#[test]
fn parse_doctor_command() {
    let args = vec![
        "doctor".to_string(),
        "--input".to_string(),
        "runtime_input.json".to_string(),
        "--summary".to_string(),
        "--out-dir".to_string(),
        "artifacts/doctor".to_string(),
        "--workload-id".to_string(),
        "demo-workload".to_string(),
        "--package-name".to_string(),
        "demo-package".to_string(),
        "--target-platform".to_string(),
        "linux-x86_64".to_string(),
        "--scenario-report".to_string(),
        "compatibility_report.json".to_string(),
        "--severity".to_string(),
        "warning".to_string(),
    ];
    let parsed = parse_command(&args).expect("doctor command should parse");
    match parsed {
        CommandSpec::Doctor(spec) => {
            assert_eq!(spec.input, Some(PathBuf::from("runtime_input.json")));
            assert_eq!(spec.artifact_dir, None);
            assert!(spec.summary);
            assert_eq!(spec.out_dir, Some(PathBuf::from("artifacts/doctor")));
            assert_eq!(spec.workload_id.as_deref(), Some("demo-workload"));
            assert_eq!(spec.package_name.as_deref(), Some("demo-package"));
            assert_eq!(spec.target_platforms, vec!["linux-x86_64".to_string()]);
            assert_eq!(
                spec.scenario_report,
                Some(PathBuf::from("compatibility_report.json"))
            );
            assert_eq!(spec.filter.severity, parse_evidence_severity("warning"));
        }
        other => panic!("expected doctor command, got {other:?}"),
    }
}

#[test]
fn parse_doctor_command_accepts_artifact_dir() {
    let args = vec![
        "doctor".to_string(),
        "--artifact-dir".to_string(),
        "artifacts/gate/2026-05-24T00-00-00Z".to_string(),
        "--summary".to_string(),
    ];
    let parsed = parse_command(&args).expect("doctor command should parse with --artifact-dir");
    match parsed {
        CommandSpec::Doctor(spec) => {
            assert_eq!(spec.input, None);
            assert_eq!(
                spec.artifact_dir,
                Some(PathBuf::from("artifacts/gate/2026-05-24T00-00-00Z"))
            );
            assert!(spec.summary);
        }
        other => panic!("expected doctor command, got {other:?}"),
    }
}

#[test]
fn parse_doctor_command_requires_input_or_artifact_dir() {
    let args = vec!["doctor".to_string(), "--summary".to_string()];
    let error = parse_command(&args).expect_err("doctor without input or bundle must fail");
    assert!(
        error.contains("--input") && error.contains("--artifact-dir"),
        "unexpected error: {error}"
    );
}

#[test]
fn resolve_doctor_input_path_prefers_explicit_input() {
    let args = DoctorArgs {
        input: Some(PathBuf::from("explicit/runtime_input.json")),
        artifact_dir: Some(PathBuf::from("artifacts/gate/ts")),
        summary: false,
        out_dir: None,
        workload_id: None,
        package_name: None,
        target_platforms: Vec::new(),
        signals: None,
        advisories: None,
        scenario_report: None,
        platform_signals: None,
        filter: EvidenceExportFilter::default(),
        redact_keys: Vec::new(),
    };
    let resolved = resolve_doctor_input_path(&args).expect("explicit input resolves");
    assert_eq!(resolved, PathBuf::from("explicit/runtime_input.json"));
}

#[test]
fn inspect_artifact_bundle_reports_complete_bundle() {
    let bundle_dir =
        std::env::temp_dir().join(format!("frankenctl-bundle-complete-{}", current_unix_ns()));
    fs::create_dir_all(bundle_dir.join("step_logs")).expect("create bundle dirs");
    fs::write(
        bundle_dir.join("run_manifest.json"),
        "{\"schema_version\":\"franken-engine.run-manifest.v1\"}",
    )
    .expect("write manifest");
    fs::write(
        bundle_dir.join("events.jsonl"),
        "{\"event\":\"start\"}\n{\"event\":\"finish\"}\n",
    )
    .expect("write events");
    fs::write(bundle_dir.join("runtime_input.json"), "{}").expect("write input");
    fs::write(bundle_dir.join("step_logs/step_0.log"), "ok").expect("write step log");

    let input_path = bundle_dir.join("runtime_input.json");
    let status = inspect_artifact_bundle(&bundle_dir, &input_path);

    assert!(status.manifest_present);
    assert!(status.manifest_valid_json);
    assert_eq!(
        status.manifest_schema_version.as_deref(),
        Some("franken-engine.run-manifest.v1")
    );
    assert!(status.events_present);
    assert!(status.events_valid_jsonl);
    assert_eq!(status.event_count, 2);
    assert!(status.step_logs_present);
    assert_eq!(status.step_log_count, 1);
    assert!(status.complete);
    assert!(
        status.diagnostics.is_empty(),
        "expected no diagnostics, got {:?}",
        status.diagnostics
    );
    assert!(status.artifact_paths.contains_key("manifest"));
    assert!(status.artifact_paths.contains_key("events"));
    assert!(status.artifact_paths.contains_key("step_logs"));
    assert!(status.artifact_paths.contains_key("runtime_input"));

    fs::remove_dir_all(&bundle_dir).ok();
}

#[test]
fn inspect_artifact_bundle_flags_missing_and_invalid_artifacts() {
    let bundle_dir =
        std::env::temp_dir().join(format!("frankenctl-bundle-broken-{}", current_unix_ns()));
    fs::create_dir_all(&bundle_dir).expect("create bundle dir");
    // Invalid manifest JSON, one malformed events line, no step_logs/ directory.
    fs::write(bundle_dir.join("run_manifest.json"), "{not json").expect("write manifest");
    fs::write(bundle_dir.join("events.jsonl"), "{\"ok\":true}\nnot-json\n").expect("write events");

    let input_path = bundle_dir.join("runtime_input.json");
    let status = inspect_artifact_bundle(&bundle_dir, &input_path);

    assert!(status.manifest_present);
    assert!(!status.manifest_valid_json);
    assert!(status.events_present);
    assert!(!status.events_valid_jsonl);
    assert_eq!(status.event_count, 1);
    assert!(!status.step_logs_present);
    assert!(!status.complete);
    let codes: Vec<&str> = status.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"manifest_invalid_json"), "codes: {codes:?}");
    assert!(codes.contains(&"events_invalid_line"), "codes: {codes:?}");
    assert!(codes.contains(&"step_logs_missing"), "codes: {codes:?}");

    fs::remove_dir_all(&bundle_dir).ok();
}

#[test]
fn sort_and_dedup_signals_removes_exact_duplicates_with_same_key_variants_present() {
    let duplicate = OnboardingScorecardSignal {
        signal_id: "dup-signal".to_string(),
        source: "compatibility".to_string(),
        severity: EvidenceSeverity::Warning,
        summary: "duplicate summary".to_string(),
        remediation: "rerun duplicate remediation".to_string(),
        reproducible_command: "frankenctl doctor --input dup.json".to_string(),
        evidence_links: vec!["support_bundle/index.json".to_string()],
        owner_hint: Some("ops".to_string()),
    };
    let variant = OnboardingScorecardSignal {
        signal_id: "dup-signal".to_string(),
        source: "compatibility".to_string(),
        severity: EvidenceSeverity::Warning,
        summary: "variant summary".to_string(),
        remediation: "rerun variant remediation".to_string(),
        reproducible_command: "frankenctl doctor --input variant.json".to_string(),
        evidence_links: vec!["support_bundle/runtime_diagnostics.json".to_string()],
        owner_hint: None,
    };

    let mut signals = vec![duplicate.clone(), variant.clone(), duplicate.clone()];
    sort_and_dedup_signals(&mut signals);

    assert_eq!(signals, vec![duplicate, variant]);
}

#[test]
fn parse_benchmark_with_filters() {
    let args = vec![
        "benchmark".to_string(),
        "run".to_string(),
        "--run-date".to_string(),
        "2026-03-29".to_string(),
        "--seed".to_string(),
        "123".to_string(),
        "--profile".to_string(),
        "small".to_string(),
        "--profile".to_string(),
        "large".to_string(),
        "--family".to_string(),
        "boot-storm".to_string(),
        "--family".to_string(),
        "reload-revoke-churn".to_string(),
        "--out-dir".to_string(),
        "artifacts/custom".to_string(),
    ];
    let parsed = parse_command(&args).expect("benchmark command should parse");
    match parsed {
        CommandSpec::Benchmark(BenchmarkArgs {
            mode: BenchmarkMode::Run(spec),
        }) => {
            assert_eq!(spec.run_date, "2026-03-29");
            assert_eq!(spec.seed, 123);
            assert_eq!(
                spec.profiles,
                vec![ScaleProfile::Small, ScaleProfile::Large]
            );
            assert_eq!(
                spec.families,
                vec![
                    BenchmarkFamily::BootStorm,
                    BenchmarkFamily::ReloadRevokeChurn
                ]
            );
            assert_eq!(spec.out_dir, PathBuf::from("artifacts/custom"));
        }
        other => panic!("expected benchmark command, got {other:?}"),
    }
}

#[test]
fn parse_benchmark_compare_command() {
    let args = vec![
        "benchmark".to_string(),
        "compare".to_string(),
        "--manifest".to_string(),
        "artifacts/compare_manifest.json".to_string(),
        "--run-id".to_string(),
        "compare-run".to_string(),
        "--run-date".to_string(),
        "2026-04-07".to_string(),
        "--out-dir".to_string(),
        "artifacts/compare".to_string(),
    ];
    let parsed = parse_command(&args).expect("benchmark compare should parse");
    match parsed {
        CommandSpec::Benchmark(BenchmarkArgs {
            mode: BenchmarkMode::Compare(spec),
        }) => {
            assert_eq!(
                spec.manifest,
                PathBuf::from("artifacts/compare_manifest.json")
            );
            assert_eq!(spec.run_id, "compare-run");
            assert_eq!(spec.run_date, "2026-04-07");
            assert_eq!(spec.out_dir, PathBuf::from("artifacts/compare"));
        }
        other => panic!("expected benchmark compare command, got {other:?}"),
    }
}

#[test]
fn parse_benchmark_run_command_rejects_invalid_run_date() {
    let args = vec![
        "benchmark".to_string(),
        "run".to_string(),
        "--run-date".to_string(),
        "2026-02-30".to_string(),
    ];
    let error = parse_command(&args).expect_err("invalid benchmark run date should fail");
    assert_eq!(
        error,
        "invalid --run-date `2026-02-30` (expected a real YYYY-MM-DD date)"
    );
}

#[test]
fn benchmark_usage_mentions_compare_subcommand() {
    let usage = benchmark_usage();
    assert!(usage.contains("benchmark compare"));
    assert!(benchmark_compare_usage().contains("--manifest <comparison-manifest.json>"));
}

#[test]
fn parse_benchmark_score_command() {
    let args = vec![
        "benchmark".to_string(),
        "score".to_string(),
        "--input".to_string(),
        "artifacts/input.json".to_string(),
        "--trace-id".to_string(),
        "trace-score".to_string(),
        "--decision-id".to_string(),
        "decision-score".to_string(),
        "--policy-id".to_string(),
        "policy-score".to_string(),
        "--output".to_string(),
        "artifacts/benchmark_score.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("benchmark score should parse");
    match parsed {
        CommandSpec::Benchmark(BenchmarkArgs {
            mode: BenchmarkMode::Score(spec),
        }) => {
            assert_eq!(spec.input, PathBuf::from("artifacts/input.json"));
            assert_eq!(spec.trace_id, "trace-score");
            assert_eq!(spec.decision_id, "decision-score");
            assert_eq!(spec.policy_id, "policy-score");
            assert_eq!(
                spec.output,
                Some(PathBuf::from("artifacts/benchmark_score.json"))
            );
        }
        other => panic!("expected benchmark score command, got {other:?}"),
    }
}

#[test]
fn parse_benchmark_verify_command() {
    let args = vec![
        "benchmark".to_string(),
        "verify".to_string(),
        "--bundle".to_string(),
        "artifacts/bundle".to_string(),
        "--summary".to_string(),
        "--output".to_string(),
        "artifacts/verify_report.json".to_string(),
    ];
    let parsed = parse_command(&args).expect("benchmark verify should parse");
    match parsed {
        CommandSpec::Benchmark(BenchmarkArgs {
            mode: BenchmarkMode::Verify(spec),
        }) => {
            assert_eq!(spec.bundle, PathBuf::from("artifacts/bundle"));
            assert_eq!(
                spec.output,
                Some(PathBuf::from("artifacts/verify_report.json"))
            );
            assert!(spec.summary);
        }
        other => panic!("expected benchmark verify command, got {other:?}"),
    }
}

#[test]
fn parse_benchmark_verify_command_requires_bundle() {
    let args = vec!["benchmark".to_string(), "verify".to_string()];
    let error = parse_command(&args).expect_err("missing bundle should fail");
    assert_eq!(error, "benchmark verify requires --bundle <dir>");
}

#[test]
fn parse_benchmark_verify_command_rejects_unknown_flag() {
    let args = vec![
        "benchmark".to_string(),
        "verify".to_string(),
        "--bundle".to_string(),
        "artifacts/bundle".to_string(),
        "--bogus".to_string(),
    ];
    let error = parse_command(&args).expect_err("unknown flag should fail");
    assert_eq!(error, "unknown benchmark verify flag `--bogus`");
}

#[test]
fn run_benchmark_verify_parse_failure_includes_parse_remediation() {
    let error = run(vec!["benchmark".to_string(), "verify".to_string()])
        .expect_err("missing bundle should surface parse remediation");
    assert!(
        error.contains("[frankenctl trace_id=frankenctl-"),
        "error should include trace id, got: {error}"
    );
    assert!(
        error.contains("command=parse"),
        "error should identify parse command, got: {error}"
    );
    assert!(
        error.contains("benchmark verify requires --bundle <dir>"),
        "error should preserve parse failure, got: {error}"
    );
    assert!(
        error.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "error should include parse remediation, got: {error}"
    );
}

// Tests for bd-1lsy.10.1.2: Regression tests proving advertised flags reach execution

#[test]
fn parse_gates_zero_placeholder_command_parses_advertised_flags() {
    let args = vec![
        "gates".to_string(),
        "zero-placeholder".to_string(),
        "--out-dir".to_string(),
        "test/gates/out".to_string(),
        "--waivers".to_string(),
        "waivers.json".to_string(),
        "--scan-src".to_string(),
        "crates/franken-engine/src".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid gates command");
    if let CommandSpec::Gates(gates_args) = result {
        if let GatesMode::ZeroPlaceholder {
            out_dir,
            waivers,
            scan_src,
            workspace_root,
            allow_sibling_skew,
        } = gates_args.mode
        {
            assert_eq!(out_dir, PathBuf::from("test/gates/out"));
            assert_eq!(waivers, Some(PathBuf::from("waivers.json")));
            assert_eq!(scan_src, Some(PathBuf::from("crates/franken-engine/src")));
            assert_eq!(workspace_root, None);
            assert!(!allow_sibling_skew);
        } else {
            panic!("expected ZeroPlaceholder mode");
        }
    } else {
        panic!("expected Gates command");
    }
}

#[test]
fn parse_gates_signature_drift_command_parses_advertised_flags() {
    let args = vec![
        "gates".to_string(),
        "signature-drift".to_string(),
        "--out-dir".to_string(),
        "test/gates/signature".to_string(),
        "--config".to_string(),
        "signature-drift.json".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid signature-drift command");
    if let CommandSpec::Gates(gates_args) = result {
        if let GatesMode::SignatureDrift {
            out_dir,
            config,
            allow_sibling_skew,
        } = gates_args.mode
        {
            assert_eq!(out_dir, PathBuf::from("test/gates/signature"));
            assert_eq!(config, Some(PathBuf::from("signature-drift.json")));
            assert!(!allow_sibling_skew);
        } else {
            panic!("expected SignatureDrift mode");
        }
    } else {
        panic!("expected Gates command");
    }
}

#[test]
fn parse_gates_signature_drift_command_requires_out_dir() {
    let args = vec!["gates".to_string(), "signature-drift".to_string()];
    let error = parse_command(&args).expect_err("missing out-dir should fail");
    assert_eq!(error, "gates signature-drift requires --out-dir <dir>");
}

#[test]
fn parse_gates_compounding_red_team_command_parses_advertised_flags() {
    let args = vec![
        "gates".to_string(),
        "compounding-red-team".to_string(),
        "--out-dir".to_string(),
        "test/gates/compounding".to_string(),
        "--config".to_string(),
        "campaign.toml".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid compounding-red-team command");
    if let CommandSpec::Gates(gates_args) = result {
        if let GatesMode::CompoundingRedTeam { out_dir, config } = gates_args.mode {
            assert_eq!(out_dir, PathBuf::from("test/gates/compounding"));
            assert_eq!(config, Some(PathBuf::from("campaign.toml")));
        } else {
            panic!("expected CompoundingRedTeam mode");
        }
    } else {
        panic!("expected Gates command");
    }
}

#[test]
fn parse_gates_compounding_red_team_command_requires_out_dir() {
    let args = vec!["gates".to_string(), "compounding-red-team".to_string()];
    let error = parse_command(&args).expect_err("missing out-dir should fail");
    assert_eq!(error, "gates compounding-red-team requires --out-dir <dir>");
}

#[test]
fn signature_drift_validates_config_before_touching_the_filesystem() {
    let temp_root = std::env::temp_dir().join(format!(
        "frankenctl-signature-drift-config-{}",
        current_unix_ns()
    ));
    let out_dir = temp_root.join("signature");
    let config = temp_root.join("signature-config.json");

    let error = execute_gates(GatesArgs {
        mode: GatesMode::SignatureDrift {
            out_dir: out_dir.clone(),
            config: Some(config.clone()),
            allow_sibling_skew: false,
        },
    })
    .expect_err("missing --config must be refused before creating out_dir");

    assert!(error.contains("--config"));
    assert!(!out_dir.exists(), "refusal must not create the out dir");

    std::fs::create_dir_all(&temp_root).expect("temp_root");
    std::fs::write(&config, b"{invalid-json").expect("write invalid json");
    let malformed_err = execute_gates(GatesArgs {
        mode: GatesMode::SignatureDrift {
            out_dir: out_dir.clone(),
            config: Some(config),
            allow_sibling_skew: false,
        },
    })
    .expect_err("malformed --config JSON must fail closed");
    assert!(malformed_err.contains("DriftGateConfig"));
    assert!(
        !out_dir.exists(),
        "malformed --config must not create out_dir"
    );
}

#[test]
fn synth_and_orchestrate_commands_execute_real_library_pipelines() {
    let temp_root = std::env::temp_dir().join(format!(
        "frankenctl-synth-orchestrate-{}",
        current_unix_ns()
    ));
    let kernel_dir = temp_root.join("kernel");
    let kernel_input = temp_root.join("kernel_schemas.json");
    let law_input = temp_root.join("law_input.json");
    let law_path = temp_root.join("law_catalog.json");
    let latency_input = temp_root.join("tail_latency_input.json");
    let latency_dir = temp_root.join("tail_latency");
    std::fs::create_dir_all(&temp_root).unwrap();

    // Write caller-supplied inputs (never rely on hardcoded default fixtures).
    let canonical_corpus =
        frankenengine_engine::kernel_synthesis_contract::mine_canonical_kernels();
    write_json_file(&kernel_input, &canonical_corpus.schemas).unwrap();
    let sample_law_fixture = frankenengine_engine::law_mining::default_fixture();
    write_json_file(&law_input, &sample_law_fixture).unwrap();
    let sample_tail_input =
        frankenengine_engine::tail_latency_control_plane::TailLatencyControlPlaneInput {
            profile: frankenengine_engine::tail_latency_control_plane::StressProfile::Balanced,
            epoch: 7,
            utilization_millionths: 620_000,
            stages: vec![
                frankenengine_engine::tail_latency_control_plane::TailLatencyStageInput {
                    stage: frankenengine_engine::stage_envelope_certificate::ExecutionStage::ExecutionQuantum,
                    arrival_rate_millionths: 400_000,
                    mean_service_ns: 320_000,
                    observation:
                        frankenengine_engine::stage_envelope_certificate::StageLatencyObservation {
                            stage: frankenengine_engine::stage_envelope_certificate::ExecutionStage::ExecutionQuantum,
                            stage_label: None,
                            observation_count: 64,
                            p50_ns: 75_000,
                            p95_ns: 240_000,
                            p99_ns: 850_000,
                            p999_ns: 3_800_000,
                            observed_epoch: 7,
                        },
                },
            ],
        };
    write_json_file(&latency_input, &sample_tail_input).unwrap();

    let exit_kernel = execute_synth(SynthArgs {
        mode: SynthMode::KernelContract {
            input: kernel_input,
            out_dir: kernel_dir.clone(),
        },
    })
    .expect("kernel-contract must execute real kernel_synthesis_contract");
    assert_eq!(exit_kernel, 0);
    let manifest_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(kernel_dir.join("kernel_contract.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest_json["schema_version"],
        "franken-engine.kernel-synthesis-contract.v1"
    );
    assert!(manifest_json["kernels_evaluated"].as_u64().unwrap() >= 10);
    assert!(kernel_dir.join("kernel_corpus.json").is_file());
    assert!(kernel_dir.join("synthesis_envelope.json").is_file());

    let exit_law = execute_synth(SynthArgs {
        mode: SynthMode::LawMining {
            input: law_input,
            out: Some(law_path.clone()),
        },
    })
    .expect("law-mining must execute real LawMiningCatalog::from_sources");
    assert_eq!(exit_law, 0);
    let law_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&law_path).unwrap()).unwrap();
    assert_eq!(law_json["schema_version"], "franken-engine.law-mining.v1");
    assert!(!law_json["candidates"].as_array().unwrap().is_empty());

    let exit_latency = execute_orchestrate(OrchestrateArgs {
        mode: OrchestrateMode::TailLatency {
            input: latency_input,
            out_dir: latency_dir.clone(),
        },
    })
    .expect("tail-latency must emit real control-plane bundle");
    assert_eq!(exit_latency, 0);
    assert!(
        latency_dir
            .join("latency_control_plane_report.json")
            .is_file()
    );
    assert!(
        latency_dir
            .join("admission_publication_bundle.json")
            .is_file()
    );
    assert!(latency_dir.join("run_manifest.json").is_file());
}

#[test]
fn lowering_gap_emits_a_real_inventory_bundle() {
    let out_dir =
        std::env::temp_dir().join(format!("frankenctl-lowering-gap-{}", current_unix_ns()));

    let exit = execute_reports(ReportsArgs {
        mode: ReportsMode::LoweringGap {
            input: None,
            out: Some(out_dir.clone()),
        },
    })
    .expect("lowering-gap must execute the real inventory writer");
    assert_eq!(exit, 0);

    // The bundle must satisfy the shared artifact contract: inventory,
    // manifest, events, transcript, and trace ids all present.
    assert!(out_dir.join("lowering_gap_inventory.json").is_file());
    assert!(out_dir.join("run_manifest.json").is_file());
    assert!(out_dir.join("events.jsonl").is_file());
    assert!(out_dir.join("commands.txt").is_file());
    assert!(out_dir.join("trace_ids.json").is_file());
    assert!(out_dir.join("step_logs").is_dir());

    let manifest_text =
        std::fs::read_to_string(out_dir.join("run_manifest.json")).expect("manifest read");
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text).expect("manifest json");
    assert!(manifest.is_object(), "run manifest must be a JSON object");
}

#[test]
fn sibling_resolution_helpers_are_fail_closed() {
    let temp = std::env::temp_dir().join(format!(
        "frankenctl-sibling-resolution-{}",
        current_unix_ns()
    ));
    std::fs::create_dir_all(&temp).expect("temp dir");

    assert!(
        sibling_in_dir(&temp, "franken_lockstep_runner").is_none(),
        "empty dir must not resolve a sibling"
    );

    let fake = temp.join("franken_lockstep_runner");
    std::fs::write(&fake, b"#!/bin/sh\n").expect("write fake binary");
    assert_eq!(
        sibling_in_dir(&temp, "franken_lockstep_runner"),
        Some(fake.clone()),
        "existing sibling file must resolve"
    );

    assert!(
        which_on_path_resolved("franken_no_such_operator_binary_zzz").is_none(),
        "absent binary must not resolve on PATH"
    );

    let error = resolve_sibling_binary_checked("franken_no_such_operator_binary_zzz", false)
        .expect_err("unresolvable binary must fail with build guidance");
    assert!(
        error.contains("cargo build --release"),
        "resolution failure must name the build command, got: {error}"
    );
}

#[test]
fn parse_reports_parser_oracle_command_parses_advertised_flags() {
    let args = vec![
        "reports".to_string(),
        "parser-oracle".to_string(),
        "--partition".to_string(),
        "nightly".to_string(),
        "--gate-mode".to_string(),
        "fail_closed".to_string(),
        "--seed".to_string(),
        "42".to_string(),
        "--fixture-catalog".to_string(),
        "fixtures.json".to_string(),
        "--trace-id".to_string(),
        "trace-42".to_string(),
        "--decision-id".to_string(),
        "decision-42".to_string(),
        "--policy-id".to_string(),
        "policy-42".to_string(),
        "--out".to_string(),
        "report.json".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid reports command");
    if let CommandSpec::Reports(reports_args) = result {
        if let ReportsMode::ParserOracle {
            partition,
            gate_mode,
            seed,
            fixture_catalog,
            trace_id,
            decision_id,
            policy_id,
            out,
        } = reports_args.mode
        {
            assert_eq!(partition, OraclePartition::Nightly);
            assert_eq!(gate_mode, OracleGateMode::FailClosed);
            assert_eq!(seed, 42);
            assert_eq!(fixture_catalog, PathBuf::from("fixtures.json"));
            assert_eq!(trace_id.as_deref(), Some("trace-42"));
            assert_eq!(decision_id.as_deref(), Some("decision-42"));
            assert_eq!(policy_id.as_deref(), Some("policy-42"));
            assert_eq!(out, Some(PathBuf::from("report.json")));
        } else {
            panic!("expected ParserOracle mode");
        }
    } else {
        panic!("expected Reports command");
    }
}

#[test]
fn parse_reports_parser_oracle_rejects_undefined_config_flag() {
    let args = vec![
        "reports".to_string(),
        "parser-oracle".to_string(),
        "--config".to_string(),
        "oracle.json".to_string(),
    ];

    let error = parse_command(&args).expect_err("undefined config schema must not be accepted");

    assert_eq!(error, "unknown parser-oracle flag `--config`");
}

#[test]
fn parse_test_test262_command_parses_advertised_flags() {
    let args = vec![
        "test".to_string(),
        "test262".to_string(),
        "--out-dir".to_string(),
        "test/262/out".to_string(),
        "--suite-path".to_string(),
        "test262/suite".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid test command");
    if let CommandSpec::Test(test_args) = result {
        if let TestMode::Test262 {
            out_dir,
            suite_path,
            workspace_root,
            allow_sibling_skew,
        } = test_args.mode
        {
            assert_eq!(out_dir, PathBuf::from("test/262/out"));
            assert_eq!(suite_path, Some(PathBuf::from("test262/suite")));
            assert_eq!(workspace_root, None);
            assert!(!allow_sibling_skew);
        } else {
            panic!("expected Test262 mode");
        }
    } else {
        panic!("expected Test command");
    }
}

#[test]
fn parse_synth_kernel_contract_command_parses_advertised_flags() {
    let args = vec![
        "synth".to_string(),
        "kernel-contract".to_string(),
        "--input".to_string(),
        "synth/kernel/schemas.json".to_string(),
        "--out-dir".to_string(),
        "synth/kernel/out".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid synth command");
    if let CommandSpec::Synth(synth_args) = result {
        if let SynthMode::KernelContract { input, out_dir } = synth_args.mode {
            assert_eq!(input, PathBuf::from("synth/kernel/schemas.json"));
            assert_eq!(out_dir, PathBuf::from("synth/kernel/out"));
        } else {
            panic!("expected KernelContract mode");
        }
    } else {
        panic!("expected Synth command");
    }

    // Fail closed when --input is omitted (never silently emit built-in fixture data).
    let missing_input = vec![
        "synth".to_string(),
        "kernel-contract".to_string(),
        "--out-dir".to_string(),
        "synth/kernel/out".to_string(),
    ];
    assert!(parse_command(&missing_input).is_err());
}

#[test]
fn parse_orchestrate_tail_latency_command_parses_advertised_flags() {
    let args = vec![
        "orchestrate".to_string(),
        "tail-latency".to_string(),
        "--input".to_string(),
        "orchestrate/latency/obs.json".to_string(),
        "--out-dir".to_string(),
        "orchestrate/latency/out".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid orchestrate command");
    if let CommandSpec::Orchestrate(orchestrate_args) = result {
        if let OrchestrateMode::TailLatency { input, out_dir } = orchestrate_args.mode {
            assert_eq!(input, PathBuf::from("orchestrate/latency/obs.json"));
            assert_eq!(out_dir, PathBuf::from("orchestrate/latency/out"));
        } else {
            panic!("expected TailLatency mode");
        }
    } else {
        panic!("expected Orchestrate command");
    }

    // Fail closed when --input is omitted.
    let missing_input = vec![
        "orchestrate".to_string(),
        "tail-latency".to_string(),
        "--out-dir".to_string(),
        "orchestrate/latency/out".to_string(),
    ];
    assert!(parse_command(&missing_input).is_err());
}

#[test]
fn parse_runtime_diagnostics_command_parses_advertised_flags() {
    let args = vec![
        "runtime".to_string(),
        "diagnostics".to_string(),
        "--input".to_string(),
        "runtime.json".to_string(),
        "--out-dir".to_string(),
        "runtime/out".to_string(),
        "--summary".to_string(),
    ];
    let result = parse_command(&args).expect("should parse valid runtime command");
    if let CommandSpec::Runtime(runtime_args) = result {
        let RuntimeMode::Diagnostics {
            input,
            out_dir,
            summary,
        } = runtime_args.mode
        else {
            panic!("expected RuntimeMode::Diagnostics");
        };
        assert_eq!(input, PathBuf::from("runtime.json"));
        assert_eq!(out_dir, Some(PathBuf::from("runtime/out")));
        assert!(summary);
    } else {
        panic!("expected Runtime command");
    }
}

#[test]
fn parse_gates_zero_placeholder_command_rejects_unknown_flag() {
    let args = vec![
        "gates".to_string(),
        "zero-placeholder".to_string(),
        "--out-dir".to_string(),
        "test/out".to_string(),
        "--unknown-flag".to_string(),
    ];
    let result = parse_command(&args);
    assert!(result.is_err());
    let error = result.expect_err("operation should return an error");
    assert!(error.contains("unknown zero-placeholder flag `--unknown-flag`"));
}

#[test]
fn parse_runtime_diagnostics_command_requires_input_flag() {
    let args = vec![
        "runtime".to_string(),
        "diagnostics".to_string(),
        "--out-dir".to_string(),
        "out".to_string(),
    ];
    let result = parse_command(&args);
    assert!(result.is_err());
    let error = result.expect_err("operation should return an error");
    assert!(error.contains("runtime diagnostics requires --input <file>"));
}

#[test]
fn oracle_report_manifest_requires_content_addressed_report_and_lock() {
    let valid = serde_json::json!({
        "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
        "bundle_id": format!("sha256:{}", "a".repeat(64)),
        "source_sha256": format!("sha256:{}", "d".repeat(64)),
        "degraded": false,
        "artifacts": {
            "report": {"path": "report.json", "sha256": format!("sha256:{}", "b".repeat(64))},
            "lock": {"path": "repro.lock", "sha256": format!("sha256:{}", "c".repeat(64))},
        },
    });
    assert!(validate_oracle_bundle_manifest(valid.as_object().expect("object")).is_ok());

    let mut missing_id = valid.clone();
    missing_id
        .as_object_mut()
        .expect("object")
        .remove("bundle_id");
    assert!(validate_oracle_bundle_manifest(missing_id.as_object().expect("object")).is_err());

    let mut missing_report = valid;
    missing_report["artifacts"]
        .as_object_mut()
        .expect("artifacts object")
        .remove("report");
    assert!(validate_oracle_bundle_manifest(missing_report.as_object().expect("object")).is_err());
}

#[test]
fn oracle_report_rejects_noncanonical_artifact_paths_and_hashes() {
    let mut manifest = serde_json::json!({
        "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
        "bundle_id": format!("sha256:{}", "a".repeat(64)),
        "source_sha256": format!("sha256:{}", "d".repeat(64)),
        "degraded": false,
        "artifacts": {
            "report": {"path": "../report.json", "sha256": format!("sha256:{}", "b".repeat(64))},
            "lock": {"path": "repro.lock", "sha256": format!("sha256:{}", "c".repeat(64))},
        },
    });
    assert!(validate_oracle_bundle_manifest(manifest.as_object().expect("object")).is_err());
    manifest["artifacts"]["report"]["path"] = serde_json::Value::String("report.json".to_string());
    manifest["artifacts"]["report"]["sha256"] =
        serde_json::Value::String(format!("sha256:{}", "B".repeat(64)));
    assert!(validate_oracle_bundle_manifest(manifest.as_object().expect("object")).is_err());
}

fn oracle_semantic_test_report(degraded: bool) -> DifferentialOracleReport {
    let selected_backends = if degraded {
        [
            DifferentialBackend::NodeLts,
            DifferentialBackend::FrankenEngine,
        ]
    } else {
        [
            DifferentialBackend::FrankenEngine,
            DifferentialBackend::FrankenCore,
        ]
    };
    let mut input = DifferentialOracleInput::new("oracle-semantic-fixture", "1 + 1;")
        .with_selected_backends(selected_backends);
    if degraded {
        input.node.program = "/nonexistent/frankenctl-oracle-semantic-node".to_string();
    }
    run_differential_oracle(&input)
}

fn oracle_semantic_test_manifest(report: &DifferentialOracleReport) -> serde_json::Value {
    let degraded = oracle_degraded_receipt_value(report).is_some();
    let mut artifacts = serde_json::json!({
        "report": {
            "path": "report.json",
            "sha256": format!("sha256:{}", "a".repeat(64)),
        },
        "lock": {
            "path": "repro.lock",
            "sha256": format!("sha256:{}", "b".repeat(64)),
        },
    });
    if degraded {
        artifacts.as_object_mut().expect("artifacts object").insert(
            "degraded_receipt".to_string(),
            serde_json::json!({
                "path": "degraded_receipt.json",
                "sha256": format!("sha256:{}", "c".repeat(64)),
            }),
        );
    }
    serde_json::json!({
        "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
        "bundle_id": format!("sha256:{}", "d".repeat(64)),
        "case_id": report.case_id,
        "source_sha256": format!("sha256:{}", report.source_sha256),
        "semantic_verdict": oracle_verdict_label(report.canonicalization.semantic_verdict),
        "divergence_count": report.divergence_taxonomy.findings.len(),
        "degraded": degraded,
        "selected_backends": report
            .backends
            .iter()
            .map(|receipt| receipt.backend.to_string())
            .collect::<Vec<_>>(),
        "generated_unix_ns": report.generated_unix_ns,
        "host": {
            "os": report.host.os,
            "arch": report.host.arch,
            "franken_engine_version": report.host.franken_engine_version,
        },
        "artifacts": artifacts,
        "validation": {
            "command": "frankenctl oracle report <bundle-dir>",
            "exit_codes": "0 consensus | 3 divergence | 4 insufficient-data/degraded",
        },
    })
}

#[test]
fn bd_drrka_oracle_human_escape_preserves_unicode_and_neutralizes_controls() {
    let unsafe_text = concat!(
        "readable café 雪 🙂 ",
        "\u{001b}[31mred\u{001b}[0m ",
        "\u{001b}]8;;https://example.invalid\u{0007}link\u{001b}]8;;\u{0007}",
        "\n\r\t\u{009b}31m\u{009d}title\u{009c}",
        "\u{2028}\u{2029}\u{061c}\u{200e}\u{200f}\u{202e}\u{2066}"
    );

    assert_eq!(
        escape_oracle_human_text(unsafe_text),
        concat!(
            "readable café 雪 🙂 ",
            "\\u{1b}[31mred\\u{1b}[0m ",
            "\\u{1b}]8;;https://example.invalid\\u{7}link",
            "\\u{1b}]8;;\\u{7}",
            "\\n\\r\\t\\u{9b}31m\\u{9d}title\\u{9c}",
            "\\u{2028}\\u{2029}\\u{61c}\\u{200e}\\u{200f}",
            "\\u{202e}\\u{2066}"
        )
    );
}

#[test]
fn bd_drrka_oracle_human_renderer_is_safe_while_json_is_lossless() {
    let mut report = oracle_semantic_test_report(false);
    let unsafe_text =
        "readable café 雪 🙂\u{001b}[2J\u{001b}]0;forged\u{0007}\nnext\rline\u{202e}txt\u{2066}";
    report.case_id = unsafe_text.to_string();
    report.source_path = Some(unsafe_text.to_string());
    report.backends[0].value = Some(unsafe_text.to_string());
    report.backends[0].version = Some(unsafe_text.to_string());
    let finding_index = report.divergence_taxonomy.findings.len();
    report
        .divergence_taxonomy
        .findings
        .push(DifferentialDivergenceFinding {
            class: DifferentialDivergenceClass::Runtime,
            comparison_mode: DifferentialComparisonMode::ExactStdout,
            message: unsafe_text.to_string(),
            affected_backends: vec![report.backends[0].backend],
            reference_backends: Vec::new(),
            evidence_group_hashes: Vec::new(),
            remediation_hint: "fixture".to_string(),
            waiver_id: None,
        });
    let bundle = OracleBundleSummary {
        dir: PathBuf::from(unsafe_text),
        bundle_id: unsafe_text.to_string(),
        degraded: false,
    };

    let human = render_oracle_run_human(&report, Some(&bundle), false, 3);
    let expected_line_count =
        3 + 1 + report.backends.len() + 1 + report.divergence_taxonomy.findings.len() + 1;
    assert_eq!(human.lines().count(), expected_line_count);
    assert!(human.contains("readable café 雪 🙂"));
    assert!(human.contains("\\u{1b}[2J"));
    assert!(human.contains("\\u{1b}]0;forged\\u{7}"));
    assert!(human.contains("\\nnext\\rline\\u{202e}txt\\u{2066}"));
    assert!(human.chars().all(|character| {
        character == '\n'
            || (!character.is_control()
                && !matches!(character, '\u{2028}' | '\u{2029}')
                && !is_unicode_directional_control(character))
    }));

    let json = oracle_run_json_summary(&report, Some(&bundle), false, 3);
    assert_eq!(json["case_id"].as_str(), Some(unsafe_text));
    assert_eq!(json["source_path"].as_str(), Some(unsafe_text));
    assert_eq!(json["backends"][0]["value"].as_str(), Some(unsafe_text));
    assert_eq!(json["backends"][0]["version"].as_str(), Some(unsafe_text));
    assert_eq!(
        json["divergences"][finding_index]["message"].as_str(),
        Some(unsafe_text)
    );
    assert_eq!(json["bundle"]["dir"].as_str(), Some(unsafe_text));
    assert_eq!(json["bundle"]["bundle_id"].as_str(), Some(unsafe_text));
}

#[test]
fn oracle_report_binds_manifest_and_lock_to_literal_stored_verdict() {
    let report = oracle_semantic_test_report(false);
    let stored_report = serde_json::to_value(&report).expect("report should serialize");
    let manifest = oracle_semantic_test_manifest(&report);
    let lock = oracle_repro_lock_value(&report);
    assert!(
        validate_oracle_bundle_stored_verdict(
            manifest.as_object().expect("manifest object"),
            &lock,
            &stored_report,
        )
        .is_ok()
    );

    // Model a fully re-addressed legacy bundle whose literal report still
    // says consensus while both outer artifacts assert the migrated value.
    // Content hashes alone cannot make that false JSON-pointer assertion
    // true, so the raw stored-verdict check must reject it.
    let mut reauthored_manifest = manifest;
    reauthored_manifest["semantic_verdict"] =
        serde_json::Value::String("insufficient_data".to_string());
    let mut reauthored_lock = lock;
    reauthored_lock["verification"]["expected_verdict"] =
        serde_json::Value::String("insufficient_data".to_string());
    reauthored_lock["expected_outputs"][0]["value"] =
        serde_json::Value::String("insufficient_data".to_string());
    assert!(
        validate_oracle_bundle_stored_verdict(
            reauthored_manifest.as_object().expect("manifest object"),
            &reauthored_lock,
            &stored_report,
        )
        .is_err()
    );
}

#[test]
fn oracle_report_semantics_reject_cross_file_and_stream_mismatches() {
    let report = oracle_semantic_test_report(false);
    let mut manifest = oracle_semantic_test_manifest(&report);
    let lock = oracle_repro_lock_value(&report);
    assert!(
        validate_oracle_bundle_manifest(manifest.as_object().expect("manifest object")).is_ok()
    );
    assert!(
        validate_oracle_bundle_semantics(
            manifest.as_object().expect("manifest object"),
            &lock,
            None,
            &report,
        )
        .is_ok()
    );

    manifest["case_id"] = serde_json::Value::String("forged-case".to_string());
    assert!(
        validate_oracle_bundle_semantics(
            manifest.as_object().expect("manifest object"),
            &lock,
            None,
            &report,
        )
        .is_err()
    );

    let mut forged_lock = lock.clone();
    forged_lock["verification"]["expected_verdict"] =
        serde_json::Value::String("forged-verdict".to_string());
    let valid_manifest = oracle_semantic_test_manifest(&report);
    assert!(
        validate_oracle_bundle_semantics(
            valid_manifest.as_object().expect("manifest object"),
            &forged_lock,
            None,
            &report,
        )
        .is_err()
    );

    let mut validation_forgery = valid_manifest;
    validation_forgery["validation"]["command"] =
        serde_json::Value::String("attacker-controlled command".to_string());
    assert!(
        validate_oracle_bundle_semantics(
            validation_forgery.as_object().expect("manifest object"),
            &lock,
            None,
            &report,
        )
        .is_err()
    );

    let mut stream_forgery = report.clone();
    stream_forgery.backends[0].stdout.push_str("forged");
    let stream_manifest = oracle_semantic_test_manifest(&stream_forgery);
    assert!(
        validate_oracle_bundle_semantics(
            stream_manifest.as_object().expect("manifest object"),
            &oracle_repro_lock_value(&stream_forgery),
            None,
            &stream_forgery,
        )
        .is_err()
    );

    let mut duplicate_backend = report.clone();
    let duplicate = duplicate_backend.backends[0].clone();
    duplicate_backend.backends.push(duplicate);
    let duplicate_manifest = oracle_semantic_test_manifest(&duplicate_backend);
    assert!(
        validate_oracle_bundle_semantics(
            duplicate_manifest.as_object().expect("manifest object"),
            &oracle_repro_lock_value(&duplicate_backend),
            None,
            &duplicate_backend,
        )
        .is_err()
    );

    let mut source_forgery = report;
    source_forgery.source_sha256 = "garbage".to_string();
    let source_manifest = oracle_semantic_test_manifest(&source_forgery);
    assert!(
        validate_oracle_bundle_semantics(
            source_manifest.as_object().expect("manifest object"),
            &oracle_repro_lock_value(&source_forgery),
            None,
            &source_forgery,
        )
        .is_err()
    );
}

#[test]
fn oracle_report_degraded_receipt_is_required_and_semantically_bound() {
    let report = oracle_semantic_test_report(true);
    let manifest = oracle_semantic_test_manifest(&report);
    let lock = oracle_repro_lock_value(&report);
    let receipt = oracle_degraded_receipt_value(&report).expect("degraded receipt");
    assert!(
        validate_oracle_bundle_manifest(manifest.as_object().expect("manifest object")).is_ok()
    );
    assert!(
        validate_oracle_bundle_semantics(
            manifest.as_object().expect("manifest object"),
            &lock,
            Some(&receipt),
            &report,
        )
        .is_ok()
    );
    assert!(
        validate_oracle_bundle_semantics(
            manifest.as_object().expect("manifest object"),
            &lock,
            None,
            &report,
        )
        .is_err()
    );

    let mut forged_receipt = receipt;
    forged_receipt["case_id"] = serde_json::Value::String("forged-case".to_string());
    assert!(
        validate_oracle_bundle_semantics(
            manifest.as_object().expect("manifest object"),
            &lock,
            Some(&forged_receipt),
            &report,
        )
        .is_err()
    );

    let mut legacy_unindexed = manifest;
    legacy_unindexed["artifacts"]
        .as_object_mut()
        .expect("artifacts object")
        .remove("degraded_receipt");
    assert!(
        validate_oracle_bundle_manifest(legacy_unindexed.as_object().expect("manifest object"))
            .is_err()
    );
}
