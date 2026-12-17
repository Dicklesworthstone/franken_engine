#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use frankenengine_engine::baseline_interpreter::{
    ExecutionResult, InterpreterConfig, InterpreterError, QuickJsLane, V8Lane, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::{
    CapabilityTag, Ir3Instruction, Ir3Module, IrHeader, IrLevel, IrSchemaVersion, RegRange,
};

const BASELINE_INTERPRETER: &str =
    frankenengine_engine::baseline_interpreter::COMBINED_PRODUCTION_SOURCE;

type Bindings = BTreeMap<String, String>;

// The wrapper has its own match nested in the data-view fast path. Stop
// at its selector so a second match inside a handler cannot mask a loss.
#[derive(Default)]
struct Selector<'a>(Option<&'a syn::ExprMatch>);

impl<'a> syn::visit::Visit<'a> for Selector<'a> {
    fn visit_expr_match(&mut self, expr: &'a syn::ExprMatch) {
        if matches!(expr.expr.as_ref(), syn::Expr::Path(p) if p.path.is_ident("cap")) {
            assert!(
                self.0.replace(expr).is_none(),
                "ambiguous builtin dispatcher"
            );
        } else {
            syn::visit::visit_expr_match(self, expr);
        }
    }
}

fn string_bindings(module: &str, source: &str) -> Bindings {
    let mut constants = Bindings::new();
    for item in syn::parse_file(source)
        .expect("parse dispatch constants")
        .items
    {
        if let syn::Item::Const(item) = item
            && let syn::Expr::Lit(expr) = *item.expr
            && let syn::Lit::Str(value) = expr.lit
        {
            let path = format!("crate::{module}::{}", item.ident);
            assert!(constants.insert(path, value.value()).is_none());
        }
    }
    constants
}

fn record_label(
    pattern: &syn::Pat,
    constants: &Bindings,
    labels: &mut BTreeSet<String>,
) -> syn::Result<()> {
    let name = match pattern {
        syn::Pat::Or(group) => {
            for case in &group.cases {
                record_label(case, constants, labels)?;
            }
            return Ok(());
        }
        syn::Pat::Paren(inner) => return record_label(&inner.pat, constants, labels),
        syn::Pat::Lit(literal) => {
            let syn::Lit::Str(name) = &literal.lit else {
                return Err(syn::Error::new_spanned(
                    literal,
                    "expected a string dispatch label",
                ));
            };
            name.value()
        }
        syn::Pat::Path(path) => {
            let key = path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            constants
                .get(&key)
                .ok_or_else(|| {
                    syn::Error::new_spanned(path, format!("unknown dispatch constant {key}"))
                })?
                .clone()
        }
        // A guarded binding, such as a disposal operation, names no literal.
        syn::Pat::Ident(binding) if binding.subpat.is_none() => return Ok(()),
        syn::Pat::Wild(_) => return Ok(()),
        _ => {
            return Err(syn::Error::new_spanned(
                pattern,
                "unhandled builtin dispatch pattern",
            ));
        }
    };
    if name.starts_with("builtin:") {
        assert!(
            labels.insert(name.clone()),
            "duplicate baseline builtin dispatch arm for {name}"
        );
    }
    Ok(())
}

fn dispatch_labels(file: &syn::File, method: &str, constants: &Bindings) -> BTreeSet<String> {
    use syn::visit::Visit;

    let mut selector = Selector::default();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && matches!(block.self_ty.as_ref(), syn::Type::Path(ty) if ty.path.is_ident("InterpreterCore"))
        {
            for member in &block.items {
                if let syn::ImplItem::Fn(function) = member
                    && function.sig.ident == method
                {
                    selector.visit_block(&function.block);
                }
            }
        }
    }
    let mut labels = BTreeSet::new();
    for arm in &selector.0.expect("missing builtin dispatcher").arms {
        record_label(&arm.pat, constants, &mut labels).expect("parse dispatch pattern");
    }
    assert!(!labels.is_empty(), "empty dispatcher {method}");
    labels
}

fn render_dispatch_arm_snapshot(source: &str) -> String {
    let file = syn::parse_file(source).expect("parse the production builtin handlers");
    let mut constants = string_bindings("capability", include_str!("../src/capability.rs"));
    constants.extend(string_bindings(
        "lowering_pipeline",
        include_str!("../src/lowering_pipeline/flow_and_builtins.rs"),
    ));
    let outer = dispatch_labels(
        &file,
        "dispatch_builtin_hostcall_with_prepared_data_view",
        &constants,
    );
    let inner = dispatch_labels(&file, "dispatch_builtin_hostcall_inner", &constants);
    let total = outer.len() + inner.len();
    let shared = outer.intersection(&inner).count();
    let unique = total - shared;
    let mut snapshot = format!("total={total}\nunique={unique}\nshared={shared}\n\n");
    for name in outer.union(&inner) {
        snapshot.push_str(name);
        snapshot.push('\n');
    }
    snapshot.push_str("\nShared by wrapper and inner dispatcher\n");
    for name in outer.intersection(&inner) {
        snapshot.push_str(name);
        snapshot.push('\n');
    }
    snapshot
}

#[test]
fn dispatch_labels_include_alternatives_and_exclude_nested_selectors() {
    let file = syn::parse_file(
        r#"
        impl InterpreterCore {
            fn dispatch() {
                match prepared {
                    None => match cap {
                        "builtin:A" | "builtin:B"
                          | crate::capability::THIRD if enabled => match cap {
                              "builtin:A" | "builtin:Nested" => 1,
                              _ => 0,
                          },
                        _ => 0,
                    },
                    _ => 0,
                }
            }
        }
    "#,
    )
    .expect("parse grouped alternatives");
    let constants = string_bindings("capability", r#"const THIRD: &str = "builtin:C";"#);
    assert_eq!(
        dispatch_labels(&file, "dispatch", &constants),
        BTreeSet::from(["builtin:A".into(), "builtin:B".into(), "builtin:C".into()]),
    );
}

#[test]
#[should_panic(expected = "duplicate baseline builtin dispatch arm for builtin:B")]
fn dispatch_labels_reject_duplicate_alternatives() {
    let file = syn::parse_file(
        r#"
        impl InterpreterCore {
            fn dispatch() {
                match cap {
                    "builtin:A" | "builtin:B" => 1,
                    "builtin:B" => 2,
                    _ => 0,
                }
            }
        }
    "#,
    )
    .expect("parse duplicate alternatives");
    dispatch_labels(&file, "dispatch", &Bindings::new());
}

fn builtin_ids_for(capability: &str) -> Vec<u32> {
    let needle = format!("=> Some(\"{capability}\"");
    let mut ids = Vec::new();
    for line in BASELINE_INTERPRETER.lines() {
        let trimmed = line.trim();
        if !trimmed.contains(&needle) {
            continue;
        }
        let Some((id_text, _)) = trimmed.split_once("=>") else {
            continue;
        };
        if let Ok(id) = id_text.trim().parse::<u32>() {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids
}

#[test]
fn baseline_dispatch_arm_snapshot_matches_golden() {
    let actual = render_dispatch_arm_snapshot(include_str!(
        "../src/baseline_interpreter/core_objects_and_descriptors.rs"
    ));
    insta::assert_snapshot!("baseline_dispatch_arm_snapshot", actual);
}

#[test]
fn batch_29_number_and_char_at_ids_map_to_canonical_dispatch_targets() {
    assert_eq!(builtin_ids_for("builtin:NumberIsNaN"), vec![90, 239, 337]);
    assert_eq!(builtin_ids_for("builtin:NumberIsFinite"), vec![91, 338]);
    assert_eq!(
        builtin_ids_for("builtin:StringPrototypeCharAt"),
        vec![30, 339]
    );
}

fn test_config() -> InterpreterConfig {
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
    ]);
    config
}

fn test_module(instructions: Vec<Ir3Instruction>, constant_pool: Vec<String>) -> Ir3Module {
    Ir3Module {
        header: IrHeader {
            schema_version: IrSchemaVersion::CURRENT,
            level: IrLevel::Ir3,
            source_hash: None,
            source_label: "baseline-interpreter-conformance".to_string(),
        },
        instructions,
        constant_pool: constant_pool.into_iter().map(Into::into).collect(),
        function_table: Vec::new(),
        specialization: None,
        required_capabilities: Vec::new(),
        function_lengths: Default::default(),
        function_sources: Default::default(),
        sloppy_functions: Default::default(),
        instruction_locations: Vec::new(),
    }
}

fn run_value(
    instructions: Vec<Ir3Instruction>,
    constant_pool: Vec<String>,
) -> Result<Value, InterpreterError> {
    let module = test_module(instructions, constant_pool);
    let result: ExecutionResult =
        QuickJsLane::with_config(test_config()).execute(&module, "baseline-conformance")?;
    Ok(result.value)
}

#[test]
fn default_execution_profiles_run_vm_dispatch_with_heap_allocation() {
    let module = test_module(
        vec![
            Ir3Instruction::NewObject { dst: 0 },
            Ir3Instruction::Return { value: 0 },
        ],
        Vec::new(),
    );

    let quickjs = QuickJsLane::new()
        .execute(&module, "baseline-profile-quickjs")
        .expect("QuickJsLane::new should grant VM dispatch and heap allocation");
    assert!(matches!(quickjs.value, Value::Object(_)));

    let v8 = V8Lane::new()
        .execute(&module, "baseline-profile-v8")
        .expect("V8Lane::new should grant VM dispatch and heap allocation");
    assert!(matches!(v8.value, Value::Object(_)));
}

fn object_tag_instruction(value_reg: u32, dst: u32) -> Ir3Instruction {
    Ir3Instruction::HostCall {
        capability: CapabilityTag("builtin:ObjectPrototypeToString".to_string()),
        args: RegRange {
            start: value_reg,
            count: 1,
        },
        dst,
    }
}

fn host_call_instruction(capability: &str, start: u32, count: u32, dst: u32) -> Ir3Instruction {
    Ir3Instruction::HostCall {
        capability: CapabilityTag(capability.to_string()),
        args: RegRange { start, count },
        dst,
    }
}

#[test]
fn batch_29_number_and_char_at_dispatch_uses_active_argument_registers() {
    let nan_result = run_value(
        vec![
            Ir3Instruction::LoadStr {
                dst: 0,
                pool_index: 0,
            },
            Ir3Instruction::LoadFloat {
                dst: 4,
                bits: f64::NAN.to_bits(),
            },
            host_call_instruction("builtin:NumberIsNaN", 4, 1, 0),
            Ir3Instruction::Halt,
        ],
        vec!["ignored".to_string()],
    )
    .expect("Number.isNaN should execute from non-zero args.start");
    assert_eq!(nan_result, Value::Bool(true));

    let string_nan_result = run_value(
        vec![
            Ir3Instruction::LoadFloat {
                dst: 0,
                bits: f64::NAN.to_bits(),
            },
            Ir3Instruction::LoadStr {
                dst: 4,
                pool_index: 0,
            },
            host_call_instruction("builtin:NumberIsNaN", 4, 1, 0),
            Ir3Instruction::Halt,
        ],
        vec!["NaN".to_string()],
    )
    .expect("Number.isNaN should keep strict non-coercing semantics");
    assert_eq!(string_nan_result, Value::Bool(false));

    let finite_result = run_value(
        vec![
            Ir3Instruction::LoadFloat {
                dst: 0,
                bits: f64::INFINITY.to_bits(),
            },
            Ir3Instruction::LoadInt { dst: 4, value: 7 },
            host_call_instruction("builtin:NumberIsFinite", 4, 1, 0),
            Ir3Instruction::Halt,
        ],
        Vec::new(),
    )
    .expect("Number.isFinite should execute from non-zero args.start");
    assert_eq!(finite_result, Value::Bool(true));

    let string_finite_result = run_value(
        vec![
            Ir3Instruction::LoadInt { dst: 0, value: 7 },
            Ir3Instruction::LoadStr {
                dst: 4,
                pool_index: 0,
            },
            host_call_instruction("builtin:NumberIsFinite", 4, 1, 0),
            Ir3Instruction::Halt,
        ],
        vec!["7".to_string()],
    )
    .expect("Number.isFinite should keep strict non-coercing semantics");
    assert_eq!(string_finite_result, Value::Bool(false));

    let char_at_explicit_index = run_value(
        vec![
            Ir3Instruction::LoadStr {
                dst: 4,
                pool_index: 0,
            },
            Ir3Instruction::LoadInt { dst: 5, value: 1 },
            host_call_instruction("builtin:StringPrototypeCharAt", 4, 2, 0),
            Ir3Instruction::Halt,
        ],
        vec!["hello".to_string()],
    )
    .expect("String.prototype.charAt should honor explicit index from args.start + 1");
    assert_eq!(char_at_explicit_index, Value::str("e"));

    let char_at_default_index = run_value(
        vec![
            Ir3Instruction::LoadInt { dst: 4, value: 42 },
            host_call_instruction("builtin:StringPrototypeCharAt", 4, 1, 0),
            Ir3Instruction::Halt,
        ],
        Vec::new(),
    )
    .expect("String.prototype.charAt should default missing index to zero");
    assert_eq!(char_at_default_index, Value::str("4"));
}

fn array_with_three_values_prefix() -> Vec<Ir3Instruction> {
    vec![
        Ir3Instruction::NewArray { dst: 0 },
        Ir3Instruction::LoadStr {
            dst: 1,
            pool_index: 0,
        },
        Ir3Instruction::LoadInt { dst: 2, value: 8 },
        Ir3Instruction::SetProperty {
            obj: 0,
            key: 1,
            val: 2,
        },
        Ir3Instruction::LoadStr {
            dst: 1,
            pool_index: 1,
        },
        Ir3Instruction::LoadInt { dst: 2, value: 0 },
        Ir3Instruction::SetProperty {
            obj: 0,
            key: 1,
            val: 2,
        },
        Ir3Instruction::LoadStr {
            dst: 1,
            pool_index: 2,
        },
        Ir3Instruction::LoadBool {
            dst: 2,
            value: true,
        },
        Ir3Instruction::SetProperty {
            obj: 0,
            key: 1,
            val: 2,
        },
        Ir3Instruction::LoadStr {
            dst: 1,
            pool_index: 3,
        },
        Ir3Instruction::LoadInt { dst: 2, value: 3 },
        Ir3Instruction::SetProperty {
            obj: 0,
            key: 1,
            val: 2,
        },
    ]
}

#[test]
fn array_tag_survives_metamorphic_array_producer_transformations() {
    let expected = Value::str("[object Array]");

    let shuffled_array_of = run_value(
        vec![
            Ir3Instruction::LoadInt { dst: 0, value: 3 },
            Ir3Instruction::LoadInt { dst: 1, value: 1 },
            Ir3Instruction::LoadInt { dst: 2, value: 2 },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:ArrayOf".to_string()),
                args: RegRange { start: 0, count: 3 },
                dst: 3,
            },
            object_tag_instruction(3, 0),
            Ir3Instruction::Halt,
        ],
        Vec::new(),
    )
    .expect("Array.of with shuffled inputs should execute");
    assert_eq!(shuffled_array_of, expected);

    let mut filter_instructions = array_with_three_values_prefix();
    filter_instructions.extend([
        Ir3Instruction::LoadUndefined { dst: 1 },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("builtin:ArrayPrototypeFilter".to_string()),
            args: RegRange { start: 0, count: 2 },
            dst: 3,
        },
        object_tag_instruction(3, 0),
        Ir3Instruction::Halt,
    ]);
    let filter_result = run_value(
        filter_instructions,
        vec![
            "0".to_string(),
            "1".to_string(),
            "2".to_string(),
            "length".to_string(),
        ],
    )
    .expect("Array.prototype.filter should execute");
    assert_eq!(filter_result, expected);

    let mut flat_map_instructions = array_with_three_values_prefix();
    flat_map_instructions.extend([
        Ir3Instruction::LoadUndefined { dst: 1 },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("builtin:ArrayPrototypeFlatMap".to_string()),
            args: RegRange { start: 0, count: 2 },
            dst: 3,
        },
        object_tag_instruction(3, 0),
        Ir3Instruction::Halt,
    ]);
    let flat_map_result = run_value(
        flat_map_instructions,
        vec![
            "0".to_string(),
            "1".to_string(),
            "2".to_string(),
            "length".to_string(),
        ],
    )
    .expect("Array.prototype.flatMap should execute");
    assert_eq!(flat_map_result, expected);

    let concat_result = run_value(
        vec![
            Ir3Instruction::NewArray { dst: 0 },
            Ir3Instruction::LoadStr {
                dst: 2,
                pool_index: 0,
            },
            Ir3Instruction::LoadInt { dst: 3, value: 1 },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 2,
                val: 3,
            },
            Ir3Instruction::LoadStr {
                dst: 2,
                pool_index: 1,
            },
            Ir3Instruction::LoadInt { dst: 3, value: 1 },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 2,
                val: 3,
            },
            Ir3Instruction::NewArray { dst: 1 },
            Ir3Instruction::LoadStr {
                dst: 2,
                pool_index: 0,
            },
            Ir3Instruction::LoadInt { dst: 3, value: 2 },
            Ir3Instruction::SetProperty {
                obj: 1,
                key: 2,
                val: 3,
            },
            Ir3Instruction::LoadStr {
                dst: 2,
                pool_index: 1,
            },
            Ir3Instruction::LoadInt { dst: 3, value: 1 },
            Ir3Instruction::SetProperty {
                obj: 1,
                key: 2,
                val: 3,
            },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:ArrayPrototypeConcat".to_string()),
                args: RegRange { start: 0, count: 2 },
                dst: 4,
            },
            object_tag_instruction(4, 0),
            Ir3Instruction::Halt,
        ],
        vec!["0".to_string(), "length".to_string()],
    )
    .expect("Array.prototype.concat should execute");
    assert_eq!(concat_result, expected);

    let entries_nested_result = run_value(
        vec![
            Ir3Instruction::NewObject { dst: 0 },
            Ir3Instruction::LoadStr {
                dst: 1,
                pool_index: 0,
            },
            Ir3Instruction::LoadInt { dst: 2, value: 7 },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:ObjectEntries".to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 3,
            },
            Ir3Instruction::LoadStr {
                dst: 4,
                pool_index: 1,
            },
            Ir3Instruction::GetProperty {
                obj: 3,
                key: 4,
                dst: 5,
            },
            object_tag_instruction(5, 0),
            Ir3Instruction::Halt,
        ],
        vec!["answer".to_string(), "0".to_string()],
    )
    .expect("Object.entries nested entry should execute");
    assert_eq!(entries_nested_result, expected);
}

#[test]
fn explicit_array_metadata_drives_array_is_array() {
    let array_result = run_value(
        vec![
            Ir3Instruction::NewArray { dst: 0 },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:ArrayIsArray".to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 0,
            },
            Ir3Instruction::Halt,
        ],
        Vec::new(),
    )
    .expect("Array.isArray should execute for arrays");
    assert_eq!(array_result, Value::Bool(true));

    let array_like_result = run_value(
        vec![
            Ir3Instruction::NewObject { dst: 0 },
            Ir3Instruction::LoadStr {
                dst: 1,
                pool_index: 0,
            },
            Ir3Instruction::LoadInt { dst: 2, value: 1 },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::LoadStr {
                dst: 1,
                pool_index: 1,
            },
            Ir3Instruction::LoadInt { dst: 2, value: 99 },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:ArrayIsArray".to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 0,
            },
            Ir3Instruction::Halt,
        ],
        vec!["length".to_string(), "0".to_string()],
    )
    .expect("Array.isArray should execute for array-like objects");
    assert_eq!(array_like_result, Value::Bool(false));
}
