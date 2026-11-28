//! Comprehensive class feature conformance tests.
//!
//! Tests verify JavaScript class features including inheritance, super calls,
//! static methods, private fields, and constructor patterns.

use frankenengine_engine::ast::{
    BindingPattern, BlockStatement, ClassDeclaration, Expression, FunctionParam, MethodDefinition,
    MethodKind, ParseGoal, ReturnStatement, SourceSpan, Statement, SyntaxTree,
};
use frankenengine_engine::ir_contract::{Ir0Module, Ir1Op, Ir1PropertyKey, Ir3Instruction};
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, LoweringPipelineError, lower_ir0_to_ir1, lower_ir0_to_ir3, lower_ir1_to_ir2,
    lower_ir2_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};

fn span() -> SourceSpan {
    SourceSpan::new(0, 1, 1, 1, 1, 2)
}

fn return_stmt(argument: Expression) -> Statement {
    Statement::Return(ReturnStatement {
        argument: Some(argument),
        span: span(),
    })
}

fn method(name: &str, is_static: bool, body: Vec<Statement>) -> MethodDefinition {
    MethodDefinition {
        key: Expression::Identifier(name.to_string()),
        kind: if name == "constructor" {
            MethodKind::Constructor
        } else {
            MethodKind::Method
        },
        params: Vec::new(),
        body: BlockStatement { body, span: span() },
        is_static,
        computed: false,
        span: span(),
        is_async: false,
        is_generator: false,
        source_text: None,
    }
}

fn constructor_with_param(param: &str, body: Vec<Statement>) -> MethodDefinition {
    MethodDefinition {
        key: Expression::Identifier("constructor".to_string()),
        kind: MethodKind::Constructor,
        params: vec![FunctionParam {
            pattern: BindingPattern::Identifier(param.to_string()),
            span: span(),
        }],
        body: BlockStatement { body, span: span() },
        is_static: false,
        computed: false,
        span: span(),
        is_async: false,
        is_generator: false,
        source_text: None,
    }
}

fn ir0_from_stmt(statement: Statement) -> Ir0Module {
    Ir0Module::from_syntax_tree(
        SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![statement],
            span: span(),
        },
        "class_features.js",
    )
}

fn ir0_from_expr(expression: Expression) -> Ir0Module {
    ir0_from_stmt(Statement::Expression(
        frankenengine_engine::ast::ExpressionStatement {
            expression,
            span: span(),
        },
    ))
}

fn lower_stmt_to_ir1(statement: Statement) -> Result<Vec<Ir1Op>, LoweringPipelineError> {
    Ok(lower_ir0_to_ir1(&ir0_from_stmt(statement))?.module.ops)
}

fn lower_expr_to_ir1(expression: Expression) -> Result<Vec<Ir1Op>, LoweringPipelineError> {
    Ok(lower_ir0_to_ir1(&ir0_from_expr(expression))?.module.ops)
}

fn lower_expr_to_ir3(expression: Expression) -> Result<Vec<Ir3Instruction>, LoweringPipelineError> {
    let ir1 = lower_ir0_to_ir1(&ir0_from_expr(expression))?;
    let ir2 = lower_ir1_to_ir2(&ir1.module)?;
    Ok(lower_ir2_to_ir3(&ir2.module)?.module.instructions)
}

#[test]
fn class_declaration_lowers_constructor_static_and_prototype_methods() {
    let ops = lower_stmt_to_ir1(Statement::ClassDeclaration(ClassDeclaration {
        name: Some("TestClass".to_string()),
        super_class: None,
        body: vec![
            constructor_with_param(
                "value",
                vec![return_stmt(Expression::Identifier("value".to_string()))],
            ),
            method(
                "staticMethod",
                true,
                vec![return_stmt(Expression::StringLiteral(
                    "static called".to_string().into(),
                ))],
            ),
            method(
                "instanceMethod",
                false,
                vec![return_stmt(Expression::StringLiteral(
                    "instance called".to_string().into(),
                ))],
            ),
        ],
        span: span(),
        source_text: None,
    }))
    .expect("class declaration should lower");

    assert!(ops.iter().any(|op| matches!(
        op,
        Ir1Op::DeclareFunction {
            name,
            param_names,
            ..
        } if name == "TestClass" && param_names == &vec!["value".to_string()]
    )));

    // Methods install through DefineMethod (not SetProperty) so each records
    // its [[HomeObject]] for `super` (bd-9vouw.24).
    let defined_methods: Vec<&str> = ops
        .iter()
        .filter_map(|op| match op {
            Ir1Op::DefineMethod {
                key: Ir1PropertyKey::Static(name),
            } => name.as_str(),
            _ => None,
        })
        .collect();
    assert!(defined_methods.contains(&"staticMethod"));
    assert!(defined_methods.contains(&"instanceMethod"));

    let prototype_gets = ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static(name)
                } if name == "prototype"
            )
        })
        .count();
    // Three prototype lookups:
    // 1. Pre-body `ClassMembersNonEnumerable` marks `TestClass.prototype`
    //    readonly before computed members or static initializers run (8bc3ad30d).
    // 2. Instance method attachment (`staticMethod` attaches to the constructor).
    // 3. Post-body `ClassMembersNonEnumerable` clears `enumerable` on newly
    //    installed methods (ES2020 14.6.13, bd-9vouw.44).
    assert_eq!(
        prototype_gets, 3,
        "pre-body readonly intrinsic, instance method attachment, and post-body non-enumerable intrinsic each look up prototype"
    );
    let non_enumerable_intrinsics = ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                Ir1Op::HostCall { capability, arg_count: 2 }
                    if capability == "builtin:ClassMembersNonEnumerable"
            )
        })
        .count();
    assert_eq!(non_enumerable_intrinsics, 2);
}

#[test]
fn class_inheritance_lowers_prototype_chain_linkage() {
    let ops = lower_stmt_to_ir1(Statement::ClassDeclaration(ClassDeclaration {
        name: Some("Child".to_string()),
        super_class: Some(Box::new(Expression::Identifier("Parent".to_string()))),
        body: vec![method(
            "constructor",
            false,
            vec![return_stmt(Expression::UndefinedLiteral)],
        )],
        span: span(),
        source_text: None,
    }))
    .expect("derived class should lower");

    let prototype_gets = ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static(name)
                } if name == "prototype"
            )
        })
        .count();
    assert!(
        prototype_gets >= 2,
        "derived class should load child and parent prototypes"
    );
    // The link is class machinery (an internal hostcall with the child and
    // parent prototypes), not a guest-visible `__proto__` store (bd-9vouw.60).
    assert!(ops.iter().any(|op| matches!(
        op,
        Ir1Op::HostCall {
            capability,
            arg_count: 2,
        } if capability == "builtin:ClassPrototypeLink"
    )));
    assert!(!ops.iter().any(|op| matches!(
        op,
        Ir1Op::SetProperty {
            key: Ir1PropertyKey::Static(name),
            ..
        } if name == "__proto__"
    )));
}

#[test]
fn class_expression_lowers_without_leaking_name_to_outer_scope() {
    let ir0 = ir0_from_expr(Expression::ClassExpression {
        name: Some("Widget".to_string()),
        super_class: None,
        body: vec![
            constructor_with_param(
                "value",
                vec![return_stmt(Expression::Identifier("value".to_string()))],
            ),
            method(
                "render",
                false,
                vec![return_stmt(Expression::StringLiteral(
                    "ok".to_string().into(),
                ))],
            ),
        ],
        source_text: None,
    });
    let result = lower_ir0_to_ir1(&ir0).expect("class expression should lower");

    assert!(result.module.ops.iter().any(|op| matches!(
        op,
        Ir1Op::DeclareFunction {
            name,
            param_names,
            ..
        } if name == "Widget" && param_names == &vec!["value".to_string()]
    )));
    assert!(result.module.ops.iter().any(|op| matches!(
        op,
        Ir1Op::CreateFunction {
            name: Some(name), ..
        } if name == "render"
    )));
    assert!(result.module.ops.iter().any(|op| matches!(
        op,
        Ir1Op::DefineMethod {
            key: Ir1PropertyKey::Static(name)
        } if name == "render"
    )));

    let scope = result.module.scopes.first().expect("root scope");
    assert!(
        scope
            .bindings
            .iter()
            .any(|binding| binding.name.contains("class_expression")),
        "class expression should use an internal binding for method setup"
    );
    assert!(
        !scope
            .bindings
            .iter()
            .any(|binding| binding.name == "Widget"),
        "named class expressions must not leak their name into outer scope"
    );
}

#[test]
fn new_expression_lowers_to_construct_in_ir1_and_ir3() {
    let expression = Expression::New {
        callee: Box::new(Expression::Identifier("Foo".to_string())),
        arguments: vec![Expression::NumericLiteral(1)],
        diagnostic_site: Default::default(),
    };

    let ops = lower_expr_to_ir1(expression.clone()).expect("new expression should lower to IR1");
    assert!(
        ops.iter()
            .any(|op| matches!(op, Ir1Op::Construct { arg_count: 1 })),
        "IR1 should preserve constructor call arity"
    );

    let instructions = lower_expr_to_ir3(expression).expect("new expression should lower to IR3");
    assert!(
        instructions
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::Construct { .. })),
        "IR3 should contain the executable Construct instruction"
    );
}

#[test]
fn class_method_super_expression_lowers_to_load_super() {
    let ops = lower_stmt_to_ir1(Statement::ClassDeclaration(ClassDeclaration {
        name: Some("Child".to_string()),
        super_class: Some(Box::new(Expression::Identifier("Parent".to_string()))),
        body: vec![method(
            "callParent",
            false,
            vec![return_stmt(Expression::Super)],
        )],
        span: span(),
        source_text: None,
    }))
    .expect("class with super expression should lower");

    assert!(ops.iter().any(|op| matches!(
        op,
        Ir1Op::CreateFunction { body_ops, .. }
            if body_ops.iter().any(|body_op| matches!(body_op, Ir1Op::LoadSuper))
    )));
}

#[test]
fn new_target_meta_property_lowers_to_explicit_load() {
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse(
            "class TargetProbe { constructor(){ this.target = typeof new.target; } }",
            ParseGoal::Script,
        )
        .expect("new.target should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "new-target-class-test.js");
    let context = LoweringContext::new(
        "trace-new-target",
        "decision-new-target",
        "policy-new-target",
    );
    let lowered = lower_ir0_to_ir3(&ir0, &context).expect("new.target should lower");
    assert!(
        lowered
            .ir3
            .instructions
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::LoadNewTarget { .. })),
        "constructor body should load new.target explicitly"
    );
}

#[test]
fn import_meta_meta_property_lowers_to_builtin_contract_hostcall() {
    let ops = lower_expr_to_ir1(Expression::ImportMeta).expect("import.meta should lower");
    assert!(
        ops.iter().any(|op| matches!(
            op,
            Ir1Op::HostCall {
                capability,
                arg_count: 0
            } if capability == "builtin:ImportMeta"
        )),
        "import.meta should lower through the capability-gated typed contract hostcall"
    );
}

mod class_runtime_execution_tests {
    //! Real-source class-feature RUNTIME tests (bd-bg9l1.7).
    //!
    //! Replaces the dead `#[cfg(any())] mod legacy_private_api_tests` block, which
    //! hand-built obsolete IR3 modules against a removed interpreter surface
    //! (`InterpreterCore::read_reg`, per-function `Ir3FunctionDesc.instructions`) and
    //! so was never compiled — class-feature *runtime* execution had no live coverage
    //! here, only lowering.
    //!
    //! Each test drives REAL JavaScript class source through the full pipeline
    //! (parse -> IR0 -> IR1 -> IR2 -> IR3 -> interpreter execution) and asserts on the
    //! observable `ExecutionResult.value` (the value left in r0 at `Halt`). No mocks,
    //! no hand-built IR.
    //!
    //! Coverage is split into two fail-closed halves:
    //!   * Positive — class declaration, `new` construction, and a constructor-assigned
    //!     instance field execute and are observable from the constructed instance.
    //!   * Boundary — features the engine does NOT yet execute from source are pinned
    //!     to their current fail-closed errors: `super` (rejected by the parser),
    //!     static-method access and prototype/instance-method dispatch (the interpreter
    //!     does not treat function values as property-bearing objects). Constructor
    //!     *parameter* flow into a field is likewise not yet observable from source.
    //!     If the engine gains these, the boundary tests break and must be upgraded to
    //!     positive assertions. Tracked by bd-a7kpw.

    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{
        ExecutionResult, InterpreterConfig, InterpreterCore, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{
        lower_ir0_to_ir1, lower_ir1_to_ir2, lower_ir2_to_ir3,
    };
    use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};

    /// Drive real JS source through the full lowering + execution pipeline.
    /// Returns the interpreter `ExecutionResult`, or a stage-labelled error string
    /// (`parse:` / `ir0->ir1:` / ... / `execute:`) so a regression surfaces with its
    /// failing stage.
    fn run_source_with_goal(source: &str, goal: ParseGoal) -> Result<ExecutionResult, String> {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse(source, goal)
            .map_err(|e| format!("parse: {e:?}"))?;
        let ir0 = Ir0Module::from_syntax_tree(tree, "class-features-runtime");
        let ir1 = lower_ir0_to_ir1(&ir0).map_err(|e| format!("ir0->ir1: {e:?}"))?;
        let ir2 = lower_ir1_to_ir2(&ir1.module).map_err(|e| format!("ir1->ir2: {e:?}"))?;
        let ir3 = lower_ir2_to_ir3(&ir2.module).map_err(|e| format!("ir2->ir3: {e:?}"))?;

        let mut config = InterpreterConfig::quickjs_defaults();
        config
            .granted_capabilities
            .insert(RuntimeCapability::VmDispatch);
        config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        config
            .granted_capabilities
            .insert(RuntimeCapability::Builtin);
        let mut core = InterpreterCore::new(config, "class-features-runtime");
        core.execute(&ir3.module)
            .map_err(|e| format!("execute: {e:?}"))
    }

    fn run_source(source: &str) -> Result<ExecutionResult, String> {
        run_source_with_goal(source, ParseGoal::Script)
    }

    fn run_module(source: &str) -> Result<ExecutionResult, String> {
        run_source_with_goal(source, ParseGoal::Module)
    }

    /// Run source and require successful execution, returning the result.
    fn run_ok(source: &str) -> ExecutionResult {
        run_source(source).unwrap_or_else(|e| panic!("class source should execute cleanly: {e}"))
    }

    fn run_module_ok(source: &str) -> ExecutionResult {
        run_module(source).unwrap_or_else(|e| panic!("module source should execute cleanly: {e}"))
    }

    /// Run source and require a fail-closed rejection, returning the error string.
    fn run_err(source: &str) -> String {
        match run_source(source) {
            Ok(result) => panic!(
                "expected a fail-closed rejection, but execution produced {:?}",
                result.value
            ),
            Err(err) => err,
        }
    }

    fn run_module_err(source: &str) -> String {
        match run_module(source) {
            Ok(result) => panic!(
                "expected a fail-closed rejection, but execution produced {:?}",
                result.value
            ),
            Err(err) => err,
        }
    }

    // -- Positive: import.meta typed contract --

    #[test]
    fn import_meta_url_resolves_to_documented_contract() {
        let result = run_module_ok("import.meta.url;\n");
        assert_eq!(
            result.value,
            Value::str("frankenengine://module/import-meta"),
            "import.meta.url must resolve through the documented deterministic contract"
        );
    }

    #[test]
    fn import_meta_unknown_field_fails_closed() {
        let err = run_module_err("import.meta.env;\n");
        assert!(
            err.starts_with("execute:")
                && err.contains("allow-listed import.meta field")
                && err.contains("import.meta.env"),
            "unknown import.meta fields must fail closed with contract context, got: {err}"
        );
    }

    #[test]
    fn import_meta_replay_is_deterministic() {
        let first = run_module_ok("import.meta.url;\n").value;
        let second = run_module_ok("import.meta.url;\n").value;
        assert_eq!(
            first, second,
            "re-running the same module must replay the same import.meta contract value"
        );
    }

    // -- Positive: real class semantics that execute end-to-end --

    /// A class declaration binds a callable constructor at runtime.
    #[test]
    fn class_declaration_binds_callable_constructor() {
        let result = run_ok("class Widget { constructor() {} }\nWidget;\n");
        assert!(
            matches!(result.value, Value::Closure(_) | Value::Function(_)),
            "a class declaration should bind a callable constructor, got {:?}",
            result.value
        );
    }

    /// `new C()` allocates and returns a fresh instance object.
    #[test]
    fn new_expression_constructs_instance_object() {
        let result = run_ok(concat!(
            "class Widget { constructor() { this.ready = true; } }\n",
            "new Widget();\n",
        ));
        assert!(
            matches!(result.value, Value::Object(_)),
            "`new` should allocate and return an instance object, got {:?}",
            result.value
        );
    }

    /// The constructor body runs on `new`, and a field it assigns is readable from
    /// the constructed instance. (This is the runtime substance the old
    /// `test_private_field_access_pattern` / `test_new_target_in_constructor` /
    /// `test_constructor_chain_validation` cases were reaching for.)
    #[test]
    fn constructor_body_assigns_readable_instance_field() {
        let result = run_ok(concat!(
            "class ClassWithField {\n",
            "  constructor() { this.storedField = \"private_value\"; }\n",
            "}\n",
            "var instance = new ClassWithField();\n",
            "instance.storedField;\n",
        ));
        assert_eq!(
            result.value,
            Value::str("private_value"),
            "a field assigned in the constructor must be readable from the instance"
        );
    }

    /// A constructor parameter flows into `this.field = paramName` and is
    /// observable from the constructed instance. Regression guard for the
    /// bd-a7kpw fix: `Construct` previously wrote `this` to register 0 and
    /// shifted args to register 1+, but the IR3 lowering binds parameter
    /// `i` to register `i` (see `lowering_pipeline.rs` "Allocate parameter
    /// registers r0..rN-1"). That mismatch silently clobbered the first
    /// parameter with the receiver, so `this.value = value` stored the
    /// receiver — not 7 — into the `value` field. `this` is now reached
    /// exclusively through `LoadThis` reading the call frame.
    #[test]
    fn constructor_parameter_flows_into_instance_field() {
        let result = run_ok(concat!(
            "class Box { constructor(value) { this.value = value; } }\n",
            "var b = new Box(7);\n",
            "b.value;\n",
        ));
        assert_eq!(
            result.value,
            Value::Int(7),
            "a constructor parameter must reach `this.field = paramName` without \
             being clobbered by the receiver in register 0"
        );
    }

    /// The same regression with arithmetic on the parameter — historically
    /// this returned `Float(NaN)` because `value` resolved to the receiver
    /// object and `Object + 1` is `NaN` under JS coercion. Now `value + 1`
    /// must observe the real integer argument and produce `8`.
    #[test]
    fn constructor_parameter_participates_in_arithmetic() {
        let result = run_ok(concat!(
            "class Box { constructor(value) { this.x = value + 1; } }\n",
            "var b = new Box(7);\n",
            "b.x;\n",
        ));
        assert_eq!(
            result.value,
            Value::Int(8),
            "a constructor parameter must participate in arithmetic as the \
             real argument value, not as the receiver object"
        );
    }

    // -- Boundary: current fail-closed behavior (real engine, no mocks; bd-a7kpw) --

    /// `super.m()` in a class method resolves against the parent prototype
    /// (bd-9vouw.24). This source used to be pinned as a parser rejection.
    #[test]
    fn super_method_call_in_class_method_executes() {
        let result = run_ok(concat!(
            "class Parent { testMethod() { return 1; } }\n",
            "class Child extends Parent {\n",
            "  testMethod() { return super.testMethod() + 1; }\n",
            "}\n",
            "new Child().testMethod();\n",
        ));
        assert_eq!(result.value, Value::Int(2));
    }

    /// `super` outside a method has no [[HomeObject]]: an early SyntaxError in
    /// Node, and a fail-closed parser rejection here.
    #[test]
    fn super_outside_a_method_fails_closed_at_parser() {
        let err = run_err("function f() { return super.x; }\nf();\n");
        assert!(
            err.starts_with("parse:") && err.contains("'super' keyword unexpected here"),
            "super outside a method must be rejected fail-closed by the parser, got: {err}"
        );
    }

    /// Static methods install on the constructor's own properties (bd-9vouw.17:
    /// functions are property-bearing objects), so `C.s()` executes. This test
    /// previously pinned a fail-closed TypeError for the same source.
    #[test]
    fn static_method_access_executes() {
        let result = run_ok(concat!(
            "class TestClass { static staticMethod() { return \"static called\"; } }\n",
            "TestClass.staticMethod();\n",
        ));
        assert_eq!(result.value, Value::str("static called"));
    }

    /// Prototype/instance method dispatch executes end-to-end (bd-62un6).
    /// Previously failed closed: the class lowering attaches methods to
    /// `C.prototype` (read via `GetProperty` on the constructor function), but
    /// (1) `GetProperty` had no arm for function values and (2) the module-level
    /// completion register `r0` aliased the constructor's binding, so the
    /// method-attach `Pop` clobbered `C` with the last method. Both fixed:
    /// `fn.prototype` resolves to the prototype object instances inherit, and
    /// `r0` is reserved for completion so the binding survives.
    #[test]
    fn instance_method_dispatch_executes() {
        let result = run_ok(concat!(
            "class Greeter { greet() { return \"hi\"; } }\n",
            "var g = new Greeter();\n",
            "g.greet();\n",
        ));
        assert_eq!(
            result.value,
            Value::str("hi"),
            "instance-method dispatch should return the method's value"
        );
    }
}
