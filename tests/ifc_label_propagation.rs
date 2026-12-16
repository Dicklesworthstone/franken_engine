//! Exercise the public IR3 interpreter with labeled source registers.
//! A forgotten propagation step in dispatch must be visible both in the
//! destination register and at the caller's completion boundary.

#![forbid(unsafe_code)]

use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir3Instruction as I, Ir3Module};

fn interpreters() -> impl Iterator<Item = InterpreterCore> {
    [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ]
    .into_iter()
    .map(|mut config| {
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "labeled-completion")
    })
}

fn check(inputs: &[(Value, Label)], operation: impl Fn(u32) -> I, value: Value, label: Label) {
    // Use a fresh destination and then overwrite each operand in turn.
    // In-place operations must read both original labels before writing.
    for dst in 0..=u32::try_from(inputs.len()).unwrap() {
        let instruction = operation(dst);
        let mut program = Ir3Module::new(
            ContentHash::compute(format!("{instruction:?}").as_bytes()),
            "labeled-completion",
        );
        program.instructions = vec![instruction, I::Return { value: dst }];
        for mut core in interpreters() {
            for (reg, (input, source)) in inputs.iter().enumerate() {
                let reg = u32::try_from(reg).unwrap();
                core.seed_register(reg, input.clone()).unwrap();
                core.set_register_label(reg, source.clone()).unwrap();
            }
            let result = core.execute(&program).unwrap();
            let op = &program.instructions[0];
            assert_eq!(result.value, value, "{op:?} with {inputs:?}");
            assert_eq!(
                core.get_register_label(dst).unwrap(),
                &label,
                "{op:?} with {inputs:?}"
            );
            assert_eq!(result.completion_label, label, "{op:?} with {inputs:?}");
        }
    }
}

#[test]
fn test_binary_arithmetic_label_propagation() {
    check(
        &[
            (Value::Int(10), Label::Public),
            (Value::Int(20), Label::Confidential),
        ],
        |dst| I::Add {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(30),
        Label::Confidential,
    );
}

#[test]
fn test_arithmetic_operations_label_join() {
    let inputs = [
        (Value::Int(15), Label::Secret),
        (Value::Int(3), Label::Internal),
    ];
    check(
        &inputs,
        |dst| I::Add {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(18),
        Label::Secret,
    );
    check(
        &inputs,
        |dst| I::Sub {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(12),
        Label::Secret,
    );
    check(
        &inputs,
        |dst| I::Mul {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(45),
        Label::Secret,
    );
    check(
        &inputs,
        |dst| I::Div {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(5),
        Label::Secret,
    );
}

#[test]
fn test_comparison_operations_label_propagation() {
    let inputs = [
        (Value::Int(42), Label::TopSecret),
        (Value::Int(42), Label::Public),
    ];
    check(
        &inputs,
        |dst| I::Eq {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Bool(true),
        Label::TopSecret,
    );
    check(
        &inputs,
        |dst| I::Lt {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Bool(false),
        Label::TopSecret,
    );
}

#[test]
fn test_unary_operations_label_preservation() {
    let inputs = [(Value::Int(-10), Label::Internal)];
    check(
        &inputs,
        |dst| I::UnaryNeg { dst, src: 0 },
        Value::Int(10),
        Label::Internal,
    );
    check(
        &inputs,
        |dst| I::UnaryPlus { dst, src: 0 },
        Value::Int(-10),
        Label::Internal,
    );
}

#[test]
fn test_logical_operations_label_propagation() {
    let inputs = [
        (Value::Bool(true), Label::Confidential),
        (Value::Bool(false), Label::Secret),
    ];
    check(
        &inputs,
        |dst| I::BitAnd {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(0),
        Label::Secret,
    );
    check(
        &inputs,
        |dst| I::BitOr {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(1),
        Label::Secret,
    );
    check(
        &inputs[..1],
        |dst| I::LogicalNot { dst, src: 0 },
        Value::Bool(false),
        Label::Confidential,
    );
}

#[test]
fn test_move_operation_label_propagation() {
    check(
        &[(Value::str("sensitive"), Label::Secret)],
        |dst| I::Move { dst, src: 0 },
        Value::str("sensitive"),
        Label::Secret,
    );
}

#[test]
fn test_typeof_and_void_operations_label_propagation() {
    let inputs = [(Value::Int(123), Label::Internal)];
    check(
        &inputs,
        |dst| I::TypeOf { dst, src: 0 },
        Value::str("number"),
        Label::Internal,
    );
    check(
        &inputs,
        |dst| I::Void { dst, src: 0 },
        Value::Undefined,
        Label::Internal,
    );
}

#[test]
fn test_bitwise_operations_label_propagation() {
    let word = (Value::Int(12), Label::TopSecret);
    check(
        &[(Value::Int(10), Label::Public), word.clone()],
        |dst| I::BitXor {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(6),
        Label::TopSecret,
    );
    let inputs = [word, (Value::Int(2), Label::Public)];
    check(
        &inputs,
        |dst| I::Shl {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(48),
        Label::TopSecret,
    );
    check(
        &inputs,
        |dst| I::Shr {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(3),
        Label::TopSecret,
    );
}

#[test]
fn test_label_lattice_ordering() {
    // The expected ordering is independent of the runtime's join implementation.
    let levels = [
        Label::Public,
        Label::Internal,
        Label::Confidential,
        Label::Secret,
        Label::TopSecret,
    ];
    for (i, left) in levels.iter().enumerate() {
        for (j, right) in levels.iter().enumerate() {
            let item = i64::try_from(i * levels.len() + j).unwrap();
            check(
                &[
                    (Value::Int(item), left.clone()),
                    (Value::Int(item + 100), right.clone()),
                ],
                |dst| I::Add {
                    dst,
                    lhs: 0,
                    rhs: 1,
                },
                Value::Int(item * 2 + 100),
                levels[i.max(j)].clone(),
            );
        }
    }
}

#[test]
fn test_modulo_and_exponentiation_label_propagation() {
    let amount = (Value::Int(17), Label::Confidential);
    check(
        &[amount.clone(), (Value::Int(5), Label::Internal)],
        |dst| I::Mod {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(2),
        Label::Confidential,
    );
    check(
        &[amount, (Value::Int(2), Label::Secret)],
        |dst| I::Exp {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(289),
        Label::Secret,
    );
}

#[test]
fn test_taint_propagation_attack_scenario() {
    let inputs = [
        (Value::Int(1), Label::Public),
        (Value::Int(42), Label::Secret),
    ];
    check(
        &inputs,
        |dst| I::Add {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Int(43),
        Label::Secret,
    );
    check(
        &inputs,
        |dst| I::Lt {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::Bool(true),
        Label::Secret,
    );

    // Both arms write public literals. Only the comparison controls which
    // value reaches the return after reconvergence.
    for (threshold, expected) in [(0, 3), (42, 7)] {
        let mut program = Ir3Module::new(ContentHash::compute(b"threshold"), "threshold");
        program.instructions = vec![
            I::Lt {
                dst: 1,
                lhs: 0,
                rhs: 1,
            },
            I::JumpIf { cond: 1, target: 4 },
            I::LoadInt { dst: 2, value: 3 },
            I::Jump { target: 5 },
            I::LoadInt { dst: 2, value: 7 },
            I::Return { value: 2 },
        ];
        for mut core in interpreters() {
            core.seed_register(0, Value::Int(1)).unwrap();
            core.seed_register(1, Value::Int(threshold)).unwrap();
            core.set_register_label(1, Label::Secret).unwrap();
            let result = core.execute(&program).unwrap();
            assert_eq!(result.value, Value::Int(expected));
            assert_eq!(core.get_register_label(2).unwrap(), &Label::Secret);
            assert_eq!(result.completion_label, Label::Secret);
        }
    }
}

#[test]
fn test_label_initialization() {
    for core in interpreters() {
        for reg in 0..10 {
            assert_eq!(core.get_register_label(reg).unwrap(), &Label::Public);
        }
    }
}

#[test]
fn test_string_concatenation_label_propagation() {
    check(
        &[
            (Value::str("public"), Label::Public),
            (Value::str("confidential"), Label::Confidential),
        ],
        |dst| I::Add {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::str("publicconfidential"),
        Label::Confidential,
    );
}

#[test]
fn test_mixed_type_operations_label_propagation() {
    check(
        &[
            (Value::Int(42), Label::Internal),
            (Value::str("42"), Label::Secret),
        ],
        |dst| I::Add {
            dst,
            lhs: 0,
            rhs: 1,
        },
        Value::str("4242"),
        Label::Secret,
    );
}
