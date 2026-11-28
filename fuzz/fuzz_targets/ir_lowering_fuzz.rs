#![forbid(unsafe_code)]
#![no_main]

use frankenengine_engine::ast::{
    BinaryOperator, BindingPattern, BlockStatement, Expression, ExpressionStatement, IfStatement,
    ParseGoal, ReturnStatement, SourceSpan, Statement, SyntaxTree, VariableDeclaration,
    VariableDeclarationKind, VariableDeclarator,
};
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir1, lower_ir0_to_ir3};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 4 * 1024;
const MAX_STATEMENTS: usize = 32;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES {
        return;
    }

    let goal = parse_goal(data);
    let tree = synthetic_syntax_tree(data, goal);
    let ir0 = Ir0Module::from_syntax_tree(tree, "fuzz-source");

    // Test IR0 to IR1 lowering (most fundamental transformation)
    let _ = lower_ir0_to_ir1(&ir0);

    // Test with lowering context for full pipeline
    let context = LoweringContext::new("fuzz-trace", "fuzz-decision", "fuzz-policy");

    let _ = lower_ir0_to_ir3(&ir0, &context);
});

fn empty_span() -> SourceSpan {
    SourceSpan::new(0, 0, 1, 1, 1, 1)
}

fn expr_stmt(expression: Expression) -> Statement {
    Statement::Expression(ExpressionStatement {
        expression,
        span: empty_span(),
    })
}

fn parse_goal(data: &[u8]) -> ParseGoal {
    if byte(data, 0) & 1 == 0 {
        ParseGoal::Script
    } else {
        ParseGoal::Module
    }
}

fn synthetic_syntax_tree(data: &[u8], goal: ParseGoal) -> SyntaxTree {
    let mut statements = Vec::new();

    for (index, chunk) in data[1..].chunks(4).take(MAX_STATEMENTS).enumerate() {
        let opcode = chunk.first().copied().unwrap_or(0);
        let statement = synthetic_statement(opcode, index);
        statements.push(statement);
    }

    // Always include at least one statement to avoid EmptyIr0Body error
    if statements.is_empty() {
        statements.push(expr_stmt(Expression::NumericLiteral(42)));
    }

    SyntaxTree {
        goal,
        body: statements,
        span: empty_span(),
    }
}

fn synthetic_statement(opcode: u8, index: usize) -> Statement {
    match opcode % 12 {
        0 => expr_stmt(Expression::NumericLiteral(index as i64)),
        1 => expr_stmt(Expression::StringLiteral(format!("str_{index}").into())),
        2 => expr_stmt(Expression::BooleanLiteral(index.is_multiple_of(2))),
        3 => expr_stmt(Expression::NullLiteral),
        4 => expr_stmt(Expression::UndefinedLiteral),
        5 => Statement::VariableDeclaration(VariableDeclaration {
            declarations: vec![variable_declarator(index)],
            kind: VariableDeclarationKind::Let,
            span: empty_span(),
        }),
        6 => Statement::VariableDeclaration(VariableDeclaration {
            declarations: vec![variable_declarator(index)],
            kind: VariableDeclarationKind::Const,
            span: empty_span(),
        }),
        7 => Statement::VariableDeclaration(VariableDeclaration {
            declarations: vec![variable_declarator(index)],
            kind: VariableDeclarationKind::Var,
            span: empty_span(),
        }),
        8 => expr_stmt(binary_expression(index)),
        9 => Statement::Block(BlockStatement {
            body: vec![expr_stmt(Expression::NumericLiteral(index as i64))],
            span: empty_span(),
        }),
        10 => Statement::If(IfStatement {
            condition: Expression::BooleanLiteral(true),
            consequent: Box::new(expr_stmt(Expression::NumericLiteral(1))),
            alternate: Some(Box::new(expr_stmt(Expression::NumericLiteral(0)))),
            span: empty_span(),
        }),
        _ => Statement::Return(ReturnStatement {
            argument: Some(Expression::NumericLiteral(index as i64)),
            span: empty_span(),
        }),
    }
}

fn variable_declarator(index: usize) -> VariableDeclarator {
    VariableDeclarator {
        pattern: BindingPattern::Identifier(format!("v{index}")),
        initializer: Some(Expression::NumericLiteral(index as i64)),
        span: empty_span(),
    }
}

fn binary_expression(index: usize) -> Expression {
    Expression::Binary {
        operator: match index % 4 {
            0 => BinaryOperator::Add,
            1 => BinaryOperator::Subtract,
            2 => BinaryOperator::Multiply,
            _ => BinaryOperator::Divide,
        },
        left: Box::new(Expression::NumericLiteral(index as i64)),
        right: Box::new(Expression::NumericLiteral((index + 1) as i64)),
    }
}

fn byte(data: &[u8], index: usize) -> u8 {
    if data.is_empty() {
        return 0;
    }
    data[index % data.len()]
}