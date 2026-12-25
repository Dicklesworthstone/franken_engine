//! Bounded source recognition for named exports of callable CommonJS values.
//!
//! CommonJS has no export declarations. Recognize the common direct assignment
//! and literal data-descriptor forms before execution, including nested and
//! unreachable statements. Runtime own-key enumeration would both invent
//! exports from computed writes and expose a function's intrinsic properties.
//! `module.exports = require('…')` is recognized too: the callable it hands on
//! has the names found in the required file.
//! This is deliberately not a complete implementation of Node's source lexer:
//! aliases, `__exportStar` helpers and getter-only transpiler patterns are not
//! inferred.

use super::with_statement::{
    FunctionParts, Outcome, Walk, walk_expression, walk_function, walk_pattern, walk_statement,
};
use crate::ast::{AssignmentOperator, BindingPattern, Expression, ObjectPropertyKind, Statement};

/// The visitor borrows syntax: the runtime admits names before cloning them and
/// meters traversal without constructing a second unaccounted syntax graph.
pub(crate) enum CommonJsExportScan<'a> {
    Step,
    Name(&'a Expression),
    /// The request of a `module.exports = require('…')`.
    Reexport(&'a Expression),
    ReserveScratch(u64),
    ReleaseScratch(u64),
    AllocationFailure,
}

fn identifier(expression: &Expression, expected: &str) -> bool {
    matches!(expression, Expression::Identifier(name) if name == expected)
}

fn literal_key(expression: &Expression, expected: &str) -> bool {
    identifier(expression, expected)
        || matches!(expression, Expression::StringLiteral(name) if name.as_str() == Some(expected))
}

fn module_exports(expression: &Expression) -> bool {
    matches!(
        expression,
        Expression::Member { object, property, computed: false, .. }
            if identifier(object, "module") && identifier(property, "exports")
    )
}

fn exports_object(expression: &Expression) -> bool {
    identifier(expression, "exports") || module_exports(expression)
}

/// The request in `require('…')`, also when calls or member reads of the
/// result follow, as in Node's lexer.
fn required_request(mut expression: &Expression) -> Option<&Expression> {
    loop {
        expression = match expression {
            Expression::Member { object, .. } => object,
            Expression::Call {
                callee, arguments, ..
            } if identifier(callee, "require") => {
                return match arguments.as_slice() {
                    [request @ Expression::StringLiteral(_)] => Some(request),
                    _ => None,
                };
            }
            Expression::Call { callee, .. } => callee,
            _ => return None,
        };
    }
}

fn static_member_name(expression: &Expression) -> Option<&Expression> {
    match expression {
        Expression::Member {
            object,
            property,
            computed,
            ..
        } if exports_object(object)
            && matches!(
                (&**property, computed),
                (Expression::Identifier(_), false) | (Expression::StringLiteral(_), true)
            ) =>
        {
            Some(property)
        }
        _ => None,
    }
}

fn data_descriptor_name(expression: &Expression) -> Option<&Expression> {
    let Expression::Call {
        callee, arguments, ..
    } = expression
    else {
        return None;
    };
    if !matches!(
        &**callee,
        Expression::Member { object, property, computed: false, .. }
            if identifier(object, "Object") && identifier(property, "defineProperty")
    ) || arguments.len() != 3
        || !exports_object(&arguments[0])
        || !matches!(&arguments[1], Expression::StringLiteral(_))
    {
        return None;
    }
    let Expression::ObjectLiteral(properties) = &arguments[2] else {
        return None;
    };
    // The common lexer form permits an optional leading enumerable:true
    // followed by value. Descriptor defaults make the one-field form
    // non-enumerable; enumerability does not decide named export eligibility.
    let value = match properties.as_slice() {
        [value] => value,
        [enumerable, value]
            if !enumerable.computed
                && !enumerable.shorthand
                && enumerable.kind == ObjectPropertyKind::Data
                && literal_key(&enumerable.key, "enumerable")
                && matches!(enumerable.value, Expression::BooleanLiteral(true)) =>
        {
            value
        }
        _ => return None,
    };
    (!value.computed
        && !value.shorthand
        && value.kind == ObjectPropertyKind::Data
        && literal_key(&value.key, "value"))
    .then_some(&arguments[1])
}

/// The private zero-allocation stop error unwinds the shared walker's loops
/// immediately. The runtime retains and returns its original admission/work
/// refusal before inspecting this result, so the sentinel cannot reach a guest.
pub(crate) fn visit_commonjs_export_names(
    statements: &mut [Statement],
    visit: impl for<'a> FnMut(CommonJsExportScan<'a>) -> bool,
) -> Outcome {
    struct Visitor<F> {
        visit: F,
    }
    impl<F: for<'a> FnMut(CommonJsExportScan<'a>) -> bool> Visitor<F> {
        fn event(&mut self, event: CommonJsExportScan<'_>) -> Outcome {
            if (self.visit)(event) {
                Ok(())
            } else {
                Err(super::LoweringPipelineError::InvariantViolation {
                    detail: "CommonJS export scan admission stopped",
                })
            }
        }

        /// Keep the shared walker's nonrecursive left-spine traversal, but
        /// admit its pending-right stack and charge every traversed node.
        fn binary_expression(&mut self, expression: &mut Expression) -> Outcome {
            let mut right_nodes: Vec<&mut Expression> = Vec::new();
            let mut scratch_bytes = 0u64;
            let outcome = (|| {
                let mut current = expression;
                let mut first = true;
                while let Expression::Binary { left, right, .. } = current {
                    if !first {
                        self.event(CommonJsExportScan::Step)?;
                    }
                    first = false;
                    if right_nodes.len() == right_nodes.capacity() {
                        let capacity = right_nodes.capacity();
                        let next_capacity = capacity.max(4).saturating_mul(2);
                        let bytes = u64::try_from(next_capacity.saturating_sub(capacity))
                            .unwrap_or(u64::MAX)
                            .saturating_mul(std::mem::size_of::<&mut Expression>() as u64);
                        self.event(CommonJsExportScan::ReserveScratch(bytes))?;
                        scratch_bytes = scratch_bytes.saturating_add(bytes);
                        if right_nodes
                            .try_reserve_exact(next_capacity.saturating_sub(right_nodes.len()))
                            .is_err()
                        {
                            self.event(CommonJsExportScan::AllocationFailure)?;
                            return Err(super::LoweringPipelineError::InvariantViolation {
                                detail: "CommonJS export scan allocation stopped",
                            });
                        }
                    }
                    right_nodes.push(right.as_mut());
                    current = left.as_mut();
                }
                self.expression(current)?;
                while let Some(right) = right_nodes.pop() {
                    self.expression(right)?;
                }
                Ok(())
            })();
            drop(right_nodes);
            (self.visit)(CommonJsExportScan::ReleaseScratch(scratch_bytes));
            outcome
        }
    }

    impl<F: for<'a> FnMut(CommonJsExportScan<'a>) -> bool> Walk for Visitor<F> {
        fn statement(&mut self, statement: &mut Statement) -> Outcome {
            self.event(CommonJsExportScan::Step)?;
            walk_statement(self, statement)
        }

        fn block(&mut self, statements: &mut [Statement]) -> Outcome {
            self.event(CommonJsExportScan::Step)?;
            self.statements(statements)
        }

        fn function(&mut self, function: FunctionParts<'_>) -> Outcome {
            self.event(CommonJsExportScan::Step)?;
            walk_function(self, function)
        }

        fn pattern(&mut self, pattern: &mut BindingPattern) -> Outcome {
            self.event(CommonJsExportScan::Step)?;
            if let BindingPattern::ArrayPattern(elements) = pattern {
                for element in elements {
                    if let Some(element) = element {
                        self.pattern(element)?;
                    } else {
                        self.event(CommonJsExportScan::Step)?;
                    }
                }
                return Ok(());
            }
            walk_pattern(self, pattern)
        }

        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            self.event(CommonJsExportScan::Step)?;
            match expression {
                Expression::Binary { .. } => return self.binary_expression(expression),
                Expression::ArrayLiteral(elements) => {
                    for element in elements {
                        if let Some(element) = element {
                            self.expression(element)?;
                        } else {
                            self.event(CommonJsExportScan::Step)?;
                        }
                    }
                    return Ok(());
                }
                _ => {}
            }
            if let Expression::Assignment {
                operator: AssignmentOperator::Assign,
                left,
                right,
                ..
            } = &*expression
                && module_exports(left)
                && let Some(request) = required_request(right)
            {
                self.event(CommonJsExportScan::Reexport(request))?;
            }
            let name = match &*expression {
                Expression::Assignment {
                    operator: AssignmentOperator::Assign,
                    left,
                    ..
                } => static_member_name(left),
                expression => data_descriptor_name(expression),
            };
            if let Some(name) = name {
                self.event(CommonJsExportScan::Name(name))?;
            }
            walk_expression(self, expression)
        }
    }
    Visitor { visit }.statements(statements)
}
