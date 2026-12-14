//! Explicit resource management in IR1. Open a hidden stack only when
//! control reaches the first resource declaration in a statement list.
//! An initializer runs in the original lexical environment. Register its
//! disposal method before initializing the binding (including named
//! evaluation) so a symbol getter sees the temporal dead zone.
use super::*;

pub(super) struct ResourceRegion {
    stack: BindingId,
    enclosing: Option<BindingId>,
    asynchronous: bool,
    catch: u32,
    finally: u32,
    jumps: Vec<(u32, u32)>,
    pub(super) flow: ControlFlowTargets,
    pub(super) labels: LabelContext,
}

fn host(ops: &mut Vec<Ir1Op>, capability: &str, arg_count: u32) {
    ops.push(Ir1Op::HostCall {
        capability: capability.into(),
        arg_count,
    });
}

pub(super) fn register(ops: &mut Vec<Ir1Op>, stack: BindingId, kind: VariableDeclarationKind) {
    ops.push(Ir1Op::LoadBinding { binding_id: stack });
    host(
        ops,
        if kind == VariableDeclarationKind::AwaitUsing {
            "builtin:AddAsyncDisposableResource"
        } else {
            "builtin:AddDisposableResource"
        },
        2,
    );
}

impl BranchLowerCtx<'_> {
    pub(super) fn open_disposal_scope(&mut self) -> Result<BindingId, LoweringPipelineError> {
        let stack = alloc_internal_binding(
            self.bindings,
            self.binding_lookup,
            self.binding_index,
            self.scope_id,
            "disposables",
        )?;
        host(self.ops, "builtin:OpenDisposableScope", 0);
        self.ops.push(Ir1Op::StoreBinding { binding_id: stack });
        self.ops.push(Ir1Op::Discard);
        Ok(stack)
    }

    pub(super) fn protect_resources(
        &mut self,
        stack: BindingId,
        kind: VariableDeclarationKind,
        flow: ControlFlowTargets,
        labels: &LabelContext,
    ) -> ResourceRegion {
        let mut jumps = Vec::new();
        // Direct jumps bypass the exception machinery. Forward only
        // destinations outside this scope. Loops nested inside install
        // their own local targets and leave this stack untouched.
        let mut via = |target| alloc_finally_forwarder(&mut jumps, target, self.label_counter);
        let flow = ControlFlowTargets {
            break_label: via(flow.break_label),
            continue_label: via(flow.continue_label),
        };
        for frame in &labels.frames {
            via(Some(frame.break_target));
            via(frame.continue_target);
        }
        let labels = labels.remap_abrupt_targets(&jumps, &jumps);
        let catch = alloc_label(self.label_counter);
        let finally = alloc_label(self.label_counter);
        self.ops.push(Ir1Op::BeginTry {
            catch_label: catch,
            finally_label: Some(finally),
        });
        ResourceRegion {
            stack,
            enclosing: self.bindings.resource_scope.replace(stack),
            asynchronous: kind == VariableDeclarationKind::AwaitUsing,
            catch,
            finally,
            jumps,
            flow,
            labels,
        }
    }

    pub(super) fn start_resources(
        &mut self,
        region: &mut Option<ResourceRegion>,
        kind: VariableDeclarationKind,
        flow: ControlFlowTargets,
        labels: &LabelContext,
    ) -> Result<(), LoweringPipelineError> {
        if let Some(region) = region {
            region.asynchronous |= kind == VariableDeclarationKind::AwaitUsing;
        } else {
            let stack = self.open_disposal_scope()?;
            *region = Some(self.protect_resources(stack, kind, flow, labels));
        }
        Ok(())
    }

    pub(super) fn lower_scoped_body(
        &mut self,
        statements: &[Statement],
        flow: ControlFlowTargets,
        labels: &LabelContext,
    ) -> Result<(), LoweringPipelineError> {
        let mut resources = None;
        for statement in hoisted_statement_order(statements) {
            if let Statement::VariableDeclaration(decl) = statement
                && decl.kind.is_resource()
            {
                self.start_resources(&mut resources, decl.kind, flow, labels)?;
            }
            let (inner, ctx) = resources
                .as_ref()
                .map_or((flow, labels), |r| (r.flow, &r.labels));
            lower_statement_to_ir1_with_flow(
                statement,
                self.ops,
                self.bindings,
                self.binding_lookup,
                self.binding_index,
                self.scope_id,
                self.label_counter,
                self.span_table,
                inner,
                ctx,
            )?;
        }
        if let Some(resources) = resources {
            resources.finish(self.ops, self.bindings, self.label_counter);
        }
        Ok(())
    }

    pub(super) fn lower_function_body(
        &mut self,
        statements: &[Statement],
    ) -> Result<(), LoweringPipelineError> {
        self.lower_scoped_body(
            statements,
            ControlFlowTargets::default(),
            &LabelContext::default(),
        )
    }
}

impl ResourceRegion {
    fn call(&self, ops: &mut Vec<Ir1Op>, name: &str, count: u32) {
        ops.push(Ir1Op::LoadBinding {
            binding_id: self.stack,
        });
        host(ops, name, count);
    }

    // EnterCatch supplies the thrown operand. Preserve even undefined.
    fn record_throw(&self, ops: &mut Vec<Ir1Op>) {
        self.call(ops, "builtin:DisposalThrow", 2);
        ops.push(Ir1Op::Discard);
    }

    fn drain(&self, ops: &mut Vec<Ir1Op>, counter: &mut u32) {
        if !self.asynchronous {
            self.call(ops, "builtin:DisposeResources", 1);
            ops.push(Ir1Op::Discard);
            return;
        }
        // Await in the owner frame. Promise-wrapping the entire scope
        // would insert an extra turn even when no await is executed.
        let step = alloc_label(counter);
        let rejected = alloc_label(counter);
        let done = alloc_label(counter);
        ops.push(Ir1Op::Label { id: step });
        self.call(ops, "builtin:DisposeResources", 1);
        ops.push(Ir1Op::JumpIfFalsyConsume { label_id: done });
        ops.push(Ir1Op::BeginTry {
            catch_label: rejected,
            finally_label: None,
        });
        self.call(ops, "builtin:TakeDisposalAwaitable", 1);
        ops.push(Ir1Op::Await);
        ops.push(Ir1Op::Discard);
        ops.push(Ir1Op::EndTry);
        ops.push(Ir1Op::Jump { label_id: step });
        ops.push(Ir1Op::Label { id: rejected });
        self.record_throw(ops);
        ops.push(Ir1Op::Jump { label_id: step });
        ops.push(Ir1Op::Label { id: done });
    }

    pub(super) fn finish(
        self,
        ops: &mut Vec<Ir1Op>,
        bindings: &mut LoweringBindings,
        counter: &mut u32,
    ) {
        bindings.resource_scope = self.enclosing;
        if !self.jumps.is_empty() {
            let normal = alloc_label(counter);
            ops.push(Ir1Op::Jump { label_id: normal });
            for &(id, target) in &self.jumps {
                ops.push(Ir1Op::Label { id });
                ops.push(Ir1Op::EndTry);
                self.drain(ops, counter);
                ops.push(Ir1Op::Jump { label_id: target });
            }
            ops.push(Ir1Op::Label { id: normal });
        }
        ops.push(Ir1Op::EndTry);
        ops.push(Ir1Op::Jump {
            label_id: self.finally,
        });
        ops.push(Ir1Op::Label { id: self.catch });
        self.record_throw(ops);
        ops.push(Ir1Op::Label { id: self.finally });
        ops.push(Ir1Op::EnterFinally);
        self.drain(ops, counter);
        ops.push(Ir1Op::EndFinally);
    }
}
