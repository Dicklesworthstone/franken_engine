//! A base constructor that copies its argument to a fresh field, followed
//! by an ordinary nullary method of that instance. Resolve both real
//! closures and recheck all three shapes before projecting any trip.
use std::sync::Arc;

use super::super::super::all_static_registers;
use super::{
    FastOp, InterpreterCore, IpIcSlot, Ir3Module, ObjectId, Op, Projection, Series,
    ShapeDescriptor, Value,
};
use crate::baseline_interpreter::{
    MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES, MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES,
    register_file_slot_limit, shape_ic::PropertyWitnessWords,
};

const WIDTH: usize = 8;

#[derive(Clone, Copy)]
enum Slot {
    Empty,
    This,
    Initial,
    Constant(i32),
    Result,
}

struct Activation<'a> {
    function: u32,
    entry: usize,
    code: &'a [FastOp],
    width: usize,
    stack: u64,
}

impl<'a> Activation<'a> {
    fn resolve(
        core: &InterpreterCore,
        module: &Ir3Module,
        input: &Projection<'a>,
        id: u32,
        arity: u16,
    ) -> Option<Self> {
        let closure = core.closures.get(id as usize)?;
        let function = closure.function_index;
        let meta = input.program.fast_call_fn(function)?;
        let depth = closure.captured_env.len();
        let width = usize::from(meta.frame_size);
        if depth >= core.config.max_scope_depth as usize
            || meta.arity != arity
            || width > WIDTH.min(core.config.max_registers as usize)
        {
            return None;
        }
        let frames = if meta.scope_inert_leaf {
            1
        } else {
            1 + depth as u64 + core.scope_chain.depth() as u64
        };
        let entry = meta.entry as usize;
        let ops = input.program.fast_ops_slice();
        let end = module
            .function_table
            .get(function as usize + 1)
            .map_or(ops.len(), |f| f.entry as usize);
        Some(Self {
            function,
            entry,
            width,
            code: ops.get(entry..end)?,
            stack: MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES
                + frames * MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES,
        })
    }

    /// The new.target test always takes the forward edge. Check its
    /// target rather than assuming anything about the skipped error path.
    fn initializer(&self) -> Option<(usize, u64)> {
        let (start, guard) = match self.code {
            [target, branch, ..]
                if target.opcode == Op::LoadNewTarget
                    && target.dst != 0
                    && usize::from(target.dst) < self.width
                    && branch.opcode == Op::JumpIf
                    && branch.lhs == target.dst =>
            {
                let offset = usize::try_from(branch.payload)
                    .ok()?
                    .checked_sub(self.entry)?;
                if offset < 2 {
                    return None;
                }
                (offset, 1)
            }
            _ => (0, 0),
        };
        let [this, set, ret] = self.code.get(start..)? else {
            return None;
        };
        if this.opcode != Op::LoadThis
            || this.dst == 0
            || usize::from(this.dst) >= self.width
            || set.opcode != Op::SetPropertyStatic
            || set.dst != this.dst
            || set.rhs != 0
            || ret.opcode != Op::ReturnUndefined
        {
            return None;
        }
        Some((self.entry + start + 1, guard))
    }
}

pub(super) struct Instance {
    pub(super) constructor: u32,
    pub(super) prototype: ObjectId,
    pub(super) lookup: usize,
    pub(super) witness: PropertyWitnessWords,
    pub(super) reads: usize,
    pub(super) initial: Series,
    pub(super) result: Series,
    pub(super) stored: bool,
    pub(super) constant: i32,
    pub(super) cost: (u64, u64, u64),
    pub(super) end: usize,
    pub(super) stack: u64,
    operation: Option<Op>,
    method: u32,
    register: usize,
    slots: [Slot; WIDTH],
}

impl Instance {
    pub(super) fn prepare(
        core: &InterpreterCore,
        module: &Ir3Module,
        input: &Projection<'_>,
        body: &[FastOp],
        alloc: usize,
    ) -> Option<(Arc<ShapeDescriptor>, Self)> {
        let mask = core.special_closure_meta_mask(module);
        let new = body[alloc];
        let Value::Closure(ctor) = *input.registers.get(usize::from(new.lhs))? else {
            return None;
        };
        if new.payload != 1
            || input.written & (1 << new.lhs) != 0
            || core.profiling_data.is_some()
            || !core.inline_callback_start_probes.is_empty()
            || core.call_stack.super_label_winner().is_some()
            || core.effective_call_depth() >= core.config.max_call_depth
            || (mask != 0 && core.closure_has_special_call_meta(module, ctor, mask))
        {
            return None;
        }
        let init = Activation::resolve(core, module, input, ctor, 1)?;
        let site = core.cached_constructor(input.caches.get(alloc)?, Some(ctor), init.function)?;
        let prototype = site.prototype;
        let (store_ip, guard) = init.initializer()?;
        let IpIcSlot::PropAdd {
            from_shape_id,
            receiver_proto,
            proto_shape_id,
            object_proto_id,
            object_proto_shape_id,
            key,
            steps,
            to_shape_id,
            to_slot: 0,
            entry_base_bytes: 8,
        } = input.ic_table.slots.get(store_ip)?
        else {
            return None;
        };
        let field_index = input.program.fast_ops_slice().get(store_ip)?.payload as usize;
        let shape = core.shape_table.descriptor(*to_shape_id)?;
        if *from_shape_id != site.instance_shape_id
            || *receiver_proto != Some(prototype)
            || *proto_shape_id != site.proto_shape_id
            || *object_proto_id != core.builtin_prototypes.get("Object").copied()
            || object_proto_id.is_some_and(|id| {
                core.heap.value.slot_shape_id(id.0 as usize) != Some(*object_proto_shape_id)
            })
            || module.constant_pool.get(field_index)?.as_str()? != key.as_str()
            || shape.len() != 1
            || shape.key_at(0)? != key.as_str()
            || core.shape_table.meta(*to_shape_id)?.data_slot(key.as_str()) != Some((0, true))
        {
            return None;
        }

        let lookup = body
            .iter()
            .position(|op| op.opcode == Op::GetPropertyStatic)?;
        let get = body[lookup];
        let call = body.get(lookup + 1)?;
        let IpIcSlot::ProtoMethod(ic) = input.caches.get(lookup)? else {
            return None;
        };
        let method_key = module.constant_pool.get(get.payload as usize)?;
        let slot = ic.proto_slot?;
        if lookup <= alloc
            || call.opcode != Op::CallMethod
            || call.rhs != get.dst
            || call.lhs != get.lhs
            || call.payload > core.register_width.min(core.config.max_registers as usize) as u64
            || body[lookup + 1..].iter().any(|op| op.dst == get.dst)
            || ic.receiver_shape_id != shape.id
            || ic.receiver_proto != Some(prototype)
            || ic.proto_id != Some(prototype)
            || ic.proto_shape_id != site.proto_shape_id
            || ic.key != *method_key
            || method_key.as_str()? == key.as_str()
            || core
                .shape_table
                .meta(site.proto_shape_id)?
                .data_slot(method_key.as_str()?)?
                .0
                != slot
        {
            return None;
        }
        // A prototype value can be replaced without changing its shape.
        let owner = core.heap.value.get(prototype.0 as usize)?;
        let Value::Closure(method) = *owner.properties.get_ordinary_slot(slot)? else {
            return None;
        };
        let receiver = ObjectId(u32::try_from(core.heap.value.len()).ok()?);
        if mask != 0
            && core
                .resolve_closure_method_cold(module, method, mask, receiver)?
                .this_object
                != Some(receiver)
        {
            return None;
        }
        let fun = Activation::resolve(core, module, input, method, 0)?;
        let base = core.register_base.checked_add(core.register_width)?;
        let max_regs = core.config.max_registers as usize;
        let physical = base.checked_add(max_regs)?;
        let end = base.checked_add(fun.width)?;
        if physical > register_file_slot_limit(core.config.max_call_depth, max_regs)
            || physical > core.registers.len().min(core.register_labels.len())
            || input.dirty_end > end
            || !all_static_registers(&core.registers.value[base..base + init.width.max(fun.width)])
        {
            return None;
        }
        let mut plan = Self {
            constructor: init.function,
            prototype,
            lookup,
            witness: PropertyWitnessWords::for_string_at_depth_mode(
                core.config.witness_mode,
                method_key.as_str()?,
                prototype,
                1,
            ),
            reads: 0,
            initial: Series::default(),
            result: Series::default(),
            stored: false,
            constant: 0,
            cost: (0, 0, 0),
            end,
            stack: init.stack.max(fun.stack),
            operation: None,
            method,
            register: usize::from(get.dst),
            slots: [Slot::Empty; WIDTH],
        };
        plan.interpret(&fun, module, key.as_str())?;
        // Each entry clears the callee window, each return writes the
        // caller. Construction also allocates, sets the constructor and
        // copies the argument. Each field store costs two epoch advances.
        let len = fun.code.len() as u64;
        let stores = u64::from(plan.stored);
        plan.cost = (
            3 + 2 * guard + len,
            3 + u64::from(*steps) + 4 * stores,
            7 + guard + len + stores,
        );
        Some((Arc::clone(shape), plan))
    }
    /// Interpret only one optional translation of a signed integer.
    /// No other read, branch, dynamic dispatch or coercion is elided.
    fn interpret(&mut self, fun: &Activation<'_>, module: &Ir3Module, field: &str) -> Option<()> {
        let [body @ .., ret] = fun.code else {
            return None;
        };
        if ret.opcode != Op::Return || body.len() > 16 || usize::from(ret.lhs) >= fun.width {
            return None;
        }
        let slots = &mut self.slots[..fun.width];
        for op in body {
            let lhs = *slots.get(usize::from(op.lhs))?;
            let rhs = *slots.get(usize::from(op.rhs))?;
            let dst = slots.get_mut(usize::from(op.dst))?;
            *dst = match op.opcode {
                Op::LoadThis => Slot::This,
                Op::LoadInt => Slot::Constant(i32::try_from(op.payload as i64).ok()?),
                Op::Move if !matches!(lhs, Slot::Empty) => lhs,
                Op::GetPropertyStatic
                    if matches!(lhs, Slot::This)
                        && module.constant_pool.get(op.payload as usize)?.as_str()? == field =>
                {
                    self.reads += 1;
                    if self.stored {
                        Slot::Result
                    } else {
                        Slot::Initial
                    }
                }
                Op::Add | Op::Sub if self.operation.is_none() && matches!(lhs, Slot::Initial) => {
                    let Slot::Constant(c) = rhs else { return None };
                    self.constant = c;
                    self.operation = Some(op.opcode);
                    Slot::Result
                }
                Op::SetPropertyStatic
                    if !self.stored
                        && matches!(*dst, Slot::This)
                        && matches!(rhs, Slot::Result)
                        && module.constant_pool.get(op.payload as usize)?.as_str()? == field =>
                {
                    self.stored = true;
                    continue;
                }
                _ => return None,
            };
        }
        match (slots[usize::from(ret.lhs)], self.operation) {
            (Slot::Result, Some(_)) | (Slot::Initial, None) => Some(()),
            _ => None,
        }
    }

    pub(super) fn inline(&mut self, dst: u16, source: u16) -> Option<FastOp> {
        if let Some(op) = self.operation {
            self.result = self.initial.combine(
                op,
                Series {
                    first: i64::from(self.constant),
                    slope: 0,
                },
            )?;
            Some(FastOp::new(op, 0, dst, source, source + 1, 0))
        } else {
            self.result = self.initial;
            Some(super::copy(dst, source))
        }
    }

    pub(super) fn publish(
        self,
        core: &mut InterpreterCore,
        output: &mut [Value],
        last: u64,
        id: ObjectId,
    ) {
        output[self.register] = Value::Closure(self.method);
        let base = core.register_base + core.register_width;
        for (reg, slot) in core.registers.value[base..self.end]
            .iter_mut()
            .zip(self.slots)
        {
            *reg = match slot {
                Slot::Empty => Value::Undefined,
                Slot::This => Value::Object(id),
                Slot::Constant(c) => Value::Int(i64::from(c)),
                Slot::Initial => Value::Int(self.initial.at(last)),
                Slot::Result => Value::Int(self.result.at(last)),
            };
        }
    }
}
