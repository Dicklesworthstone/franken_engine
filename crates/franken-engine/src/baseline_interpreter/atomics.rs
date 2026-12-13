//! ES2020 24.4 Atomics for a single agent (bd-9vouw.245).
//!
//! `Atomics` was not defined: about 125 Node-passing Test262 tests failed
//! with "Atomics is not defined", and code that sleeps with
//! `Atomics.wait(int32, 0, 0, ms)` (atomic-sleep, under pino's sonic-boom)
//! fell back to busy-waiting.
//!
//! One agent runs, so every operation is a plain read-modify-write of the
//! element, through the typed array element encoders, which wrap a value as
//! a store does. `wait` on a shared Int32Array or BigInt64Array answers
//! "not-equal" when the element differs. Otherwise nothing can notify it:
//! a finite timeout advances the deterministic clock by that many
//! milliseconds and answers "timed-out" (Node blocks that long), and an
//! infinite one is refused with a TypeError instead of waiting forever.
//! `notify` wakes `Atomics.waitAsync` waiters (bd-9vouw.286); a
//! synchronous `wait` never leaves one behind.
//!
//! `waitAsync` (ES2024 25.4.14) answers `{ async: false, value:
//! "not-equal" }` or, for a zero timeout, `"timed-out"`; otherwise it
//! records a waiter and answers `{ async: true, value: promise }`. The
//! promise fulfills with "ok" when `notify` reaches the waiter (in FIFO
//! order per buffer byte index) and with "timed-out" when a finite timeout
//! passes on the deterministic clock. As in Node, a waiter's timeout does
//! not keep the event loop alive.
//!
//! No-claim: other agents ($262.agent) do not exist, so only this agent's
//! own `notify` calls wake its waiters.

use super::*;

#[cfg(test)]
mod tests;

/// Node 22 order, with Node 24 and 26's additional method last.
pub(super) const ATOMICS_METHODS: [&str; 14] = [
    "load",
    "store",
    "add",
    "sub",
    "and",
    "or",
    "xor",
    "exchange",
    "compareExchange",
    "isLockFree",
    "wait",
    "waitAsync",
    "notify",
    "pause",
];

/// The memory charged for one recorded `waitAsync` waiter.
const ATOMICS_WAITER_BYTES: u64 = 64;

/// The longest timer a `waitAsync` timeout schedules (about 285,000
/// years), so the deadline cannot overflow the clock.
const ATOMICS_MAX_TIMEOUT_MS: u64 = 1 << 53;

/// A pending `Atomics.waitAsync` waiter (ES2024 25.4.3.14 DoWait, async
/// mode): the shared buffer and byte index it waits on, its promise, and
/// the timer of a finite timeout.
#[derive(Debug, Clone)]
pub(super) struct AtomicsAsyncWaiter {
    pub(super) buffer: ObjectId,
    byte_index: usize,
    pub(super) promise: crate::promise_model::PromiseHandle,
    timer_id: Option<u32>,
}

impl BuiltinFunction {
    /// The `Atomics` member `name`.
    pub(super) fn atomics_method(name: &str) -> Option<Self> {
        ATOMICS_METHODS.contains(&name).then(|| Self {
            kind: BuiltinFunctionKind::AtomicsMethod,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: None,
        })
    }
}

impl InterpreterCore {
    /// The `Atomics` namespace object: non-enumerable methods and an
    /// @@toStringTag of "Atomics" (writable false, configurable true).
    pub(super) fn alloc_atomics_global(&mut self) -> Result<ObjectId, InterpreterError> {
        let members: Vec<(&str, Value)> = ATOMICS_METHODS
            .iter()
            .filter(|&&name| name != "pause" || self.config.node_builtins.has_atomics_pause())
            .filter_map(|name| {
                BuiltinFunction::atomics_method(name)
                    .map(|method| (*name, Value::BuiltinFunction(method)))
            })
            .collect();
        let atomics = self.alloc_object_with_properties(&members)?;
        self.mark_builtin_members_non_enumerable(atomics)?;
        self.set_namespace_tag(atomics, "Atomics")?;
        Ok(atomics)
    }

    /// An `Atomics` method call.
    pub(super) fn atomics_method_call(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let method = builtin.module_specifier.0.as_deref().unwrap_or_default();
        let mut observed_label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed_label = observed_label.join(exec_ctx);
        }
        if method == "pause" {
            // Node 24/26 and Bun accept an omitted hint, undefined or an
            // integral Number, without invoking any coercion hooks. A single
            // bounded processor hint never schedules work, waits on memory
            // or advances the deterministic clock.
            if observed_label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(observed_label))?;
            }
            match self.builtin_arg(args, 0)? {
                None | Some(Value::Undefined | Value::Int(_)) => {}
                Some(Value::Float(value)) if value.inner().fract() == 0.0 => {}
                Some(other) => {
                    return Err(InterpreterError::TypeError {
                        expected: "an integer Number or undefined for Atomics.pause".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            }
            std::hint::spin_loop();
            return Ok(Value::Undefined);
        }
        if method == "isLockFree" {
            // V8 reports 1, 2, 4 and 8 byte accesses as lock-free.
            self.clear_pending_hostcall_result_label();
            let size = self.atomics_integer_arg(module, args, 0)?;
            if let Some(coerce_label) = self.take_pending_hostcall_result_label() {
                observed_label = observed_label.join(&coerce_label);
            }
            if observed_label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(observed_label))?;
            }
            return Ok(Value::Bool(matches!(size, 1.0 | 2.0 | 4.0 | 8.0)));
        }
        let waitable = matches!(method, "wait" | "waitAsync" | "notify");
        let (view, shared) = self.atomics_typed_array(args, waitable)?;
        if matches!(method, "wait" | "waitAsync") && !shared {
            return Err(InterpreterError::TypeError {
                expected: format!("a shared typed array for Atomics.{method}"),
                got: format!(
                    "[object {}] is not a shared typed array.",
                    view.kind.type_name()
                ),
            });
        }
        self.clear_pending_hostcall_result_label();
        let index = self.atomics_index(module, args, &view)?;
        if let Some(index_label) = self.take_pending_hostcall_result_label() {
            observed_label = observed_label.join(&index_label);
        }
        let result =
            self.atomics_operation(module, method, args, &view, index, &mut observed_label)?;
        // IFC, after any guest conversion code has run: a write joins every
        // argument, coercion, and active-branch label into the bytes, and an
        // answer read from (or compared against) the element carries the
        // bytes' label, as the typed array element paths do.
        if !matches!(method, "load" | "wait" | "waitAsync" | "notify")
            && observed_label != Label::Public
        {
            self.join_binary_storage_label(view.buffer, &observed_label)?;
            self.join_object_mutation_label(view.buffer, &observed_label)?;
        }
        let storage = self.binary_storage_label(view.buffer);
        let pending = self
            .pending_hostcall_result_label
            .clone()
            .unwrap_or(Label::Public)
            .join(&observed_label)
            .join(&storage);
        if method == "waitAsync"
            && let Value::Object(result_id) = result
            && pending != Label::Public
        {
            self.join_object_mutation_label(result_id, &pending)?;
            self.set_own_runtime_property_label(
                result_id,
                &RuntimePropertyKey::String(JsString::from("async")),
                &pending,
            )?;
            self.set_own_runtime_property_label(
                result_id,
                &RuntimePropertyKey::String(JsString::from("value")),
                &pending,
            )?;
        }
        if pending != Label::Public {
            self.replace_pending_hostcall_result_label(Some(pending))?;
        }
        Ok(result)
    }

    /// The operation `method` on element `index` of `view`.
    fn atomics_operation(
        &mut self,
        module: &Ir3Module,
        method: &str,
        args: RegRange,
        view: &TypedArrayView,
        index: usize,
        observed_label: &mut Label,
    ) -> Result<Value, InterpreterError> {
        match method {
            "load" => self.atomics_read(view, index),
            "store" => {
                self.clear_pending_hostcall_result_label();
                let value = self.atomics_value_arg(module, args, 2, view.kind)?;
                if let Some(val_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&val_label);
                }
                self.atomics_write(view, index, &value)?;
                Ok(value)
            }
            "add" | "sub" | "and" | "or" | "xor" | "exchange" => {
                self.clear_pending_hostcall_result_label();
                let value = self.atomics_value_arg(module, args, 2, view.kind)?;
                if let Some(val_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&val_label);
                }
                let operand = Self::atomics_bits(view.kind, &value)?;
                let old = self.atomics_read(view, index)?;
                let old_bits = Self::atomics_bits(view.kind, &old)?;
                let new_bits = match method {
                    "add" => old_bits.wrapping_add(operand),
                    "sub" => old_bits.wrapping_sub(operand),
                    "and" => old_bits & operand,
                    "or" => old_bits | operand,
                    "xor" => old_bits ^ operand,
                    _ => operand,
                };
                self.atomics_write_bits(view, index, new_bits)?;
                Ok(old)
            }
            "compareExchange" => {
                self.clear_pending_hostcall_result_label();
                let expected = self.atomics_value_arg(module, args, 2, view.kind)?;
                if let Some(exp_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&exp_label);
                }
                self.clear_pending_hostcall_result_label();
                let replacement = self.atomics_value_arg(module, args, 3, view.kind)?;
                if let Some(rep_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&rep_label);
                }
                let old = self.atomics_read(view, index)?;
                if Self::atomics_bits(view.kind, &old)? == Self::atomics_bits(view.kind, &expected)?
                {
                    self.atomics_write(view, index, &replacement)?;
                }
                Ok(old)
            }
            "wait" => {
                self.clear_pending_hostcall_result_label();
                let expected = self.atomics_value_arg(module, args, 2, view.kind)?;
                if let Some(exp_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&exp_label);
                }
                self.clear_pending_hostcall_result_label();
                let timeout = self.atomics_timeout_arg(module, args)?;
                if let Some(timeout_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&timeout_label);
                }
                let current = self.atomics_read(view, index)?;
                if Self::atomics_bits(view.kind, &current)?
                    != Self::atomics_bits(view.kind, &expected)?
                {
                    return Ok(Value::str("not-equal"));
                }
                if timeout.is_infinite() {
                    return Err(InterpreterError::TypeError {
                        expected: "a finite timeout for Atomics.wait".to_string(),
                        got: "a wait no other agent can end".to_string(),
                    });
                }
                // Fold the guest's own work into the clock, then let the
                // timeout pass on it.
                self.virtual_wall_clock_ms();
                let now = self.event_loop.clock.now_ms();
                // A finite JS Number can be far larger than u64::MAX.
                // Bound synchronous waits the same way as waitAsync: otherwise
                // ToInteger's saturating cast jumps the virtual clock to
                // u64::MAX, breaking subsequent deadline arithmetic.
                let delay_ms = (timeout.ceil() as u64).min(ATOMICS_MAX_TIMEOUT_MS);
                self.event_loop
                    .clock
                    .advance_to(now.saturating_add(delay_ms));
                Ok(Value::str("timed-out"))
            }
            "waitAsync" => {
                self.clear_pending_hostcall_result_label();
                let expected = self.atomics_value_arg(module, args, 2, view.kind)?;
                if let Some(exp_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&exp_label);
                }
                self.clear_pending_hostcall_result_label();
                let timeout = self.atomics_timeout_arg(module, args)?;
                if let Some(timeout_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&timeout_label);
                }
                let current = self.atomics_read(view, index)?;
                let settled = if Self::atomics_bits(view.kind, &current)?
                    != Self::atomics_bits(view.kind, &expected)?
                {
                    Some("not-equal")
                } else if timeout == 0.0 {
                    Some("timed-out")
                } else {
                    None
                };
                let (is_async, value) = match settled {
                    Some(outcome) => (false, Value::str(outcome)),
                    None => {
                        let waiter_label =
                            observed_label.join(&self.binary_storage_label(view.buffer));
                        let promise =
                            self.atomics_add_async_waiter(view, index, timeout, &waiter_label)?;
                        (true, Value::Promise(promise.0))
                    }
                };
                let result = self.alloc_object_with_properties(&[
                    ("async", Value::Bool(is_async)),
                    ("value", value),
                ])?;
                Ok(Value::Object(result))
            }
            "notify" => {
                // ES2024 25.4.15 step 3: undefined is +Infinity, else
                // ToIntegerOrInfinity clamped at 0.
                self.clear_pending_hostcall_result_label();
                let count = if matches!(self.builtin_arg(args, 2)?, None | Some(Value::Undefined)) {
                    f64::INFINITY
                } else {
                    self.atomics_integer_arg(module, args, 2)?.max(0.0)
                };
                if let Some(count_label) = self.take_pending_hostcall_result_label() {
                    *observed_label = observed_label.join(&count_label);
                }
                // Count conversion is observable even for an unshared view,
                // but that view has no waiter list to scan (25.4.10 step 6).
                if !self
                    .heap
                    .get(view.buffer.0 as usize)
                    .is_some_and(|buffer| buffer.brand() == Some("SharedArrayBuffer"))
                {
                    return Ok(Value::Int(0));
                }
                let byte_index = Self::atomics_byte_index(view, index);
                let notify_label = observed_label.join(&self.binary_storage_label(view.buffer));
                self.notify_atomics_waiters(view.buffer, byte_index, count, &notify_label)
                    .map(Value::Int)
            }
            _ => Err(InterpreterError::TypeError {
                expected: "an Atomics method".to_string(),
                got: method.to_string(),
            }),
        }
    }

    /// Settle the first `count` live waiters at one byte address in FIFO order.
    ///
    /// Keep the queue rooted and charged while promise settlement admits its
    /// reactions. No guest handler runs synchronously in `fulfill_promise`.
    /// Compact once afterwards, on both success and failure, rather than
    /// shifting the remaining Vec after every wakeup (quadratic for a batch).
    /// A refused settlement must not orphan a still-pending promise or cancel
    /// its timer. Already committed settlements are not rolled back.
    fn notify_atomics_waiters(
        &mut self,
        buffer: ObjectId,
        byte_index: usize,
        count: f64,
        label: &Label,
    ) -> Result<i64, InterpreterError> {
        self.prune_settled_atomics_waiters();
        let mut attempted_settlement = false;
        let outcome = (|| {
            let mut woken = 0_i64;
            for position in 0..self.atomics_async_waiters.len() {
                if (woken as f64) >= count {
                    break;
                }
                // Native queue scans consume the same work budget as other
                // builtins, even when every entry belongs to another address.
                self.json_charge_work()?;
                let waiter = &self.atomics_async_waiters[position];
                if waiter.buffer != buffer || waiter.byte_index != byte_index {
                    continue;
                }
                let promise = waiter.promise;
                attempted_settlement = true;
                let waiter_label = self
                    .promise_store
                    .get(promise)
                    .map(|record| record.label.join(label))
                    .unwrap_or_else(|_| label.clone());
                self.fulfill_promise(
                    promise,
                    crate::object_model::JsValue::Str("ok".to_string()),
                    waiter_label,
                )?;
                woken += 1;
            }
            Ok(woken)
        })();
        // Settlement may fail after an earlier waiter has completed. Retire
        // exactly the completed records; preserve every pending record's order,
        // timeout and memory charge, including the one whose admission failed.
        if attempted_settlement {
            self.prune_settled_atomics_waiters();
        }
        outcome
    }

    /// ValidateIntegerTypedArray (ES2020 24.4.1.1): an integer typed array
    /// other than Uint8ClampedArray, or with `waitable` an Int32Array or
    /// BigInt64Array; also whether its buffer is a SharedArrayBuffer.
    fn atomics_typed_array(
        &self,
        args: RegRange,
        waitable: bool,
    ) -> Result<(TypedArrayView, bool), InterpreterError> {
        let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let view = match &target {
            Value::Object(id) => self
                .heap
                .get(id.0 as usize)
                .and_then(|object| object.typed_array.as_deref().cloned()),
            _ => None,
        };
        let Some(view) = view else {
            return Err(InterpreterError::TypeError {
                expected: "an integer typed array for Atomics".to_string(),
                got: target.type_name().to_string(),
            });
        };
        // ValidateTypedArray: out of bounds is a TypeError (bd-9vouw.256).
        Self::reject_out_of_bounds_typed_array(&view, "Atomics")?;
        let allowed = if waitable {
            matches!(view.kind, TypedArrayKind::Int32 | TypedArrayKind::BigInt64)
        } else {
            !matches!(
                view.kind,
                TypedArrayKind::Float32 | TypedArrayKind::Float64 | TypedArrayKind::Uint8Clamped
            )
        };
        if !allowed {
            return Err(InterpreterError::TypeError {
                expected: "an integer typed array for Atomics".to_string(),
                got: format!(
                    "[object {}] is not an integer typed array.",
                    view.kind.type_name()
                ),
            });
        }
        let shared = self
            .heap
            .get(view.buffer.0 as usize)
            .is_some_and(|buffer| buffer.brand() == Some("SharedArrayBuffer"));
        Ok((view, shared))
    }

    /// ValidateAtomicAccess (ES2020 24.4.1.2): ToIndex of the index, which
    /// must be below the array's length (a RangeError otherwise).
    fn atomics_index(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        view: &TypedArrayView,
    ) -> Result<usize, InterpreterError> {
        let raw = self
            .builtin_number_arg(module, args, 1)?
            .unwrap_or(Value::Undefined);
        let invalid = || InterpreterError::RangeError {
            message: "Invalid atomic access index".to_string(),
        };
        let index = Self::to_index_value(&raw)?.ok_or_else(invalid)?;
        usize::try_from(index)
            .ok()
            .filter(|index| *index < view.length)
            .ok_or_else(invalid)
    }

    /// The value argument at `index`: ToBigInt for a BigInt array, else
    /// ToIntegerOrInfinity as a Number (-0 is +0).
    fn atomics_value_arg(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        index: u32,
        kind: TypedArrayKind,
    ) -> Result<Value, InterpreterError> {
        if kind.is_bigint() {
            let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
            let primitive = self.object_to_number_primitive(Some(module), value)?;
            return self.typed_array_prepare_value(kind, primitive);
        }
        let integer = self.atomics_integer_arg(module, args, index)?;
        Ok(js_number_to_value(integer))
    }

    /// ToIntegerOrInfinity of the argument at `index` (NaN and undefined
    /// are 0, -0 is +0).
    fn atomics_integer_arg(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        index: u32,
    ) -> Result<f64, InterpreterError> {
        let value = self
            .builtin_number_arg(module, args, index)?
            .unwrap_or(Value::Undefined);
        let number = Self::coerce_to_float(&value).unwrap_or(f64::NAN);
        Ok(if number.is_nan() {
            0.0
        } else {
            number.trunc() + 0.0
        })
    }

    /// The element at `index`, as a typed array read gives it.
    fn atomics_read(&self, view: &TypedArrayView, index: usize) -> Result<Value, InterpreterError> {
        self.with_array_buffer_bytes(view.buffer, |bytes| {
            Self::read_typed_array_element_bytes(view, bytes, index)
        })?
    }

    /// Store `value` at `index` as a typed array write does.
    fn atomics_write(
        &mut self,
        view: &TypedArrayView,
        index: usize,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        let (kind, offset) = (view.kind, view.byte_offset);
        self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
            Self::write_typed_array_element_bytes_at_offset(kind, offset, bytes, index, value)
        })?
    }

    /// The element's raw bits for `value` (how a store would encode it), as
    /// an unsigned integer of the element's width.
    fn atomics_bits(kind: TypedArrayKind, value: &Value) -> Result<u64, InterpreterError> {
        let mut slot = [0u8; 8];
        Self::write_typed_array_element_bytes(kind, &mut slot, 0, value)?;
        Ok(u64::from_le_bytes(slot) & Self::atomics_width_mask(kind))
    }

    /// Store raw element bits (the low bits of `bits`) at `index`.
    fn atomics_write_bits(
        &mut self,
        view: &TypedArrayView,
        index: usize,
        bits: u64,
    ) -> Result<(), InterpreterError> {
        let size = view.kind.element_size();
        let (start, end) = Self::typed_array_element_range(view.kind, view.byte_offset, index)?;
        let encoded = (bits & Self::atomics_width_mask(view.kind)).to_le_bytes();
        self.with_array_buffer_bytes_mut(view.buffer, |bytes| match bytes.get_mut(start..end) {
            Some(slot) => {
                slot.copy_from_slice(&encoded[..size]);
                Ok(())
            }
            None => Err(InterpreterError::RangeError {
                message: "Invalid atomic access index".to_string(),
            }),
        })?
    }

    /// The timeout argument of `wait` and `waitAsync` (ES2024 25.4.3.14
    /// DoWait steps 6-7): undefined, NaN and +Infinity wait forever; any
    /// other number at least 0 milliseconds.
    fn atomics_timeout_arg(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<f64, InterpreterError> {
        let timeout = match self.builtin_number_arg(module, args, 3)? {
            None | Some(Value::Undefined) => f64::INFINITY,
            Some(value) => Self::coerce_to_float(&value).unwrap_or(f64::NAN),
        };
        Ok(if timeout.is_nan() {
            f64::INFINITY
        } else {
            timeout.max(0.0)
        })
    }

    /// The byte index of element `index` in the view's buffer, which is
    /// what waiters wait on: views over one buffer share them.
    fn atomics_byte_index(view: &TypedArrayView, index: usize) -> usize {
        view.byte_offset
            .saturating_add(index.saturating_mul(view.kind.element_size()))
    }

    /// Record a `waitAsync` waiter on element `index` of `view` and answer
    /// its pending promise. A finite `timeout` schedules an unref'd timer
    /// that fulfills the promise with "timed-out".
    fn atomics_add_async_waiter(
        &mut self,
        view: &TypedArrayView,
        index: usize,
        timeout: f64,
        observed_label: &Label,
    ) -> Result<crate::promise_model::PromiseHandle, InterpreterError> {
        self.prune_settled_atomics_waiters();
        let promise = self.create_promise()?;
        if *observed_label != Label::Public
            && let Err(error) = self.join_pending_promise_label(promise, observed_label)
        {
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        if let Err(error) = self.apply_memory_component_delta(0, ATOMICS_WAITER_BYTES) {
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        let timer_id = if timeout.is_finite() {
            let timer_id = self.next_timer_id;
            let delay_ms = (timeout.ceil() as u64).min(ATOMICS_MAX_TIMEOUT_MS);
            let task = PendingTimerTask {
                timer_id,
                kind: PendingTimerTaskKind::PromiseResolve {
                    promise,
                    value: Value::str("timed-out"),
                    label: Label::Public,
                },
            };
            self.active_timers.insert(
                timer_id,
                ActiveTimer {
                    handler: None,
                    delay_ms,
                    repeating: false,
                },
            );
            self.unref_timer_ids.insert(timer_id);
            if let Err(error) = self.schedule_pending_timer_task(task, false, delay_ms) {
                self.active_timers.remove(&timer_id);
                self.unref_timer_ids.remove(&timer_id);
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(ATOMICS_WAITER_BYTES);
                self.rollback_fresh_promise(promise);
                return Err(error);
            }
            self.next_timer_id = self.next_timer_id.wrapping_add(1);
            Some(timer_id)
        } else {
            None
        };
        self.atomics_async_waiters.push(AtomicsAsyncWaiter {
            buffer: view.buffer,
            byte_index: Self::atomics_byte_index(view, index),
            promise,
            timer_id,
        });
        Ok(promise)
    }

    /// Retire settled waiters in one stable compaction, including their timer
    /// ownership. A queued timeout task becomes inert once its active timer is
    /// removed; its unref entry must also go, rather than accumulating forever
    /// after successful notifications.
    fn prune_settled_atomics_waiters(&mut self) {
        let before = self.atomics_async_waiters.len();
        let store = &self.promise_store;
        let timers = &mut self.active_timers;
        let unref = &mut self.unref_timer_ids;
        self.atomics_async_waiters.retain(|waiter| {
            let pending = store
                .get(waiter.promise)
                .is_ok_and(|record| record.state == crate::promise_model::PromiseState::Pending);
            if !pending && let Some(timer_id) = waiter.timer_id {
                timers.remove(&timer_id);
                unref.remove(&timer_id);
            }
            pending
        });
        let removed = (before - self.atomics_async_waiters.len()) as u64;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(removed.saturating_mul(ATOMICS_WAITER_BYTES));
    }

    /// The memory the recorded `waitAsync` waiters account for.
    pub(super) fn atomics_async_waiters_memory_bytes(&self) -> u64 {
        (self.atomics_async_waiters.len() as u64).saturating_mul(ATOMICS_WAITER_BYTES)
    }

    fn atomics_width_mask(kind: TypedArrayKind) -> u64 {
        match kind.element_size() {
            8 => u64::MAX,
            size => (1u64 << (size * 8)) - 1,
        }
    }
}
